"""Detectors A (anomaly ensemble) and B (per-feature rules), fitted on a
table of per-second baseline windows. Shared by anomaly_detect.py and the live
monitor. See ../anomaly_detection_notes.md, and analysis/reports/ for why A is
an ensemble (GMM + robust z + ECOD) and no longer an Isolation Forest.
"""
import numpy as np
import pandas as pd
from sklearn.mixture import GaussianMixture

try:
    from .features import HINTS
except ImportError:  # run as a plain script from analysis/
    from features import HINTS

# deauth/disassoc/auth/assoc happen normally (clients leaving/joining), so
# "any occurrence" is too strict: flag a FLOOD instead, i.e. above both the
# training max (+20%) and an absolute per-second floor.
FLOOD_FLOOR = {"deauth": 10, "disassoc": 10, "auth": 10, "assoc_req": 10,
               # per-entity features: normal is ~0-4, so a low floor is safe
               "deauth_to_one_client_10s": 5, "tsf_offset_switches": 3,
               "arp_ip_mac_flips_10s": 2, "arp_ips_per_mac_60s": 3}
# A new BSSID for a protected SSID, or a deauth whose seq doesn't fit the AP's
# own counter, alerts on a single occurrence.
NEVER_SEEN = ["new_bssid_known_ssid", "deauth_seq_out_of_order"]


FIT_ROWS = 200_000       # rows the ensemble is fitted on (random sample of the training table)
GMM_ROWS = 100_000       # rows for the Gaussian mixture (the slow part: ~1 min on the sensor)
REF_ROWS = 300_000       # rows that turn each part's score into a percentile
FA_TARGET = 1.0          # alarm events / hour the threshold is calibrated to
EVENT_GAP = 3            # seconds closer than this are one event (as in the monitor)


TAIL_Q, TAIL_Z = 99.99, 3.72   # scale so the 99.99th percentile sits at z ~ 3.7 (normal quantile)


class _Prep:
    """log1p on non-negative columns, then robust scaling: median, and the
    larger of the IQR and (99.99th percentile - median) / 3.72.

    Most attack features are 0 in > 75 % of seconds, so their IQR is 0. The
    old fallback was the std, which for such sparse columns is tiny (retry_ratio
    0.009, ssdp 0.002): one ordinary retry or SSDP packet scored z = 80-316,
    so ~200 harmless seconds of the 300,000 reference outranked any flood and
    a deauth flood capped at ~4.5, right at the threshold (caught 1-2 %). With
    the tail-based scale, "as rare as 1 in 10,000 seconds" means about the same
    z for every feature. A column whose 99.99th percentile is still its median
    (seen in < 0.01 % of seconds) gets the scale that puts one occurrence at
    that level, log1p(1) / 3.72."""

    def __init__(self, X):
        T = self._log(X)
        self.med = np.median(T, 0)
        q25, q75, qt = np.percentile(T, [25, 75, TAIL_Q], 0)
        s = np.maximum(q75 - q25, (qt - self.med) / TAIL_Z)
        self.scale = np.where(s > 0, s, np.log1p(1.0) / TAIL_Z)

    @staticmethod
    def _log(X):
        return np.where(X >= 0, np.log1p(np.clip(X, 0, None)), X)

    def __call__(self, X):
        return (self._log(X) - self.med) / self.scale


class Ensemble:
    """Detector A. Three one-class scores on log + robust-scaled features, each
    turned into "how rare is this among the training seconds" (percentile),
    combined with max, reported as rarity = -log10(1 - percentile):
      - Gaussian mixture (8 full-covariance components): unusual combinations
      - robust z, largest over features, one-sided: one feature far too high
      - ECOD, one-sided: product of per-feature upper-tail probabilities
    Chosen over Isolation Forest on 2026-11-23: on held-out traffic with
    injected attacks it caught 46 % of attack seconds at <= 1 false alarm/h,
    where the forest caught ~0 %: attack features are zero in almost every
    second (deauth in 99.7 %), so many of its 256-row trees can't split on them
    at all (deauth: 43 %, disassoc/assoc_req: 90 %), and each split picks one
    of 36 features at random, so a flood is rarely isolated faster than an
    ordinary busy second)."""

    def __init__(self, X, seed=0):
        rng = np.random.default_rng(seed)
        X = np.asarray(X)               # keep float32: the full table is large, only samples go to float64
        fit = X[rng.choice(len(X), min(FIT_ROWS, len(X)), replace=False)].astype("float64")
        self.prep = _Prep(fit)
        T = self.prep(fit)
        self.gmm = GaussianMixture(min(8, max(1, len(T) // 1000)), covariance_type="full",
                                   reg_covar=1e-3, random_state=seed).fit(T[:GMM_ROWS])
        self.ecod_ref = np.sort(T, 0)
        ref = X[rng.choice(len(X), min(REF_ROWS, len(X)), replace=False)].astype("float64")
        self.ref = [np.sort(p) for p in self._parts(ref)]

    def _parts(self, X):
        T = self.prep(np.asarray(X, dtype="float64"))
        n = len(self.ecod_ref)
        ecod = np.zeros(len(T))
        for j in range(T.shape[1]):
            right = n - np.searchsorted(self.ecod_ref[:, j], T[:, j], side="left")
            ecod += -np.log((right + 1) / (n + 1))
        return [-self.gmm.score_samples(T), T.max(1), ecod]

    def score(self, X):
        tails = []
        for s, ref in zip(self._parts(X), self.ref):
            n = len(ref)
            k = np.searchsorted(ref, s, side="right")
            # share of reference seconds above s; ties broken by the part's own score
            tail = 1 - (k / n + 1e-6 * np.tanh(s))
            # Beyond the reference's top, 1 - pct went negative and every such
            # second clipped to the cap (7.0), leaving no scores between
            # log10(n) ~ 5.5 and 7. When calibration needed a threshold in that
            # gap it jumped to 7.0 and A could never alert (live 2026-11-29
            # 14:41; same data refitted gave 5.63). Keep them ordered by how far
            # past the top they are: 1/n at the top, -> 1e-7 far beyond.
            top = k >= n
            if top.any():
                span = max(ref[-1] - ref[int(0.99 * (n - 1))], 1e-9)
                excess = (s[top] - ref[-1]) / span
                tail[top] = (1 / n) * 10 ** (-(7 - np.log10(n)) * np.tanh(excess))
            tails.append(tail)
        return -np.log10(np.clip(np.min(tails, 0), 1e-7, None))


def _events(wins):
    w = np.sort(np.asarray(wins))
    return 0 if not len(w) else int(1 + (np.diff(w) > EVENT_GAP).sum())


def calibrate(scores, wins, target=FA_TARGET):
    """Lowest threshold that raises at most `target` alarm events per hour
    on `scores` (seconds the model was not fitted on)."""
    hours = len(scores) / 3600
    for t in np.quantile(scores, np.linspace(0.95, 0.99999, 400)):
        if _events(wins[scores > t]) / hours <= target:
            return float(t), True
    return float(np.max(scores)), False             # target unreachable: A stays silent


class Detector:
    def __init__(self, Xtr, Xcal=None, Xb=None):
        """Xtr: seconds model A is fitted on. Xcal: later seconds, index = unix
        second, used only to set A's threshold to <= 1 alarm/h. Without them
        (too little data yet) the threshold falls back to the 99.9th
        percentile of the training scores. Xb: seconds B's limits are learned
        from (all clean data, incl. the calibration period); default Xtr."""
        self.feats = list(Xtr.columns)
        self.n_train = len(Xtr)
        self.model = Ensemble(Xtr[self.feats])
        if Xcal is not None and len(Xcal) >= 6 * 3600:
            self.thr, met = calibrate(self.model.score(Xcal[self.feats]), np.asarray(Xcal.index))
            self.thr_source = (f"calibrated to <= {FA_TARGET:g} alarm/h on {len(Xcal) / 3600:.0f} h not used for fitting"
                               if met else f"could not reach <= {FA_TARGET:g} alarm/h on {len(Xcal) / 3600:.0f} h: "
                               "threshold at the top score, model A is effectively silent")
        else:
            self.thr = float(np.percentile(self.model.score(Xtr[self.feats]), 99.9))
            self.thr_source = "99.9th percentile of the training scores (too little data to calibrate)"
        Xtr = Xtr if Xb is None else Xb[self.feats]
        self.med = Xtr.median()
        self.iqr = (Xtr.quantile(0.75) - Xtr.quantile(0.25)).replace(0, np.nan).fillna(Xtr.std()).replace(0, 1)
        # One-sided: attacks add frames/APs/flags, so only an INCREASE alerts.
        self.z_limit = (((Xtr - self.med) / self.iqr).max() * 1.2).clip(lower=5)
        self.train_max = Xtr.max()
        self.never_seen = list(NEVER_SEEN)
        # No IP changed MAC at all in the baseline -> the first change is the
        # anomaly (otherwise fall back to the flood floor: real DHCP reuse).
        if self.train_max.get("arp_ip_mac_flips_10s", 0) == 0:
            self.never_seen.append("arp_ip_mac_flips_10s")

    def flood_limit(self, f):
        return float(max(self.train_max[f] * 1.2, FLOOD_FLOOR[f]))

    def scores(self, X):
        return self.model.score(X[self.feats])

    def b_hits(self, row):
        z = (row[self.feats] - self.med) / self.iqr
        hits = []
        for f in self.feats:
            if f in self.never_seen:
                if row[f] > 0:
                    hits.append(f)
            elif f in FLOOD_FLOOR:
                if row[f] > self.flood_limit(f):
                    hits.append(f)
            elif z[f] > self.z_limit[f]:
                hits.append(f)
        return hits

    def explain(self, row, top=3):
        z = (row[self.feats] - self.med) / self.iqr
        order = z.abs().sort_values(ascending=False).index[:top]
        return [f"{k}={row[k]:.2f}{'↑' if z[k] > 0 else '↓'} (normal≈{self.med[k]:.2f}, z={z[k]:+.1f})"
                + (f" → {HINTS[k]}" if k in HINTS and z[k] > 0 else "")
                for k in order if abs(z[k]) >= 3]

    def raw_limits(self):
        """Every alert threshold in feature units — compared between retrains
        to tell whether the baseline has stopped moving (Brain Power)."""
        lim = {}
        for f in self.feats:
            if f in self.never_seen:
                continue
            lim[f] = self.flood_limit(f) if f in FLOOD_FLOOR else float(self.med[f] + self.z_limit[f] * self.iqr[f])
        lim["_a_thr"] = self.thr
        return pd.Series(lim)
