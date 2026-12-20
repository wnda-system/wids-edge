"""Per-AP health rules: an AP's beacon signal dropped, or an AP went missing.

Detector A only looks for values that go UP, and the per-second signal_mean
mixes every transmitter, so weak signal, AP outages and channel changes are
invisible to it (analysis/perf_anomaly_extra.py: 0 % on all of them). Known APs
are different: each one beacons at a fixed power and the sensor hears it at an
almost constant level (10th-90th percentile within 1-2 dB), so a per-AP
baseline makes these drops easy to see.

Both rules learn their baseline from unlabeled history, like B's limits:
  - signal drop: more than half of an AP's beacons in the last W seconds are
    below (baseline median - max(DROP_DB, 2 x baseline spread)), and at least
    MIN_BEACONS were heard.
  - missing: an AP that is normally always there was not heard for T seconds,
    where T is long enough to expect EXPECT beacons at its usual rate (the
    sensor hears only ~0.01-1 beacon/s per AP, not the nominal 10/s).
Only APs heard steadily in the baseline are watched. When most watched APs
drop or vanish together, it's reported once as a sensor/channel-wide event
(sensor moved or blocked, channel change / DFS) instead of per AP.
"""
from collections import deque
import numpy as np
import pandas as pd

DROP_DB = 6.0           # minimum drop below the AP's usual level (dB)
SPREAD_K = 2.0          # ... or 2 x its usual 10-90 % spread, whichever is larger
MIN_BEACONS = 5         # beacons needed in the window to judge the level
GAP_K = 1.5             # missing = silent for 1.5 x the longest silence seen in the baseline
MIN_RATE = 0.05         # beacons/s an AP needs in the baseline to be watched
MIN_PRESENCE = 0.95     # ... and the share of 10-min bins it was heard in
WIDE_SHARE = 0.6        # share of watched APs that makes an event sensor/channel-wide
BIN = 600


def device_of(bssid):
    """One radio = BSSIDs that differ only in the last byte (one per SSID)."""
    return str(bssid)[:14]


def _max_gap(times, alive_gap_ends):
    """Longest silence between beacons, not counting silences that span a
    capture gap (sensor restart)."""
    t = np.sort(np.asarray(times, dtype="float64"))
    if len(t) < 2:
        return np.inf
    g = np.diff(t)
    spans_gap = np.searchsorted(alive_gap_ends, t[1:]) > np.searchsorted(alive_gap_ends, t[:-1])
    g = g[~spans_gap]
    return float(g.max()) if len(g) else np.inf


def fit_baseline(beacons, frames_per_s):
    """beacons: DataFrame t, bssid, ssid, sig. frames_per_s: Series indexed by
    unix second (seconds the sensor was capturing).
    Returns {"aps": {bssid: params}, "devices": {radio: params}}."""
    alive = np.asarray(frames_per_s.index, dtype="int64")
    alive_bins = np.unique(alive // BIN)
    gap_ends = alive[1:][np.diff(alive) > 30]
    presence = lambda t: len(np.intersect1d(np.unique(np.asarray(t).astype("int64") // BIN), alive_bins)) / len(alive_bins)
    aps, devs = {}, {}
    for bssid, g in beacons.groupby("bssid", observed=True):
        sig = g["sig"].dropna().to_numpy()
        if len(sig) < 50:
            continue
        rate = len(g) / len(alive)
        q10, med, q90 = np.percentile(sig, [10, 50, 90])
        aps[str(bssid)] = {
            "ssid": str(g["ssid"].iloc[0]), "device": device_of(bssid), "rate": float(rate),
            "presence": float(presence(g["t"])), "med": float(med), "spread": float(q90 - q10),
            "limit": float(med - max(DROP_DB, SPREAD_K * (q90 - q10))),
            "window": int(np.clip(np.ceil(2 * MIN_BEACONS / rate), 60, 600)),
        }
        aps[str(bssid)]["watched"] = bool(rate >= MIN_RATE and aps[str(bssid)]["presence"] >= MIN_PRESENCE)
    beacons = beacons.assign(device=beacons["bssid"].astype(str).map(device_of))
    for dev, g in beacons[beacons["bssid"].astype(str).isin(aps)].groupby("device"):
        rate = len(g) / len(alive)
        gap = _max_gap(g["t"].to_numpy(), gap_ends)
        devs[dev] = {"bssids": sorted(g["bssid"].astype(str).unique()), "rate": float(rate),
                     "presence": float(presence(g["t"])), "max_gap": gap,
                     "missing_after": int(np.clip(np.ceil(GAP_K * gap), 120, 1800)) if np.isfinite(gap) else 1800}
        devs[dev]["watched"] = bool(rate >= MIN_RATE and devs[dev]["presence"] >= MIN_PRESENCE and np.isfinite(gap))
    return {"aps": aps, "devices": devs}


class APHealth:
    """Live state: feed beacons with add(), ask check(now) once per tick."""

    def __init__(self, baseline, alive_since):
        self.aps = {b: p for b, p in baseline["aps"].items() if p["watched"]}
        self.devs = {d: p for d, p in baseline["devices"].items() if p["watched"]}
        self.keep = max([p["window"] for p in self.aps.values()] + [60])
        self.recent = {b: deque() for b in self.aps}
        self.last_seen = {d: alive_since for d in self.devs}    # grace period after start

    def add(self, t, bssid, sig):
        d = device_of(bssid)
        if d in self.last_seen:
            self.last_seen[d] = max(self.last_seen[d], t)
        q = self.recent.get(bssid)
        if q is not None:
            q.append((t, sig))

    def capture_gap(self, since):
        """Sensor was not capturing (restart): restart the grace period."""
        for d in self.last_seen:
            self.last_seen[d] = max(self.last_seen[d], since)

    def check(self, now):
        missing = [d for d, p in self.devs.items() if now - self.last_seen[d] >= p["missing_after"]]
        gone = {b for d in missing for b in self.devs[d]["bssids"]}
        drops = []
        for b, p in self.aps.items():
            q = self.recent[b]
            while q and q[0][0] < now - self.keep:
                q.popleft()
            if b in gone:
                continue
            sig = [s for t, s in q if t > now - p["window"] and s == s]
            if len(sig) >= MIN_BEACONS and sum(s < p["limit"] for s in sig) * 2 > len(sig):
                drops.append((b, float(np.median(sig)) - p["med"]))
        hits = []
        nd, na = len(self.devs), len(self.aps)
        if nd and len(missing) >= max(2, WIDE_SHARE * nd):
            hits.append(("all_aps_missing", None, len(missing)))
        else:
            hits += [("ap_missing", d, now - self.last_seen[d]) for d in missing]
        if na and len(drops) >= max(3, WIDE_SHARE * na):
            hits.append(("all_ap_signal_drop", None, float(np.median([x for _, x in drops]))))
        else:
            hits += [("ap_signal_drop", b, x) for b, x in drops]
        return hits


HINTS = {
    "ap_signal_drop": "AP signal dropped (power reduced, antenna moved or blocked)",
    "all_ap_signal_drop": "Signal of most APs dropped together (sensor moved/blocked or new obstruction)",
    "ap_missing": "AP not heard (AP down or rebooting)",
    "all_aps_missing": "Most APs not heard (channel change / DFS, or a power/network outage)",
}
