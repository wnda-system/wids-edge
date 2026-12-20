# Usage (from mo_app/, low priority):
#   nice -n 19 venv/bin/python analysis/attack_ab_current.py captures/monitor/features.csv out.json [live_thr]
"""Per-attack detection of the CURRENT detectors A (ensemble) and B (rules),
with the same feature-level injections as compare_unsupervised.py. A/B are fit
the way the monitor retrains: newest 28 days, seconds within 5 s of a B alert
dropped, seconds within 5 s of an A alert kept out of fitting but kept for
calibration, newest 7 days set the threshold. The attacks are injected into
1,000 random seconds of the calibration week that neither A nor B flag."""
import json, os, sys, time
sys.path.insert(0, os.getcwd())
from collections import Counter
import numpy as np, pandas as pd
from analysis.detector import Detector
from analysis.features import GENERIC, HINTS

rng = np.random.default_rng(3)
F, OUT = sys.argv[1:3]
LIVE_THR = float(sys.argv[3]) if len(sys.argv) > 3 else None
n_total = sum(1 for _ in open(F, "rb")) - 1
f = pd.read_csv(F, skiprows=range(1, max(0, n_total - 30 * 86400) + 1))
f["win"] = f["win"].astype("int64")
f = f[f["win"] >= f["win"].max() - 28 * 86400]
feats = [c for c in f.columns if c not in ("win", "file", "a_score", "a_alert", "b_alert")]
def near(flag):                                  # seconds within 5 s of a flagged second
    s = pd.Series(flag.astype(int).to_numpy(), index=f["win"].to_numpy())
    s = s.reindex(np.arange(s.index.min(), s.index.max() + 1), fill_value=0)
    return s.rolling(11, center=True, min_periods=1).max().reindex(f["win"].to_numpy()).to_numpy() > 0
b_near, a_near = near(f["b_alert"].astype(bool)), near(f["a_alert"].astype(bool))
X = f[~b_near].set_index("win")[feats].astype("float32"); a_flag = a_near[~b_near]; del f
clean = X[~a_flag]
cut = X.index.max() - 7 * 86400
t = time.time(); det = Detector(clean[clean.index < cut], X[X.index >= cut], clean)
print(f"fit {time.time()-t:.0f}s thr {det.thr:.2f} live {LIVE_THR}", flush=True)
cal = clean[clean.index >= cut]
cand = cal.iloc[rng.choice(len(cal), 4000, replace=False)]
cand = cand[det.scores(cand) <= det.thr]
keep = [i for i in range(len(cand)) if not any(x not in GENERIC for x in det.b_hits(cand.iloc[i]))]
base = cand.iloc[keep[:1000]]
print("base", len(base), flush=True)

def inject(b, kind, k):
    A = b.astype("float64").copy()
    def add(c, v): A[c] = A[c] + v
    if kind == "deauth flood":
        add("deauth", k); add("mgmt", k); add("frames", k); add("deauth_to_one_client_10s", 10 * k)
    elif kind == "spoofed deauth":
        add("deauth", k); add("mgmt", k); add("frames", k); add("deauth_seq_out_of_order", k); add("deauth_to_one_client_10s", 10 * k)
    elif kind == "disassoc flood":
        add("disassoc", k); add("mgmt", k); add("frames", k); add("deauth_to_one_client_10s", 10 * k)
    elif kind == "auth flood":
        add("auth", k); add("mgmt", k); add("frames", k); add("n_sa", k)
    elif kind == "assoc flood":
        add("assoc_req", k); add("mgmt", k); add("frames", k); add("n_sa", k)
    elif kind == "beacon flood":
        add("beacon", k); add("mgmt", k); add("frames", k); add("n_ssid", k); add("n_bssid", k); add("n_sa", k)
    elif kind == "evil twin (new BSSID)":
        add("new_bssid_known_ssid", 1); add("max_bssid_per_ssid", 1); add("n_bssid", 1); add("beacon", 10); add("mgmt", 10); add("frames", 10)
    elif kind == "evil twin (cloned BSSID)":
        add("tsf_offset_switches", k); add("bssid_beacon_rate", k); add("beacon", k); add("mgmt", k); add("frames", k); add("bssid_signal_range", 20)
    elif kind == "RTS/CTS flood":
        add("rts", k); add("cts", k); add("ctrl", 2 * k); add("frames", 2 * k)
    elif kind == "probe flood":
        add("probe_req", k); add("mgmt", k); add("frames", k); add("n_sa", k)
    elif kind == "ARP spoofing":
        add("arp_ip_mac_flips_10s", 2); add("arp_ips_per_mac_60s", 2); add("arp", k); add("data", k); add("frames", k)
        A["arp_reply_ratio"] = 1.0
    return A

KINDS = {"deauth flood": (3, 30), "spoofed deauth": (1, 10), "disassoc flood": (3, 30), "auth flood": (5, 50),
         "assoc flood": (5, 50), "beacon flood": (20, 200), "evil twin (new BSSID)": (1, 1),
         "evil twin (cloned BSSID)": (3, 10), "RTS/CTS flood": (50, 500), "probe flood": (20, 200), "ARP spoofing": (5, 30)}
res = []
for kind, (weak, strong) in KINDS.items():
    for lvl, k in (("weak", weak), ("strong", strong)):
        A = inject(base, kind, k)
        sc = det.scores(A); a = sc > det.thr
        live = sc > LIVE_THR if LIVE_THR is not None else a
        rule = np.zeros(len(A), bool); hits = Counter()
        for i in range(len(A)):
            h = [x for x in det.b_hits(A.iloc[i]) if x not in GENERIC]
            rule[i] = bool(h); hits.update(set(h))
        r = {"attack": kind, "level": lvl, "k": k, "a_pct": 100 * a.mean(), "live_pct": 100 * live.mean(),
             "b_pct": 100 * rule.mean(), "a_or_b_pct": 100 * (a | rule).mean(), "live_or_b_pct": 100 * (live | rule).mean(),
             "b_labels": {HINTS.get(x, x): v for x, v in hits.most_common(2)}}
        res.append(r); print(json.dumps({x: (round(v, 1) if isinstance(v, float) else v) for x, v in r.items()}), flush=True)
json.dump({"thr": det.thr, "live_thr": LIVE_THR, "base_seconds": len(base), "results": res}, open(OUT, "w"), indent=1)
