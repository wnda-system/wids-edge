# Usage (from mo_app/, low priority): nice -n 19 venv/bin/python analysis/perf_anomaly_test.py captures/monitor/features.csv out.json
"""Can detector A (and B) flag Wi-Fi performance anomalies? Fit A on the last
10 days like the monitor, inject simulated problems into 5-min blocks of
normal calibration-period seconds, count flagged seconds and episodes."""
import json, os, sys, time
sys.path.insert(0, os.getcwd())
import numpy as np, pandas as pd
from analysis.detector import Detector
from analysis.features import GENERIC
rng = np.random.default_rng(7)
F = sys.argv[1]
n_total = sum(1 for _ in open(F, "rb")) - 1
f = pd.read_csv(F, skiprows=range(1, max(0, n_total - 10 * 86400) + 1))
feats = [c for c in f.columns if c not in ("win", "file", "a_score", "a_alert", "b_alert")]
X = f.set_index(f["win"].astype("int64"))[feats].astype("float32"); del f
cut = X.index.min() + 0.75 * (X.index.max() - X.index.min())
t = time.time(); det = Detector(X[X.index < cut], X[X.index >= cut], X)
print(f"fit {time.time()-t:.0f}s on {int((X.index < cut).sum()):,} s, thr {det.thr:.2f} ({det.thr_source})", flush=True)
cal = X[X.index >= cut]
# 40 contiguous 5-min blocks of normal traffic (no gaps, nothing flagged by A or B before injection)
blocks, starts = [], rng.permutation(np.arange(0, len(cal) - 300, 300))
for s in starts:
    b = cal.iloc[s:s + 300]
    if b.index[-1] - b.index[0] != 299: continue
    if (det.scores(b) > det.thr).any() or any(det.b_hits(b.iloc[i]) for i in range(0, 300, 10)): continue
    blocks.append(b)
    if len(blocks) == 40: break
print("blocks", len(blocks), flush=True)

def scale(b, cols, k):
    for c in cols: b[c] = b[c] * k
def retx(b, r):                      # retry share r: the extra frames are the retransmissions
    old = b["retry_ratio"].clip(upper=0.99)
    new = np.maximum(old, r)
    k = (1 - old) / (1 - new)
    for c in ("frames", "data"): b[c] = b[c] * k
    b["retry_ratio"] = new

S3 = [1, 2, 3]
SCEN = {
 "Channel congestion (more APs/clients + load)": lambda b, s: (
    b.__setitem__("n_bssid", b["n_bssid"] + [5, 10, 20][s-1]), b.__setitem__("n_sa", b["n_sa"] + [10, 25, 50][s-1]),
    scale(b, ["frames", "data", "ctrl", "rts", "cts", "mgmt", "beacon"], [1.5, 2.5, 4][s-1]), retx(b, [0.1, 0.25, 0.4][s-1])),
 "Hidden node (collisions at the AP)": lambda b, s: (
    retx(b, [0.15, 0.3, 0.5][s-1]), scale(b, ["rts"], [2, 4, 8][s-1]), scale(b, ["cts"], [1.5, 2, 3][s-1])),
 "Non-802.11 interference": lambda b, s: retx(b, [0.15, 0.3, 0.5][s-1]),
 "Low SNR / coverage hole": lambda b, s: (
    b.__setitem__("signal_mean", b["signal_mean"] - [3, 6, 10][s-1]), b.__setitem__("signal_std", b["signal_std"] + [3, 6, 10][s-1]),
    retx(b, [0.1, 0.2, 0.35][s-1])),
 "Sticky client (one weak client stays)": lambda b, s: (
    b.__setitem__("signal_mean", b["signal_mean"] - [1, 2, 4][s-1]), b.__setitem__("signal_std", b["signal_std"] + [2, 4, 8][s-1]),
    retx(b, [0.05, 0.1, 0.2][s-1])),
 "Roaming delay (auth bursts, data gap)": lambda b, s: (
    b.__setitem__("auth", b["auth"] + np.where(np.arange(300) % 30 == 0, [1, 2, 4][s-1], 0)),
    scale(b, ["data"], [0.9, 0.75, 0.5][s-1]), scale(b, ["frames"], [0.95, 0.85, 0.7][s-1])),
 "Load imbalance (same totals, uneven per AP)": lambda b, s: None,
}
from collections import Counter
HITS = Counter()
# the monitor reports new_bssid_known_ssid once per BSSID and then holds it as
# "pending", so in this replay of stored seconds it fires on every second an
# unapproved AP was heard: not a reaction to the injection
IGNORE = {"new_bssid_known_ssid"}
LIVE_THR, LIVE = 4.9, []          # threshold of the model running on the sensor (2026-11-29)
def flags(b):
    a = det.scores(b) > det.thr
    rule = np.zeros(len(b), bool); info = np.zeros(len(b), bool)
    for i in range(len(b)):
        h = [x for x in det.b_hits(b.iloc[i]) if x not in IGNORE]
        HITS.update(set(h))
        rule[i] = any(x not in GENERIC for x in h); info[i] = any(x in GENERIC for x in h)
    sc = det.scores(b)
    LIVE.append(sc > LIVE_THR)
    return a, rule, info, sc
res = []
def run(name, s, fn):
    HITS.clear(); LIVE.clear()
    per = {"a": [], "rule": [], "info": [], "score": []}; ep = {"a": 0, "a3": 0, "rule": 0, "info": 0}
    for b in blocks:
        b = b.copy()
        if fn: fn(b, s)
        b = b.clip(lower=0) if "signal_mean" not in b else b.assign(**{c: b[c].clip(lower=0) for c in b if c != "signal_mean"})
        a, rule, info, sc = flags(b)
        per["a"].append(a.mean()); per["rule"].append(rule.mean()); per["info"].append(info.mean()); per["score"].append(np.median(sc))
        ep["a"] += a.any(); ep["a3"] += a.sum() >= 3; ep["rule"] += rule.any(); ep["info"] += info.any()
    r = {"scenario": name, "severity": s, "a_sec_pct": 100 * np.mean(per["a"]), "a_ep_pct": 100 * ep["a"] / len(blocks),
         "a_ep3_pct": 100 * ep["a3"] / len(blocks), "b_rule_ep_pct": 100 * ep["rule"] / len(blocks),
         "b_info_ep_pct": 100 * ep["info"] / len(blocks), "median_score": float(np.median(per["score"])), "b_hits": dict(HITS.most_common(4)),
         "live_sec_pct": 100 * float(np.mean([x.mean() for x in LIVE])), "live_ep_pct": 100 * float(np.mean([x.any() for x in LIVE])),
         "live_ep3_pct": 100 * float(np.mean([x.sum() >= 3 for x in LIVE]))}
    res.append(r); print(json.dumps({k: (round(v, 2) if isinstance(v, float) else v) for k, v in r.items()}), flush=True)
run("Normal (no injection)", 0, None)
for name, fn in SCEN.items():
    for s in ([1] if fn(blocks[0].copy(), 1) is None and "imbalance" in name else S3):
        run(name, s, fn)
json.dump({"thr": det.thr, "blocks": len(blocks), "results": res}, open(sys.argv[2], "w"), indent=1)
