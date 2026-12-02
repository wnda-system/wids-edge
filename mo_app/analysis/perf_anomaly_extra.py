# Usage (from mo_app/, low priority):
#   nice -n 19 venv/bin/python analysis/perf_anomaly_extra.py captures/monitor/features.csv out.json [live_thr]
"""More Wi-Fi performance problems than perf_anomaly_test.py (weak signal in
several forms, outages, DHCP/association failures, storms). Same method: fit
A/B on the last 10 days like the monitor, inject each problem into 40 normal
5-min blocks of the calibration period at 3 severities, count how many blocks
(episodes) A or B would flag, and with which B label."""
import json, os, sys, time
sys.path.insert(0, os.getcwd())
from collections import Counter
import numpy as np, pandas as pd
from analysis.detector import Detector
from analysis.features import GENERIC

rng = np.random.default_rng(7)
F, OUT = sys.argv[1], sys.argv[2]
LIVE_THR = float(sys.argv[3]) if len(sys.argv) > 3 else None
n_total = sum(1 for _ in open(F, "rb")) - 1
f = pd.read_csv(F, skiprows=range(1, max(0, n_total - 10 * 86400) + 1))
feats = [c for c in f.columns if c not in ("win", "file", "a_score", "a_alert", "b_alert")]
X = f.set_index(f["win"].astype("int64"))[feats].astype("float32"); del f
cut = X.index.min() + 0.75 * (X.index.max() - X.index.min())
t = time.time(); det = Detector(X[X.index < cut], X[X.index >= cut], X)
print(f"fit {time.time()-t:.0f}s, thr {det.thr:.2f} ({det.thr_source}); live thr {LIVE_THR}", flush=True)
cal = X[X.index >= cut]
blocks, starts = [], rng.permutation(np.arange(0, len(cal) - 300, 300))
for s in starts:
    b = cal.iloc[s:s + 300]
    if b.index[-1] - b.index[0] != 299: continue
    if (det.scores(b) > det.thr).any() or any(det.b_hits(b.iloc[i]) for i in range(0, 300, 10)): continue
    blocks.append(b)
    if len(blocks) == 40: break
print("blocks", len(blocks), flush=True)

T = np.arange(300)
def mul(b, cols, k):
    for c in cols: b[c] = b[c] * k
def add(b, col, v):
    b[col] = b[col] + v
def retx(b, r):                      # retry share r; the extra frames are retransmissions
    old = b["retry_ratio"].clip(upper=0.99); new = np.maximum(old, r); k = (1 - old) / (1 - new)
    for c in ("frames", "data"): b[c] = b[c] * k
    b["retry_ratio"] = new
def lose(b, k):                      # the sensor hears only a share k of the frames
    mul(b, ["frames", "mgmt", "ctrl", "data", "beacon", "probe_req", "rts", "cts", "arp", "dhcp", "mdns", "ssdp", "tcp",
            "bssid_beacon_rate"], k)
    mul(b, ["n_sa", "n_dest_mac", "n_bssid", "n_ssid"], k ** 0.5)
def every(n, v):                     # v on every n-th second
    return np.where(T % n == 0, v, 0)
def burst(at, length, v):
    return np.where((T >= at) & (T < at + length), v, 0)
def sev(s, *v): return v[s - 1]

SCEN = {
 # ---- weak signal, from "only the level drops" to "the link is failing"
 "Weak signal: level only (AP power down / sensor moved)": lambda b, s: add(b, "signal_mean", -sev(s, 5, 10, 20)),
 "Weak signal + retries (coverage hole)": lambda b, s: (
    add(b, "signal_mean", -sev(s, 5, 10, 15)), add(b, "signal_std", sev(s, 2, 4, 6)), retx(b, sev(s, 0.15, 0.3, 0.5))),
 "Weak signal + frames not heard (edge of range)": lambda b, s: (
    add(b, "signal_mean", -sev(s, 5, 10, 15)), lose(b, sev(s, 0.7, 0.4, 0.15))),
 "One client very weak, stays connected": lambda b, s: (
    add(b, "signal_std", sev(s, 5, 10, 15)), retx(b, sev(s, 0.1, 0.2, 0.35)), mul(b, ["len_mean"], sev(s, 0.95, 0.9, 0.8))),
 # ---- infrastructure
 "AP outage (APs stop beaconing)": lambda b, s: (
    add(b, "n_bssid", -sev(s, 1, 3, 6)), add(b, "n_ssid", -sev(s, 0, 1, 2)), add(b, "max_bssid_per_ssid", -sev(s, 1, 1, 2)),
    mul(b, ["beacon", "mgmt"], sev(s, 0.85, 0.6, 0.3)), mul(b, ["data", "frames"], sev(s, 0.9, 0.7, 0.4))),
 "AP reboot (mass disconnect, then rejoin)": lambda b, s: (
    add(b, "deauth", burst(150, 1, sev(s, 15, 40, 100))), add(b, "disassoc", burst(150, 1, sev(s, 5, 15, 40))),
    add(b, "auth", burst(170, 20, sev(s, 1, 2, 4))), add(b, "assoc_req", burst(170, 20, sev(s, 1, 2, 4))),
    add(b, "dhcp", burst(175, 20, sev(s, 1, 2, 4))),
    mul(b, ["data", "frames"], np.where((T >= 150) & (T < 175), 0.3, 1.0))),
 "Channel evacuated (DFS radar / channel change)": lambda b, s: (
    lose(b, sev(s, 0.5, 0.2, 0.05))),
 "Backhaul / Internet down (APs up, little data)": lambda b, s: (
    mul(b, ["data", "tcp"], sev(s, 0.6, 0.3, 0.1)), mul(b, ["frames"], sev(s, 0.8, 0.6, 0.45)),
    add(b, "arp", every(2, sev(s, 1, 2, 4))), add(b, "dhcp", every(10, sev(s, 1, 1, 2)))),
 # ---- client / service problems
 "DHCP failure (clients keep asking for an IP)": lambda b, s: (
    add(b, "dhcp", sev(s, 1, 3, 8)), add(b, "data", sev(s, 1, 3, 8)), add(b, "frames", sev(s, 1, 3, 8))),
 "Auth/association failure loop (wrong password, RADIUS down)": lambda b, s: (
    add(b, "auth", every(3, sev(s, 2, 4, 8))), add(b, "assoc_req", every(3, sev(s, 1, 2, 4))),
    add(b, "deauth", every(6, sev(s, 1, 2, 3))), add(b, "mgmt", every(3, sev(s, 4, 8, 16))),
    add(b, "frames", every(3, sev(s, 4, 8, 16)))),
 "Probe storm (clients scanning, poor coverage)": lambda b, s: (
    mul(b, ["probe_req"], sev(s, 2, 4, 8)), add(b, "n_sa", sev(s, 3, 8, 20)),
    add(b, "mgmt", b["probe_req"] * (1 - 1 / sev(s, 2, 4, 8))), add(b, "frames", b["probe_req"] * (1 - 1 / sev(s, 2, 4, 8)))),
 "Broadcast/multicast storm (mDNS/SSDP)": lambda b, s: (
    add(b, "mdns", sev(s, 10, 40, 150)), add(b, "ssdp", sev(s, 5, 20, 80)),
    add(b, "data", sev(s, 15, 60, 230)), add(b, "frames", sev(s, 15, 60, 230))),
 "Airtime hog (slow client, large frames)": lambda b, s: (
    mul(b, ["len_mean"], sev(s, 1.5, 2, 3)), retx(b, sev(s, 0.05, 0.1, 0.2))),
}

HITS, IGNORE = Counter(), {"new_bssid_known_ssid"}
res = []
def run(name, s, fn):
    HITS.clear()
    ep = Counter(); sec = []
    for b in blocks:
        b = b.copy()
        if fn: fn(b, s)
        b = b.assign(**{c: b[c].clip(lower=0) for c in b if c != "signal_mean"})
        sc = det.scores(b); a = sc > det.thr
        rule = np.zeros(len(b), bool); info = np.zeros(len(b), bool)
        for i in range(len(b)):
            h = [x for x in det.b_hits(b.iloc[i]) if x not in IGNORE]
            HITS.update(set(h))
            rule[i] = any(x not in GENERIC for x in h); info[i] = any(x in GENERIC for x in h)
        sec.append(a.mean())
        ep["a"] += a.any(); ep["rule"] += rule.any(); ep["info"] += info.any()
        if LIVE_THR is not None: ep["live"] += (sc > LIVE_THR).any()
        ep["med"] += np.median(sc) / len(blocks); ep["max"] = max(ep["max"], float(sc.max()))
    n = len(blocks)
    r = {"scenario": name, "severity": s, "a_ep_pct": 100 * ep["a"] / n, "a_sec_pct": 100 * float(np.mean(sec)),
         "live_ep_pct": 100 * ep["live"] / n if LIVE_THR is not None else None,
         "b_rule_ep_pct": 100 * ep["rule"] / n, "b_info_ep_pct": 100 * ep["info"] / n,
         "median_score": float(ep["med"]), "max_score": ep["max"], "b_hits": dict(HITS.most_common(4))}
    res.append(r); print(json.dumps({k: (round(v, 2) if isinstance(v, float) else v) for k, v in r.items()}), flush=True)

run("Normal (no injection)", 0, None)
for name, fn in SCEN.items():
    for s in (1, 2, 3):
        run(name, s, fn)
json.dump({"thr": det.thr, "live_thr": LIVE_THR, "blocks": len(blocks), "results": res}, open(OUT, "w"), indent=1)
