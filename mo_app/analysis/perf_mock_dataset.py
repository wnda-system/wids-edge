# Usage (from mo_app/, low priority):
#   nice -n 19 venv/bin/python analysis/perf_mock_dataset.py captures/monitor/features.csv \
#       analysis/reports/perf_mock_results.json analysis/mock/perf_mock_dataset.csv.gz [live_thr]
"""Labeled mock dataset of Wi-Fi performance / operations problems that the
CURRENT 36 per-second features can see (each one raises a counter that is near
zero in normal traffic), and how detectors A and B do on it.

Each sample is a real 5-min block of normal traffic from the newest 10 days;
seconds 60-239 carry the problem (label 1), the rest stay normal (label 0), so
both recall and false alarms are measured on the same blocks. Counts are
Poisson around the stated rate, so seconds vary like real traffic. The dataset
is written with its labels (scenario, severity, block, label) for reuse."""
import json, os, sys, time
sys.path.insert(0, os.getcwd())
from collections import Counter
import numpy as np, pandas as pd
from analysis.detector import Detector
from analysis.features import GENERIC, HINTS

rng = np.random.default_rng(11)
F, OUT, DS = sys.argv[1:4]
LIVE_THR = float(sys.argv[4]) if len(sys.argv) > 4 else None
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

EP = slice(60, 240)                              # problem seconds inside each 300 s block
N_EP = EP.stop - EP.start
T = np.arange(N_EP)
def po(rate):                                    # Poisson counts per second
    return rng.poisson(rate, N_EP).astype("float32")
def every(n, v, phase=0):
    return np.where((T + phase) % n == 0, v, 0).astype("float32")
def add(b, col, v):
    b.iloc[EP, b.columns.get_loc(col)] = (b[col].to_numpy()[EP] + v).astype("float32")
def setmax(b, col, v):
    b.iloc[EP, b.columns.get_loc(col)] = np.maximum(b[col].to_numpy()[EP], v).astype("float32")
def frames_too(b, v, kind):                      # extra frames also count in frames and their type
    add(b, kind, v); add(b, "frames", v)
def sev(s, *v): return v[s - 1]

def flash_crowd(b, s):          # a class arrives: many phones scan, join, get an IP
    k = sev(s, 15, 40, 80)                       # phones joining over 3 min
    r = k / N_EP
    for c, m in (("probe_req", 6), ("auth", 2), ("assoc_req", 1)):
        v = po(r * m); add(b, c, v); frames_too(b, v, "mgmt")
    add(b, "dhcp", po(r * 4)); add(b, "arp", po(r * 3)); add(b, "data", po(r * 7)); add(b, "frames", po(r * 7))
    add(b, "n_sa", np.round(0.4 * k * T / N_EP))   # ~40 % of the phones joined so far send in a given second
def client_flapping(b, s):      # one client (bad driver) reconnects every few seconds
    n = sev(s, 20, 10, 5)
    for c in ("auth", "assoc_req"):
        v = every(n, 2); add(b, c, v); frames_too(b, v, "mgmt")
    v = every(n, 1, 1); add(b, "deauth", v); frames_too(b, v, "mgmt")
    add(b, "dhcp", every(n, 2, 2)); add(b, "data", every(n, 2, 2))
    setmax(b, "deauth_to_one_client_10s", np.minimum(10 // n + 1, 3) * (T >= n))
def band_steering(b, s):        # AP keeps kicking clients to another band (AP's own seq: not spoofed)
    r = sev(s, 0.5, 1.5, 4)
    d = po(r); add(b, "deauth", d); frames_too(b, d, "mgmt")
    for c in ("auth", "assoc_req"):
        v = po(r * 0.5); add(b, c, v); frames_too(b, v, "mgmt")
def ip_conflict(b, s):          # two devices with the same static IP both answer ARP
    p = sev(s, 0.1, 0.3, 1.0)                    # ARP replies per second from the pair
    a = po(p * 2); frames_too(b, a, "data"); add(b, "arp", a)
    flips = pd.Series((a > 0).astype(float)).rolling(10, min_periods=1).sum().to_numpy()
    setmax(b, "arp_ip_mac_flips_10s", flips)
def arp_storm(b, s):            # L2 loop / bad switch: broadcast ARP repeated
    a = po(sev(s, 10, 40, 150)); add(b, "arp", a); frames_too(b, a, "data")
def iot_scan(b, s):             # misbehaving device / camera scanning the subnet
    t_ = po(sev(s, 3, 10, 40)); add(b, "tcp", t_); frames_too(b, t_, "data")
    a = po(sev(s, 1, 3, 10)); add(b, "arp", a); frames_too(b, a, "data")
    setmax(b, "arp_ips_per_mac_60s", 1)
def hotspots(b, s):             # phones turning on personal hotspots on this channel
    k = sev(s, 2, 5, 10)
    add(b, "n_bssid", k); add(b, "n_ssid", k); add(b, "n_sa", k)
    v = po(k * 9.8); add(b, "beacon", v); frames_too(b, v, "mgmt")
def many_ssids(b, s):           # one AP advertising many SSIDs (beacon overhead)
    k = sev(s, 4, 8, 14)
    add(b, "n_bssid", k); add(b, "n_ssid", k); v = po(k * 9.8); add(b, "beacon", v); frames_too(b, v, "mgmt")
def short_beacon(b, s):         # AP misconfigured with a very short beacon interval
    rate = sev(s, 20, 50, 100)
    setmax(b, "bssid_beacon_rate", po(rate)); v = po(rate - 10); add(b, "beacon", v); frames_too(b, v, "mgmt")
def legacy_protection(b, s):    # an old 802.11b/g device forces CTS-to-self before data
    v = po(sev(s, 20, 60, 120)); frames_too(b, v, "ctrl"); add(b, "cts", v)
def ap_reboot_loop(b, s):       # AP firmware crashing and restarting every n seconds
    n = sev(s, 90, 45, 20)
    setmax(b, "tsf_offset_switches", every(n, 1))
    d = every(n, sev(s, 5, 10, 20)); add(b, "deauth", d); frames_too(b, d, "mgmt")
    j = every(n, 3, -8); add(b, "auth", j); add(b, "assoc_req", j); frames_too(b, 2 * j, "mgmt")
    add(b, "dhcp", j); frames_too(b, j, "data")
def dhcp_down(b, s):            # DHCP server gone: clients repeat DISCOVER, ARP probe
    v = po(sev(s, 1, 3, 6)); add(b, "dhcp", v); frames_too(b, v, "data")
    a = po(sev(s, 0.5, 1, 2)); add(b, "arp", a); frames_too(b, a, "data")

SCEN = {
    "Flash crowd (a class arrives and joins)": flash_crowd,
    "Client flapping (one device reconnect loop)": client_flapping,
    "Aggressive band steering / load-balance kicks": band_steering,
    "IP address conflict (duplicate static IP)": ip_conflict,
    "ARP broadcast storm (L2 loop)": arp_storm,
    "Misbehaving device scanning the subnet": iot_scan,
    "Personal hotspots on the channel": hotspots,
    "One AP advertising many SSIDs": many_ssids,
    "AP with a very short beacon interval": short_beacon,
    "Legacy device forcing CTS-to-self protection": legacy_protection,
    "AP firmware crash / reboot loop": ap_reboot_loop,
    "DHCP server down (DISCOVER retries)": dhcp_down,
}

IGNORE = {"new_bssid_known_ssid"}       # pending-AP replay artifact, see perf_anomaly_test.py
label = np.zeros(300, bool); label[EP] = True
rows, res = [], []
def run(name, s, fn):
    hits, ep, sec_a, sec_live, fa_a, first = Counter(), Counter(), [], [], 0, []
    for bi, b0 in enumerate(blocks):
        b = b0.copy()
        if fn: fn(b, s)
        b = b.assign(**{c: b[c].clip(lower=0) for c in b if c != "signal_mean"})
        b["retry_ratio"] = b["retry_ratio"].clip(upper=1)
        sc = det.scores(b); a = sc > det.thr
        live = sc > LIVE_THR if LIVE_THR is not None else a
        rule = np.zeros(300, bool); info = np.zeros(300, bool)
        for i in range(300):
            h = [x for x in det.b_hits(b.iloc[i]) if x not in IGNORE]
            if label[i]: hits.update(set(h))
            rule[i] = any(x not in GENERIC for x in h); info[i] = any(x in GENERIC for x in h)
        lab = label if fn else np.zeros(300, bool)
        ep["a"] += a[lab].any() if fn else a.any()
        ep["live"] += live[lab].any() if fn else live.any()
        ep["rule"] += rule[lab].any() if fn else rule.any()
        ep["any"] += (live | rule)[lab].any() if fn else (live | rule).any()
        if fn:
            sec_a.append(a[lab].mean()); sec_live.append(live[lab].mean())
            fa_a += int((live | rule)[~lab].any())
            fl = np.flatnonzero((live | rule)[lab])
            if len(fl): first.append(int(fl[0]))
        d = b.copy(); d.insert(0, "win", d.index); d["scenario"], d["severity"], d["block"] = name, s, bi
        d["label"] = lab.astype(int); d["a_score"] = sc; d["b_rule"] = rule.astype(int); d["b_info"] = info.astype(int)
        rows.append(d)
    n = len(blocks)
    r = {"scenario": name, "severity": s,
         "a_ep_pct": 100 * ep["a"] / n, "live_ep_pct": 100 * ep["live"] / n, "b_rule_ep_pct": 100 * ep["rule"] / n,
         "a_or_b_ep_pct": 100 * ep["any"] / n,
         "a_sec_pct": 100 * float(np.mean(sec_a)) if sec_a else None,
         "live_sec_pct": 100 * float(np.mean(sec_live)) if sec_live else None,
         "normal_part_flagged_pct": 100 * fa_a / n if fn else None,
         "median_first_flag_s": float(np.median(first)) if first else None,
         "b_labels": {HINTS.get(k, k): v for k, v in hits.most_common(3)}}
    res.append(r); print(json.dumps({k: (round(v, 2) if isinstance(v, float) else v) for k, v in r.items()}), flush=True)

run("Normal (no injection)", 0, None)
for name, fn in SCEN.items():
    for s in (1, 2, 3):
        run(name, s, fn)
json.dump({"thr": det.thr, "live_thr": LIVE_THR, "blocks": len(blocks), "episode_seconds": [EP.start, EP.stop],
           "dataset": DS, "results": res}, open(OUT, "w"), indent=1)
os.makedirs(os.path.dirname(DS), exist_ok=True)
pd.concat(rows, ignore_index=True).to_csv(DS, index=False)
print("wrote", DS, flush=True)
