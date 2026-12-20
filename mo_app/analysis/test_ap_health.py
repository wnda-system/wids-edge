# Usage (from mo_app/, low priority, after extract_beacons.py):
#   nice -n 19 venv/bin/python analysis/test_ap_health.py analysis/mock/beacons.pkl analysis/reports/ap_health_results.json [drop_db] [baseline_days] [episodes] [from unix second]
"""Test the per-AP rules (ap_health.py) on real beacons.

Baseline: the first 7 days. False alarms: the rules run tick by tick (every
5 s, like the monitor) over the remaining days of untouched real data.
Detection: weak signal / AP outage / channel change are injected into 40
random windows of those remaining days at 3 severities, at beacon level."""
import json, sys, time
sys.path.insert(0, ".")
import numpy as np, pandas as pd
import analysis.ap_health as H

B = pd.read_pickle(sys.argv[1]); OUT = sys.argv[2]
if len(sys.argv) > 3: H.DROP_DB = float(sys.argv[3])
BASE_DAYS = float(sys.argv[4]) if len(sys.argv) > 4 else 7
N_EP = int(sys.argv[5]) if len(sys.argv) > 5 else 40
FR = pd.read_pickle(sys.argv[1].replace(".pkl", "_frames.pkl"))["frames"]
B = B.dropna(subset=["t"]).sort_values("t", ignore_index=True)
if len(sys.argv) > 6:                                   # start after an environment change
    FROM = int(sys.argv[6]); B = B[B["t"] >= FROM].reset_index(drop=True); FR = FR[FR.index >= FROM]
rng = np.random.default_rng(5)
t0 = int(FR.index.min()); split = t0 + int(BASE_DAYS * 86400)
base = H.fit_baseline(B[B["t"] < split], FR[FR.index < split])
watched = {b: p for b, p in base["aps"].items() if p["watched"]}
wdev = {d: p for d, p in base["devices"].items() if p["watched"]}
print("watched APs", len(watched), "of", len(base["aps"]), "| radios", len(wdev), "of", len(base["devices"]), flush=True)
for b, p in sorted(watched.items(), key=lambda x: -x[1]["rate"]):
    print(f"  {b} {p['ssid'][:18]:18s} rate {p['rate']:.2f}/s med {p['med']:.0f} spread {p['spread']:.0f} limit {p['limit']:.0f} window {p['window']}s", flush=True)
for d, p in wdev.items():
    print(f"  radio {d} {len(p['bssids'])} BSSIDs rate {p['rate']:.2f}/s max silence {p['max_gap']:.0f}s -> missing after {p['missing_after']}s", flush=True)
alive = np.asarray(FR.index, dtype="int64")
Bt, Bb, Bs = B["t"].to_numpy(), B["bssid"].astype(str).to_numpy(), B["sig"].to_numpy()


GAP_END = alive[1:][np.diff(alive) > 30]             # capture resumed after > 30 s without frames


def run(t_from, t_to, bt, bb, bs, step=5):
    """Replay ticks from t_from to t_to; returns list of (tick, kind, bssid).
    While the sensor isn't capturing no check runs; when it resumes the grace
    period restarts, as after a monitor restart."""
    hs = H.APHealth(base, t_from)
    i = np.searchsorted(bt, t_from - hs.keep)
    g = np.searchsorted(GAP_END, t_from)
    out = []
    for now in range(t_from, t_to, step):
        while i < len(bt) and bt[i] < now:
            hs.add(bt[i], bb[i], bs[i]); i += 1
        while g < len(GAP_END) and GAP_END[g] <= now:
            hs.capture_gap(int(GAP_END[g])); g += 1
        k = np.searchsorted(alive, now)
        if k == 0 or now - alive[k - 1] > 30:           # inside a capture gap
            continue
        for kind, bssid, info in hs.check(now):
            out.append((now, kind, bssid))
    return out


def events(hits, gap=10):
    ev = {}
    for now, kind, bssid in hits:
        k = (kind, bssid)
        if k in ev and now - ev[k][-1][1] <= gap: ev[k][-1][1] = now
        else: ev.setdefault(k, []).append([now, now])
    return [(k[0], k[1], s, e) for k, v in ev.items() for s, e in v]


# ---------------------------------------------------------------- false alarms
t = time.time()
end = int(FR.index.max())
hits = run(split, end, Bt, Bb, Bs)
ev = events(hits)
hours = len(alive[alive >= split]) / 3600
fa = {"hours": hours, "events": len(ev), "per_hour": len(ev) / hours,
      "by_kind": pd.Series([e[0] for e in ev]).value_counts().to_dict() if ev else {},
      "list": [{"kind": k, "bssid": b, "start": int(s), "end": int(e),
                "local": time.strftime("%m-%d %H:%M", time.localtime(s)), "seconds": int(e - s + 1)} for k, b, s, e in ev][:200]}
print(f"false alarms: {len(ev)} events in {hours:.0f} h ({len(ev)/hours:.3f}/h) {fa['by_kind']} [{time.time()-t:.0f}s]", flush=True)

# ---------------------------------------------------------------- injected problems
tmax = max(p["missing_after"] for p in wdev.values())
cands = alive[(alive >= split + 1800) & (alive < end - 2000)]
starts = []
while len(starts) < N_EP:
    s = int(rng.choice(cands))
    seg = alive[(alive >= s - 1200) & (alive < s + 1500)]
    if len(seg) > 2600 and np.max(np.diff(seg)) <= 5 and all(abs(s - x) > 3000 for x in starts):
        starts.append(s)
devices = {d: p["bssids"] for d, p in wdev.items()}


def scenario(name, sev, s):
    """Returns modified (bt, bb, bs), episode length, expected kinds, target."""
    m = (Bt >= s - 1200) & (Bt < s + 1500)
    bt, bb, bs = Bt[m].copy(), Bb[m].copy(), Bs[m].copy()
    keep = np.ones(len(bt), bool)
    if name == "Weak signal: all APs (sensor moved / blocked)":
        dur = 300; ep = (bt >= s) & (bt < s + dur); bs[ep] -= [5, 10, 20][sev - 1]
        return bt, bb, bs, dur, {"all_ap_signal_drop", "ap_signal_drop"}, None
    if name == "Weak signal: one AP (power reduced)":
        dur = 300; tgt = list(watched)[rng.integers(len(watched))]
        ep = (bt >= s) & (bt < s + dur) & (bb == tgt); bs[ep] -= [5, 10, 20][sev - 1]
        return bt, bb, bs, dur, {"ap_signal_drop"}, tgt
    if name == "Weak signal + frames not heard (edge of range)":
        dur = 300; ep = (bt >= s) & (bt < s + dur); bs[ep] -= [5, 10, 15][sev - 1]
        keep &= ~(ep & (rng.random(len(bt)) > [0.7, 0.4, 0.15][sev - 1]))
        return bt[keep], bb[keep], bs[keep], dur, {"all_ap_signal_drop", "ap_signal_drop", "all_aps_missing", "ap_missing"}, None
    if name == "AP outage (one physical AP down)":
        dur = [120, 300, 600][sev - 1]; dev = list(devices)[rng.integers(len(devices))]
        keep &= ~((bt >= s) & (bt < s + dur) & np.isin(bb, devices[dev]))
        return bt[keep], bb[keep], bs[keep], dur, {"ap_missing", "all_aps_missing"}, dev
    if name == "Channel change / DFS (all APs leave)":
        dur = [120, 300, 600][sev - 1]
        keep &= ~((bt >= s) & (bt < s + dur))
        return bt[keep], bb[keep], bs[keep], dur, {"all_aps_missing"}, None
    raise ValueError(name)


SCEN = ["Weak signal: all APs (sensor moved / blocked)", "Weak signal: one AP (power reduced)",
        "Weak signal + frames not heard (edge of range)", "AP outage (one physical AP down)",
        "Channel change / DFS (all APs leave)"]
res = []
for name in SCEN:
    for sev in (1, 2, 3):
        det, lat, other, missed = 0, [], 0, []
        for s in starts:
            bt, bb, bs, dur, want, tgt = scenario(name, sev, s)
            hs = run(s - 900, s + dur + tmax + 60, bt, bb, bs)
            ok = [h for h in hs if s <= h[0] < s + dur + tmax and h[1] in want
                  and (tgt is None or h[2] is None or h[2] == tgt or str(h[2]).startswith(str(tgt)))]
            before = [h for h in hs if h[0] < s]
            if ok:
                det += 1; lat.append(ok[0][0] - s)
            else:
                missed.append({"target": tgt, "hits": sorted({(h[1], str(h[2])) for h in hs if h[0] >= s})[:4]})
            other += bool(before)
        r = {"scenario": name, "severity": sev, "detected_pct": 100 * det / len(starts),
             "median_delay_s": float(np.median(lat)) if lat else None, "flagged_before_episode_pct": 100 * other / len(starts), "missed": missed[:5]}
        res.append(r); print(json.dumps(r), flush=True)

json.dump({"drop_db": H.DROP_DB, "baseline_days": BASE_DAYS, "watched": watched, "radios": wdev, "false_alarms": fa,
           "episodes": len(starts), "results": res}, open(OUT, "w"), indent=1, default=str)
print("wrote", OUT)
