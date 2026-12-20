# Usage (from mo_app/, low priority):
#   nice -n 19 venv/bin/python analysis/extract_beacons.py captures/monitor/raw <first YYYYMMDD> analysis/mock/beacons.pkl
"""Pull every beacon (time, BSSID, SSID, signal) and the frame count per second
out of the raw 5-min chunks, for testing the per-AP rules (ap_health.py)
against weeks of real traffic without re-reading the raw files."""
import glob, os, sys
import numpy as np, pandas as pd

RAW, FIRST, OUT = sys.argv[1:4]
files = sorted(f for f in glob.glob(os.path.join(RAW, "capture_*.csv.gz"))
               if os.path.basename(f)[8:16] >= FIRST)
cols = ["frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype", "wlan.bssid", "wlan.ssid", "wlan_radio.signal_dbm"]
bea, sec = [], []
for i, fn in enumerate(files):
    try:
        f = pd.read_csv(fn, usecols=cols, low_memory=False)
    except Exception as e:
        print("skip", fn, e, flush=True); continue
    t = pd.to_numeric(f["frame.time_epoch"], errors="coerce")
    sec.append(np.floor(t.dropna()).astype("int64").value_counts())
    b = f[(pd.to_numeric(f["wlan.fc.type"], errors="coerce") == 0) & (pd.to_numeric(f["wlan.fc.subtype"], errors="coerce") == 8)]
    bea.append(pd.DataFrame({"t": t[b.index].to_numpy(), "bssid": b["wlan.bssid"].astype(str).to_numpy(),
                             "ssid": b["wlan.ssid"].astype(str).to_numpy(),
                             "sig": pd.to_numeric(b["wlan_radio.signal_dbm"], errors="coerce").to_numpy()}))
    if i % 200 == 0: print(i, len(files), fn, flush=True)
B = pd.concat(bea, ignore_index=True)
B["bssid"] = B["bssid"].astype("category"); B["ssid"] = B["ssid"].astype("category"); B["sig"] = B["sig"].astype("float32")
B.to_pickle(OUT)
S = pd.concat(sec).groupby(level=0).sum().sort_index()
S.rename("frames").to_frame().to_pickle(OUT.replace(".pkl", "_frames.pkl"))
print("beacons", len(B), "seconds", len(S), flush=True)
