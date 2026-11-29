# Usage (from mo_app/, low priority): nice -n 19 venv/bin/python analysis/perf_anomaly_real.py captures/monitor/features.csv
import sys, numpy as np, pandas as pd
cols = ["win","frames","ctrl","data","rts","cts","retry_ratio","signal_mean","signal_std","n_bssid","n_sa","assoc_req","auth","a_score","a_alert","b_alert"]
f = pd.read_csv(sys.argv[1], usecols=cols)
f = f[f["win"] >= f["win"].max() - 28*86400].dropna(subset=["a_score"])
f["a_alert"] = f["a_alert"].astype(str).str.lower().eq("true"); f["b_alert"] = f["b_alert"].astype(str).str.lower().eq("true")
print(f"seconds {len(f):,}  A alert rate overall {f.a_alert.mean()*100:.3f}%  B {f.b_alert.mean()*100:.3f}%")
print("percentiles p50/p99/p99.9/max")
for c in ["frames","ctrl","rts","cts","retry_ratio","signal_mean","signal_std","n_bssid","n_sa","assoc_req"]:
    q = f[c].quantile([.5,.99,.999,1]).round(3).tolist(); print(f"  {c:12s} {q}")
print("\nwhen a feature is in its own top 0.1% / top 1%: share of those seconds A flagged (median a_score)")
for c, asc in [("retry_ratio",False),("frames",False),("ctrl",False),("rts",False),("cts",False),("n_bssid",False),("n_sa",False),("signal_mean",True),("signal_std",False)]:
    out=[]
    for q in (0.001, 0.01):
        k = max(1,int(len(f)*q)); top = f.sort_values(c, ascending=asc).head(k)
        out.append(f"top{q*100:g}%: A {top.a_alert.mean()*100:5.1f}% B {top.b_alert.mean()*100:5.1f}% score {top.a_score.median():.2f}")
    print(f"  {c:12s}", " | ".join(out))
# congestion composite: frames & retry both in top 1%
m = (f.frames >= f.frames.quantile(.99)) & (f.retry_ratio >= f.retry_ratio.quantile(.99))
print(f"\nframes AND retry in top 1%: {m.sum()} s, A {f[m].a_alert.mean()*100:.1f}%, B {f[m].b_alert.mean()*100:.1f}%")
print("a_score quantiles all:", f.a_score.quantile([.5,.99,.999]).round(2).tolist())
