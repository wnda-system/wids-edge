#!/usr/bin/env python3
"""
Simulated sensor for wids-backend: sends feature windows, alerts and heartbeats
through the same BackendClient the real sensor uses (spool, retries, batching).

  # synthetic traffic with an attack every 2 minutes (deauth -> evil twin -> probe flood)
  python tools/sim_sensor.py --url https://wids.example --key KEY [--ca-file caddy-root.crt] \
         --device-name sim-1 --synthetic --attack-every 120 --duration 600

  # replay features.csv + alerts.jsonl copied from a real sensor
  python tools/sim_sensor.py --url ... --key ... --replay ./sensor_copy --speed 10

Timestamps run on a virtual clock that advances `--speed` seconds per real second
(speed 10 = ten windows a second, stamped into the future); keep --speed 1 if the
server rejects future timestamps. Standard library only. No evidence chunks
are uploaded (no raw data). The spool lives in a temp dir that is deleted at exit.
"""
import argparse
import csv
import json
import math
import os
import random
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mo_app"))
from backend_client import BackendClient      # noqa: E402

FEATURE_VERSION = 2
FEATURES = [
    "frames", "mgmt", "ctrl", "data", "beacon", "probe_req", "auth", "assoc_req", "deauth", "disassoc",
    "rts", "cts", "retry_ratio", "protected_ratio", "signal_mean", "signal_std", "len_mean",
    "n_ssid", "n_bssid", "n_sa", "n_dest_mac", "arp", "dhcp", "mdns", "ssdp", "tcp", "arp_reply_ratio",
    "max_bssid_per_ssid", "new_bssid_known_ssid", "deauth_seq_out_of_order", "tsf_offset_switches",
    "bssid_signal_range", "bssid_beacon_rate", "deauth_to_one_client_10s", "arp_ip_mac_flips_10s",
    "arp_ips_per_mac_60s",
]
_HINTS_FALLBACK = {
    "deauth": "Deauthentication attack",
    "max_bssid_per_ssid": "Evil twin (extra AP for an existing SSID)",
    "new_bssid_known_ssid": "Evil twin (unknown BSSID using a known SSID)",
    "probe_req": "Probe flood / scanning",
    "deauth_to_one_client_10s": "Targeted deauth/disassoc (one client kicked repeatedly)",
    "frames": "Traffic volume spike (flood)",
}
try:                                           # the real texts when pandas is installed
    from analysis.features import HINTS, FEATURE_VERSION as _FV
    FEATURE_VERSION = _FV
except Exception:
    HINTS = _HINTS_FALLBACK

FAKE_APS = [("CampusNet", "a4:6c:2a:10:00:01", -48), ("CampusNet", "a4:6c:2a:10:00:02", -61),
            ("CampusGuest", "cc:16:7e:20:00:01", -70), ("Lab-IoT", "3c:84:6a:30:00:01", -77),
            ("", "f0:9f:c2:40:00:01", -83)]
EVIL_BSSID = "de:ad:be:ef:00:66"


def background(rng):
    """One second of ordinary traffic on a campus channel."""
    frames = max(20, rng.gauss(380, 60))
    beacon = max(5, rng.gauss(45, 4))
    data = frames * rng.uniform(0.55, 0.7)
    mgmt = beacon + rng.uniform(5, 40)
    f = dict.fromkeys(FEATURES, 0.0)
    f.update(
        frames=round(frames), mgmt=round(mgmt), data=round(data), ctrl=max(0, round(frames - data - mgmt)),
        beacon=round(beacon), probe_req=round(rng.uniform(0, 8)), auth=rng.choice([0, 0, 0, 1]),
        assoc_req=rng.choice([0, 0, 0, 1]), disassoc=rng.choice([0] * 9 + [1]),
        rts=round(rng.uniform(0, 6)), cts=round(rng.uniform(0, 6)),
        retry_ratio=round(rng.uniform(0.05, 0.2), 3), protected_ratio=round(rng.uniform(0.6, 0.85), 3),
        signal_mean=round(rng.gauss(-66, 2), 1), signal_std=round(rng.uniform(4, 9), 2),
        len_mean=round(rng.gauss(310, 40), 1), n_ssid=3, n_bssid=len(FAKE_APS) - 1,
        n_sa=round(rng.uniform(8, 25)), n_dest_mac=round(rng.uniform(8, 25)),
        arp=round(rng.uniform(0, 5)), dhcp=rng.choice([0, 0, 0, 1]), mdns=round(rng.uniform(0, 6)),
        ssdp=round(rng.uniform(0, 3)), tcp=round(rng.uniform(0, 6)), arp_reply_ratio=round(rng.uniform(0, 0.5), 2),
        max_bssid_per_ssid=2 if rng.random() < 0.3 else 1,       # CampusNet has two real APs
        bssid_signal_range=round(rng.uniform(3, 9)), bssid_beacon_rate=round(rng.gauss(10, 1)),
        arp_ips_per_mac_60s=1,
    )
    return f


class Scenario:
    """One attack: shapes the windows while it lasts and keeps the growing alert event."""

    def __init__(self, kind, start, rng):
        self.kind, self.start, self.rng = kind, int(start), rng
        self.duration = {"deauth": 20, "evil_twin": 8, "probe_flood": 15}[kind]
        self.end = self.start
        self.peak = 0.0

    def active(self, t):
        return self.start <= t < self.start + self.duration

    def shape(self, f, t):
        i, r = t - self.start, self.rng
        if self.kind == "deauth":
            f["deauth"] = round(r.uniform(150, 260))
            f["mgmt"] += f["deauth"]
            f["frames"] += f["deauth"]
            f["deauth_to_one_client_10s"] = min(i + 1, 10) * round(r.uniform(15, 25))
            f["deauth_seq_out_of_order"] = f["deauth"]
        elif self.kind == "evil_twin":
            f["new_bssid_known_ssid"] = 1
            f["max_bssid_per_ssid"] = 2
            f["n_bssid"] += 1
            f["beacon"] += 10
        else:
            f["probe_req"] = round(r.uniform(300, 500))
            f["mgmt"] += f["probe_req"]
            f["frames"] += f["probe_req"]
            f["n_sa"] += round(r.uniform(100, 200))
        return f

    def hits(self):
        return {"deauth": ["deauth", "deauth_to_one_client_10s"],
                "evil_twin": ["new_bssid_known_ssid", "max_bssid_per_ssid"],
                "probe_flood": ["probe_req"]}[self.kind]

    def event(self, f, t):
        self.end = t
        score = round(self.rng.uniform(0.6, 0.9), 3)
        self.peak = max(self.peak, score)
        hits = self.hits()
        ev = {
            "start": self.start, "end": self.end, "seconds": self.end - self.start + 1,
            "detector": "B", "confidence": "rule",
            "types": sorted({HINTS.get(h, h) for h in hits}),
            "features": {h: f[h] for h in hits},
            "explain": [f"{h} = {f[h]} (limit never exceeded in the baseline)" for h in hits],
            "peak_score": self.peak,
        }
        if self.kind == "evil_twin":
            ev["details"] = {"new_bssids": {EVIL_BSSID: {"ssids": ["CampusNet"], "signal": -52.0}}}
        return ev, score


class Sim:
    def __init__(self, args):
        self.args = args
        self.tmp = tempfile.mkdtemp(prefix="sim_sensor_")
        cfg = {"enabled": True, "url": args.url, "device_name": args.device_name,
               "hmac_key_file": os.path.join(self.tmp, "hmac.key")}
        if args.ca_file:
            cfg["ca_file"] = args.ca_file
        self.cfg_path, self.key_path = os.path.join(self.tmp, "backend.json"), os.path.join(self.tmp, "backend.key")
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        with open(self.key_path, "w") as f:
            f.write(args.key)
        os.chmod(self.key_path, 0o600)
        self.t0 = time.time()
        self.frames_total = 0
        self.client = BackendClient(
            snapshot_fn=self.snapshot, raw_dir=None, feature_version=FEATURE_VERSION,
            spool_dir=os.path.join(self.tmp, "spool"), config_path=self.cfg_path, key_path=self.key_path,
            software_version="sim-sensor", heartbeat_every=args.heartbeat_every)
        self.client._reload_config(force=True)
        if not self.client.enabled:
            sys.exit(f"client not enabled: {self.client.last_error or 'check --url/--key'}")
        self.client.start()

    def snapshot(self):
        aps = [{"bssid": b, "ssid": s, "signal": sig + random.uniform(-2, 2)} for s, b, sig in FAKE_APS]
        return {"running": True, "uptime_s": int(time.time() - self.t0), "frames_total": self.frames_total,
                "restarts": 0, "iface": "wlan-sim", "channel": "100", "width": "HT40+",
                "raw_dir_mb": 0.0, "disk_free_gb": 100.0, "error": None, "dfs_warning": False,
                "model_ready": True, "model_trusted": True, "all_aps": aps}

    def push(self, win, feats, a_score=None, a_alert=False, b_alert=False):
        self.frames_total += int(feats.get("frames", 0))
        self.client.submit_features([{"win": win, **feats, "a_score": a_score, "a_alert": a_alert,
                                      "b_alert": b_alert}])

    def pace(self, vclock_start, real_start, vt):
        """Sleep until real time catches up with the virtual second `vt`."""
        due = real_start + (vt - vclock_start) / self.args.speed
        time.sleep(max(0.0, due - time.time()))

    def finish(self):
        c = self.client
        c._flush()
        deadline = time.time() + 30
        while time.time() < deadline and c.status()["spool_pending"] > 0 and c.enabled:
            time.sleep(0.5)
        st = c.status()
        c.stop()
        print(f"done: windows sent {st['sent_windows']}, alerts sent {st['sent_alerts']}, "
              f"rejected {st['rejected']}, still pending {st['spool_pending']}, last error: {st['last_error']}")
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------ synthetic
    def run_synthetic(self):
        a, rng = self.args, random.Random(self.args.seed)
        kinds = ["deauth", "evil_twin", "probe_flood"]
        vstart = int(time.time())
        real0 = time.time()
        scen, n_attacks, vt = None, 0, vstart
        next_attack = vstart + a.attack_every
        print(f"synthetic sensor '{a.device_name}' -> {a.url}, attack every {a.attack_every} s (virtual), speed x{a.speed}")
        while a.duration is None or vt - vstart < a.duration:
            if scen is None and vt >= next_attack:
                scen = Scenario(kinds[n_attacks % 3], vt, rng)
                n_attacks += 1
                next_attack = vt + a.attack_every
                print(f"[{vt - vstart:>5}s] attack: {scen.kind}")
            f = background(rng)
            alert = None
            if scen and scen.active(vt):
                f = scen.shape(f, vt)
                alert, score = scen.event(f, vt)
            elif scen:
                scen = None
            self.push(vt, f, a_score=(score if alert else round(rng.uniform(-0.2, 0.1), 3)),
                      a_alert=False, b_alert=alert is not None)
            if alert:
                self.client.submit_alert(alert)
            vt += 1
            self.pace(vstart, real0, vt)
        self.finish()

    # --------------------------------------------------------------- replay
    def run_replay(self):
        a = self.args
        rows = _read_features(os.path.join(a.replay, "features.csv"))
        alerts = _read_alerts(os.path.join(a.replay, "alerts.jsonl"))
        if not rows:
            sys.exit("features.csv has no rows")
        first = int(rows[0]["win"])
        shift = (int(time.time()) - first) if a.shift_to_now else 0
        print(f"replaying {len(rows)} windows, {len(alerts)} alerts, shift {shift:+d} s, speed x{a.speed}")
        real0, i, vt = time.time(), 0, first
        last = int(rows[-1]["win"])
        while vt <= last + 1 and (a.duration is None or vt - first < a.duration):
            while i < len(rows) and int(rows[i]["win"]) <= vt:
                r = rows[i]
                i += 1
                win = int(r["win"]) + shift
                self.push(win, r["features"], r["a_score"], r["a_alert"], r["b_alert"])
            for al in alerts:                          # grow each event second by second
                if al["start"] <= vt <= al["end"]:
                    ev = dict(al, start=al["start"] + shift, end=vt + shift,
                              seconds=min(al["seconds"], vt - al["start"] + 1))
                    if vt == al["end"]:
                        ev["seconds"] = al["seconds"]
                    self.client.submit_alert(ev)
            vt += 1
            self.pace(first, real0, vt)
        self.finish()


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _read_features(path):
    out = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            w = _num(r.get("win"))
            if w is None:
                continue
            feats = {k: _num(v) for k, v in r.items() if k not in ("win", "a_score", "a_alert", "b_alert", "")}
            out.append({"win": int(w), "features": {k: v for k, v in feats.items() if v is not None},
                        "a_score": _num(r.get("a_score")),
                        "a_alert": str(r.get("a_alert")).lower() in ("true", "1", "1.0"),
                        "b_alert": str(r.get("b_alert")).lower() in ("true", "1", "1.0")})
    out.sort(key=lambda x: x["win"])
    return out


def _read_alerts(path):
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    a = json.loads(line)
                    a["start"], a["end"] = int(a["start"]), int(a["end"])
                    a["seconds"] = int(a.get("seconds", 1))
                    out.append(a)
                except (ValueError, KeyError, TypeError):
                    pass
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True, help="https://host (http:// only for a local test server)")
    p.add_argument("--key", required=True, help="device key (X-Device-Key)")
    p.add_argument("--ca-file", help="CA certificate to trust, e.g. Caddy's root")
    p.add_argument("--device-name", default="sim-sensor")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--synthetic", action="store_true")
    mode.add_argument("--replay", metavar="DIR", help="folder with features.csv and alerts.jsonl")
    p.add_argument("--attack-every", type=int, default=120, help="seconds between attacks (synthetic)")
    p.add_argument("--speed", type=float, default=1.0, help="virtual seconds per real second")
    p.add_argument("--duration", type=int, default=None, help="virtual seconds to run (default: until Ctrl+C / end of replay)")
    p.add_argument("--shift-to-now", action=argparse.BooleanOptionalAction, default=True,
                   help="replay: move the first window to now (default); --no-shift-to-now keeps original times")
    p.add_argument("--heartbeat-every", type=float, default=60.0)
    p.add_argument("--seed", type=int, default=None)
    args = p.parse_args(argv)
    if args.speed <= 0:
        p.error("--speed must be > 0")
    sim = Sim(args)
    try:
        sim.run_synthetic() if args.synthetic else sim.run_replay()
    except KeyboardInterrupt:
        sim.finish()


if __name__ == "__main__":
    main()
