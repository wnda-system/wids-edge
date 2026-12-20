import csv
import gzip
import hashlib
import hmac
import http.server
import json
import os
import sys
import threading
import time
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import backend_client as bc   # noqa: E402


class FakeServer:
    """Records requests; `script[(method, path)]` is a list of status codes to return (last repeats)."""

    def __init__(self):
        self.requests, self.script = [], {}
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n)
                u = urlparse(self.path)
                outer.requests.append({"method": self.command, "path": u.path, "query": parse_qs(u.query),
                                       "headers": {k.title(): v for k, v in self.headers.items()}, "body": body})
                codes = outer.script.get((self.command, u.path.rsplit("/", 1)[0] if "/chunks/" in u.path else u.path), [200])
                code = codes.pop(0) if len(codes) > 1 else codes[0]
                payload = json.dumps({"server_time": int(time.time()), "accepted": 1}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_POST = do_PUT = _do

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def to(self, method, path):
        return [r for r in self.requests if r["method"] == method and r["path"].startswith(path)]


class Base(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.srv = FakeServer()
        self.cfg, self.key = os.path.join(self.tmp, "backend.json"), os.path.join(self.tmp, "backend.key")
        json.dump({"enabled": True, "url": self.srv.url, "device_name": "t",
                   "hmac_key_file": os.path.join(self.tmp, "hmac.key")}, open(self.cfg, "w"))
        open(self.key, "w").write("secret-device-key\n")
        self.raw = os.path.join(self.tmp, "raw")
        os.makedirs(self.raw)

    def tearDown(self):
        self.srv.close()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def client(self, **kw):
        c = bc.BackendClient(raw_dir=self.raw, feature_version=2, spool_dir=os.path.join(self.tmp, "spool"),
                             config_path=self.cfg, key_path=self.key, log=lambda m: None, **kw)
        os.makedirs(c.rejected_dir, exist_ok=True)
        c._reload_config(force=True)
        return c


def feat_row(win, **extra):
    r = {"win": win, "frames": 100.0, "deauth": 0.0, "a_score": -0.1, "a_alert": False, "b_alert": False}
    r.update(extra)
    return r


class DataRules(unittest.TestCase):
    def test_nan_inf_handling_and_strict_json(self):
        w = bc.normalise_window(feat_row(10, retry_ratio=float("nan"), x=float("inf"), a_score=float("nan")))
        self.assertNotIn("retry_ratio", w["features"])
        self.assertNotIn("x", w["features"])
        self.assertIsNone(w["a_score"])
        a = bc.normalise_alert({"start": 5, "end": 6, "seconds": 2, "detector": "A", "types": ["t"],
                                "confidence": "rule", "peak_score": float("inf"),
                                "features": {"a": float("nan"), "b": 1.5},
                                "details": {"s": {"x", "y"}, "n": float("nan")}})
        self.assertIsNone(a["peak_score"])
        self.assertEqual(a["features"], {"b": 1.5})
        self.assertIsNone(a["details"]["n"])
        bc.dumps({"w": w, "a": a})                      # would raise ValueError on NaN
        with self.assertRaises(ValueError):
            bc.dumps({"x": float("nan")})

    def test_confidence_mapping(self):
        m = bc.map_confidence
        self.assertEqual([m("low (still learning)"), m("rule"), m("info"), m("normal"), m("weird"), m(None)],
                         ["low", "rule", "info", "normal", "info", "info"])

    def test_edge_event_id_and_detectors(self):
        for d in ("A", "B", "A+B"):
            a = bc.normalise_alert({"start": 1700000000, "end": 1700000005, "seconds": 6, "detector": d})
            self.assertEqual(a["edge_event_id"], f"1700000000-{d}")
            self.assertEqual(a["detector"], d)
            self.assertIsInstance(a["start"], int)

    def test_dataframe_like_rows(self):
        class DF:
            def to_dict(self, orient):
                return [feat_row(1), feat_row(2)]
        c = bc.BackendClient(config_path="/nonexistent", key_path="/nonexistent")
        c.enabled = True
        c._cfg_checked = time.time() + 100                   # keep config as set
        c.submit_features(DF())
        self.assertEqual(len(c._feat_buf), 2)


class Sending(Base):
    def test_disabled_does_nothing(self):
        os.remove(self.cfg)
        c = self.client()
        c.submit_features([feat_row(1)])
        c.submit_alert({"start": 1, "end": 1})
        c._flush()
        self.assertFalse(c.enabled)
        self.assertEqual(c._segments(), [])

    def test_dirty_dedupe_one_upsert_per_event(self):
        c = self.client()
        for i in range(30):                                   # a 30 s flood, one submit per second
            c.submit_alert({"start": 100, "end": 100 + i, "seconds": i + 1, "detector": "B",
                            "types": ["Deauthentication attack"], "confidence": "rule"})
        c.submit_alert({"start": 200, "end": 200, "seconds": 1, "detector": "A", "confidence": "normal"})
        c._flush()
        self.assertEqual(c._send_next(), "sent")
        posts = self.srv.to("POST", "/api/v1/ingest/alerts")
        self.assertEqual(len(posts), 1)
        alerts = json.loads(posts[0]["body"])["alerts"]
        self.assertEqual(sorted(a["edge_event_id"] for a in alerts), ["100-B", "200-A"])
        self.assertEqual([a for a in alerts if a["edge_event_id"] == "100-B"][0]["seconds"], 30)
        self.assertEqual(posts[0]["headers"]["X-Device-Key"], "secret-device-key")

    def test_feature_batches_max_600_and_removal(self):
        c = self.client()
        c.submit_features([feat_row(1000 + i) for i in range(1300)])
        c._flush()
        while c._send_next() == "sent":
            pass
        posts = self.srv.to("POST", "/api/v1/ingest/features")
        sizes = [len(json.loads(p["body"])["windows"]) for p in posts]
        self.assertEqual(sum(sizes), 1300)
        self.assertTrue(all(0 < s <= 600 for s in sizes))
        self.assertEqual(json.loads(posts[0]["body"])["feature_version"], 2)
        self.assertEqual(c._segments(), [])

    def test_spool_survives_restart(self):
        self.srv.script[("POST", "/api/v1/ingest/features")] = [503]
        c = self.client()
        c.submit_features([feat_row(i) for i in range(50)])
        c.submit_alert({"start": 7, "end": 9, "seconds": 3, "detector": "B", "confidence": "rule"})
        c._flush()
        self.assertEqual(c._send_next(), "sent")              # alert goes first (200)
        self.assertEqual(c._send_next(), "retry")             # features: 503, kept
        del c
        self.srv.script[("POST", "/api/v1/ingest/features")] = [200]
        c2 = self.client()
        c2._scan_spool()
        self.assertEqual(c2.status()["spool_pending"], 50)
        self.assertEqual(c2._send_next(), "sent")
        got = [w for p in self.srv.to("POST", "/api/v1/ingest/features")[-1:] for w in json.loads(p["body"])["windows"]]
        self.assertEqual([w["win"] for w in got], list(range(50)))
        self.assertEqual(c2._segments(), [])

    def test_4xx_goes_to_rejected_and_409_is_retried(self):
        self.srv.script[("POST", "/api/v1/ingest/features")] = [422]
        c = self.client()
        c.submit_features([feat_row(1)])
        c._flush()
        c._send_next()
        self.assertEqual(c._segments(), [])
        self.assertEqual(len(os.listdir(c.rejected_dir)), 1)
        self.assertEqual(c.rejected, 1)
        self.srv.script[("POST", "/api/v1/ingest/alerts")] = [409, 429, 200]
        c.submit_alert({"start": 1, "end": 1, "detector": "B"})
        c._flush()
        self.assertEqual(c._send_next(), "retry")
        self.assertEqual(c._send_next(), "retry")
        self.assertEqual(len(c._segments("a")), 1)
        self.assertEqual(c._send_next(), "sent")
        self.assertEqual(c._segments(), [])

    def test_cap_drops_features_never_alerts(self):
        c = self.client(spool_cap_bytes=2000)
        c.submit_alert({"start": 1, "end": 1, "detector": "B"})
        c.submit_features([feat_row(i, **{f"k{j}": 1.0 for j in range(20)}) for i in range(300)])
        c._flush()
        self.assertTrue(c._segments("a"))
        self.assertGreater(c.dropped_segments, 0)
        self.assertLessEqual(len(c._segments("f")), 1)

    def test_threaded_end_to_end_and_heartbeat(self):
        c = self.client(flush_every=0.2, heartbeat_every=0.2)
        c.snapshot_fn = lambda: {"running": True, "uptime_s": 5, "channel": "100", "width": "HT40+",
                                 "frames_total": 9, "all_aps": [{"bssid": "AA:BB:CC:00:00:01", "ssid": "x", "signal": -50.0},
                                                                {"bssid": "bad", "signal": 1}]}
        c.start()
        try:
            c.submit_features([feat_row(1), feat_row(2)])
            c.submit_alert({"start": 1, "end": 2, "seconds": 2, "detector": "A+B", "confidence": "low (still learning)"})
            deadline = time.time() + 10
            while time.time() < deadline and not (self.srv.to("POST", "/api/v1/ingest/features")
                                                  and self.srv.to("POST", "/api/v1/ingest/alerts")
                                                  and len(self.srv.to("POST", "/api/v1/ingest/heartbeats")) >= 2):
                time.sleep(0.05)
        finally:
            c.stop()
        hb = json.loads(self.srv.to("POST", "/api/v1/ingest/heartbeats")[0]["body"])
        self.assertEqual(hb["channel"], "100 HT40+")
        self.assertEqual([a["bssid"] for a in hb["access_points"]], ["aa:bb:cc:00:00:01"])
        self.assertEqual(hb["access_points"][0]["channel"], 100)
        self.assertEqual(json.loads(self.srv.to("POST", "/api/v1/ingest/alerts")[0]["body"])["alerts"][0]["confidence"], "low")
        self.assertIsNotNone(c.clock_offset_ms)
        self.assertTrue(c.status()["configured"])


CSV_COLS = ["frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype", "wlan.ssid", "wlan.sa", "wlan.da",
            "wlan.ta", "wlan.ra", "wlan.bssid", "arp.src.hw_mac"]
AP, CLIENT, BCAST = "aa:bb:cc:00:00:01", "12:22:33:44:55:66", "ff:ff:ff:ff:ff:ff"


def write_chunk(path, rows):
    with gzip.open(path, "wt", newline="") as f:
        w = csv.writer(f)
        w.writerow(CSV_COLS)
        w.writerows(rows)


class Pseudonymise(Base):
    def test_fixture(self):
        src, dst = os.path.join(self.tmp, "c.csv.gz"), os.path.join(self.tmp, "o.csv.gz")
        write_chunk(src, [
            [100, 0, 8, "Campus", AP, BCAST, AP, BCAST, AP, "-1"],                       # beacon
            [101, 0, 4, "SecretPhoneSSID", CLIENT, BCAST, CLIENT, BCAST, BCAST, "-1"],   # probe request
            [102, 2, 0, "-1", CLIENT.upper(), AP, CLIENT, AP, AP, CLIENT],               # data
            [103, 0, 5, "Campus", AP, CLIENT, AP, CLIENT, AP, "-1"],                     # probe response
        ])
        key = b"k" * 32
        digest = bc.pseudonymise_chunk(src, dst, key)
        with gzip.open(dst, "rt", newline="") as f:
            rows = list(csv.DictReader(f))
        h = "hmac:" + hmac.new(key, CLIENT.encode(), hashlib.sha256).hexdigest()[:16]
        self.assertEqual(len(h), 5 + 16)
        self.assertEqual((rows[0]["wlan.sa"], rows[0]["wlan.da"], rows[0]["wlan.bssid"]), (AP, BCAST, AP))
        self.assertEqual(rows[1]["wlan.ssid"], "")                      # probe request SSID blanked
        self.assertEqual(rows[1]["wlan.sa"], h)
        self.assertEqual(rows[1]["wlan.da"], BCAST)                     # broadcast kept
        self.assertEqual(rows[1]["wlan.bssid"], BCAST)
        self.assertEqual((rows[2]["wlan.sa"], rows[2]["wlan.ta"], rows[2]["arp.src.hw_mac"]), (h, h, h))
        self.assertEqual((rows[2]["wlan.da"], rows[2]["wlan.ra"]), (AP, AP))      # AP keeps its address
        self.assertEqual(rows[3]["wlan.ssid"], "Campus")                # only probe requests are blanked
        self.assertEqual(rows[3]["wlan.da"], h)
        self.assertEqual(digest, hashlib.sha256(open(dst, "rb").read()).hexdigest())
        self.assertNotIn(CLIENT, gzip.open(dst, "rt").read().lower())


class Evidence(Base):
    def make_chunk(self, name, first, last, closed=True, started=None):
        write_chunk(os.path.join(self.raw, name + ".csv.gz"), [[first, 0, 8, "Campus", AP, BCAST, AP, BCAST, AP, "-1"],
                                                               [last, 2, 0, "-1", CLIENT, AP, CLIENT, AP, AP, "-1"]])
        json.dump({"started_at": started or first, "ended_at": (last + 1) if closed else None,
                   "first_second": first if closed else None, "last_second": last if closed else None,
                   "frames": 2 if closed else 0}, open(os.path.join(self.raw, name + ".json"), "w"))

    def test_upload_flow_409_retry_open_chunk_and_state(self):
        self.make_chunk("capture_a", 1000, 1299)
        self.make_chunk("capture_b", 1300, 1599)
        self.make_chunk("capture_far", 5000, 5299)
        self.make_chunk("capture_open", 1600, 0, closed=False)
        self.srv.script[("PUT", "/api/v1/ingest/chunks")] = [409, 201]
        c = self.client()
        c._load_state()
        alert = bc.normalise_alert({"start": 1290, "end": 1310, "seconds": 21, "detector": "B", "confidence": "rule"})
        c._schedule_evidence(alert)
        c._schedule_evidence(alert)                              # second send of the same event: no duplicate
        self.assertEqual(len(c._state["pending"]), 1)
        eid = alert["edge_event_id"]
        c.process_evidence(now=1300)                             # not due before end + margin
        self.assertEqual(self.srv.to("PUT", "/api/v1/ingest/chunks"), [])
        c.process_evidence(now=1400)                             # first PUT -> 409, retry later
        self.assertEqual(len(self.srv.to("PUT", "/api/v1/ingest/chunks")), 1)
        self.assertIn(eid, c._state["pending"])
        c.process_evidence(now=1410)
        puts = self.srv.to("PUT", "/api/v1/ingest/chunks")
        self.assertEqual([p["path"].rsplit("/", 1)[1] for p in puts], ["capture_a", "capture_a", "capture_b"])
        q = puts[-1]["query"]
        self.assertEqual((q["alert_event_id"], q["start"], q["end"]), ([eid], ["1260"], ["1340"]))
        self.assertEqual(puts[-1]["headers"]["Content-Type"], "application/octet-stream")
        body = puts[-1]["body"]
        self.assertEqual(puts[-1]["headers"]["X-Content-Sha256"], hashlib.sha256(body).hexdigest())
        self.assertNotIn(CLIENT, gzip.decompress(body).decode().lower())
        self.assertEqual(os.path.getsize(os.path.join(self.tmp, "hmac.key")), 32)
        self.assertEqual(c.evidence_uploaded, 2)
        c.process_evidence(now=1420)                             # nothing is repeated
        self.assertEqual(len(self.srv.to("PUT", "/api/v1/ingest/chunks")), 3)
        # state survives a restart
        c2 = self.client()
        c2._load_state()
        self.assertEqual(len(c2._state["done"]), 2)

    def test_open_chunk_waits_then_gives_up(self):
        self.make_chunk("capture_open", 1000, 0, closed=False)
        c = self.client()
        c._load_state()
        c._schedule_evidence(bc.normalise_alert({"start": 1100, "end": 1100, "seconds": 1, "detector": "B"}))
        t = c._state["pending"]["1100-B"]
        c.process_evidence(now=t["due"] + 10)
        self.assertEqual(self.srv.to("PUT", "/api/v1/ingest/chunks"), [])
        self.assertIn("1100-B", c._state["pending"])             # still waiting for the chunk to close
        c.process_evidence(now=max(t["due"], t["created"]) + bc.EVIDENCE_GIVE_UP + 1)
        self.assertNotIn("1100-B", c._state["pending"])


if __name__ == "__main__":
    unittest.main()
