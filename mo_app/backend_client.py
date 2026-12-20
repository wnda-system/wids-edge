"""
Client for wids-backend (contract: wids-backend/api/openapi.yaml, /ingest/*).

Sends, from the sensor to the server, over outbound HTTPS only:
  * per-second feature windows with the on-device detection results (batched, spooled),
  * alerts (one upsert per event per flush, so a long flood is not one request per second),
  * a heartbeat every 60 s (not spooled: only the latest matters),
  * raw capture chunks that back an alert, pseudonymised first (MACs HMAC-hashed,
    probe-request SSIDs blanked).

Configuration (re-read automatically when the files change, no restart needed):
    /etc/wifi-capture/backend.json   {"enabled": true, "url": "https://host", "device_name": "...",
                                      "ca_file": "/etc/wifi-capture/caddy-root.crt",
                                      "hmac_key_file": "/etc/wifi-capture/hmac.key"}
    /etc/wifi-capture/backend.key    the device key alone (chmod 600), sent as X-Device-Key
Env WIDS_BACKEND_CONFIG / WIDS_BACKEND_KEY override the two paths (testing).
See ops/backend.json.example.

Nothing here may disturb capture: every public method swallows its own errors,
and all network work happens on background threads. Standard library only.

Durability: submit_* buffers in memory; every FLUSH_EVERY seconds the buffer is
written to a segment file in the spool directory (atomic rename). The sender
posts segments oldest first and deletes them after a 2xx, so a restart loses at
most the last few seconds that were not flushed yet.
"""
import csv
import glob
import gzip
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import shutil
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.request
from zlib import error as zlib_error

CONFIG_PATH = "/etc/wifi-capture/backend.json"
KEY_PATH = "/etc/wifi-capture/backend.key"
DEFAULT_HMAC_KEY_PATH = "/etc/wifi-capture/hmac.key"

FLUSH_EVERY = 5.0
HEARTBEAT_EVERY = 60.0
MAX_WINDOWS_PER_REQUEST = 600
MAX_ALERTS_PER_REQUEST = 200
SEGMENT_MAX_ROWS = 100
SPOOL_CAP_BYTES = 500 * 1024 * 1024
BACKOFF_MAX = 60.0
HTTP_TIMEOUT = 15.0
UPLOAD_TIMEOUT = 120.0
EVIDENCE_MARGIN = 30            # seconds of raw data kept before/after an alert
EVIDENCE_GIVE_UP = 15 * 60      # retry open chunks / 409 for this long
EVIDENCE_POLL = 10.0
STATE_KEEP = 14 * 86400
RETRY_CODES = {408, 409, 429, 401, 403}   # 401/403: a key/config problem, keep the data and retry

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
_BSSID_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_MAC_COLS = ("wlan.sa", "wlan.da", "wlan.ta", "wlan.ra", "arp.src.hw_mac", "arp.dst.hw_mac")
_NON_FEATURE = {"win", "file", "a_score", "a_alert", "b_alert"}

CONFIDENCE_MAP = {"low (still learning)": "low", "rule": "rule", "info": "info", "normal": "normal"}
DETECTORS = ("A", "B", "A+B")


# ---------------------------------------------------------------- data rules
def _finite(v):
    """float(v) if it is a finite number, else None."""
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def clean_features(d):
    """{name: number} with NaN/inf (and non-numeric) entries dropped."""
    out = {}
    for k, v in (d or {}).items():
        x = _finite(v)
        if x is not None:
            out[str(k)] = x
    return out


def _json_safe(o):
    """Recursively make a value JSON-valid: NaN/inf -> None, sets -> sorted lists, numpy -> python."""
    if isinstance(o, dict):
        return {str(k): _json_safe(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_json_safe(v) for v in o]
    if isinstance(o, (set, frozenset)):
        return sorted((_json_safe(v) for v in o), key=str)
    if isinstance(o, bool) or o is None or isinstance(o, str):
        return o
    if isinstance(o, int):
        return o
    if hasattr(o, "item") and not isinstance(o, (bytes, bytearray)):     # numpy scalar
        try:
            return _json_safe(o.item())
        except (ValueError, TypeError):
            pass
    if isinstance(o, float):
        return o if math.isfinite(o) else None
    return str(o)


def dumps(o):
    """Strict JSON (never NaN/Infinity)."""
    return json.dumps(o, allow_nan=False, separators=(",", ":"))


def map_confidence(c):
    return CONFIDENCE_MAP.get(c, "info")


def edge_event_id(start, detector):
    return f"{int(start)}-{detector}"


def normalise_alert(ev):
    """Monitor's alert dict -> EdgeAlert (openapi). Returns a new dict."""
    start = int(ev["start"])
    detector = ev.get("detector")
    if detector not in DETECTORS:
        detector = "A"
    end = int(ev.get("end", start))
    out = {
        "edge_event_id": edge_event_id(start, detector),
        "start": start, "end": end,
        "seconds": max(1, int(ev.get("seconds", 1))),
        "detector": detector,
        "types": [str(t) for t in ev.get("types", [])],
        "confidence": map_confidence(ev.get("confidence")),
        "peak_score": _finite(ev.get("peak_score")),
        "features": clean_features(ev.get("features")),
        "explain": [str(x) for x in ev.get("explain", [])],
    }
    if ev.get("details"):
        out["details"] = _json_safe(ev["details"])
    return out


def _truthy(v):
    if v is None or (isinstance(v, float) and v != v):
        return False
    return bool(v)


def normalise_window(row):
    """One feature row (dict with win, features..., a_score, a_alert, b_alert) -> FeatureWindow."""
    if "features" in row and isinstance(row["features"], dict):
        feats = row["features"]
    else:
        feats = {k: v for k, v in row.items() if k not in _NON_FEATURE}
    return {
        "win": int(row["win"]),
        "features": clean_features(feats),
        "a_score": _finite(row.get("a_score")),
        "a_alert": _truthy(row.get("a_alert")),
        "b_alert": _truthy(row.get("b_alert")),
    }


def _rows_of(x):
    if x is None:
        return []
    if hasattr(x, "to_dict"):                       # pandas DataFrame
        return x.to_dict("records")
    if isinstance(x, dict):
        return [x]
    return list(x)


# ------------------------------------------------------- pseudonymisation
def is_multicast(mac):
    return bool(int(mac[:2], 16) & 1)               # includes ff:ff:ff:ff:ff:ff


def pseudonymise_chunk(src, dst, key):
    """Copy raw chunk `src` (csv.gz) to `dst` (csv.gz) with client MACs replaced by
    "hmac:" + 16 hex chars of HMAC-SHA256(key, mac.lower()). BSSIDs (values of the
    wlan.bssid column anywhere in the chunk) and broadcast/multicast addresses keep
    their value; the SSID of probe requests is blanked. Returns the sha256 hex of dst."""
    def rows(path):
        with gzip.open(path, "rt", newline="", encoding="utf-8", errors="replace") as f:
            rd = csv.reader(f)
            try:
                yield from rd
            except (EOFError, OSError, zlib_error):
                return                              # cut-off tail: keep what was complete

    bssids = set()
    it = rows(src)
    header = next(it, None)
    if header is None:
        raise ValueError("empty chunk")
    col = {c: i for i, c in enumerate(header)}
    ib = col.get("wlan.bssid")
    if ib is not None:
        for r in it:
            if ib < len(r) and _MAC_RE.match(r[ib]):
                bssids.add(r[ib].lower())
    macs = [col[c] for c in _MAC_COLS if c in col]
    i_ssid, i_t, i_st = col.get("wlan.ssid"), col.get("wlan.fc.type"), col.get("wlan.fc.subtype")

    def pseudo(m):
        ml = m.lower()
        if ml in bssids or is_multicast(ml):
            return m
        return "hmac:" + hmac.new(key, ml.encode(), hashlib.sha256).hexdigest()[:16]

    with gzip.open(dst, "wt", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        w.writerow(header)
        it = rows(src)
        next(it, None)
        for r in it:
            if len(r) < len(header):
                continue                            # truncated last line
            for i in macs:
                if _MAC_RE.match(r[i]):
                    r[i] = pseudo(r[i])
            if i_ssid is not None and i_t is not None and i_st is not None \
                    and _finite(r[i_t]) == 0 and _finite(r[i_st]) == 4:
                r[i_ssid] = ""
            w.writerow(r)
    h = hashlib.sha256()
    with open(dst, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- system info
def _read_cpu():
    try:
        with open("/proc/stat") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
    except (OSError, ValueError):
        return None
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    return sum(parts), idle


def _max_temp():
    best = None
    for p in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
        try:
            with open(p) as f:
                t = int(f.read().strip()) / 1000.0
        except (OSError, ValueError):
            continue
        best = t if best is None else max(best, t)
    return best


class _NetError(Exception):
    pass


# ---------------------------------------------------------------- the client
class BackendClient:
    def __init__(self, snapshot_fn=None, raw_dir=None, feature_version=None, spool_dir=None,
                 log=print, config_path=None, key_path=None, software_version=None,
                 spool_cap_bytes=SPOOL_CAP_BYTES, flush_every=FLUSH_EVERY,
                 heartbeat_every=HEARTBEAT_EVERY):
        self.snapshot_fn, self.raw_dir, self.feature_version = snapshot_fn, raw_dir, feature_version
        self._log = log
        self.config_path = config_path or os.environ.get("WIDS_BACKEND_CONFIG") or CONFIG_PATH
        self.key_path = key_path or os.environ.get("WIDS_BACKEND_KEY") or KEY_PATH
        self.spool_dir = spool_dir or os.path.join(raw_dir and os.path.dirname(raw_dir) or ".", "spool")
        self.rejected_dir = os.path.join(self.spool_dir, "rejected")
        self.software_version = software_version
        self.spool_cap, self.flush_every, self.heartbeat_every = spool_cap_bytes, flush_every, heartbeat_every
        self.state_path = os.path.join(self.spool_dir, "evidence_state.json")

        self.enabled = False
        self.url = self.device_key = self.device_name = self.ca_file = self.hmac_key_file = None
        self._opener = None
        self._cfg_sig = "unset"
        self._cfg_checked = 0.0

        self._lock = threading.RLock()
        self._feat_buf = []
        self._dirty = {}
        self._seq = 0
        self._seg_n = {}                     # segment file name -> number of lines
        self._state = {"done": {}, "scheduled": {}, "pending": {}}
        self._state_loaded = False
        self._stop = threading.Event()
        self._threads = []
        self._cpu_prev = None

        self.sent_windows = self.sent_alerts = self.rejected = self.dropped_segments = 0
        self.evidence_uploaded = 0
        self.last_ok = self.last_error = self.last_error_at = None
        self.last_heartbeat = None
        self.clock_offset_ms = None
        self.backoff = 0.0

    # ----------------------------------------------------------- config
    def _reload_config(self, force=False):
        now = time.time()
        if not force and now - self._cfg_checked < 2.0:
            return
        self._cfg_checked = now
        try:
            sig = tuple((os.path.getmtime(p), os.path.getsize(p)) if os.path.exists(p) else None
                        for p in (self.config_path, self.key_path))
        except OSError:
            sig = (None, None)
        if sig == self._cfg_sig:
            return
        self._cfg_sig = sig
        self.enabled, self.url, self._opener = False, None, None
        try:
            with open(self.config_path, encoding="utf-8") as f:
                cfg = json.load(f)
            with open(self.key_path, encoding="utf-8") as f:
                key = f.read().strip()
        except FileNotFoundError:
            return                                   # not configured: stay off quietly
        except (OSError, ValueError) as e:
            self._fail(f"config: {e}")
            return
        try:
            if not (cfg.get("enabled") and cfg.get("url") and key):
                return
            ca = cfg.get("ca_file") or None
            ctx = ssl.create_default_context(cafile=ca)          # verification stays on
            self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
            self.url = str(cfg["url"]).rstrip("/")
            self.device_key, self.ca_file = key, ca
            self.device_name = cfg.get("device_name")
            self.hmac_key_file = cfg.get("hmac_key_file") or DEFAULT_HMAC_KEY_PATH
            self.enabled = True
            self._log(f"Backend client enabled -> {self.url}")
        except Exception as e:                               # bad ca_file etc.
            self._fail(f"config: {e}")

    def _fail(self, msg):
        self.last_error, self.last_error_at = msg, time.time()

    # ----------------------------------------------------------- public API
    def submit_features(self, df_or_rows):
        try:
            self._reload_config()
            if not self.enabled:
                return
            rows = [dict(normalise_window(r), fv=self.feature_version) for r in _rows_of(df_or_rows)
                    if r.get("win") is not None and _finite(r.get("win")) is not None]
            with self._lock:
                self._feat_buf.extend(rows)
        except Exception as e:
            self._fail(f"submit_features: {e}")

    def submit_alert(self, event):
        try:
            self._reload_config()
            if not self.enabled:
                return
            a = normalise_alert(event)
            with self._lock:
                self._dirty[a["edge_event_id"]] = a
        except Exception as e:
            self._fail(f"submit_alert: {e}")

    def start(self):
        try:
            os.makedirs(self.rejected_dir, exist_ok=True)
            self._scan_spool()
            self._load_state()
            if self._threads:
                return
            self._stop.clear()
            for name, fn in (("sender", self._sender_loop), ("heartbeat", self._heartbeat_loop),
                             ("evidence", self._evidence_loop)):
                t = threading.Thread(target=self._guard, args=(fn,), name=f"backend-{name}", daemon=True)
                t.start()
                self._threads.append(t)
        except Exception as e:
            self._fail(f"start: {e}")

    def stop(self, timeout=5.0):
        try:
            self._stop.set()
            for t in self._threads:
                t.join(timeout)
            self._threads = []
            self._flush()                            # keep what is still in memory
        except Exception as e:
            self._fail(f"stop: {e}")

    def status(self):
        try:
            self._reload_config()
            with self._lock:
                pending = sum(self._seg_n.values()) + len(self._feat_buf) + len(self._dirty)
                ev_pending = len(self._state["pending"])
            return {
                "configured": self.enabled, "url": self.url, "device_name": self.device_name,
                "healthy": bool(self.enabled and self.last_ok and time.time() - self.last_ok < 120
                                and (self.last_error_at is None or self.last_ok > self.last_error_at)),
                "spool_pending": pending, "spool_bytes": self._spool_bytes(),
                "sent_windows": self.sent_windows, "sent_alerts": self.sent_alerts,
                "rejected": self.rejected, "dropped_segments": self.dropped_segments,
                "evidence_pending": ev_pending, "evidence_uploaded": self.evidence_uploaded,
                "clock_offset_ms": self.clock_offset_ms, "last_ok": self.last_ok,
                "last_heartbeat": self.last_heartbeat, "backoff_s": self.backoff,
                "last_error": self.last_error, "last_error_at": self.last_error_at,
            }
        except Exception as e:
            return {"configured": False, "last_error": f"status: {e}"}

    # ----------------------------------------------------------- threads
    def _guard(self, fn):
        while not self._stop.is_set():
            try:
                fn()
                return
            except Exception as e:                   # a bug must not kill the thread for good
                self._fail(f"{fn.__name__}: {type(e).__name__}: {e}")
                self._stop.wait(5)

    def _sender_loop(self):
        next_flush = time.time() + self.flush_every
        while not self._stop.is_set():
            self._reload_config(force=True)
            if time.time() >= next_flush:
                self._flush()
                next_flush = time.time() + self.flush_every
            if not self.enabled:
                self._stop.wait(1.0)
                continue
            result = self._send_next()
            if result == "sent":
                self.backoff = 0.0
                continue
            if result == "retry":
                self.backoff = min(BACKOFF_MAX, max(1.0, self.backoff * 2))
                self._stop.wait(self.backoff)
            else:
                self._stop.wait(min(1.0, max(0.05, next_flush - time.time())))

    # ----------------------------------------------------------- HTTP
    def _http(self, method, path, body=None, headers=None, timeout=HTTP_TIMEOUT):
        h = {"X-Device-Key": self.device_key}
        h.update(headers or {})
        req = urllib.request.Request(self.url + path, data=body, method=method, headers=h)
        try:
            with self._opener.open(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            try:
                return e.code, e.read()
            except Exception:
                return e.code, b""
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise _NetError(f"{type(e).__name__}: {getattr(e, 'reason', e)}") from None

    def _post_json(self, path, obj):
        return self._http("POST", path, dumps(obj).encode(), {"Content-Type": "application/json"})

    # ----------------------------------------------------------- spool
    def _next_name(self, kind):
        self._seq += 1
        return f"{kind}_{int(time.time() * 1000):013d}_{self._seq:06d}.jsonl"

    def _write_segment(self, kind, items):
        name = self._next_name(kind)
        path = os.path.join(self.spool_dir, name)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in items:
                f.write(dumps(it) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        self._seg_n[name] = len(items)

    def _flush(self):
        """Memory buffers -> segment files."""
        try:
            with self._lock:
                feats, self._feat_buf = self._feat_buf, []
                dirty, self._dirty = self._dirty, {}
                os.makedirs(self.rejected_dir, exist_ok=True)
                for i in range(0, len(feats), SEGMENT_MAX_ROWS):
                    self._write_segment("f", feats[i:i + SEGMENT_MAX_ROWS])
                alerts = list(dirty.values())
                for i in range(0, len(alerts), MAX_ALERTS_PER_REQUEST):
                    self._write_segment("a", alerts[i:i + MAX_ALERTS_PER_REQUEST])
                self._enforce_cap()
        except Exception as e:
            self._fail(f"flush: {e}")

    def _segments(self, kind=None):
        try:
            names = sorted(n for n in os.listdir(self.spool_dir) if n.endswith(".jsonl")
                           and (kind is None or n.startswith(kind + "_")))
        except OSError:
            return []
        return names

    def _scan_spool(self):
        os.makedirs(self.rejected_dir, exist_ok=True)
        for n in os.listdir(self.spool_dir):
            p = os.path.join(self.spool_dir, n)
            if n.endswith(".tmp"):
                try:
                    os.remove(p)
                except OSError:
                    pass
        with self._lock:
            for n in self._segments():
                try:
                    with open(os.path.join(self.spool_dir, n), "rb") as f:
                        self._seg_n[n] = f.read().count(b"\n")
                except OSError:
                    pass

    def _spool_bytes(self):
        total = 0
        for n in self._segments():
            try:
                total += os.path.getsize(os.path.join(self.spool_dir, n))
            except OSError:
                pass
        return total

    def _enforce_cap(self):
        """Over the cap: drop the oldest feature segments. Alert segments are never dropped."""
        total = self._spool_bytes()
        if total <= self.spool_cap:
            return
        for n in self._segments("f"):
            p = os.path.join(self.spool_dir, n)
            try:
                sz = os.path.getsize(p)
                os.remove(p)
            except OSError:
                continue
            self._seg_n.pop(n, None)
            self.dropped_segments += 1
            total -= sz
            if total <= self.spool_cap:
                break
        self._log(f"backend spool over cap: dropped {self.dropped_segments} oldest feature segment(s) so far")

    def _read_segment(self, name):
        out = []
        try:
            with open(os.path.join(self.spool_dir, name), encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            out.append(json.loads(line))
                        except ValueError:
                            pass
        except OSError:
            pass
        return out

    def _remove_segments(self, names):
        with self._lock:
            for n in names:
                try:
                    os.remove(os.path.join(self.spool_dir, n))
                except OSError:
                    pass
                self._seg_n.pop(n, None)

    def _reject(self, names, why):
        with self._lock:
            os.makedirs(self.rejected_dir, exist_ok=True)
            for n in names:
                try:
                    os.replace(os.path.join(self.spool_dir, n), os.path.join(self.rejected_dir, n))
                except OSError:
                    pass
                self._seg_n.pop(n, None)
            self.rejected += len(names)
            keep = sorted(os.listdir(self.rejected_dir))[:-200]          # bound the reject folder
            for n in keep:
                try:
                    os.remove(os.path.join(self.rejected_dir, n))
                except OSError:
                    pass
        self._log(f"backend rejected {len(names)} spool item(s): {why}")

    def _send_next(self):
        """One request worth of spool. Returns 'sent', 'idle' or 'retry'."""
        a_names = self._segments("a")
        if a_names:
            return self._send_alerts(a_names)
        f_names = self._segments("f")
        if f_names:
            return self._send_features(f_names)
        return "idle"

    def _handle_status(self, code, names, what):
        if 200 <= code < 300:
            self._remove_segments(names)
            self.last_ok = time.time()
            return "sent"
        if code >= 500 or code in RETRY_CODES:
            self._fail(f"{what}: HTTP {code}")
            return "retry"
        self._fail(f"{what}: HTTP {code} (moved to rejected)")
        self._reject(names, f"{what} HTTP {code}")
        return "sent"                                # moved on: try the next item right away

    def _send_alerts(self, a_names):
        take, items = [], []
        for n in a_names:
            rows = self._read_segment(n)
            take.append(n)
            items.extend(rows)
            if len(items) >= MAX_ALERTS_PER_REQUEST:
                break
        latest = {}
        for a in items:                              # one entry per event: the newest version wins
            latest.pop(a["edge_event_id"], None)
            latest[a["edge_event_id"]] = a
        alerts = list(latest.values())[-MAX_ALERTS_PER_REQUEST:]
        if not alerts:
            self._remove_segments(take)
            return "sent"
        try:
            code, _ = self._post_json("/api/v1/ingest/alerts", {"alerts": alerts})
        except _NetError as e:
            self._fail(str(e))
            return "retry"
        r = self._handle_status(code, take, "alerts")
        if code // 100 == 2:
            self.sent_alerts += len(alerts)
            for a in alerts:
                self._schedule_evidence(a)
        return r

    def _send_features(self, f_names):
        take, wins, fv = [], [], None
        for n in f_names:
            rows = self._read_segment(n)
            if not rows:
                self._remove_segments([n])
                continue
            v = rows[0].get("fv")
            if fv is None:
                fv = v
            if v != fv or len(wins) + len(rows) > MAX_WINDOWS_PER_REQUEST:
                break
            take.append(n)
            wins.extend(rows)
        if not wins:
            return "sent" if f_names else "idle"
        body = {"feature_version": fv if fv is not None else self.feature_version,
                "windows": [{k: v for k, v in w.items() if k != "fv"} for w in wins]}
        try:
            code, _ = self._post_json("/api/v1/ingest/features", body)
        except _NetError as e:
            self._fail(str(e))
            return "retry"
        if code // 100 == 2:
            self.sent_windows += len(wins)
        return self._handle_status(code, take, "features")

    # ----------------------------------------------------------- heartbeat
    def _cpu_percent(self):
        cur = _read_cpu()
        prev, self._cpu_prev = self._cpu_prev, cur
        if cur is None or prev is None or cur[0] <= prev[0]:
            return None
        busy = 1 - (cur[1] - prev[1]) / (cur[0] - prev[0])
        return round(100 * max(0.0, min(1.0, busy)), 1)

    def build_heartbeat(self, now=None):
        now = time.time() if now is None else now
        try:
            snap = self.snapshot_fn() if self.snapshot_fn else {}
        except Exception as e:
            snap = {"error": f"snapshot: {e}"}
        snap = snap or {}
        channel = snap.get("channel")
        width = snap.get("width")
        try:
            ch_num = int(str(channel).split()[0]) if channel not in (None, "") else None
        except ValueError:
            ch_num = None
        aps, seen = [], set()
        for a in snap.get("all_aps") or snap.get("aps") or []:
            b = str(a.get("bssid", "")).lower()
            if not _BSSID_RE.match(b) or b in seen:
                continue
            seen.add(b)
            ssid = a.get("ssid")
            aps.append({"bssid": b, "ssid": str(ssid) if ssid else None, "channel": ch_num,
                        "signal_dbm": _finite(a.get("signal")), "first_seen": None, "last_seen": int(now)})
            if len(aps) >= 500:
                break
        with self._lock:
            pending = sum(self._seg_n.values()) + len(self._feat_buf) + len(self._dirty)
        hb = {
            "sent_at": int(now), "running": bool(snap.get("running")),
            "uptime_s": _int_or_none(snap.get("uptime_s")), "frames_total": _int_or_none(snap.get("frames_total")),
            "restarts": _int_or_none(snap.get("restarts")),
            "iface": snap.get("iface"),
            "channel": (f"{channel} {width}".strip() if channel not in (None, "") else None),
            "width": width,
            "cpu_percent": self._cpu_percent(), "temp_c": _max_temp(),
            "disk_free_gb": _finite(snap.get("disk_free_gb")), "raw_dir_mb": _finite(snap.get("raw_dir_mb")),
            "clock_offset_ms": self.clock_offset_ms, "spool_pending": pending,
            "dfs_warning": snap.get("dfs_warning") if isinstance(snap.get("dfs_warning"), bool) else None,
            "model_ready": snap.get("model_ready") if isinstance(snap.get("model_ready"), bool) else None,
            "model_trusted": snap.get("model_trusted") if isinstance(snap.get("model_trusted"), bool) else None,
            "model_version": snap.get("model_version"),
            "software_version": self.software_version or snap.get("software_version"),
            "error": str(snap["error"]) if snap.get("error") else None,
            "access_points": aps,
        }
        return _json_safe(hb)

    def send_heartbeat(self):
        if not self.enabled:
            return False
        hb = self.build_heartbeat()
        t0 = time.time()
        try:
            code, body = self._post_json("/api/v1/ingest/heartbeats", hb)
        except _NetError as e:
            self._fail(f"heartbeat: {e}")
            return False
        t1 = time.time()
        if code // 100 != 2:
            self._fail(f"heartbeat: HTTP {code}")
            return False
        self.last_heartbeat = t1
        self.last_ok = t1
        try:
            server_time = float(json.loads(body)["server_time"])
            self.clock_offset_ms = round((server_time - (t0 + (t1 - t0) / 2)) * 1000, 1)
        except (ValueError, KeyError, TypeError):
            pass
        return True

    def _heartbeat_loop(self):
        self._stop.wait(min(5.0, self.heartbeat_every))
        while not self._stop.is_set():
            self._reload_config(force=True)
            try:
                self.send_heartbeat()
            except Exception as e:
                self._fail(f"heartbeat: {e}")
            self._stop.wait(self.heartbeat_every)

    # ----------------------------------------------------------- evidence
    def _load_state(self):
        with self._lock:
            if self._state_loaded:
                return
            self._state_loaded = True
            try:
                with open(self.state_path, encoding="utf-8") as f:
                    st = json.load(f)
                for k in ("done", "scheduled", "pending"):
                    self._state[k] = dict(st.get(k, {}))
            except (OSError, ValueError):
                pass

    def _save_state(self):
        with self._lock:
            try:
                os.makedirs(self.spool_dir, exist_ok=True)
                tmp = self.state_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self._state, f)
                os.replace(tmp, self.state_path)
            except OSError as e:
                self._fail(f"state: {e}")

    def _schedule_evidence(self, alert):
        """Called once an alert version was accepted. First time an event is seen: queue its upload."""
        if not self.raw_dir:
            return
        self._load_state()
        eid, now = alert["edge_event_id"], time.time()
        with self._lock:
            st = self._state
            if eid in st["scheduled"]:
                if eid in st["pending"]:             # event grew: widen the window
                    st["pending"][eid]["end"] = max(st["pending"][eid]["end"], alert["end"])
                    st["pending"][eid]["due"] = max(st["pending"][eid]["due"], alert["end"] + EVIDENCE_MARGIN + 5)
                else:
                    return
            else:
                st["scheduled"][eid] = now
                st["pending"][eid] = {"start": alert["start"], "end": alert["end"], "created": now,
                                      "due": alert["end"] + EVIDENCE_MARGIN + 5}
            cutoff = now - STATE_KEEP
            for k in [k for k, t in st["scheduled"].items() if t < cutoff]:
                st["scheduled"].pop(k, None)
            for k in [k for k, t in st["done"].items() if t < cutoff]:
                st["done"].pop(k, None)
        self._save_state()

    def find_chunks(self, lo, hi):
        """Raw chunks that overlap [lo, hi]: [{"id", "path", "closed"}], oldest first."""
        found = []
        for sc in glob.glob(os.path.join(self.raw_dir, "capture_*.json")):
            try:
                with open(sc, encoding="utf-8") as f:
                    m = json.load(f)
            except (OSError, ValueError):
                continue
            base = sc[:-5]
            path = base + ".csv.gz"
            if not os.path.exists(path):
                path = base + ".csv"
                if not os.path.exists(path):
                    continue
            found.append((m.get("started_at") or 0, m, path, os.path.basename(base)))
        found.sort(key=lambda x: x[0])
        out = []
        for i, (started, m, path, cid) in enumerate(found):
            if m.get("ended_at") is None:
                if i != len(found) - 1:
                    continue                         # stale sidecar of a crashed run: no usable range
                if started <= hi:
                    out.append({"id": cid, "path": path, "closed": False})
                continue
            first = m.get("first_second") or started
            last = m.get("last_second") or m.get("ended_at")
            if not m.get("frames") or first > hi or last < lo:
                continue
            out.append({"id": cid, "path": path, "closed": True})
        return out

    def _upload_chunk(self, eid, start, end, ch):
        """Pseudonymise and PUT one chunk. Returns 'done', 'retry' or 'fail'."""
        key = self._hmac_key()
        if key is None:
            return "retry"
        fd, tmp = tempfile.mkstemp(suffix=".csv.gz", dir=self.spool_dir)
        os.close(fd)
        try:
            if ch["path"].endswith(".csv.gz"):
                digest = pseudonymise_chunk(ch["path"], tmp, key)
            else:                                    # plain csv chunk: gzip it first
                with open(ch["path"], "rb") as s, gzip.open(tmp + ".src", "wb") as g:
                    shutil.copyfileobj(s, g)
                digest = pseudonymise_chunk(tmp + ".src", tmp, key)
            with open(tmp, "rb") as f:
                data = f.read()
            q = urllib.request.quote
            path = f"/api/v1/ingest/chunks/{q(ch['id'])}?alert_event_id={q(eid, safe='')}&start={int(start)}&end={int(end)}"
            code, _ = self._http("PUT", path, data, {"X-Content-SHA256": digest,
                                                     "Content-Type": "application/octet-stream"},
                                 timeout=UPLOAD_TIMEOUT)
        except _NetError as e:
            self._fail(f"evidence: {e}")
            return "retry"
        except (OSError, ValueError) as e:
            self._fail(f"evidence {ch['id']}: {e}")
            return "fail"
        finally:
            for p in (tmp, tmp + ".src"):
                try:
                    os.remove(p)
                except OSError:
                    pass
        if code // 100 == 2:
            self.last_ok = time.time()
            return "done"
        if code >= 500 or code in RETRY_CODES:       # 409: the alert is not on the server yet
            self._fail(f"evidence {ch['id']}: HTTP {code}")
            return "retry"
        self._fail(f"evidence {ch['id']}: HTTP {code}")
        self._log(f"backend rejected evidence chunk {ch['id']} for {eid}: HTTP {code}")
        return "fail"

    def _hmac_key(self):
        p = self.hmac_key_file or DEFAULT_HMAC_KEY_PATH
        try:
            with open(p, "rb") as f:
                k = f.read()
            if len(k) >= 16:
                return k
        except FileNotFoundError:
            pass
        except OSError as e:
            self._fail(f"hmac key: {e}")
            return None
        try:
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            k = os.urandom(32)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(k)
            self._log(f"generated new pseudonymisation key {p}")
            return k
        except FileExistsError:
            return self._hmac_key()
        except OSError as e:
            self._fail(f"hmac key: {e}")
            return None

    def process_evidence(self, now=None):
        """One pass over the pending evidence uploads."""
        if not (self.enabled and self.raw_dir):
            return
        self._load_state()
        now = time.time() if now is None else now
        with self._lock:
            tasks = list(self._state["pending"].items())
        changed = False
        for eid, t in tasks:
            if now < t["due"]:
                continue
            lo, hi = t["start"] - EVIDENCE_MARGIN, t["end"] + EVIDENCE_MARGIN
            chunks = self.find_chunks(lo, hi)
            complete, net_down = True, False
            for ch in chunks:
                dkey = f"{eid}|{ch['id']}"
                if dkey in self._state["done"]:
                    continue
                if not ch["closed"]:
                    complete = False
                    continue
                r = self._upload_chunk(eid, lo, hi, ch)
                if r == "retry":
                    complete = False
                    net_down = True
                    break
                with self._lock:
                    self._state["done"][dkey] = now      # "fail" is final too, no endless loop
                    changed = True
                if r == "done":
                    self.evidence_uploaded += 1
            if complete or now > max(t["due"], t["created"]) + EVIDENCE_GIVE_UP:
                if not complete:
                    self._log(f"evidence for {eid}: gave up after {EVIDENCE_GIVE_UP // 60} min")
                with self._lock:
                    self._state["pending"].pop(eid, None)
                    changed = True
            if net_down:
                break
        if changed:
            self._save_state()

    def _evidence_loop(self):
        while not self._stop.is_set():
            try:
                self.process_evidence()
            except Exception as e:
                self._fail(f"evidence: {e}")
            self._stop.wait(EVIDENCE_POLL)


def _int_or_none(v):
    x = _finite(v)
    return None if x is None else int(x)
