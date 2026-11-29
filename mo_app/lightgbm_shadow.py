"""LightGBM attack classifier (Tong, wids-ml-service poc-attack-model) in
shadow mode: every finished 5-min raw chunk is classified in a separate,
low-priority process (own venv, 1 thread, nice 19). Predictions are stored
and counted on the monitor page but raise no alerts and don't affect A/B/C.

Install with ops/setup_lightgbm.sh; without it this stays "not installed".
Uses lightgbm_f4t when installed (seeds 0-2; its TSF-based feature replaced
the one that made lightgbm_p6 call ~70 % of our normal traffic Evil_Twin),
else lightgbm_p6. Cost on the sensor (Celeron N4000) per 5-min chunk of
25-50k frames: p6 5-6 s / 195-230 MB, f4t 6-8 s / 215-250 MB (2026-11-29).
"""
import collections
import csv
import gzip
import json
import os
import queue
import subprocess
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS = ("lightgbm_f4t", "lightgbm_p6")          # first one installed is used
PYTHON = os.path.join(HERE, "lgb_venv", "bin", "python")


def _pick_model():
    for m in MODELS:
        if os.path.exists(os.path.join(HERE, m, "infer.py")):
            return m, os.path.join(HERE, m)
    return MODELS[0], os.path.join(HERE, MODELS[0])
TIMEOUT = 240           # s per chunk; a chunk covers 300 s, so it never falls behind for long
MAX_QUEUE = 3           # chunks waiting; older ones are skipped if the sensor is overloaded
HISTORY = 24 * 3600


def _rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            return next((int(l.split()[1]) for l in f if l.startswith("VmRSS:")), 0)
    except OSError:
        return 0


class LightGBMShadow:
    def __init__(self, base_dir, log=print):
        self.out_dir = os.path.join(base_dir, "lightgbm")
        self.summary_path = os.path.join(base_dir, "lightgbm_shadow.jsonl")
        self.log = log
        self.model, self.code_dir = _pick_model()
        self.installed = os.path.exists(os.path.join(self.code_dir, "infer.py")) and os.access(PYTHON, os.X_OK)
        self.revision = self._read(os.path.join(self.code_dir, "REVISION"))
        try:
            self.classes = json.load(open(os.path.join(self.code_dir, "model", "preprocess.json")))["classes"]
        except (OSError, ValueError, KeyError):
            self.classes = []
        self.q = queue.Queue()
        self.recent = collections.deque()        # per-chunk summaries of the last 24 h
        self.done = self.failed = self.skipped = 0
        self.last_error = self.last_error_at = self.last_run = None
        self._load_recent()
        if self.installed:
            threading.Thread(target=self._worker, daemon=True, name="lightgbm-shadow").start()

    @staticmethod
    def _read(p):
        try:
            return open(p).read().strip()
        except OSError:
            return None

    def _load_recent(self):
        cutoff = time.time() - HISTORY
        try:
            with open(self.summary_path) as f:
                for line in f:
                    s = json.loads(line)
                    # 24 h counts are per model: p6's Evil_Twin flood must not blur f4t's
                    if s.get("finished_at", 0) >= cutoff and "counts" in s \
                            and s.get("model", "lightgbm_p6") == self.model:
                        self.recent.append(s)
        except (OSError, ValueError):
            pass

    def submit(self, chunk_path):
        """Queue a finished raw chunk (called by the monitor on rotation/stop)."""
        if not self.installed or not chunk_path:
            return
        while self.q.qsize() >= MAX_QUEUE:
            try:
                self.q.get_nowait()
                self.skipped += 1
            except queue.Empty:
                break
        self.q.put(os.path.abspath(chunk_path))     # the worker runs from the model folder

    def _worker(self):
        while True:
            path = self.q.get()
            try:
                self._run(path)
            except Exception as e:                  # never let the shadow take the monitor down
                self._fail(path, f"{type(e).__name__}: {e}")

    def _run(self, path):
        os.makedirs(self.out_dir, exist_ok=True)
        name = os.path.basename(path)[:-len(".csv.gz")]
        t0 = time.time()
        with tempfile.NamedTemporaryFile(suffix=".csv", dir=self.out_dir, delete=False) as tmp:
            tmp_path = tmp.name
        try:
            env = {**os.environ, "OMP_NUM_THREADS": "1", "PYTHONDONTWRITEBYTECODE": "1"}
            with tempfile.TemporaryFile("w+") as out_f, tempfile.TemporaryFile("w+") as err_f:
                proc = subprocess.Popen(["nice", "-n", "19", PYTHON, "infer.py", path, "-o", tmp_path,
                                         "--threads", "1"], cwd=self.code_dir, env=env, stdout=out_f, stderr=err_f, text=True)
                peak_kb = 0
                while True:
                    try:
                        proc.wait(timeout=0.5)
                        break
                    except subprocess.TimeoutExpired:
                        peak_kb = max(peak_kb, _rss_kb(proc.pid))
                        if time.time() - t0 > TIMEOUT:
                            proc.kill()
                            proc.wait()
                            raise subprocess.TimeoutExpired(proc.args, TIMEOUT)
                out_f.seek(0), err_f.seek(0)
                stdout, stderr = out_f.read(), err_f.read()
            if proc.returncode != 0:
                tail = (stderr or stdout).strip().splitlines()[-1:] or ["no output"]
                return self._fail(path, f"exit {proc.returncode}: {tail[0][:200]}")
            counts, n = collections.Counter(), 0
            out = os.path.join(self.out_dir, name + ".pred.csv.gz")
            with open(tmp_path) as fi, gzip.open(out, "wt", newline="") as fo:
                rd = csv.DictReader(fi)
                w = csv.writer(fo)
                w.writerow(["t_start", "t_end", "pred_class", "p_pred", "p_normal"])
                for row in rd:
                    c = row["pred_class"]
                    counts[c] += 1
                    n += 1
                    w.writerow([row["t_start"], row["t_end"], c, f"{float(row['p_' + c]):.4f}",
                                f"{float(row.get('p_Normal', 'nan')):.4f}"])
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        # sampled VmRSS: infer.py's own "peak memory" (ru_maxrss) inherits the
        # monitor's peak through fork/exec and read 5,444 MB on every chunk
        s = {"chunk": os.path.basename(path), "finished_at": time.time(), "run_s": round(time.time() - t0, 2),
             "windows": n, "counts": dict(counts), "model": self.model, "revision": self.revision,
             "peak_mb": round(peak_kb / 1024) if peak_kb else None}
        self._append(s)
        self.recent.append(s)
        self.done += 1
        self.last_run = s["finished_at"]
        self._trim()

    def _fail(self, path, msg):
        self.failed += 1
        self.last_error, self.last_error_at = msg, time.time()
        self._append({"chunk": os.path.basename(path), "finished_at": time.time(), "model": self.model, "error": msg})
        self.log(f"LightGBM shadow failed on {os.path.basename(path)}: {msg}")

    def _append(self, s):
        try:
            with open(self.summary_path, "a") as f:
                f.write(json.dumps(s) + "\n")
        except OSError:
            pass

    def _trim(self):
        cutoff = time.time() - HISTORY
        while self.recent and self.recent[0]["finished_at"] < cutoff:
            self.recent.popleft()

    def cleanup(self, cutoff, dry_run=False):
        """Delete predictions of chunks older than `cutoff` (follows raw retention)."""
        n = 0
        if not os.path.isdir(self.out_dir):
            return n
        for e in os.scandir(self.out_dir):
            if not e.name.endswith(".pred.csv.gz"):
                continue
            try:
                t = time.mktime(time.strptime(e.name[8:23], "%Y%m%d_%H%M%S"))
            except ValueError:
                continue
            if t < cutoff:
                n += 1
                if not dry_run:
                    os.remove(e.path)
        return n

    def status(self):
        self._trim()
        counts = collections.Counter()
        for s in self.recent:
            counts.update(s["counts"])
        total = sum(counts.values())
        runs = [s["run_s"] for s in self.recent]
        return {
            "installed": self.installed, "mode": "shadow", "model": self.model, "revision": self.revision,
            "classes": self.classes,
            "chunks_done": self.done, "chunks_failed": self.failed, "chunks_skipped": self.skipped,
            "queue": self.q.qsize(), "last_run": self.last_run,
            "last_error": self.last_error, "last_error_at": self.last_error_at,
            "chunks_24h": len(self.recent), "windows_24h": total,
            "by_class_24h": dict(counts.most_common()),
            "non_normal_share_24h": round(1 - counts.get("Normal", 0) / total, 4) if total else None,
            "mean_run_s": round(sum(runs) / len(runs), 1) if runs else None,
        }
