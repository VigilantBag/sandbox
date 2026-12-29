"""File hashes for the Sandbox Console: what every sandboxed process ran, and how common it is.

For each process the telemetry sees, this records the SHA-256 of
  * its executable (Falco's proc.exepath),
  * the script it was given, when the program is an interpreter (python script.py, node app.js...),
  * every file it wrote, once the process has exited.

Hashes are taken as soon as the event arrives, so a binary that is downloaded, run and deleted is
still captured. Files in the workspaces (/home/librechat-code, /tmp in code_worker) are read here
through the read-only /ws mount; files that belong to the worker image (/usr/bin/...) are hashed
by the Docker gate, which returns only the digest.

Prevalence: every hash keeps how many processes, runs and workspaces it has been seen in. A hash
seen in few runs is "rare", in many runs or several workspaces "common". Everything stays on this
machine; nothing is looked up online.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import posixpath
import queue
import re
import shlex
import stat
import threading
import time
from pathlib import Path
from urllib.parse import quote

DATA_DIR = Path(os.environ.get("CONSOLE_DATA_DIR", "/data"))
WS = Path(os.environ.get("WORKSPACES_DIR", "/ws"))
MAX_BYTES = int(os.environ.get("HASH_MAX_BYTES", str(512 * 1024 * 1024)))
COMMON_RUNS = int(os.environ.get("HASH_COMMON_RUNS", "10"))      # seen in this many runs: common
COMMON_WORKSPACES = int(os.environ.get("HASH_COMMON_WORKSPACES", "3"))
RARE_RUNS = int(os.environ.get("HASH_RARE_RUNS", "2"))           # seen in at most this many runs: rare
NEW_S = 24 * 3600
LATE_S = 60                     # hashed this long after the process started: the file may have changed
MAX_RESULTS = 80000
MAX_HASHES = 50000
# worker path prefix -> where this container sees it
DIRECT = (("/home/librechat-code/", WS), ("/tmp/", WS / "tmp"))
INTERPRETERS = re.compile(r"^(python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|"
                          r"bash|sh|ash|dash|zsh|ksh|lua[0-9.]*|Rscript|java)$")
INLINE_FLAGS = {"-c", "-e", "-E", "-m", "-p", "--eval", "--print", "-r", "-jar"}
SUBCOMMANDS = {"run", "exec"}                                       # deno run x.ts, bun run x.ts
TIERS = ("common", "uncommon", "rare")


def origin_of(path: str) -> str:
    if path.startswith("/home/librechat-code/conversations/"):
        return "workspace"
    if path.startswith(("/home/librechat-code/", "/tmp/")):
        return "worker-temp"
    return "image"


def local_path(wpath: str) -> Path | None:
    for prefix, root in DIRECT:
        if wpath.startswith(prefix):
            return root / wpath[len(prefix):]
    return None


def script_arg(name: str, cmd: str, cwd: str | None) -> str | None:
    """The script file an interpreter was started with, as a path in code_worker."""
    if not INTERPRETERS.match(name or ""):
        return None
    try:
        argv = shlex.split(cmd or "")
    except ValueError:
        argv = (cmd or "").split()
    for a in argv[1:12]:
        if a in INLINE_FLAGS:
            return None
        if a.startswith("-") or a in SUBCOMMANDS:
            continue
        if "/" not in a and "." not in a:
            return None                                              # a word, not a file (e.g. "pip")
        p = a if a.startswith("/") else posixpath.join(cwd or "/", a)
        return posixpath.normpath(p)
    return None


class Hasher:
    def __init__(self, gate) -> None:
        self.gate = gate
        self.lock = threading.Lock()
        self.q: queue.Queue = queue.Queue(maxsize=50000)
        self.results: "collections.OrderedDict[str, dict]" = collections.OrderedDict()   # job key -> result
        self.by_proc: dict[str, list[str]] = collections.defaultdict(list)              # "eid|pid" -> job keys
        self.stats: dict[str, dict] = {}                                                 # sha256 -> prevalence
        self.queued: set[str] = set()
        self.image_cache: dict[str, tuple[float, dict]] = {}                            # path -> (time, result)
        self.local_cache: dict[tuple, str] = {}
        self.dirty = False
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self) -> None:
        try:
            d = json.loads((DATA_DIR / "hashes.json").read_text())
            self.results = collections.OrderedDict(d.get("results", {}))
            self.stats = d.get("stats", {})
        except (OSError, ValueError):
            return
        for k in self.results:
            eid, pid = k.split("|")[:2]
            self.by_proc[f"{eid}|{pid}"].append(k)

    def _save(self) -> None:
        with self.lock:
            if not self.dirty:
                return
            while len(self.results) > MAX_RESULTS:
                k, _ = self.results.popitem(last=False)
                eid, pid = k.split("|")[:2]
                lst = self.by_proc.get(f"{eid}|{pid}")
                if lst and k in lst:
                    lst.remove(k)
            if len(self.stats) > MAX_HASHES:
                for sha in sorted(self.stats, key=lambda h: self.stats[h]["last"])[:len(self.stats) - MAX_HASHES]:
                    self.stats.pop(sha, None)
            body = json.dumps({"results": self.results, "stats": self.stats})
            self.dirty = False
        try:
            tmp = DATA_DIR / "hashes.json.tmp"
            tmp.write_text(body)
            tmp.replace(DATA_DIR / "hashes.json")
        except OSError as e:
            print(f"[console] could not save hashes: {e}", flush=True)

    # ------------------------------------------------------------ intake (called under the telemetry lock)
    def submit(self, rec: dict, role: str, path: str | None) -> None:
        if not path or not rec.get("exec") or not path.startswith("/"):
            return
        path = posixpath.normpath(path)
        if path.startswith(("/proc/", "/sys/", "/dev/")):
            return
        key = f"{rec['exec']}|{rec['pid']}|{role}|{path}"
        job = {"key": key, "role": role, "path": path, "eid": rec["exec"], "pid": rec["pid"],
               "name": rec.get("name"), "start": rec.get("start") or time.time(), "ws": rec.get("ws")}
        with self.lock:                  # lock order: telemetry, then hasher (never the reverse)
            if key in self.results or key in self.queued:
                return
            try:
                self.q.put_nowait(job)
                self.queued.add(key)
            except queue.Full:
                pass

    def submit_process(self, rec: dict, ws: str | None) -> None:
        rec = dict(rec, ws=ws)
        self.submit(rec, "exe", rec.get("exe"))
        # the interpreter is known from the executable: a script started by its #! line runs under the
        # script's own name (yt-dlp -> python3)
        interp = posixpath.basename(rec.get("exe") or "")
        if not interp or interp in ("busybox", "coreutils"):      # multi-call binaries: the applet name
            interp = rec.get("name") or ""
        self.submit(rec, "script", script_arg(interp, rec.get("cmd") or "", rec.get("cwd")))

    def submit_files(self, rec: dict, ws: str | None) -> None:
        rec = dict(rec, ws=ws)
        for f in rec.get("files", [])[:50]:
            if local_path(f.get("path") or ""):
                self.submit(rec, "file", f["path"])

    # ------------------------------------------------------------ hashing
    def _hash_local(self, wpath: str) -> dict:
        p = wpath
        for _ in range(8):
            lp = local_path(p)
            if lp is None:                                        # a link out of the workspace: image file
                return self._hash_image(p)
            try:
                st = os.lstat(lp)
            except FileNotFoundError:
                return {"error": "gone before it could be hashed", "path": p}
            except OSError as e:
                return {"error": f"unreadable ({e.strerror})", "path": p}
            if stat.S_ISLNK(st.st_mode):
                tgt = os.readlink(lp)
                p = posixpath.normpath(tgt if tgt.startswith("/") else posixpath.join(posixpath.dirname(p), tgt))
                continue
            if not stat.S_ISREG(st.st_mode):
                return {"error": "not a regular file", "path": p}
            if st.st_size > MAX_BYTES:
                return {"error": "too large to hash", "path": p, "size": st.st_size}
            ck = (p, st.st_size, st.st_mtime_ns, st.st_ino)
            if ck in self.local_cache:
                return {"sha256": self.local_cache[ck], "size": st.st_size, "path": p}
            h, n = hashlib.sha256(), 0
            try:
                with open(lp, "rb") as f:
                    while True:
                        b = f.read(1 << 20)
                        if not b:
                            break
                        n += len(b)
                        h.update(b)
            except OSError as e:
                return {"error": f"unreadable ({e.strerror})", "path": p}
            if len(self.local_cache) > 20000:
                self.local_cache.clear()
            self.local_cache[ck] = h.hexdigest()
            return {"sha256": h.hexdigest(), "size": n, "path": p}
        return {"error": "too many links", "path": p}

    def _hash_image(self, wpath: str) -> dict:
        c = self.image_cache.get(wpath)
        if c and time.time() - c[0] < 300:
            return c[1]
        code, data = self.gate("GET", "/hash?path=" + quote(wpath, safe="/"), 180)
        if code == 200 and data.get("sha256"):
            r = {"sha256": data["sha256"], "size": data.get("size"), "path": data.get("path") or wpath}
        else:
            r = {"error": data.get("error") or f"gate returned {code}", "path": data.get("path") or wpath}
        self.image_cache[wpath] = (time.time(), r)
        if len(self.image_cache) > 5000:
            self.image_cache.clear()
        return r

    def loop(self) -> None:
        last_save = time.time()
        while True:
            try:
                job = self.q.get(timeout=5)
            except queue.Empty:
                job = None
            if job is not None:
                try:
                    r = self._hash_local(job["path"]) if local_path(job["path"]) else self._hash_image(job["path"])
                except Exception as e:  # keep the worker alive
                    r = {"error": f"hash failed: {e}"[:200], "path": job["path"]}
                self._record(job, r)
            if time.time() - last_save > 10:
                self._save()
                last_save = time.time()

    def _record(self, job: dict, r: dict) -> None:
        t = time.time()
        res = {"role": job["role"], "path": job["path"], "resolved": r.get("path"), "sha256": r.get("sha256"),
               "size": r.get("size"), "error": r.get("error"), "origin": origin_of(r.get("path") or job["path"]),
               "t": t, "late": t - job["start"] > LATE_S}
        with self.lock:
            self.queued.discard(job["key"])
            self.results[job["key"]] = res
            self.by_proc[f"{job['eid']}|{job['pid']}"].append(job["key"])
            self.dirty = True
            sha = res["sha256"]
            if not sha:
                return
            s = self.stats.get(sha)
            if s is None:
                s = self.stats[sha] = {"sha256": sha, "first": job["start"], "last": job["start"], "seen": 0,
                                       "runs": 0, "ws": [], "names": [], "paths": [], "roles": [],
                                       "origin": res["origin"], "size": res["size"], "recent": [], "lastRun": None}
            s["seen"] += 1
            s["first"] = min(s["first"], job["start"])
            if job["start"] >= s["last"]:
                s["last"], s["lastRun"] = job["start"], job["eid"]
            if job["eid"] not in s["recent"]:
                s["runs"] += 1
                s["recent"] = (s["recent"] + [job["eid"]])[-20:]
            if job.get("ws") and job["ws"] not in s["ws"] and len(s["ws"]) < 200:
                s["ws"].append(job["ws"])
            for field, val in (("names", job.get("name")), ("paths", res["resolved"] or job["path"]), ("roles", job["role"])):
                if val and val not in s[field] and len(s[field]) < 8:
                    s[field].append(val)

    # ------------------------------------------------------------ views
    @staticmethod
    def tier(s: dict) -> str:
        if s["runs"] >= COMMON_RUNS or len(s["ws"]) >= COMMON_WORKSPACES:
            return "common"
        if s["runs"] <= RARE_RUNS:
            return "rare"
        return "uncommon"

    def _public(self, s: dict) -> dict:
        return {"sha256": s["sha256"], "tier": self.tier(s), "new": time.time() - s["first"] < NEW_S,
                "first": s["first"], "last": s["last"], "seen": s["seen"], "runs": s["runs"],
                "workspaces": len(s["ws"]), "names": s["names"], "paths": s["paths"], "roles": s["roles"],
                "origin": s["origin"], "size": s["size"], "lastRun": s["lastRun"]}

    def for_proc(self, eid: str, pid: int) -> list[dict]:
        with self.lock:
            out = []
            for k in self.by_proc.get(f"{eid}|{pid}", []):
                r = self.results.get(k)
                if r is None:
                    continue
                s = self.stats.get(r["sha256"] or "")
                out.append(dict(r, prevalence=self._public(s) if s else None))
            pending = [k.split("|", 3)[2:] for k in self.queued if k.startswith(f"{eid}|{pid}|")]
        out += [{"role": role, "path": path, "pending": True} for role, path in pending]
        order = {"exe": 0, "script": 1, "file": 2}
        return sorted(out, key=lambda r: (order.get(r["role"], 9), r["path"]))

    def proc_flags(self, eid: str, pid: int) -> str | None:
        """The least common tier among a process's executable and script (for the graph)."""
        with self.lock:
            worst = None
            for k in self.by_proc.get(f"{eid}|{pid}", []):
                r = self.results.get(k)
                if not r or r["role"] == "file" or not r.get("sha256"):
                    continue
                s = self.stats.get(r["sha256"])
                if s:
                    t = self.tier(s)
                    if worst is None or TIERS.index(t) > TIERS.index(worst):
                        worst = t
            return worst

    def summary(self, scope: str = "exec", limit: int = 60) -> dict:
        roles = {"exec": {"exe", "script"}, "file": {"file"}, "all": {"exe", "script", "file"}}.get(scope, {"exe", "script"})
        with self.lock:
            items = [self._public(s) for s in self.stats.values() if roles & set(s["roles"])]
            pending = len(self.queued)
        counts = collections.Counter(i["tier"] for i in items)
        new = [i for i in items if i["new"]]
        day = time.time() - NEW_S
        recent = [i for i in items if i["last"] >= day]
        unusual = sorted((i for i in items if i["tier"] != "common"), key=lambda i: -i["last"])
        common = sorted((i for i in items if i["tier"] == "common"), key=lambda i: -i["runs"])
        return {"scope": scope, "total": len(items), "counts": {t: counts.get(t, 0) for t in TIERS},
                "new24h": len(new), "active24h": {t: sum(1 for i in recent if i["tier"] == t) for t in TIERS},
                "pending": pending,
                "thresholds": {"commonRuns": COMMON_RUNS, "commonWorkspaces": COMMON_WORKSPACES, "rareRuns": RARE_RUNS},
                "unusual": unusual[:limit], "common": common[:20]}

    def one(self, sha: str) -> dict | None:
        with self.lock:
            s = self.stats.get(sha)
            return self._public(s) if s else None
