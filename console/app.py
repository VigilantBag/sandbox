"""Sandbox Console: live monitoring and management for the internet-only code sandbox (add-on).

Serves a single-page dashboard plus a JSON / Server-Sent-Events API on CONSOLE_PORT (3140).
It reads, never writes, the sandbox's data, except one thing: a "wipe now" request file that
the workspace reaper picks up. Container start / stop / restart go through the Docker gate
(gate.py), the only component with Docker access. It makes no outbound internet requests:
every font, script and graphic is served from this container.

Sign-in: the password in CONSOLE_PASSWORD (attached/console/.env). Clients must also connect
from ALLOWED_CLIENT_NETS (loopback, LAN, Docker, Tailscale by default).
"""
from __future__ import annotations

import collections
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves out the script's folder
from telemetry import Telemetry  # noqa: E402
import wsfiles  # noqa: E402
import rules  # noqa: E402

PORT = int(os.environ.get("CONSOLE_PORT", "3140"))
# HTTPS: with a certificate and key in place the dashboard port speaks TLS only (a plain-HTTP request on it is
# redirected to https). The MCP server's hand-over reads (/internal/file) use a separate plain port that is only
# reachable on the Docker networks (not published) and serves nothing else.
TLS_CERT = os.environ.get("CONSOLE_TLS_CERT", "/data/tls/cert.pem")
TLS_KEY = os.environ.get("CONSOLE_TLS_KEY", "/data/tls/key.pem")
INTERNAL_PORT = int(os.environ.get("CONSOLE_INTERNAL_PORT", "3141"))
# names the HTTP->HTTPS redirect may send a browser to (the certificate's names); anything else goes to the first
TLS_HOSTS = [h.strip().lower() for h in os.environ.get(
    "CONSOLE_TLS_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
TLS_ON = os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY)
COOKIE_FLAGS = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if TLS_ON else "")
PASSWORD = os.environ["CONSOLE_PASSWORD"]
# the password is part of the signing key: changing it signs every browser out
SECRET = hashlib.sha256(f"sandbox-console:{os.environ.get('CONSOLE_SECRET', '')}:{PASSWORD}".encode()).digest()
# 400 days is the longest browsers keep a cookie; opening the console renews it, so a browser stays signed in
SESSION_S = min(int(os.environ.get("CONSOLE_SESSION_HOURS", "9600")), 9600) * 3600
GATE_SOCK = os.environ.get("GATE_SOCKET", "/run/gate/gate.sock")
DNS_METRICS = os.environ.get("DNS_METRICS_URL", "http://172.31.250.12:4000/metrics")
DNS_REFRESH = os.environ.get("DNS_REFRESH_URL", DNS_METRICS.rsplit("/", 1)[0] + "/api/lists/refresh")
WS = Path(os.environ.get("WORKSPACES_DIR", "/ws"))
CONV = WS / "conversations"
TEMPLATE = WS / "workspace-template"
REAPER_STATE = WS / ".local/state/workspace-reaper/last-used"
QUARANTINES = WS / ".local/state/librechat/code/quarantines"
REQUESTS = Path(os.environ.get("WIPE_REQUESTS_DIR", "/requests"))
RELEASES = Path(os.environ.get("RELEASE_REQUESTS_DIR", "/release"))   # read by the worker's start script
RELEASE_TIMEOUT_S = 300
FALCO_EVENTS = Path(os.environ.get("FALCO_EVENTS", "/falco/events.json"))
EDR_LOG = Path(os.environ.get("EDR_ACTIONS", "/edr/actions.log"))
CLAM_LOG = Path(os.environ.get("CLAMAV_SCAN_LOG", "/clamscan"))
CLAM_DB = Path(os.environ.get("CLAMAV_DB", "/clamdb"))
QUAR_DIR = Path(os.environ.get("CLAMAV_QUARANTINE", "/quarantine"))
JOB_DEADLINE_S = 7 * 60          # the bridge's longest job
IDLE_S = int(os.environ.get("IDLE_HOURS", "24")) * 3600
SCAN_INTERVAL_S = int(os.environ.get("CLAMAV_SCAN_INTERVAL_S", "300"))
STATIC = Path(__file__).with_name("static")
ALLOWED_NETS = [ipaddress.ip_network(n.strip()) for n in os.environ.get(
    "ALLOWED_CLIENT_NETS",
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10",
).split(",") if n.strip()]
HEX64 = re.compile(r"^[a-f0-9]{64}$")
# Workspace files: browser downloads (/download/...) and the MCP server's hand-over reads (/internal/file)
FILE_TOKEN = os.environ.get("CONSOLE_FILE_TOKEN", "").strip()
PUBLIC_URL = os.environ.get("CONSOLE_PUBLIC_URL", "").strip().rstrip("/")
INTERNAL_MAX_BYTES = int(os.environ.get("CONSOLE_INTERNAL_MAX_BYTES", str(10 * 1024 * 1024)))
DOWNLOAD_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Download · Sandbox Console</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/console.css"></head>
<body class="login-body"><main class="login-card"><h1>Download</h1><p class="mono small" style="overflow-wrap:anywhere">{name}</p>
<p class="muted" id="dl-msg">Checking your console sign-in…</p></main><script src="/download.js"></script></body></html>"""
SANDBOX_CONTAINERS = {"code_worker", "bridge_api", "bridge_service_worker", "bridge_egress_gateway", "code_mcp",
                      "code_pair_broker", "code_dns", "code_dns_lists", "clamav", "clamav_scan", "clamav_update",
                      "workspace_reaper", "edr_responder", "sandbox_console", "sandbox_console_gate"}


# ---------------------------------------------------------------- Docker gate client
class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("gate", timeout=timeout)
        self.unix_path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


def gate(method: str, path: str, timeout: float = 15) -> tuple[int, dict]:
    c = UnixHTTPConnection(GATE_SOCK, timeout)
    try:
        c.request(method, path)
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")
    except Exception as e:
        return 503, {"error": f"docker gate unavailable: {e}"}
    finally:
        c.close()


# ---------------------------------------------------------------- Falco events
PRIORITIES = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"]
COND = threading.Condition()


class Falco:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.recent: collections.deque = collections.deque(maxlen=600)
        self.recent_sb: collections.deque = collections.deque(maxlen=300)
        self.hours_sb: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.rules_h_sb: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.hours: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.rules_h: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.egress_h: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.runs: dict[str, dict] = {}
        self.uploads: collections.deque = collections.deque(maxlen=50)
        self.total = 0
        self.seq = 0
        self.first_t: float | None = None

    @staticmethod
    def parse(line: str) -> dict | None:
        try:
            e = json.loads(line)
        except ValueError:
            return None
        of = e.get("output_fields") or {}
        ns = of.get("evt.time.iso8601") or of.get("evt.time")
        t = ns / 1e9 if isinstance(ns, (int, float)) else time.time()
        out = e.get("output") or ""
        msg = out.split(" container_id=")[0]
        msg = re.sub(r"^\S+: \w+ ", "", msg, count=1)          # drop the "<time>: <Priority> " prefix
        return {"t": t, "pri": e.get("priority", "Notice"), "rule": e.get("rule", "?"),
                "container": of.get("container.name") or ("host" if of.get("container.id") == "host" else None),
                "msg": msg[:600], "tags": e.get("tags") or [], "cwd": of.get("proc.cwd"),
                "cmd": (of.get("proc.cmdline") or "")[:300], "_of": of}

    def add(self, ev: dict) -> None:
        of = ev.pop("_of", {})
        if ev["container"] == "code_worker":
            TELE.ingest(ev, of)
        if "librechat_sandbox_telemetry" in ev["tags"]:
            return                     # process telemetry feeds the process graph, not the event stats
        h = int(ev["t"] // 3600)
        with self.lock:
            self.total += 1
            self.first_t = ev["t"] if self.first_t is None else min(self.first_t, ev["t"])
            self.hours[h][ev["pri"]] += 1
            self.rules_h[h][ev["rule"]] += 1
            if "egress_audit" in ev["tags"]:
                m = re.search(r"dest=([0-9.]+):(\d+)", ev["msg"])
                who = ev["container"] or "host"
                if who == "host":
                    pm = re.search(r"proc=(\S+)", ev["msg"])
                    who = "host:" + (pm.group(1) if pm else "?")
                if m:
                    self.egress_h[h][(who, m.group(1))] += 1
            if ev["rule"] == "Sandbox command started" and ev.get("cwd"):
                co = workspace_of(ev["cwd"])
                if co and "socat" not in ev["cmd"]:
                    r = self.runs.setdefault(co, {"count": 0, "first": ev["t"], "last": 0, "hours": collections.Counter()})
                    r["count"] += 1
                    r["last"] = max(r["last"], ev["t"])
                    r["hours"][h] += 1
            if ev["rule"] == "Sandbox file upload command":
                self.uploads.append(ev)
            sandbox = ev["container"] in SANDBOX_CONTAINERS or ev["pri"] in ("Emergency", "Alert", "Critical")
            if sandbox:
                self.hours_sb[h][ev["pri"]] += 1
                self.rules_h_sb[h][ev["rule"]] += 1
            self.seq += 1
            ev = dict(ev, seq=self.seq)
            self.recent.append(ev)
            if sandbox:
                self.recent_sb.append(ev)
        with COND:
            COND.notify_all()

    def follow(self) -> None:
        pos = 0
        try:
            size = FALCO_EVENTS.stat().st_size
            pos = max(0, size - 96 * 1024 * 1024)          # history: the last 96 MB of events
        except OSError:
            pass
        buf = b""
        first = True
        while True:
            try:
                size = FALCO_EVENTS.stat().st_size
                if size < pos:                              # rotated or truncated
                    pos, buf = 0, b""
                if size > pos:
                    with FALCO_EVENTS.open("rb") as f:
                        f.seek(pos)
                        chunk = f.read(min(size - pos, 8 * 1024 * 1024))
                        pos += len(chunk)
                    buf += chunk
                    lines = buf.split(b"\n")
                    buf = lines.pop()
                    if first and pos > len(chunk) and lines:
                        lines = lines[1:]                   # first line of a mid-file start is partial
                    first = False
                    for ln in lines:
                        ev = self.parse(ln.decode("utf-8", "replace"))
                        if ev:
                            self.add(ev)
                    if size > pos:
                        continue
            except OSError:
                pass
            time.sleep(1)

    def summary(self) -> dict:
        now_h = int(time.time() // 3600)
        with self.lock:
            hours = [{"h": h * 3600, **{p: self.hours.get(h, {}).get(p, 0) for p in PRIORITIES}}
                     for h in range(now_h - 47, now_h + 1)]
            hours_sb = [{"h": h * 3600, **{p: self.hours_sb.get(h, {}).get(p, 0) for p in PRIORITIES}}
                        for h in range(now_h - 47, now_h + 1)]
            r24_sb = collections.Counter()
            p24_sb = collections.Counter()
            for h in range(now_h - 23, now_h + 1):
                r24_sb.update(self.rules_h_sb.get(h, {}))
                p24_sb.update(self.hours_sb.get(h, {}))
            r24 = collections.Counter()
            e24 = collections.Counter()
            p24 = collections.Counter()
            for h in range(now_h - 23, now_h + 1):
                r24.update(self.rules_h.get(h, {}))
                e24.update(self.egress_h.get(h, {}))
                p24.update(self.hours.get(h, {}))
            by_container = collections.Counter()
            for (who, _ip), n in e24.items():
                by_container[who] += n
            return {
                "total": self.total, "since": self.first_t, "seq": self.seq, "hours": hours,
                "last24": dict(p24), "rules24": r24.most_common(14),
                "egress24": {"byContainer": by_container.most_common(12),
                             "topDest": [{"who": w, "ip": ip, "n": n} for (w, ip), n in e24.most_common(16)]},
                "hoursSandbox": hours_sb, "last24Sandbox": dict(p24_sb), "rules24Sandbox": r24_sb.most_common(14),
                "uploads": list(self.uploads)[-12:],
                "recent": list(self.recent)[-150:], "recentSandbox": list(self.recent_sb)[-150:],
            }

    def since(self, seq: int) -> list[dict]:
        with self.lock:
            return [e for e in self.recent if e["seq"] > seq]


FALCO = Falco()
TELE = Telemetry(lambda m, p, t=15: gate(m, p, t))


# ---------------------------------------------------------------- workspaces
def workspace_of(cwd: str) -> str | None:
    m = re.match(r"^/home/librechat-code/conversations/[^/]+/([a-f0-9]{64})(/|$)", cwd or "")
    return m.group(1) if m else None


def dir_usage(root: Path, limit: int = 300_000) -> tuple[int, int, float]:
    size = files = 0
    newest = 0.0
    seen = 0
    stack = [root]
    while stack and seen < limit:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    seen += 1
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(Path(e.path))
                        elif e.is_file(follow_symlinks=False):
                            st = e.stat(follow_symlinks=False)
                            size += st.st_blocks * 512
                            if "/.git/" not in e.path and not e.path.endswith("/.git"):
                                files += 1
                                newest = max(newest, st.st_mtime)
                    except OSError:
                        pass
        except OSError:
            pass
    return size, files, newest


class Workspaces:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.items: list[dict] = []
        self.template: dict = {}
        self.disk: dict = {}
        self.scanned_at = 0.0
        self.kick = threading.Event()
        self.running: set[str] = set()          # workspaces with a command running now
        self.release_failed: dict[str, float] = {}
        self.release_lock = threading.Lock()

    def quarantined(self) -> dict[str, dict]:
        """Workspace id (or "template") -> when and why it was quarantined. Also refreshes `running`."""
        out, running = {}, set()
        for f in QUARANTINES.rglob("*.json"):           # one folder per worker, one below it per bridge
            try:
                rec = json.loads(f.read_text(errors="replace"))
                ws, reason = str(rec["workspaceId"]), str(rec.get("reason"))
                at = f.stat().st_mtime
            except (OSError, ValueError, KeyError, TypeError):   # gone (its command has just finished) or half written
                continue
            # "<NUL>git-worktree<NUL>primary<NUL><id>" for a conversation, the plain root name for the template
            wid = ws.rsplit("\0", 1)[-1] if "git-worktree" in ws else "template"
            # every command that can write has such a record while it runs; one that is still there after
            # the bridge's job deadline was interrupted, and blocks its workspace until it is released
            pending = "pending settlement" in reason
            if pending and time.time() - at < JOB_DEADLINE_S:
                running.add(wid)
            else:
                out[wid] = {"at": at, "reason": "A command was cut off before it finished" if pending else reason[:300]}
        self.running = running
        return out

    def release_state(self, q: dict[str, dict]) -> set[str]:
        """Ids being released. Drops requests that are done, and marks those the worker could not carry out."""
        asked = set()
        try:
            files = list(RELEASES.iterdir())
        except OSError:
            files = []
        for f in files:
            try:
                age = time.time() - f.stat().st_mtime
                if f.name in q and age < RELEASE_TIMEOUT_S:
                    asked.add(f.name)
                    continue
                if f.name in q:
                    self.release_failed[f.name] = time.time()
                f.unlink()
            except OSError:
                pass
        self.release_failed = {k: t for k, t in self.release_failed.items() if k in q}
        return asked

    def release(self, wid: str) -> tuple[int, dict]:
        """Unlock one quarantined workspace: leave a request for the worker's start script and restart the worker."""
        with self.release_lock:
            q = self.quarantined()
            if wid not in q and wid not in self.running:
                return 409, {"error": "This workspace is not quarantined (any more)."}
            if self.running:
                return 409, {"error": f"{len(self.running)} sandbox command(s) running or cut off in the last 7 minutes. Releasing "
                                      "restarts the worker, which would interrupt them. Try again when they have finished."}
            req = RELEASES / wid
            try:
                req.write_text(str(int(time.time())))
            except OSError as e:
                return 500, {"error": f"could not queue the release: {e}"}
            self.release_failed.pop(wid, None)
            code, data = gate("POST", "/action?name=code_worker&op=restart", 90)
            if code != 200:
                req.unlink(missing_ok=True)
                return code, data
            self.kick.set()
            return 200, {"ok": True}

    def scan(self) -> None:
        q = self.quarantined()
        asked = self.release_state(q)
        rel = lambda k: {"quarantine": q.get(k), "releasing": k in asked, "releaseFailed": self.release_failed.get(k)}  # noqa: E731
        items = []
        try:
            sources = [p for p in CONV.iterdir() if p.is_dir()]
        except OSError:
            sources = []
        for src in sources:
            try:
                cos = [p for p in src.iterdir() if p.is_dir() and HEX64.match(p.name)]
            except OSError:
                continue
            for co in cos:
                size, files, newest = dir_usage(co)
                key = f"{src.name}_{co.name}"
                last = None
                try:
                    last = float((REAPER_STATE / key).read_text().strip())
                except (OSError, ValueError):
                    pass
                created = None
                try:
                    created = (src / (co.name + ".complete")).stat().st_mtime
                except OSError:
                    pass
                wiped = (src / (co.name + ".wiped")).exists()
                pending = (REQUESTS / key).exists()
                items.append({"id": co.name, "source": src.name, "size": size, "files": files,
                              "newestFile": newest or None, "lastUsed": last, "created": created,
                              "wiped": wiped, "wipeRequested": pending, "quarantined": co.name in q, **rel(co.name),
                              "wipeAt": (last or created or 0) + IDLE_S if not wiped else None})
        tsize, tfiles, _ = dir_usage(TEMPLATE)
        try:
            vfs = os.statvfs(WS)
            disk = {"total": vfs.f_blocks * vfs.f_frsize, "free": vfs.f_bavail * vfs.f_frsize}
        except OSError:
            disk = {}
        with self.lock:
            self.items = items
            self.template = {"size": tsize, "files": tfiles, "quarantined": "template" in q, **rel("template")}
            self.disk = disk
            self.scanned_at = time.time()

    def loop(self) -> None:
        while True:
            try:
                self.scan()
            except Exception as e:   # keep the console alive on odd filesystem states
                print(f"[console] workspace scan error: {e}", flush=True)
            self.kick.wait(3 if self.releasing() else 30)
            self.kick.clear()

    def releasing(self) -> bool:
        return self.template.get("releasing", False) or any(i["releasing"] for i in self.items)

    def summary(self) -> dict:
        with FALCO.lock:
            h24 = int(time.time() // 3600) - 23
            runs = {k: {"count": v["count"], "last": v["last"], "first": v["first"],
                        "c24": sum(n for hh, n in v["hours"].items() if hh >= h24)} for k, v in FALCO.runs.items()}
        with self.lock:
            items = [dict(i, runs=runs.get(i["id"], {}).get("count", 0), runs24=runs.get(i["id"], {}).get("c24", 0),
                          lastRun=runs.get(i["id"], {}).get("last")) for i in self.items]
            return {"items": sorted(items, key=lambda i: -(i.get("lastUsed") or i.get("created") or 0)),
                    "template": self.template, "disk": self.disk, "scannedAt": self.scanned_at,
                    "idleSeconds": IDLE_S}

    def files(self, wid: str) -> dict | None:
        for i in self.items:
            if i["id"] == wid:
                root = CONV / i["source"] / wid
                break
        else:
            return None
        out = []
        stack = [root]
        while stack and len(out) < 400:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in sorted(it, key=lambda e: e.name):
                        if e.name == ".git":
                            continue
                        try:
                            if e.is_dir(follow_symlinks=False):
                                stack.append(Path(e.path))
                            elif e.is_file(follow_symlinks=False):
                                st = e.stat(follow_symlinks=False)
                                out.append({"path": e.path[len(str(root)) + 1:], "size": st.st_size, "mtime": st.st_mtime})
                        except OSError:
                            pass
            except OSError:
                pass
        with FALCO.lock:
            r = FALCO.runs.get(wid)
            now_h = int(time.time() // 3600)
            activity = [r["hours"].get(h, 0) if r else 0 for h in range(now_h - 47, now_h + 1)]
        return {"id": wid, "files": sorted(out, key=lambda f: -f["mtime"]), "truncated": len(out) >= 400,
                "activity": activity}


WORKSPACES = Workspaces()


# ---------------------------------------------------------------- ClamAV, DNS, EDR
def read_text(p: Path, limit: int = 200_000) -> str:
    try:
        with p.open("rb") as f:
            f.seek(max(0, p.stat().st_size - limit))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def clamav() -> dict:
    dbs = []
    for f in sorted(CLAM_DB.glob("*.c[lv]d")):
        try:
            head = f.open("rb").read(512).decode("latin-1").split(":")
            if head[0] == "ClamAV-VDB":
                dbs.append({"name": f.name, "built": head[1], "version": int(head[2]), "sigs": int(head[3]),
                            "builtEpoch": int(head[8].strip("\x00 ").split()[0]) if len(head) > 8 and head[8].strip("\x00 ")[:1].isdigit() else None,
                            "mtime": f.stat().st_mtime})
        except (OSError, ValueError, IndexError):
            pass
    last_scan = None
    try:
        last_scan = int((CLAM_LOG / "last-scan").read_text().strip())
    except (OSError, ValueError):
        pass
    last_update = None
    try:
        last_update = int((CLAM_DB / "last-update").read_text().strip())
    except (OSError, ValueError):
        pass
    detections = []
    for ln in read_text(CLAM_LOG / "detections.log").splitlines()[-50:]:
        m = re.match(r"^(\S+) (.*): (.+) FOUND$", ln)
        if m:
            path = m.group(2)
            detections.append({"time": m.group(1), "file": path.rsplit("/", 1)[-1], "path": path, "signature": m.group(3)})
    quarantine = []
    try:
        for e in os.scandir(QUAR_DIR):
            st = e.stat(follow_symlinks=False)
            quarantine.append({"name": e.name, "size": st.st_size, "mtime": st.st_mtime})
    except OSError:
        pass
    with WORKSPACES.lock:
        in_scope = sum(i["files"] for i in WORKSPACES.items) + WORKSPACES.template.get("files", 0)
    return {"databases": dbs, "totalSigs": sum(d["sigs"] for d in dbs), "lastScan": last_scan,
            "scanInterval": SCAN_INTERVAL_S, "lastUpdate": last_update, "detections": detections[::-1],
            "quarantine": sorted(quarantine, key=lambda q: -q["mtime"]), "filesInScope": in_scope}


_dns_cache: dict = {"t": 0, "v": None}


def dns() -> dict:
    if time.time() - _dns_cache["t"] < 5 and _dns_cache["v"]:
        return _dns_cache["v"]
    out: dict = {"ok": False}
    try:
        with urllib.request.urlopen(DNS_METRICS, timeout=3) as r:
            txt = r.read().decode()
        total = blocked = cached = 0.0
        lists: dict[str, float] = {}
        reasons: collections.Counter = collections.Counter()
        for ln in txt.splitlines():
            if ln.startswith("#") or not ln.strip():
                continue
            m = re.match(r"^(\w+)(?:\{(.*)\})? ([0-9.eE+-]+)$", ln)
            if not m:
                continue
            name, labels, val = m.group(1), m.group(2) or "", float(m.group(3))
            lab = dict(re.findall(r'(\w+)="([^"]*)"', labels))
            if name == "blocky_query_total":
                total += val
            elif name == "blocky_response_total":
                rt = lab.get("response_type", "")
                if rt == "BLOCKED":
                    blocked += val
                    reasons[lab.get("reason", "blocked")] += val
                elif rt == "CACHED":
                    cached += val
            elif name in ("blocky_denylist_cache_entries", "blocky_blacklist_cache_entries",
                          "blocky_denylist_cache", "blocky_blacklist_cache"):
                lists[lab.get("group", "?")] = val
        out = {"ok": True, "queries": total, "blocked": blocked, "cached": cached, "lists": lists,
               "reasons": reasons.most_common(8)}
    except Exception as e:
        out = {"ok": False, "error": str(e)[:160]}
    _dns_cache.update(t=time.time(), v=out)
    return out


def rules_apply() -> dict:
    """After saving: code_dns reloads its lists now (the worker and Falco pick up their files on their own)."""
    out = {"dns": "", "firewall": "code_worker applies address and country blocks within about 10 seconds "
                                  "(country and network lists are downloaded first)",
           "edr": ""}
    code, data = gate("POST", "/action?name=falco&op=reload", 20)
    out["edr"] = ("Falco is reloading its rules (a few seconds)" if code == 200 else
                  f"Falco did not reload ({data.get('error') or data.get('docker') or code}); restart falco in Services") + \
                 "; edr_responder reads its alert-only list at every event"
    try:
        req = urllib.request.Request(DNS_REFRESH, method="POST", data=b"")
        with urllib.request.urlopen(req, timeout=20) as r:
            out["dns"] = "code_dns reloaded its lists" if r.status < 300 else f"code_dns answered {r.status}"
    except Exception as e:
        out["dns"] = f"code_dns did not reload ({str(e)[:120]}); it picks the lists up at its next refresh or restart"
    return out


def rules_status() -> dict:
    """What the enforcing containers last said about the rules (their own log lines)."""
    out = {}
    for name, pat in (("code_worker", r"\[rules\]"), ("falco", r"(?i)rules|error|loading"), ("code_dns", r"(?i)list|error")):
        code, data = gate("GET", f"/logs?name={name}&tail=400")
        if code == 200 and isinstance(data, dict) and isinstance(data.get("text"), str):
            out[name] = [t[:300] for t in data["text"].splitlines() if re.search(pat, t)][-6:]
        else:
            out[name] = [f"no log ({data.get('error', code) if isinstance(data, dict) else code})"]
    return out


def edr_actions() -> list[dict]:
    out = []
    for ln in read_text(EDR_LOG).splitlines()[-40:]:
        m = re.match(r"^(\S+) STOPPED (\S+) \(docker API (\d+)\) reason: (\w+): (.*)$", ln)
        if m:
            reason = m.group(5)
            rule = reason.split(" :: ")[0] if m.group(4) == "falco" else "ClamAV detection"
            out.append({"time": m.group(1), "target": m.group(2), "source": m.group(4), "rule": rule,
                        "stopped": m.group(3) == "204",      # 304: the worker was already stopped
                        "detail": reason[:400]})
    return out[::-1]


# ---------------------------------------------------------------- auth
def make_token() -> str:
    exp = str(int(time.time()) + SESSION_S)
    sig = hmac.new(SECRET, exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def session_cookie() -> dict:
    return {"Set-Cookie": f"sc_session={make_token()}; {COOKIE_FLAGS}; Max-Age={SESSION_S}"}


def token_ok(tok: str) -> bool:
    try:
        exp, sig = tok.split(".", 1)
        good = hmac.new(SECRET, exp.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, good) and int(exp) > time.time()
    except ValueError:
        return False


_login_fail: dict[str, list[float]] = collections.defaultdict(list)

STATIC_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
                "/login": ("login.html", "text/html; charset=utf-8"),
                "/console.css": ("console.css", "text/css; charset=utf-8"),
                "/console.js": ("console.js", "text/javascript; charset=utf-8"),
                "/login.js": ("login.js", "text/javascript; charset=utf-8"),
                "/processes.js": ("processes.js", "text/javascript; charset=utf-8"),
                "/download.js": ("download.js", "text/javascript; charset=utf-8"),
                "/rules.js": ("rules.js", "text/javascript; charset=utf-8"),
                "/favicon.svg": ("favicon.svg", "image/svg+xml")}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Handler(BaseHTTPRequestHandler):
    server_version = "sandbox-console"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        if not self.path.startswith(("/api/overview", "/api/stream")):
            print(f"[console] {self.client_address[0]} {fmt % args}", flush=True)

    def client_allowed(self) -> bool:
        try:
            ip = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        return any(ip in n for n in ALLOWED_NETS)

    def authed(self) -> bool:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sc_session" and token_ok(v):
                return True
        return False

    def send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if TLS_ON and not isinstance(self, InternalHandler):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, code: int, obj, extra: dict | None = None) -> None:
        self.send(code, json.dumps(obj, default=str).encode(), "application/json", extra)

    def body(self) -> dict:
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    def do_GET(self) -> None:
        if not self.client_allowed():
            return self.send(403, b"forbidden", "text/plain")
        u = urlparse(self.path)
        if u.path == "/internal/file":
            return self.internal_file(parse_qs(u.query))
        if u.path.startswith("/download/"):
            return self.download(u.path)
        if u.path in ("/login", "/login.js", "/favicon.svg", "/console.css", "/download.js"):
            name, ctype = STATIC_FILES[u.path]
            return self.send(200, (STATIC / name).read_bytes(), ctype)
        if not self.authed():
            if u.path.startswith("/api/"):
                return self.json(401, {"error": "sign in"})
            return self.send(303, b"", "text/plain", {"Location": "/login"})
        if u.path in STATIC_FILES:
            name, ctype = STATIC_FILES[u.path]
            return self.send(200, (STATIC / name).read_bytes(), ctype, session_cookie() if u.path == "/" else None)
        q = parse_qs(u.query)
        if u.path == "/api/session":
            return self.json(200, {"ok": True})
        if u.path == "/api/rules":
            return self.json(200, rules.view())
        if u.path == "/api/rules/status":
            return self.json(200, rules_status())
        if u.path == "/api/overview":
            code, gs = gate("GET", "/state")
            return self.json(200, {
                "now": time.time(), "containers": gs.get("containers", []), "gateError": gs.get("error"),
                "workspaces": WORKSPACES.summary(), "falco": FALCO.summary(), "clamav": clamav(),
                "dns": dns(), "edr": edr_actions()})
        if u.path == "/api/workspace":
            wid = (q.get("id") or [""])[0]
            data = WORKSPACES.files(wid) if HEX64.match(wid) else None
            return self.json(200 if data else 404, data or {"error": "unknown workspace"})
        if u.path == "/api/logs":
            name = (q.get("name") or [""])[0]
            code, data = gate("GET", f"/logs?name={name}&tail={(q.get('tail') or ['300'])[0]}", 30)
            return self.json(code, data)
        if u.path == "/api/executions":
            ws = (q.get("ws") or [""])[0]
            return self.json(200, {"executions": TELE.executions(ws if HEX64.match(ws) else None)})
        if u.path == "/api/execution":
            data = TELE.execution((q.get("id") or [""])[0])
            return self.json(200 if data else 404, data or {"error": "unknown run"})
        if u.path == "/api/process-hashes":
            try:
                pid = int((q.get("pid") or [""])[0])
            except ValueError:
                return self.json(400, {"error": "pid required"})
            data = TELE.process_hashes((q.get("id") or [""])[0], pid)
            return self.json(200 if data else 404, data or {"error": "unknown process"})
        if u.path == "/api/hashes":
            scope = (q.get("scope") or ["exec"])[0]
            return self.json(200, TELE.hasher.summary(scope if scope in ("exec", "file", "all") else "exec"))
        if u.path == "/api/hash":
            sha = (q.get("sha") or [""])[0].lower()
            data = TELE.hasher.one(sha) if HEX64.match(sha) else None
            return self.json(200 if data else 404, data or {"error": "unknown hash"})
        if u.path == "/api/live":
            return self.json(200, TELE.live())
        if u.path == "/api/stream":
            return self.stream(int((q.get("since") or ["0"])[0] or 0))
        self.json(404, {"error": "not found"})

    # ------------------------------------------------------------ workspace files
    def _ws_file(self, wid: str, rel: str, shared_only: bool) -> tuple[int, os.stat_result, str]:
        with WORKSPACES.lock:
            items = list(WORKSPACES.items)
        if HEX64.match(wid or "") and not any(i["id"] == wid for i in items):
            # newer than the last workspace scan: look it up on disk (same quarantine / wipe checks)
            for src in (CONV.iterdir() if CONV.is_dir() else []):
                if (src / wid).is_dir() and not (src / wid).is_symlink():
                    items = items + [{"id": wid, "source": src.name, "wiped": (src / (wid + ".wiped")).exists(),
                                      "quarantined": wid in WORKSPACES.quarantined()}]
                    break
        item = next((i for i in items if i["id"] == wid), None)
        if item and item.get("wiped") and not item.get("quarantined"):
            # a wiped workspace keeps its folder and is reused by the chat's next command (the marker stays until the
            # worker restarts): files written after the wipe belong to the new session and are served
            try:
                wiped_at = (CONV / item["source"] / (wid + ".wiped")).stat().st_mtime
                item = dict(item, wiped=False, wiped_at=wiped_at)
            except OSError:
                pass
        item = wsfiles.find_workspace([item] if item else [], wid)
        rel = wsfiles.clean_rel(rel)
        if shared_only and not rel.startswith(wsfiles.SHARED_PREFIX):
            raise wsfiles.FileError(403, "only files in shared/out/ are handed over")
        fd, st = wsfiles.open_in(CONV / item["source"] / wid, rel)
        if item.get("wiped_at") and st.st_mtime <= item["wiped_at"]:
            os.close(fd)
            raise wsfiles.FileError(410, "this file is from before the workspace was wiped")
        return fd, st, rel

    def _send_fd(self, fd: int, size: int, headers: dict) -> None:
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.send_header("Referrer-Policy", "no-referrer")
        if TLS_ON and not isinstance(self, InternalHandler):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()
        if self.command == "HEAD":
            return
        left = size
        with os.fdopen(fd, "rb", closefd=False) as f:
            while left > 0:
                b = f.read(min(1 << 20, left))
                if not b:
                    break
                self.wfile.write(b)
                left -= len(b)

    def download(self, path: str) -> None:
        """Browser download of one workspace file. Without the session cookie (a link clicked in
        another site's page arrives without the SameSite=Strict cookie) it answers with a small
        page that checks the session from the console's own origin and comes back, or signs in."""
        from urllib.parse import unquote
        rest = path[len("/download/"):]
        wid, _, rel = rest.partition("/")
        rel = unquote(rel)
        if not self.authed():
            name = rel.rsplit("/", 1)[-1][:200] or "?"
            page = DOWNLOAD_PAGE.replace("{name}", html_escape(name))
            return self.send(200, page.encode(), "text/html; charset=utf-8")
        try:
            fd, st, rel = self._ws_file(wid, rel, shared_only=False)
        except wsfiles.FileError as e:
            return self.send(e.status, f"{e}\n".encode(), "text/plain; charset=utf-8")
        try:
            print(f"[console] download {wid[:12]}/{rel} ({st.st_size} bytes) by {self.client_address[0]}", flush=True)
            self._send_fd(fd, st.st_size, {"Content-Type": "application/octet-stream",
                                           "Content-Disposition": wsfiles.content_disposition(rel.rsplit("/", 1)[-1])})
        finally:
            os.close(fd)

    def internal_file(self, q: dict) -> None:
        auth = self.headers.get("Authorization") or ""
        if not FILE_TOKEN or not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:].strip(), FILE_TOKEN):
            return self.json(401, {"error": "unauthorized"})
        wid, rel = (q.get("ws") or [""])[0], (q.get("path") or [""])[0]
        mode = (q.get("mode") or ["stat"])[0]
        try:
            fd, st, rel = self._ws_file(wid, rel, shared_only=True)
        except wsfiles.FileError as e:
            return self.json(e.status, {"error": str(e)})
        try:
            name = rel.rsplit("/", 1)[-1]
            mime = wsfiles.mime_of(name)
            if mode == "data":
                if st.st_size > INTERNAL_MAX_BYTES:
                    return self.json(413, {"error": f"larger than {INTERNAL_MAX_BYTES} bytes", "size": st.st_size})
                return self._send_fd(fd, st.st_size, {"Content-Type": mime})
            return self.json(200, {"name": name, "path": rel, "size": st.st_size, "mtime": st.st_mtime, "mime": mime,
                                   "url": wsfiles.download_url(PUBLIC_URL, wid, rel) if PUBLIC_URL else None})
        finally:
            os.close(fd)

    def stream(self, since: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        seq = since or FALCO.seq
        try:
            while True:
                with COND:
                    COND.wait(15)
                evs = FALCO.since(seq)
                if evs:
                    seq = evs[-1]["seq"]
                    for e in evs[-60:]:
                        self.wfile.write(f"event: falco\ndata: {json.dumps(e)}\n\n".encode())
                else:
                    self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_POST(self) -> None:
        if not self.client_allowed():
            return self.send(403, b"forbidden", "text/plain")
        u = urlparse(self.path)
        if u.path == "/api/login":
            ip = self.client_address[0]
            now = time.time()
            _login_fail[ip] = [t for t in _login_fail[ip] if now - t < 300]
            if len(_login_fail[ip]) >= 8:
                return self.json(429, {"error": "Too many attempts. Wait five minutes."})
            pw = str(self.body().get("password", ""))
            if hmac.compare_digest(hashlib.sha256(pw.encode()).digest(), hashlib.sha256(PASSWORD.encode()).digest()):
                return self.json(200, {"ok": True}, session_cookie())
            _login_fail[ip].append(now)
            time.sleep(0.6)
            return self.json(401, {"error": "Wrong password."})
        if u.path == "/api/logout":
            return self.json(200, {"ok": True}, {"Set-Cookie": f"sc_session=; {COOKIE_FLAGS}; Max-Age=0"})
        if not self.authed() or self.headers.get("X-Console") != "1":
            return self.json(401, {"error": "sign in"})
        b = self.body()
        kind = b.get("kind")
        if kind == "container":
            name, op = str(b.get("name", "")), str(b.get("op", ""))
            if not re.match(r"^[a-z_]+$", name) or op not in ("start", "stop", "restart"):
                return self.json(400, {"error": "bad request"})
            code, data = gate("POST", f"/action?name={name}&op={op}", 90)
            print(f"[console] action {op} {name} by {self.client_address[0]} -> {data}", flush=True)
            return self.json(code, data)
        if kind == "wipe":
            wid = str(b.get("id", ""))
            item = next((i for i in WORKSPACES.items if i["id"] == wid), None)
            if not HEX64.match(wid) or not item:
                return self.json(404, {"error": "unknown workspace"})
            try:
                (REQUESTS / f"{item['source']}_{wid}").write_text(str(int(time.time())))
            except OSError as e:
                return self.json(500, {"error": f"could not queue the wipe: {e}"})
            print(f"[console] wipe requested {wid[:12]} by {self.client_address[0]}", flush=True)
            WORKSPACES.kick.set()
            return self.json(200, {"ok": True})
        if kind == "release":
            wid = str(b.get("id", ""))
            if wid != "template" and not HEX64.match(wid):
                return self.json(404, {"error": "unknown workspace"})
            code, data = WORKSPACES.release(wid)
            print(f"[console] release {wid[:12]} by {self.client_address[0]} -> {data}", flush=True)
            return self.json(code, data)
        if kind == "rules":
            try:
                saved = rules.save(b.get("rules"))
            except rules.RuleError as e:
                return self.json(400, {"error": str(e)})
            except OSError as e:
                return self.json(500, {"error": f"could not write the rules ({e}); is the sandbox_rules volume mounted at /rules?"})
            print(f"[console] rules saved by {self.client_address[0]}: {len(saved['firewall']['nets'])} addresses, "
                  f"{len(saved['dns']['block'])} blocked / {len(saved['dns']['allow'])} allowed domains, "
                  f"{len(saved['edr']['rules'])} EDR rules", flush=True)
            return self.json(200, rules.view() | {"applied": rules_apply()})
        if kind == "scan":
            return self.json(*gate("POST", "/action?name=clamav_scan&op=restart", 90))
        if kind == "freshclam":
            return self.json(*gate("POST", "/action?name=clamav_update&op=restart", 90))
        if kind == "rescan-workspaces":
            WORKSPACES.kick.set()
            return self.json(200, {"ok": True})
        self.json(400, {"error": "unknown action"})


class InternalHandler(Handler):
    """Plain-HTTP port for code_mcp's hand-over reads: /internal/file (token) and nothing else."""
    def do_GET(self) -> None:
        u = urlparse(self.path)
        if u.path != "/internal/file" or not self.client_allowed():
            return self.json(404, {"error": "not found"})
        return self.internal_file(parse_qs(u.query))

    def do_POST(self) -> None:
        self.json(404, {"error": "not found"})

    do_HEAD = do_POST


class TLSServer(ThreadingHTTPServer):
    """TLS on the dashboard port; a client that sends plain HTTP gets a redirect to https instead of a TLS error."""
    def __init__(self, addr, handler, ctx):
        super().__init__(addr, handler)
        self.ctx = ctx

    def finish_request(self, sock, addr):
        """Runs in the connection's own thread (ThreadingMixIn), so a slow client never holds up the others."""
        sock.settimeout(15)
        try:
            first = sock.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if not first:
            return
        if first != b"\x16":                                   # not a TLS ClientHello: plain HTTP -> redirect
            try:
                req = sock.recv(4096).decode("latin-1", "replace")
                host = re.search(r"(?im)^host:\s*([^\s:]+)", req)
                path = (req.split("\r\n", 1)[0].split(" ", 2)[1:2] or ["/"])[0]     # request line only
                path = path if re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*", path) else "/"
                h = host.group(1).lower() if host else ""
                loc = f"https://{h if h in TLS_HOSTS else TLS_HOSTS[0]}:{PORT}{path}"
                sock.sendall(f"HTTP/1.1 301 Moved Permanently\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            except OSError:
                pass
            return
        try:
            tls = self.ctx.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError):
            return                                               # failed handshake (untrusted cert, scanner)
        tls.settimeout(None)
        try:
            self.RequestHandlerClass(tls, addr, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def handle_error(self, request, client_address):          # TLS handshake noise (scanners, untrusted cert) is not an error
        import sys as _s
        if isinstance(_s.exc_info()[1], (ssl.SSLError, ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def html_escape(v: str) -> str:
    return (v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;"))


def main() -> None:
    rules.ensure_files()
    threading.Thread(target=TELE.dns_loop, daemon=True).start()
    threading.Thread(target=TELE.script_loop, daemon=True).start()
    threading.Thread(target=TELE.top_loop, daemon=True).start()
    threading.Thread(target=TELE.hasher.loop, daemon=True).start()
    threading.Thread(target=FALCO.follow, daemon=True).start()
    threading.Thread(target=WORKSPACES.loop, daemon=True).start()
    if TLS_ON:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        srv = TLSServer(("0.0.0.0", PORT), Handler, ctx)
        internal = ThreadingHTTPServer(("0.0.0.0", INTERNAL_PORT), InternalHandler)
        internal.daemon_threads = True
        threading.Thread(target=internal.serve_forever, daemon=True).start()
        print(f"[console] listening on :{PORT} (HTTPS) and :{INTERNAL_PORT} (internal, hand-over reads only)", flush=True)
    else:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        print(f"[console] listening on :{PORT} (plain HTTP: no certificate at {TLS_CERT})", flush=True)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
