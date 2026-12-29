"""Docker gate for the Sandbox Console (add-on).

The only part of the console that can reach the Docker socket. It has no network at all
(network_mode: none) and answers the web app over a Unix socket in a shared volume, with a
fixed set of operations on a fixed list of containers:

  GET  /state                 state, health, uptime and CPU / memory history of each container
  GET  /logs?name=&tail=      recent log lines of one container (&since=<unix time> for new lines only)
  GET  /top                   live process list of code_worker (docker top: read-only)
  GET  /hash?path=            SHA-256 of one regular file in code_worker's filesystem (read-only;
                              returns the hash, size and modification time, never the content)
  POST /action?name=&op=      start | stop | restart one container; reload (SIGHUP) for falco only, after the
                              Rules tab saves its rules (Falco's own file watch can miss a replaced file)

There is no generic Docker API proxy, so a bug in the web app cannot create, exec into or
reconfigure containers, or reach any container outside the list.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import posixpath
import os
import re
import socket
import socketserver
import tarfile
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, quote, urlparse

DOCKER_SOCK = "/var/run/docker.sock"
GATE_SOCK = os.environ.get("GATE_SOCKET", "/run/gate/gate.sock")

# name -> (group, role shown in the console)
MANAGED = {
    "code_worker": ("sandbox", "Runs every sandboxed command (internet, no LAN)"),
    "bridge_api": ("sandbox", "Code API that LibreChat and the MCP server call"),
    "bridge_service_worker": ("sandbox", "Bridge job queue"),
    "bridge_egress_gateway": ("sandbox", "File relay between sessions and LibreChat"),
    "code_mcp": ("sandbox", "MCP server: run_code and run_command"),
    "code_pair_broker": ("sandbox", "Re-pairs the worker on its own after long stops"),
    "code_dns": ("network", "DNS filter: new domains, threat intel, blocked sites"),
    "code_dns_lists": ("network", "Refreshes the DNS block lists"),
    "falco": ("edr", "Kernel-level runtime detection (eBPF)"),
    "falcoctl": ("edr", "Keeps Falco's rules current"),
    "edr_responder": ("edr", "Kill switch: stops the worker on a critical event"),
    "clamav": ("antivirus", "clamd scanning engine (no internet)"),
    "clamav_update": ("antivirus", "Signature updates every 2 hours"),
    "clamav_scan": ("antivirus", "Scans every workspace every 5 minutes"),
    "workspace_reaper": ("lifecycle", "Wipes workspaces unused for 24 hours"),
    "sandbox_console": ("lifecycle", "This console"),
}
OPS = {"start", "stop", "restart"}
SELF = {"sandbox_console", "sandbox_console_gate"}
HISTORY = 40                      # stats samples kept per container (~10 min at 15 s)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 30):
        super().__init__("docker", timeout=timeout)
        self.unix_path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


def docker(method: str, path: str, timeout: float = 30) -> tuple[int, bytes]:
    c = UnixHTTPConnection(DOCKER_SOCK, timeout)
    try:
        c.request(method, path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


state_lock = threading.Lock()
inspect_cache: dict[str, dict] = {}
stats_hist: dict[str, deque] = {n: deque(maxlen=HISTORY) for n in MANAGED}


def summarize(info: dict) -> dict:
    st = info.get("State") or {}
    health = (st.get("Health") or {}).get("Status")
    hc = (info.get("Config") or {}).get("Healthcheck") or {}
    return {
        "status": st.get("Status"), "running": bool(st.get("Running")),
        "health": health if hc.get("Test") != ["NONE"] else None,
        "startedAt": st.get("StartedAt"), "finishedAt": st.get("FinishedAt"),
        "exitCode": st.get("ExitCode"), "restartCount": info.get("RestartCount", 0),
        "image": (info.get("Config") or {}).get("Image"),
        "memLimit": (info.get("HostConfig") or {}).get("Memory") or 0,
        "network": (info.get("HostConfig") or {}).get("NetworkMode"),
        "restartPolicy": ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name"),
    }


def inspect_loop() -> None:
    while True:
        for name in MANAGED:
            try:
                code, body = docker("GET", f"/containers/{name}/json", 10)
                val = summarize(json.loads(body)) if code == 200 else {"status": "missing", "running": False}
            except Exception as e:  # docker briefly unavailable
                val = {"status": "unknown", "running": False, "error": str(e)[:120]}
            with state_lock:
                inspect_cache[name] = val
        time.sleep(4)


def sample(name: str) -> None:
    try:
        code, body = docker("GET", f"/containers/{name}/stats?stream=false", 20)
        if code != 200:
            return
        s = json.loads(body)
        cpu, pre = s.get("cpu_stats") or {}, s.get("precpu_stats") or {}
        cd = (cpu.get("cpu_usage") or {}).get("total_usage", 0) - (pre.get("cpu_usage") or {}).get("total_usage", 0)
        sd = cpu.get("system_cpu_usage", 0) - pre.get("system_cpu_usage", 0)
        ncpu = cpu.get("online_cpus") or 1
        cpu_pct = (cd / sd) * ncpu * 100 if sd > 0 and cd >= 0 else 0.0
        mem = s.get("memory_stats") or {}
        used = mem.get("usage", 0) - ((mem.get("stats") or {}).get("inactive_file", 0))
        with state_lock:
            stats_hist[name].append({"t": int(time.time()), "cpu": round(cpu_pct, 2), "mem": max(used, 0),
                                     "memMax": mem.get("limit", 0)})
    except Exception:
        pass


def stats_loop() -> None:
    while True:
        with state_lock:
            running = [n for n, v in inspect_cache.items() if v.get("running")]
        threads = [threading.Thread(target=sample, args=(n,), daemon=True) for n in running]
        for t in threads:
            t.start()
        for t in threads:
            t.join(25)
        time.sleep(15)


def demux(raw: bytes) -> str:
    """Docker log streams without a TTY are framed: 8-byte header (stream, 0, 0, 0, size)."""
    out, i = [], 0
    if raw[:1] in (b"\x00", b"\x01", b"\x02") and raw[1:4] == b"\x00\x00\x00":
        while i + 8 <= len(raw):
            size = int.from_bytes(raw[i + 4:i + 8], "big")
            out.append(raw[i + 8:i + 8 + size])
            i += 8 + size
        raw = b"".join(out)
    return ANSI.sub("", raw.decode("utf-8", "replace"))


# ---------------------------------------------------------------- file hashes (code_worker only)
HASH_MAX_BYTES = int(os.environ.get("HASH_MAX_BYTES", str(512 * 1024 * 1024)))
HASH_DENY = ("/proc/", "/sys/", "/dev/", "/run/")
# Go os.FileMode type bits: dir, symlink, named pipe, socket, device, char device, irregular
GO_TYPE_BITS = (1 << 31) | (1 << 27) | (1 << 25) | (1 << 24) | (1 << 26) | (1 << 21) | (1 << 19)
GO_SYMLINK = 1 << 27
hash_cache: dict[tuple, str] = {}
hash_slots = threading.BoundedSemaphore(2)


def worker_stat(path: str) -> dict | None:
    c = UnixHTTPConnection(DOCKER_SOCK, 10)
    try:
        c.request("HEAD", "/containers/code_worker/archive?path=" + quote(path, safe="/"))
        r = c.getresponse()
        r.read()
        if r.status != 200:
            return None
        raw = r.getheader("X-Docker-Container-Path-Stat")
        return json.loads(base64.b64decode(raw)) if raw else None
    finally:
        c.close()


def hash_worker_file(path: str) -> tuple[int, dict]:
    """Follows up to 8 symlinks, then streams the file out of the container through the Docker
    archive API into SHA-256. Only the digest leaves the gate."""
    path = posixpath.normpath(path)
    for _ in range(8):
        if not path.startswith("/") or path.startswith(HASH_DENY) or "\x00" in path:
            return 400, {"error": "path not allowed"}
        st = worker_stat(path)
        if st is None:
            return 404, {"error": "not found", "path": path}
        mode = int(st.get("mode") or 0)
        if mode & GO_SYMLINK:
            tgt = st.get("linkTarget") or ""
            if not tgt:
                return 422, {"error": "unresolved link", "path": path}
            path = posixpath.normpath(tgt if tgt.startswith("/") else posixpath.join(posixpath.dirname(path), tgt))
            continue
        if mode & GO_TYPE_BITS:
            return 422, {"error": "not a regular file", "path": path}
        size = int(st.get("size") or 0)
        if size > HASH_MAX_BYTES:
            return 413, {"error": "file too large to hash", "path": path, "size": size}
        key = (path, size, st.get("mtime"))
        if key in hash_cache:
            return 200, {"sha256": hash_cache[key], "size": size, "mtime": st.get("mtime"), "path": path, "cached": True}
        with hash_slots:
            c = UnixHTTPConnection(DOCKER_SOCK, 120)
            try:
                c.request("GET", "/containers/code_worker/archive?path=" + quote(path, safe="/"))
                r = c.getresponse()
                if r.status != 200:
                    r.read()
                    return 404, {"error": "not found", "path": path}
                h, n = hashlib.sha256(), 0
                with tarfile.open(fileobj=r, mode="r|") as tf:
                    for m in tf:
                        if not m.isfile():
                            return 422, {"error": "not a regular file", "path": path}
                        f = tf.extractfile(m)
                        while True:
                            b = f.read(1 << 20)
                            if not b:
                                break
                            n += len(b)
                            h.update(b)
                        break
            finally:
                c.close()
        digest = h.hexdigest()
        if len(hash_cache) > 20000:
            hash_cache.clear()
        hash_cache[key] = digest
        return 200, {"sha256": digest, "size": n, "mtime": st.get("mtime"), "path": path}
    return 422, {"error": "too many links", "path": path}


class Handler(BaseHTTPRequestHandler):
    server_version = "sandbox-gate"

    def log_message(self, fmt: str, *args) -> None:   # Unix socket peers have no address
        pass

    def reply(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/state":
            with state_lock:
                data = [{"name": n, "group": g, "role": r, **inspect_cache.get(n, {"status": "unknown"}),
                         "stats": list(stats_hist[n])} for n, (g, r) in MANAGED.items()]
            return self.reply(200, {"containers": data, "t": time.time()})
        if u.path == "/logs":
            name = (q.get("name") or [""])[0]
            if name not in MANAGED:
                return self.reply(404, {"error": "unknown container"})
            tail = max(10, min(int((q.get("tail") or ["300"])[0] or 300), 5000))
            since = (q.get("since") or [""])[0]
            extra = f"&since={int(float(since))}" if since.replace(".", "", 1).isdigit() else ""
            code, body = docker("GET", f"/containers/{name}/logs?stdout=1&stderr=1&timestamps=1&tail={tail}{extra}", 20)
            return self.reply(code if code != 200 else 200,
                              {"name": name, "text": demux(body) if code == 200 else body.decode("utf-8", "replace")})
        if u.path == "/top":
            code, body = docker("GET", "/containers/code_worker/top?ps_args=" +
                                "-eo%20pid,ppid,user,etimes,pcpu,rss,stat,args", 10)
            if code != 200:
                return self.reply(code, {"error": body.decode("utf-8", "replace")[:200]})
            d = json.loads(body)
            procs = [{"pid": int(p[0]), "ppid": int(p[1]), "user": p[2], "elapsed": int(p[3] or 0),
                      "cpu": float(p[4] or 0), "rss": int(p[5] or 0) * 1024, "stat": p[6], "cmd": p[7][:600]}
                     for p in d.get("Processes") or [] if len(p) >= 8]
            return self.reply(200, {"processes": procs, "t": time.time()})
        if u.path == "/hash":
            path = (q.get("path") or [""])[0]
            if not path or len(path) > 4096:
                return self.reply(400, {"error": "path required"})
            try:
                return self.reply(*hash_worker_file(path))
            except (OSError, tarfile.TarError, ValueError) as e:
                return self.reply(502, {"error": f"hash failed: {e}"[:200]})
        self.reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path != "/action":
            return self.reply(404, {"error": "not found"})
        name, op = (q.get("name") or [""])[0], (q.get("op") or [""])[0]
        if name == "falco" and op == "reload":
            code, body = docker("POST", "/containers/falco/kill?signal=SIGHUP", 15)
            print(f"[gate] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} reload falco -> {code}", flush=True)
            return self.reply(200 if code == 204 else 502, {"ok": code == 204, "docker": code})
        if name not in MANAGED or op not in OPS:
            return self.reply(400, {"error": "operation not allowed"})
        if name in SELF and op == "stop":
            return self.reply(400, {"error": "the console cannot stop itself"})
        code, body = docker("POST", f"/containers/{name}/{op}?t=10", 60)
        print(f"[gate] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {op} {name} -> {code}", flush=True)
        ok = code in (204, 304)
        self.reply(200 if ok else 502, {"ok": ok, "docker": code,
                                        "detail": "" if ok else body.decode("utf-8", "replace")[:300]})


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main() -> None:
    os.makedirs(os.path.dirname(GATE_SOCK), exist_ok=True)
    if os.path.exists(GATE_SOCK):
        os.unlink(GATE_SOCK)
    threading.Thread(target=inspect_loop, daemon=True).start()
    threading.Thread(target=stats_loop, daemon=True).start()
    srv = Server(GATE_SOCK, Handler)
    os.chmod(GATE_SOCK, 0o666)   # the socket's volume is shared with the console web app only
    print(f"[gate] listening on {GATE_SOCK}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
