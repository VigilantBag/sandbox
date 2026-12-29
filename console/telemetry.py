"""Process telemetry for the Sandbox Console: rebuilds what every sandboxed command did.

Inputs
  * Falco events from code_worker (rules in edr/falco/rules.d/sandbox-telemetry.yaml and the alert
    rules), each carrying the process id and parent id;
  * the code_dns query log (through the Docker gate), mapping IP addresses to the names the
    sandbox looked up, and recording blocked lookups;
  * the run scripts the worker writes to its /tmp (captured while they exist; the worker deletes
    them when a command settles).

Output: executions (one per sandboxed command), each a process tree whose nodes carry their
network connections, written files and security alerts.

Sandboxed programs never connect to the internet themselves: they talk to the sandbox proxy on
127.0.0.1:3128 / 1080 and the worker makes the real connection. Each worker-side connection is
attributed to the sandboxed process that opened a proxy connection most recently before it
(marked "via proxy"), and named from the DNS log.
"""
from __future__ import annotations

import bisect
import ipaddress
import collections
import glob
import json
import os
import re
import shlex
import threading
import time
from pathlib import Path

from hashes import Hasher

SCRIPT_DIR_GLOB = os.environ.get("RUN_SCRIPT_GLOB", "/ws/tmp/librechat-code-srt-*/execution-*/final/main.sh")
DATA_DIR = Path(os.environ.get("CONSOLE_DATA_DIR", "/data"))
MAX_EXECUTIONS = 600
MAX_PROCS_PER_EXEC = 1500
PROXY_PORTS = {3128, 1080}
CONV_RE = re.compile(r"^/home/librechat-code/conversations/([^/]+)/([a-f0-9]{64})(/|$)")
WRAP_RE = re.compile(r'trap "kill %1 %2 2>/dev/null; exit" EXIT\n(.*)$', re.S)
MAIN_SH_RE = re.compile(r"(/tmp/librechat-code-srt-[^/\s]+/execution-[^/\s]+/final/main\.sh)")
PRI_RANK = {"Emergency": 0, "Alert": 1, "Critical": 2, "Error": 3, "Warning": 4, "Notice": 5, "Informational": 6, "Debug": 7}
NOISE_DOMAINS = ("api.ipify.org.", "ipv4.icanhazip.com.", "ifconfig.me.", "checkip.amazonaws.com.")


def _int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def decode_status(raw) -> tuple[int | None, int | None]:
    """wait(2) status -> (exit code, signal)."""
    s = _int(raw)
    if s is None:
        return None, None
    if s & 0x7F:
        return None, s & 0x7F
    return (s >> 8) & 0xFF, None


def submitted_command(cmdline: str) -> str | None:
    """The command the client submitted, from the sandbox wrapper's command line."""
    m = WRAP_RE.search(cmdline or "")
    if not m:
        return None
    tail = m.group(1).strip()
    try:
        parts = shlex.split(tail, posix=True)
    except ValueError:
        return tail
    if len(parts) >= 2 and parts[0] == "eval":
        return " ".join(parts[1:])
    return tail


class Telemetry:
    def __init__(self, gate) -> None:
        self.gate = gate
        self.lock = threading.Lock()
        self.procs: dict[int, dict] = {}                     # live pid -> process record
        self.execs: "collections.OrderedDict[str, dict]" = collections.OrderedDict()
        self.scripts: dict[str, str] = {}                    # main.sh path -> content
        self.saved_scripts: dict[str, str] = {}              # exec id -> script (persisted)
        self.dns: dict[str, tuple[str, float]] = {}          # ip -> (name, time)
        self.dns_blocked: collections.deque = collections.deque(maxlen=300)
        self.proxy_uses: collections.deque = collections.deque(maxlen=8000)  # (t, pid) sandbox -> proxy
        self.proxy_conns: collections.deque = collections.deque(maxlen=8000) # worker -> internet / LAN
        self.top: dict = {"t": 0, "processes": []}
        self._dns_since = 0.0
        self._dns_seen: collections.deque = collections.deque(maxlen=4000)
        self._dns_seen_set: set = set()
        self.hasher = Hasher(gate)
        self._load_scripts()

    # ------------------------------------------------------------ persistence (scripts only;
    # everything else is rebuilt from Falco's event file at start)
    def _load_scripts(self) -> None:
        try:
            self.saved_scripts = json.loads((DATA_DIR / "scripts.json").read_text())
        except (OSError, ValueError):
            self.saved_scripts = {}

    def _save_scripts(self) -> None:
        try:
            keep = dict(list(self.saved_scripts.items())[-MAX_EXECUTIONS:])
            tmp = DATA_DIR / "scripts.json.tmp"
            tmp.write_text(json.dumps(keep))
            tmp.replace(DATA_DIR / "scripts.json")
            self.saved_scripts = keep
        except OSError:
            pass

    # ------------------------------------------------------------ Falco ingestion
    def ingest(self, ev: dict, of: dict) -> None:
        pid = _int(of.get("proc.pid"))
        if pid is None:
            return
        rule, t = ev["rule"], ev["t"]
        with self.lock:
            if rule == "Sandbox process exit":
                p = self.procs.get(pid)
                if p and p.get("end") is None:
                    p["end"] = t
                    p["exit"], p["signal"] = decode_status(of.get("evt.arg.status"))
                    ex = self.execs.get(p.get("exec") or "")
                    if p["files"]:
                        self.hasher.submit_files(p, ex["ws"] if ex else None)
                    if ex and ex["rootPid"] == pid:
                        ex["end"] = t
                        ex["exit"], ex["signal"] = p["exit"], p["signal"]
                return
            if "proc.cmdline" in of and rule in ("Sandbox process exec", "Sandbox command started",
                                                 "Sandbox file upload command"):
                self._exec(pid, of, t)
            p = self.procs.get(pid)
            if p is None or (p.get("end") and p["end"] < t):
                p = self._fork(pid, of, t)      # a forked child acting before its exec (e.g. a `>` redirect)
            sip = of.get("fd.sip")
            if sip:
                port = _int(of.get("fd.sport"))
                if p and p.get("exec") and sip.startswith("127.") and port in PROXY_PORTS:
                    self.proxy_uses.append((t, pid))
                    p["proxy"] = True
                elif p and p.get("exec"):
                    self._add_net(p, {"t": t, "ip": sip, "port": port, "res": of.get("evt.res"),
                                      "proto": of.get("fd.l4proto"), "via": "direct"})
                elif (of.get("proc.name") in ("node", "MainThread") and not sip.startswith(("127.", "0."))
                      and not sip.startswith("172.31.250.")):         # only the worker's proxy (node), not its entrypoint
                    # the worker's proxy: matched to the sandboxed process when a run is viewed
                    # (Falco does not write events in strict time order)
                    self.proxy_conns.append({"t": t, "ip": sip, "port": port, "res": of.get("evt.res"),
                                             "via": "proxy"})
            if rule == "Sandbox file written" and p and p.get("exec"):
                path = of.get("fd.name") or ""
                if len(p["files"]) < 200 and not any(f["path"] == path for f in p["files"]):
                    p["files"].append({"t": t, "path": path, "delivered": "/final/" in path or "/execution-" in path})
            if p and p.get("exec") and ("librechat_sandbox_telemetry" not in ev["tags"]) and (
                    PRI_RANK.get(ev["pri"], 9) <= 4 or "librechat_sandbox_kill" in ev["tags"]):
                p["alerts"].append({"t": t, "rule": rule, "pri": ev["pri"], "msg": ev["msg"][:400]})

    def _exec(self, pid: int, of: dict, t: float) -> None:
        ppid = _int(of.get("proc.ppid"))
        cmd = of.get("proc.cmdline") or ""
        name = of.get("proc.name") or ""
        cur = self.procs.get(pid)
        if cur and cur.get("end") is None and cur["start"] >= t - 600:
            # exec() in the same process (shell `exec`, or several exec events): update in place
            cur.update(name=name, cmd=cmd, exe=of.get("proc.exepath") or cur.get("exe"))
            cur.setdefault("history", []).append(cmd[:300])
            ex = self.execs.get(cur.get("exec") or "")
            if ex is not None and ex["rootPid"] == pid and submitted_command(cmd):
                ex["command"] = submitted_command(cmd)         # the innermost wrapper is the cleanest
            self._maybe_script(cur, cmd)
            ex = self.execs.get(cur.get("exec") or "")
            self.hasher.submit_process(cur, ex["ws"] if ex else None)
            return
        parent = self.procs.get(ppid) if ppid else None
        rec = {"pid": pid, "ppid": ppid, "name": name, "cmd": cmd, "exe": of.get("proc.exepath"),
               "cwd": of.get("proc.cwd"), "user": of.get("user.uid"), "start": t, "end": None,
               "exit": None, "signal": None, "net": [], "files": [], "alerts": [], "exec": None}
        if of.get("proc.pname") == "bwrap":
            m = CONV_RE.match(of.get("proc.cwd") or "")
            if True:   # every command bubblewrap starts is one run (an "execution")
                eid = f"{pid}-{int(t)}"
                rec["exec"] = eid
                self.execs[eid] = {"id": eid, "rootPid": pid, "start": t, "end": None, "exit": None,
                                   "signal": None, "ws": m.group(2) if m else None,
                                   "source": m.group(1) if m else None,
                                   "command": submitted_command(cmd), "script": self.saved_scripts.get(eid),
                                   "procs": {}}
                while len(self.execs) > MAX_EXECUTIONS:
                    self.execs.popitem(last=False)
        elif parent and parent.get("exec"):
            rec["exec"] = parent["exec"]
        self.procs[pid] = rec
        ex = self.execs.get(rec["exec"] or "")
        if ex is not None and len(ex["procs"]) < MAX_PROCS_PER_EXEC:
            ex["procs"][pid] = rec
        self._maybe_script(rec, cmd)
        self.hasher.submit_process(rec, ex["ws"] if ex is not None else None)
        if len(self.procs) > 20000:                       # forget finished processes not in an execution
            for k in [k for k, v in self.procs.items() if v.get("end") and not v.get("exec")][:5000]:
                self.procs.pop(k, None)

    def _fork(self, pid: int, of: dict, t: float) -> dict | None:
        parent = self.procs.get(_int(of.get("proc.ppid")) or -1)
        if not parent or not parent.get("exec"):
            return None
        name = of.get("proc.name") or parent["name"]
        rec = {"pid": pid, "ppid": parent["pid"], "name": name, "cmd": f"{name} (forked)", "exe": None,
               "cwd": parent.get("cwd"), "user": parent.get("user"), "start": t, "end": None, "exit": None,
               "signal": None, "net": [], "files": [], "alerts": [], "exec": parent["exec"]}
        self.procs[pid] = rec
        ex = self.execs.get(parent["exec"])
        if ex is not None and len(ex["procs"]) < MAX_PROCS_PER_EXEC:
            ex["procs"][pid] = rec
        return rec

    def _maybe_script(self, rec: dict, cmd: str) -> None:
        ex = self.execs.get(rec.get("exec") or "")
        if not ex or ex.get("script"):
            return
        m = MAIN_SH_RE.search(cmd)
        if not m:
            return
        path = m.group(1)
        body = self.scripts.get(path)
        if body is None:
            try:
                body = Path("/ws" + path).read_text(errors="replace")[:65536]
            except OSError:
                body = None
        if body:
            ex["script"] = body
            self.saved_scripts[ex["id"]] = body
            self._save_scripts()

    def _add_net(self, p: dict, c: dict) -> None:
        key = (c["ip"], c["port"])
        for n in p["net"]:
            if (n["ip"], n["port"]) == key:
                n["count"] = n.get("count", 1) + 1
                return
        if len(p["net"]) < 100:
            c["count"] = 1
            p["net"].append(c)

    @staticmethod
    def _match(uses: list, t: float, before: float = 0.003, window: float = 15) -> int | None:
        """The sandboxed process whose most recent proxy connection precedes time t (uses sorted)."""
        i = bisect.bisect_right(uses, (t + before, float("inf"))) - 1
        if i >= 0 and uses[i][0] >= t - window:
            return uses[i][1]
        return None

    def _proxied_for(self, procmap: dict) -> tuple[dict, dict]:
        """Proxy connections and blocked DNS lookups that belong to the given processes."""
        net: dict = collections.defaultdict(list)
        alerts: dict = collections.defaultdict(list)
        pids, mine = set(procmap), list(procmap.values())
        if not mine:
            return net, alerts
        lo = min(p["start"] for p in mine) - 1
        hi = max((p["end"] or time.time()) for p in mine) + 16
        uses = sorted(self.proxy_uses)
        for c in self.proxy_conns:
            if not lo <= c["t"] <= hi:
                continue
            pid = self._match(uses, c["t"])
            if pid in pids:
                blocked = c.get("res") not in (None, "SUCCESS", "EINPROGRESS")
                net[pid].append(dict(c, domain=self.dns.get(c["ip"], (None, 0))[0], blocked=blocked))
                if blocked or _private(c["ip"]):
                    alerts[pid].append({"t": c["t"], "rule": "Connection refused by the firewall", "pri": "Warning",
                                        "msg": f"{c['ip']}:{c['port']} ({c.get('res')})"})
        for b in self.dns_blocked:
            if not lo <= b["t"] <= hi:
                continue
            pid = self._match(uses, b["t"], before=0.05)
            if pid in pids:
                alerts[pid].append({"t": b["t"], "rule": "DNS lookup blocked", "pri": "Warning",
                                    "msg": f"{b['domain']} ({b['reason']})"})
        return net, alerts

    # ------------------------------------------------------------ DNS log (through the gate)
    def dns_loop(self) -> None:
        while True:
            try:
                q = f"/logs?name=code_dns&tail=5000&since={int(self._dns_since) - 1 if self._dns_since else 0}"
                if not self._dns_since:
                    q = "/logs?name=code_dns&tail=5000"
                code, data = self.gate("GET", q, 20)
                if code == 200:
                    self._parse_dns(data.get("text", ""))
            except Exception as e:  # keep polling
                print(f"[console] dns poll: {e}", flush=True)
            time.sleep(3)

    def _parse_dns(self, text: str) -> None:
        for ln in text.splitlines():
            if "queryLog:" not in ln:
                continue
            h = hash(ln)
            if h in self._dns_seen_set:
                continue
            self._dns_seen.append(h)
            self._dns_seen_set.add(h)
            if len(self._dns_seen_set) > 4000:
                self._dns_seen_set = set(self._dns_seen)
            ts = ln.split(" ", 1)[0]
            try:
                frac = float("0." + ts[20:29]) if len(ts) > 20 and ts[19] == "." else 0.0
                t = time.mktime(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone + frac
            except ValueError:
                t = time.time()
            self._dns_since = max(self._dns_since, t)
            qn = re.search(r"question_name=(\S+)", ln)
            name = qn.group(1) if qn else "?"
            rtype = re.search(r"response_type=(\S+)", ln)
            with self.lock:
                for ip in re.findall(r"\bA \(([0-9.]+)\)", ln):
                    self.dns[ip] = (name.rstrip("."), t)
                if rtype and rtype.group(1) == "BLOCKED" and name not in NOISE_DOMAINS:
                    reason = re.search(r"response_reason=(.+?) response_type", ln)
                    item = {"t": t, "domain": name.rstrip("."), "reason": reason.group(1) if reason else "blocked"}
                    self.dns_blocked.append(item)
                if len(self.dns) > 50000:
                    for k in list(self.dns)[:10000]:
                        self.dns.pop(k, None)

    # ------------------------------------------------------------ scripts + live process list
    def script_loop(self) -> None:
        while True:
            try:
                for f in glob.glob(SCRIPT_DIR_GLOB):
                    key = f[3:]                                    # /ws/tmp/... -> /tmp/...
                    if key not in self.scripts:
                        try:
                            self.scripts[key] = Path(f).read_text(errors="replace")[:65536]
                        except OSError:
                            pass
                if len(self.scripts) > 400:
                    for k in list(self.scripts)[:200]:
                        self.scripts.pop(k, None)
            except Exception:
                pass
            time.sleep(0.25)

    def top_loop(self) -> None:
        while True:
            code, data = self.gate("GET", "/top", 10)
            if code == 200:
                with self.lock:
                    self.top = data
                    live = {p["pid"] for p in data.get("processes", [])}
                    for ex in self.execs.values():          # worker restarted: close what is gone
                        if ex["end"] is None and ex["rootPid"] not in live and time.time() - ex["start"] > 20:
                            ex["end"] = time.time()
                            ex["gone"] = True
            time.sleep(2)

    # ------------------------------------------------------------ API views
    @staticmethod
    def _sev(ex: dict) -> str | None:
        best = 9
        for p in ex["procs"].values():
            for a in p["alerts"]:
                best = min(best, PRI_RANK.get(a["pri"], 9))
        return {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning"}.get(best)

    def _summary(self, ex: dict) -> dict:
        procs = ex["procs"].values()
        extra_net, extra_alerts = self._proxied_for(ex["procs"])
        n_net = sum(len(p["net"]) for p in procs) + sum(len(v) for v in extra_net.values())
        n_alerts = sum(len(p["alerts"]) for p in procs) + sum(len(v) for v in extra_alerts.values())
        sev = self._sev(ex) or ("warning" if n_alerts else None)
        return {"id": ex["id"], "ws": ex["ws"], "start": ex["start"], "end": ex["end"], "exit": ex["exit"],
                "signal": ex["signal"], "gone": ex.get("gone", False),
                "command": (ex.get("command") or "")[:400],
                "hasScript": bool(ex.get("script")), "procs": len(ex["procs"]),
                "net": n_net, "files": sum(len(p["files"]) for p in procs),
                "alerts": n_alerts, "severity": sev,
                "running": ex["end"] is None}

    def executions(self, ws: str | None = None, limit: int = 200) -> list[dict]:
        with self.lock:
            out = [self._summary(e) for e in reversed(self.execs.values()) if not ws or e["ws"] == ws]
        return out[:limit]

    def execution(self, eid: str) -> dict | None:
        with self.lock:
            ex = self.execs.get(eid)
            if not ex:
                return None
            procs = []
            extra_net, extra_alerts = self._proxied_for(ex["procs"])
            for p in ex["procs"].values():
                q = {k: v for k, v in p.items() if k not in ("history",)}
                net = [dict(n, domain=n.get("domain") or self.dns.get(n["ip"], (None, 0))[0]) for n in p["net"]]
                for c in extra_net.get(p["pid"], []):
                    for n in net:
                        if (n["ip"], n["port"]) == (c["ip"], c["port"]):
                            n["count"] = n.get("count", 1) + 1
                            break
                    else:
                        net.append(dict(c, count=1))
                q["net"] = net
                q["alerts"] = p["alerts"] + extra_alerts.get(p["pid"], [])
                q["hashTier"] = self.hasher.proc_flags(eid, p["pid"])
                procs.append(q)
            return dict(self._summary(ex), script=ex.get("script"), fullCommand=ex.get("command"),
                        processes=sorted(procs, key=lambda p: p["start"]))

    def process_hashes(self, eid: str, pid: int) -> dict | None:
        with self.lock:
            ex = self.execs.get(eid)
            if not ex or pid not in ex["procs"]:
                return None
        return {"hashes": self.hasher.for_proc(eid, pid)}

    def live(self) -> dict:
        with self.lock:
            top = self.top
            procs = []
            for p in top.get("processes", []):
                rec = self.procs.get(p["pid"])
                procs.append(dict(p, exec=rec.get("exec") if rec else None))
            return {"t": top.get("t"), "processes": procs,
                    "dnsBlocked": list(self.dns_blocked)[-30:][::-1]}
