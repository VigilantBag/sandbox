"""Firewall, DNS and EDR rules the user manages in the Sandbox Console (Rules tab).

The rules are kept in RULES_DIR/rules.json (volume sandbox_rules, written only by the console) and turned into
the small files the enforcing containers read (they mount the volume read-only):

  block-countries.txt, block-asns.txt, block-nets.txt   code_worker: added to BLOCK_COUNTRIES / BLOCK_ASNS /
                                                        EXTRA_BLOCK_NETS from .env (checked every 10 s)
  dns-block.txt, dns-allow.txt                          code_dns: one more deny list, and an allow list that wins
                                                        over every deny list (the console asks it to reload)
  falco/user-rules.yaml                                 falco: the user's own detection rules, and "off" for the
                                                        add-on's own rules (Falco reloads on change)
  edr-alert-only.txt                                    edr_responder: rule names that never stop the worker

The baseline (private networks, web ports only, no UDP, the shipped deny lists, the shipped Falco rules and
everything in .env) is not editable here: these rules only add blocks, add detections, allow a domain the DNS
lists block by mistake, or change what a detection does. Every value is validated, and the Falco file is
generated from fixed templates (never raw YAML from the browser), so a bad entry cannot break the rule set.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import uuid
from pathlib import Path

RULES_DIR = Path(os.environ.get("RULES_DIR", "/rules"))
SHIPPED_RULES_DIR = Path(os.environ.get("SHIPPED_FALCO_RULES", "/falco-rules"))
# The kill switch's built-in list of official Falco rules that stop the worker (edr/responder/responder.sh).
KILL_RULES = [r for r in os.environ.get("KILL_RULES", (
    "Redirect STDOUT/STDIN to Network Connection in Container|Linux Kernel Module Injection Detected|"
    "Detect release_agent File Container Escapes|PTRACE attached to process|Fileless execution via memfd_create|"
    "Execution from /dev/shm|Netcat Remote Code Execution in Container|Packet socket created in container|"
    "Debugfs Launched in Privileged Container")).split("|") if r]

CC_RE = re.compile(r"^[a-z]{2}$")
DOMAIN_RE = re.compile(r"^(\*\.)?(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
PROG_RE = re.compile(r"^[A-Za-z0-9._+-]{1,15}$")      # Falco's proc.name is the kernel's comm: 15 characters at most
PATH_RE = re.compile(r"^/[A-Za-z0-9._/+-]{0,250}$")
NAME_RE = re.compile(r"^[A-Za-z0-9 ._()-]{1,60}$")
RULE_NAME_RE = re.compile(r"^- rule: (.+?)\s*$", re.M)
KINDS = {
    "program": "a program runs",
    "connect": "connects to an address or port",
    "file_write": "writes under a path",
    "file_read": "reads under a path",
}
MAX_ITEMS = 2000
EMPTY = {"version": 1, "firewall": {"countries": [], "asns": [], "nets": []}, "dns": {"block": [], "allow": []},
         "edr": {"rules": [], "shipped": {}}}


class RuleError(ValueError):
    """A value the user entered is not valid; the message says what to enter instead."""


# ---------------------------------------------------------------- storage
def load() -> dict:
    try:
        d = json.loads((RULES_DIR / "rules.json").read_text())
    except (OSError, ValueError):
        d = {}
    out = json.loads(json.dumps(EMPTY))
    for sect in ("firewall", "dns", "edr"):
        if isinstance(d.get(sect), dict):
            out[sect].update({k: v for k, v in d[sect].items() if k in out[sect]})
    return out


def _write(name: str, text: str) -> None:
    p = RULES_DIR / name
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = RULES_DIR / (".tmp-" + name.replace("/", "-"))     # never inside falco/: Falco loads every file there
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)


def save(d: dict) -> dict:
    """Validate everything, write rules.json and the generated files. Raises RuleError and writes nothing then."""
    d = clean(d)
    shipped = {r["name"] for r in shipped_rules()}
    falco = falco_yaml(d, shipped)
    fw, dn = d["firewall"], d["dns"]
    lines = lambda xs: "".join(f"{x}\n" for x in xs)       # noqa: E731
    _write("block-countries.txt", lines(fw["countries"]))
    _write("block-asns.txt", lines(fw["asns"]))
    _write("block-nets.txt", lines(fw["nets"]))
    # blocky matches a plain entry exactly: "example.com" also blocks its subdomains, "*.example.com" only those
    _write("dns-block.txt", lines(_uniq([y for x in dn["block"] for y in ([x] if x.startswith("*.") else [x, "*." + x])])))
    _write("dns-allow.txt", lines(dn["allow"]))
    _write("edr-alert-only.txt", lines(sorted(n for n, a in d["edr"]["shipped"].items() if a == "alert")))
    _write("falco/user-rules.yaml", falco)
    d["saved_at"] = time.time()
    _write("rules.json", json.dumps(d, indent=1))
    return d


def ensure_files() -> None:
    """Create every generated file (empty) so the enforcing containers can start before anything is saved."""
    if not (RULES_DIR / "rules.json").exists():
        try:
            save(EMPTY)
        except OSError:
            pass


# ---------------------------------------------------------------- validation
def _items(v, what: str) -> list[str]:
    if isinstance(v, str):
        v = re.split(r"[\s,]+", v)
    if not isinstance(v, list):
        raise RuleError(f"{what}: send a list")
    out = [str(x).strip() for x in v if str(x).strip()]
    if len(out) > MAX_ITEMS:
        raise RuleError(f"{what}: at most {MAX_ITEMS} entries")
    return out


def _uniq(xs: list[str]) -> list[str]:
    return list(dict.fromkeys(xs))


def clean_country(x: str) -> str:
    c = x.lower()
    if not CC_RE.match(c):
        raise RuleError(f"'{x}' is not a two-letter country code (ISO 3166, for example 'nl' or 'br')")
    return c


def clean_asn(x: str) -> str:
    a = x.upper().removeprefix("AS")
    if not a.isdigit() or not 0 < int(a) < 4_294_967_296:
        raise RuleError(f"'{x}' is not a network number (an ASN such as 13335 or AS13335)")
    return str(int(a))


def clean_net(x: str) -> str:
    try:
        n = ipaddress.ip_network(x, strict=False)
    except ValueError:
        raise RuleError(f"'{x}' is not an IPv4 address or range (for example 203.0.113.7 or 198.51.100.0/24)") from None
    if n.version != 4:
        raise RuleError(f"'{x}': only IPv4 (the sandbox has no IPv6 at all)")
    if n.is_private or n.is_reserved or n.is_loopback or n.is_link_local or n.is_multicast or \
            n.overlaps(ipaddress.ip_network("100.64.0.0/10")):
        raise RuleError(f"'{x}' is a private or reserved range: the sandbox already blocks all of those")
    if n.prefixlen < 4:
        raise RuleError(f"'{x}' would block a sixteenth of the internet or more; use a smaller range")
    return str(n)


def clean_domain(x: str, wildcard: bool = True) -> str:
    d = x.lower().rstrip(".")
    for pre in ("https://", "http://"):
        d = d.removeprefix(pre)
    d = d.split("/")[0]
    if not DOMAIN_RE.match(d) or (d.startswith("*.") and not wildcard):
        raise RuleError(f"'{x}' is not a domain name (for example example.com"
                        + (", or *.example.com for its subdomains only)" if wildcard else ")"))
    return d


def clean_rule(r: dict) -> dict:
    if not isinstance(r, dict):
        raise RuleError("each rule must be an object")
    name = str(r.get("name") or "").strip()
    if not NAME_RE.match(name):
        raise RuleError(f"rule name '{name}': 1-60 letters, digits, spaces, '.', '_', '-', '(' or ')'")
    kind = r.get("kind")
    if kind not in KINDS:
        raise RuleError(f"rule '{name}': kind must be one of {', '.join(KINDS)}")
    vals = _items(r.get("values"), f"rule '{name}'")
    if not vals or len(vals) > 50:
        raise RuleError(f"rule '{name}': give 1-50 values")
    if kind == "program":
        bad = [v for v in vals if not PROG_RE.match(v)]
        if bad:
            raise RuleError(f"rule '{name}': '{bad[0]}' is not a program name (for example nmap or socat; "
                            "at most 15 characters, which is all the kernel keeps of a program's name)")
    elif kind == "connect":
        out = []
        for v in vals:
            if v.isdigit() and 0 < int(v) < 65536:
                out.append(str(int(v)))
            else:
                try:
                    out.append(str(ipaddress.IPv4Network(v, strict=False)))
                except ValueError:
                    raise RuleError(f"rule '{name}': '{v}' is not a port (1-65535) or an IPv4 address/range") from None
        vals = out
    else:
        bad = [v for v in vals if not PATH_RE.match(v) or "/../" in v + "/"]
        if bad:
            raise RuleError(f"rule '{name}': '{bad[0]}' is not an absolute path (for example /etc/passwd or /home/)")
    action = r.get("action", "alert")
    if action not in ("alert", "stop"):
        raise RuleError(f"rule '{name}': action must be 'alert' or 'stop'")
    rid = str(r.get("id") or uuid.uuid4().hex[:12])
    if not re.match(r"^[a-z0-9]{1,32}$", rid):
        rid = uuid.uuid4().hex[:12]
    return {"id": rid, "name": name, "kind": kind, "values": _uniq(vals), "action": action,
            "enabled": bool(r.get("enabled", True)), "note": str(r.get("note") or "")[:300]}


def clean(d: dict) -> dict:
    if not isinstance(d, dict):
        raise RuleError("send the rules as an object")
    fw, dn, edr = d.get("firewall") or {}, d.get("dns") or {}, d.get("edr") or {}
    out = json.loads(json.dumps(EMPTY))
    out["firewall"]["countries"] = _uniq([clean_country(x) for x in _items(fw.get("countries", []), "countries")])
    out["firewall"]["asns"] = _uniq([clean_asn(x) for x in _items(fw.get("asns", []), "networks (ASNs)")])
    out["firewall"]["nets"] = _uniq([clean_net(x) for x in _items(fw.get("nets", []), "addresses")])
    out["dns"]["block"] = _uniq([clean_domain(x) for x in _items(dn.get("block", []), "blocked domains")])
    out["dns"]["allow"] = _uniq([clean_domain(x, wildcard=False) for x in _items(dn.get("allow", []), "allowed domains")])
    both = set(out["dns"]["block"]) & set(out["dns"]["allow"])
    if both:
        raise RuleError(f"'{sorted(both)[0]}' is both blocked and allowed; keep it in one list")
    rules = edr.get("rules") or []
    if not isinstance(rules, list) or len(rules) > 200:
        raise RuleError("at most 200 EDR rules")
    out["edr"]["rules"] = [clean_rule(r) for r in rules]
    names = [r["name"] for r in out["edr"]["rules"]]
    if len(set(names)) != len(names):
        raise RuleError("two EDR rules have the same name")
    shipped = edr.get("shipped") or {}
    if not isinstance(shipped, dict):
        raise RuleError("shipped rule settings must be an object")
    known = {r["name"]: r for r in shipped_rules()}
    for n, a in shipped.items():
        if n not in known:
            continue                                   # a rule that is gone (official rules change): drop its setting
        if a not in ("stop", "alert", "off", "default"):
            raise RuleError(f"'{n}': choose stop, alert or off")
        if a == "off" and not known[n]["can_disable"]:
            raise RuleError(f"'{n}' cannot be turned off" + (": it is an official Falco rule; set it to alert only"
                            if known[n]["official"] else ": the console and the workspace reaper depend on it"))
        if a != "default":
            out["edr"]["shipped"][n] = a
    return out


# ---------------------------------------------------------------- Falco
def _q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _condition(r: dict) -> str:
    v = r["values"]
    if r["kind"] == "program":
        return f"spawned_process and code_worker and proc.name in ({', '.join(_q(x) for x in v)})"
    if r["kind"] == "connect":
        ports = [x for x in v if x.isdigit()]
        nets = [x for x in v if not x.isdigit()]
        parts = []
        if nets:
            parts.append(f"fd.snet in ({', '.join(_q(x) for x in nets)})")
        if ports:
            parts.append(f"fd.sport in ({', '.join(ports)})")
        return f"outbound and code_worker and ({' or '.join(parts)})"
    op = "open_write" if r["kind"] == "file_write" else "open_read"
    return f"{op} and code_worker and ({' or '.join(f'fd.name startswith {_q(x)}' for x in v)})"


def falco_yaml(d: dict, shipped_names: set[str]) -> str:
    out = ["# Generated by the Sandbox Console (Rules tab). Do not edit: changes are overwritten.", ""]
    for r in d["edr"]["rules"]:
        if not r["enabled"]:
            continue
        stop = r["action"] == "stop"
        out += [
            f"- rule: {_q('User: ' + r['name'])}",
            f"  desc: {_q('Sandbox Console rule: ' + KINDS[r['kind']])}",
            f"  condition: {_q(_condition(r))}",
            f"  output: {_q('User rule ' + r['name'] + ' (proc=%proc.name cmd=%proc.cmdline file=%fd.name connection=%fd.name container=%container.name)')}",
            f"  priority: {'CRITICAL' if stop else 'WARNING'}",
            f"  tags: [{'librechat_sandbox_kill, ' if stop else ''}sandbox_console_user]",
            "",
        ]
    for n, a in sorted(d["edr"]["shipped"].items()):
        if a == "off" and n in shipped_names:
            out += [f"- rule: {_q(n)}", "  enabled: false", "  override:", "    enabled: replace", ""]
    return "\n".join(out) + "\n"


def shipped_rules() -> list[dict]:
    """The add-on's own Falco rules (can be turned off) and the official rules the kill switch acts on (alert only)."""
    out, seen = [], set()
    try:
        files = sorted(SHIPPED_RULES_DIR.glob("*.yaml"))
    except OSError:
        files = []
    for f in files:
        try:
            txt = f.read_text()
        except OSError:
            continue
        for m in RULE_NAME_RE.finditer(txt):
            name = m.group(1).strip().strip("'\"")
            block = txt[m.end():].split("\n- ", 1)[0]
            pr = re.search(r"^\s+priority:\s*(\w+)", block, re.M)
            if name in seen or re.search(r"^\s+(enabled|override|append):", block, re.M):
                continue
            seen.add(name)
            prio = (pr.group(1) if pr else "").upper()
            tags = re.search(r"^\s+tags:\s*\[(.*?)\]", block, re.M)
            kills = prio in ("CRITICAL", "ALERT", "EMERGENCY") or bool(tags and "librechat_sandbox_kill" in tags.group(1))
            # telemetry rules feed the console and the workspace reaper (last use): never off
            keep = f.name == "sandbox-telemetry.yaml" or name == "Sandbox command started"
            out.append({"name": name, "file": f.name, "priority": prio, "stops": kills, "can_disable": not keep,
                        "official": False})
    for name in KILL_RULES:
        if name not in seen:
            seen.add(name)
            out.append({"name": name, "file": "official Falco rules", "priority": "", "stops": True, "can_disable": False,
                        "official": True})
    return out


def view() -> dict:
    """Everything the Rules tab shows: the user's rules, the shipped rules with their setting, and the baseline."""
    d = load()
    return {"rules": d, "shipped": shipped_rules(), "kinds": KINDS,
            "baseline": {
                "countries": os.environ.get("BLOCK_COUNTRIES", "").split(),
                "asns": os.environ.get("BLOCK_ASNS", "").split(),
                "nets": os.environ.get("EXTRA_BLOCK_NETS", "").split(),
                "fixed": ["private and local networks (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, ...)",
                          "this site's own public address", "every port but 80 and 443", "all UDP and IPv6",
                          "DNS only through the filter", "uploads above the upload budget",
                          "newly registered domains, threat intelligence, DoH/VPN bypass and exfiltration lists"]}}
