"""Pairing broker for the internet-only code worker (add-on).

The worker's bridge credential lives 15 minutes and is only renewed while it runs; Code API's
own machine recovery cannot succeed in this version (pairing.ts:130 compares a Redis status reply
to 'OK'). So when the worker starts with an expired credential, its root entrypoint asks this
broker for a one-time pairing code and re-pairs.

The bridge administrator token lives only here. The broker mints codes for ONE worker id with ONE
fixed binding, at most once per MIN_INTERVAL_S, and only for callers presenting PAIR_BROKER_SECRET,
which the worker entrypoint keeps out of the worker's and the sandbox's environment.
"""
import hmac, json, os, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["CODEAPI_BRIDGE_TOKEN"]
SECRET = os.environ["PAIR_BROKER_SECRET"]
BRIDGE = os.environ.get("BRIDGE_URL", "http://172.31.250.10:3112/v1").rstrip("/")
WORKER = os.environ.get("WORKER_ID", "internet-worker")
TENANT = os.environ.get("TENANT_ID", "legacy")
MIN_INTERVAL = float(os.environ.get("MIN_INTERVAL_S", "60"))
_lock, _last = threading.Lock(), [0.0]


def log(msg):
    print(f"[pair-broker] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", file=sys.stderr, flush=True)


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/pairing-code":
            return self._send(404, {"error": "not found"})
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + SECRET):
            log(f"refused: bad secret from {self.client_address[0]}")
            return self._send(401, {"error": "unauthorized"})
        with _lock:
            wait = MIN_INTERVAL - (time.time() - _last[0])
            if wait > 0:
                return self._send(429, {"error": f"retry in {int(wait) + 1}s"})
            _last[0] = time.time()
        body = json.dumps({"workerId": WORKER, "binding": {"tenantId": TENANT,
                           "principal": {"type": "deployment", "id": WORKER}}}).encode()
        req = urllib.request.Request(f"{BRIDGE}/bridge/pairings", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                d = json.load(r)
        except urllib.error.HTTPError as e:
            log(f"bridge refused pairing: HTTP {e.code}")
            return self._send(502, {"error": f"bridge HTTP {e.code}"})
        except Exception as e:  # noqa: BLE001
            log(f"bridge unreachable: {e}")
            return self._send(502, {"error": "bridge unreachable"})
        log(f"issued a pairing code for {WORKER} (expires {d.get('expiresAt')})")
        return self._send(200, {"code": d["code"], "workerId": d["workerId"], "expiresAt": d.get("expiresAt")})

    def do_GET(self):
        return self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"error": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    log(f"serving one worker ({WORKER}) on :3130")
    ThreadingHTTPServer(("0.0.0.0", 3130), Handler).serve_forever()
