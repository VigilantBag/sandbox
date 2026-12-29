"""MCP server exposing the two LibreChat code sandboxes to MCP clients.

Tools
  run_code     -> existing stateless Code API (http://api:3112/v1/exec), NO network access
  run_command  -> internet-only attached worker via the bridge Code API
                  (http://bridge_api:3112/v1/workspace-tools/execute), persistent workspace
  show_file    -> hands a file an agent left in its workspace's shared/out/ to the user: images
                  inline in the chat, any file as a download link on the Sandbox Console (read by
                  the console, CONSOLE_FILE_TOKEN; the file never leaves this machine)
  share_audio  -> hands a WAV from shared/out/ to HyprScaylr (HYPRSCAYLR_URL), so its listening tools can
                  hear it. The sandbox itself still cannot reach the local network; only plain WAV is
                  passed on, which HyprScaylr writes again from its samples.
  write_file, read_file, list_files, get_file
               -> files in and out of the run_command workspace for MCP clients other than LibreChat
                  (Claude Code, Cursor, VS Code, scripts): text or base64 in, text pages, listings,
                  and whole files back (images inline, other files as an embedded resource).

Workspaces
  LibreChat: one per conversation (X-LibreChat-User-Id + X-LibreChat-Conversation-Id headers).
  Other clients: a named workspace from the X-Sandbox-Workspace header or ?workspace= on the URL,
  else "default". Workspaces are wiped after 24 h without a command (workspace_reaper).

Auth
  Clients: `Authorization: Bearer <MCP_API_KEY>` on every HTTP request.
  Code API: short-lived EdDSA JWTs signed with this server's own key (kid MCP_JWT_KID),
  whose public half is listed in the Code API's CODEAPI_JWT_JWKS_JSON (revocable on its own).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import posixpath
import re
import ipaddress
import os
import ssl
import time
import uuid
from typing import Annotated, Literal

import httpx
import jwt
import uvicorn
from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers, get_http_request
from mcp.types import BlobResourceContents, EmbeddedResource, ImageContent, TextContent
from pydantic import Field

API_KEY = os.environ["MCP_API_KEY"]
JWT_PRIVATE_KEY = os.environ["MCP_JWT_PRIVATE_KEY_PEM"].replace("\\n", "\n")
JWT_KID = os.environ["MCP_JWT_KID"]
JWT_ISSUER = os.environ.get("CODEAPI_JWT_ISSUER", "librechat")
JWT_AUDIENCE = os.environ.get("CODEAPI_JWT_AUDIENCE", "codeapi")
TENANT_ID = os.environ.get("CODEAPI_TENANT_ID", "legacy")
SUBJECT = os.environ.get("MCP_SUBJECT", "mcp-code-tools")
OFFLINE_EXEC_URL = os.environ.get("OFFLINE_EXEC_URL", "http://api:3112/v1/exec")
BRIDGE_URL = os.environ.get("BRIDGE_URL", "http://bridge_api:3112/v1")
WORKER_ID = os.environ.get("WORKER_ID", "internet-worker")
WORKSPACE_ID = os.environ.get("WORKSPACE_ID", "primary")
MAX_OUTPUT_CHARS = int(os.environ.get("MAX_OUTPUT_CHARS", "60000"))
# Clients must connect from one of these networks (loopback, LAN, Docker, Tailscale by default).
ALLOWED_CLIENT_NETS = [ipaddress.ip_network(n.strip()) for n in os.environ.get(
    "ALLOWED_CLIENT_NETS",
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10",
).split(",") if n.strip()]

CONSOLE_INTERNAL_URL = os.environ.get("CONSOLE_INTERNAL_URL", "http://sandbox_console:3140").rstrip("/")
CONSOLE_FILE_TOKEN = os.environ.get("CONSOLE_FILE_TOKEN", "").strip()
# LibreChat refuses MCP images above 10 MiB (MCP_IMAGE_DATA_MAX_BYTES); stay under it
INLINE_IMAGE_MAX_BYTES = int(os.environ.get("INLINE_IMAGE_MAX_BYTES", str(8 * 1024 * 1024)))
INLINE_IMAGES = {"image/png", "image/jpeg", "image/gif", "image/webp"}
HANDOVER_RE = re.compile(r"^/home/librechat-code/conversations/[^/]+/([a-f0-9]{64})/(shared/out/.+)$")

HYPRSCAYLR_URL = os.environ.get("HYPRSCAYLR_URL", "").strip().rstrip("/")
HYPRSCAYLR_API_KEY = os.environ.get("HYPRSCAYLR_API_KEY", "").strip()      # only if HyprScaylr has an api_key
HYPRSCAYLR_CA = os.environ.get("HYPRSCAYLR_CA", "/local-ca.crt")           # CA of its certificate, when that is a local one
# get_file / write_file: whole files through the bridge (text API, 1 MB per call), base64 in between
FILE_MAX_BYTES = int(os.environ.get("FILE_MAX_BYTES", str(20 * 1024 * 1024)))
B64_LINE = 1900                                  # 500 lines per bridge read (its maximum) stay under its 1 MB cap
B64_CHUNK = 900 * 1024                           # characters per bridge write (its cap is 1 MiB)
SCRATCH = ".sandbox-mcp"                         # helper folder in the workspace, removed after each transfer
TO_WAV = "ffmpeg -y -i <input> -vn -ar 44100 -ac 2 -c:a pcm_s16le shared/out/<name>.wav"

LANGUAGES = Literal["py", "js", "ts", "c", "cpp", "java", "php", "rs", "go", "d", "f90", "r", "bash"]


def _token(worker_id: str | None = None) -> str:
    now = int(time.time())
    claims = {
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "sub": SUBJECT,
        "iat": now,
        "nbf": now,
        "exp": now + 120,
        "jti": str(uuid.uuid4()),
        "tenant_id": TENANT_ID,
        "role": "USER",
        "principal_source": "librechat_jwt",
        "auth_context_hash": "mcp-code-tools",
    }
    if worker_id:
        claims["code_worker_id"] = worker_id
    return jwt.encode(claims, JWT_PRIVATE_KEY, algorithm="EdDSA", headers={"kid": JWT_KID, "typ": "JWT"})


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def _workspace_instance() -> tuple[str, str]:
    """Private workspace per conversation.

    LibreChat sends X-LibreChat-User-Id / X-LibreChat-Conversation-Id (headers in librechat.yaml);
    other MCP clients share an external workspace (or a named one via X-Sandbox-Workspace). The worker turns the 64-hex id into its
    own git checkout, so conversations never see each other's files.
    """
    try:
        h = {k.lower(): v for k, v in get_http_request().headers.items()}
    except RuntimeError:
        h = {k.lower(): v for k, v in get_http_headers(include_all=True).items()}
    user = (h.get("x-librechat-user-id") or "").strip()
    conv = (h.get("x-librechat-conversation-id") or "").strip()
    if SAFE_ID_RE.match(user) and UUID_RE.match(conv):
        key, scope = f"librechat:{user}:{conv.lower()}", "this conversation"
    elif user or conv:
        # LibreChat headers present but malformed: never fall back to a shared workspace
        raise ValueError("invalid LibreChat user/conversation headers; refusing to use a shared workspace")
    else:
        # Other MCP clients (Claude Code, Cursor, scripts). They get their own workspace, separate from
        # every LibreChat conversation; X-Sandbox-Workspace (or ?workspace= on the URL) picks a named one.
        name = (h.get("x-sandbox-workspace") or "").strip()
        if not name:
            try:
                name = (get_http_request().query_params.get("workspace") or "").strip()
            except RuntimeError:
                name = ""
        name = name or "default"
        if not SAFE_ID_RE.match(name):
            raise ValueError("the workspace name (X-Sandbox-Workspace or ?workspace=) must be 1-128 letters, digits, '_', '.', ':' or '-'")
        key, scope = f"external:{name}", f"external workspace '{name}'"
    return hashlib.sha256(key.encode()).hexdigest(), scope


async def _bridge(body: dict, timeout_s: float = 120.0) -> tuple[int, dict | str]:
    """One workspace-tools request to the internet worker (execute_command, read_file, write_file, list_files)."""
    body = {"protocolVersion": 1, "workspaceId": WORKSPACE_ID, **body}
    async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_s + 360.0, connect=10.0)) as client:
        r = await client.post(
            f"{BRIDGE_URL}/workspace-tools/execute",
            json=body,
            headers={"Authorization": f"Bearer {_token(WORKER_ID)}", "X-LibreChat-Code-Worker-ID": WORKER_ID,
                     "X-LibreChat-Workspace-Queue-Wait-Ms": "120000", "User-Agent": "code-mcp/1.0"},
        )
    if r.status_code != 200:
        return r.status_code, r.text[:2000]
    return 200, r.json()


def _rel(path: str) -> str:
    """A path inside the workspace: relative, no '..', no NUL. Raises ValueError with what to send instead."""
    p = (path or "").strip()
    while p.startswith("./"):
        p = p[2:]
    p = posixpath.normpath(p or ".")
    if p.startswith("/") or p == ".." or p.startswith("../") or "\x00" in p:
        raise ValueError("give a path relative to the workspace, for example 'data/input.csv' (no leading '/', no '..')")
    return p


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


async def _sh(instance: str, command: str, timeout_s: int = 120) -> tuple[bool, str]:
    st, d = await _bridge({"operation": "execute_command", "workspaceInstanceId": instance, "command": command,
                           "timeoutMs": timeout_s * 1000}, timeout_s)
    if st != 200:
        return False, f"HTTP {st}: {d}"
    ok = d.get("exitCode") == 0 and not d.get("timedOut")
    return ok, ((d.get("stdout") or "") + (d.get("stderr") or "")).strip()


def _clip(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    half = MAX_OUTPUT_CHARS // 2
    return f"{text[:half]}\n\n[... {len(text) - MAX_OUTPUT_CHARS} characters omitted ...]\n\n{text[-half:]}"


def _format(exit_code, stdout: str, stderr: str, extra: list[str]) -> str:
    parts = [f"exit_code: {exit_code}"]
    parts += extra
    parts.append("stdout:\n" + (_clip(stdout) if stdout else "(empty)"))
    if stderr:
        parts.append("stderr:\n" + _clip(stderr))
    return "\n".join(parts)


mcp = FastMCP(
    name="code-sandboxes",
    instructions=(
        "Two sandboxes for running code. Pick ONE per task:\n"
        "- run_code: quick, OFFLINE, stateless execution of a single program (Python, JS, etc.). "
        "Nothing persists between calls. Cannot reach the internet. Best for maths, data "
        "processing, plotting, testing a snippet.\n"
        "- run_command: a Linux bash shell WITH public internet access (no access to the local "
        "network). Files in the working directory persist between calls. Use it to download "
        "things, call public web APIs, pip/npm install packages, clone git repos, or run "
        "multi-step work.\n"
        "Always print the results you need: you only see what the program writes to stdout/stderr.\n"
        "Files: write_file puts text or base64 into the run_command workspace, read_file and list_files look at it, "
        "get_file brings a whole file back (images inline)."
    ),
)


@mcp.tool(
    name="run_code",
    description=(
        "Run one complete program in an OFFLINE, STATELESS sandbox and return its output.\n"
        "\n"
        "USE THIS WHEN: you need to calculate something, transform or analyse data you already "
        "have, test a code snippet, or make a chart, and the code does NOT need the internet.\n"
        "DO NOT USE THIS WHEN: the code must download anything, call a web API, or install "
        "packages. Use run_command for that.\n"
        "\n"
        "RULES:\n"
        "1. Send the WHOLE program every time. Variables, imports and files from earlier calls "
        "are gone; each call starts fresh.\n"
        "2. You only see what the program prints. In Python use print(); in JavaScript use "
        "console.log(). A bare expression on the last line prints NOTHING (this is not Jupyter).\n"
        "3. There is NO network: requests, urllib, pip install, curl will all fail.\n"
        "4. Common Python libraries are pre-installed (for example numpy, pandas, matplotlib, "
        "scipy, sympy). For plots, save to a file with plt.savefig('/mnt/data/plot.png'); the "
        "file is created in the sandbox but cannot be shown here, so also print a text summary.\n"
        "5. Write output files under /mnt/data/.\n"
        "\n"
        "EXAMPLE: language='py', code='import math\\nprint(math.sqrt(2))'\n"
        "RETURNS: exit_code, stdout and stderr text."
    ),
)
async def run_code(
    language: Annotated[
        LANGUAGES,
        Field(description="Language of the code. py=Python 3, js=Node.js, ts=TypeScript, c, cpp=C++, java, php, "
                          "rs=Rust, go, d, f90=Fortran, r=R, bash=shell script. Use 'py' if unsure."),
    ],
    code: Annotated[
        str,
        Field(description="The complete program to run, exactly as it should be saved to a file. Must print its results."),
    ],
    args: Annotated[
        list[str] | None,
        Field(description="Optional command-line arguments for the program. Leave empty unless the program reads sys.argv."),
    ] = None,
) -> str:
    body: dict = {"lang": language, "code": code}
    if args:
        body["args"] = args
    async with httpx.AsyncClient(timeout=httpx.Timeout(1900.0, connect=10.0)) as client:
        r = await client.post(
            OFFLINE_EXEC_URL,
            json=body,
            headers={"Authorization": f"Bearer {_token()}", "User-Agent": "code-mcp/1.0"},
        )
    if r.status_code != 200:
        return f"run_code failed: HTTP {r.status_code}: {r.text[:2000]}"
    d = r.json()
    extra = []
    files = [f.get("name") or f.get("path") for f in (d.get("files") or []) if isinstance(f, dict)]
    if files:
        extra.append("files created: " + ", ".join(str(f) for f in files if f))
    exit_code = d.get("exit_code", d.get("code", "unknown"))
    return _format(exit_code, d.get("stdout") or "", d.get("stderr") or "", extra)


@mcp.tool(
    name="run_command",
    description=(
        "Run a bash command in a Linux sandbox that HAS PUBLIC INTERNET ACCESS, and return its output.\n"
        "\n"
        "USE THIS WHEN: you need the internet (download a file, call a public API, curl a web "
        "page, git clone, pip install / npm install a package), or you need files to stay "
        "around between steps.\n"
        "DO NOT USE THIS WHEN: plain offline computation is enough. Use run_code for that.\n"
        "\n"
        "WHAT TO KNOW:\n"
        "1. Each call runs `bash -c <command>` in its own private working directory (one per LibreChat conversation, or the named workspace of other MCP clients). "
        "FILES PERSIST between calls in the same workspace (other workspaces cannot see them), "
        "but the whole workspace is DELETED after 24 hours without a command, so do not rely on it "
        "for long-term storage; "
        "shell variables, `cd` and background processes DO NOT. Chain steps "
        "with && in one call, or write a script file and run it.\n"
        "2. Tools available: bash, curl, wget, git, git-lfs, gh, python3, node, npm, gcc/g++/make/cmake, "
        "perl, jq, ripgrep (rg), sqlite3, ffmpeg/ffprobe, sox, lame, yt-dlp, pdftotext/pdfinfo "
        "(poppler), gs (Ghostscript), pandoc (convert docx/odt/md/html/epub; for PDF use "
        "pandoc in.docx -o out.pdf --pdf-engine=typst), typst, zip/unzip/7z/xz/zstd/bzip2/tar, rsync, "
        "tree, file, bc, "
        "ssh, openssl, vim/nano/less (DNS tools like dig cannot query directly; name lookups work "
        "through curl/wget/git/pip as normal). To install "
        "Python packages, make a virtual environment in the working directory ONCE: "
        "python3 -m venv .venv  then install with  .venv/bin/pip install <package>  and run "
        "programs with  .venv/bin/python script.py . Plain `pip install` will fail. "
        "npm packages: npm install <package> (installs into ./node_modules).\n"
        "3. Internet: public websites work. The local/home network, private IP addresses, this "
        "site's own public address, some countries, newly registered domains and known-malicious "
        "domains are BLOCKED on purpose. A blocked site looks like a connection error, a 502, "
        "or 'could not resolve host'. Do not try to work around blocks; tell the user instead.\n"
        "4. Stay in the working directory (use relative paths). There is no root/sudo.\n"
        "5. Keep output small: pipe long output through head, tail or grep. Output above about "
        "60,000 characters is cut in the middle.\n"
        "6. Default time limit is 120 seconds; raise timeout_seconds (max 300) for long installs "
        "or downloads. For work longer than 5 minutes, split it into several calls.\n"
        "\n"
        "EXAMPLES:\n"
        "  command='curl -s https://api.github.com/repos/python/cpython | jq .stargazers_count'\n"
        "  command='python3 -m venv .venv && .venv/bin/pip install -q requests && .venv/bin/python -c \"import requests; print(requests.get(\\'https://example.com\\').status_code)\"'\n"
        "  command='ls -la'\n"
        "RETURNS: exit_code, timed_out, stdout and stderr text."
    ),
)
async def run_command(
    command: Annotated[
        str,
        Field(description="The bash command or script to run. Multiple steps: join with && or put them on separate lines."),
    ],
    timeout_seconds: Annotated[
        int,
        Field(ge=1, le=300, description="Maximum run time in seconds (1-300). Default 120. Use 300 for big installs; split longer jobs into several calls."),
    ] = 120,
    cwd: Annotated[
        str | None,
        Field(description="Optional sub-directory to run in, relative to the working directory (for example 'myproject'). Leave empty for the top level."),
    ] = None,
) -> str:
    try:
        instance, _scope = _workspace_instance()
    except ValueError as e:
        return f"run_command failed: {e}"
    body: dict = {
        "operation": "execute_command",
        "workspaceInstanceId": instance,
        "command": command,
        "timeoutMs": int(timeout_seconds) * 1000,
    }
    if cwd:
        body["cwd"] = cwd
    st, d = await _bridge(body, timeout_seconds)
    if st != 200:
        return f"run_command failed: HTTP {st}: {d}"
    extra = [f"timed_out: {str(bool(d.get('timedOut'))).lower()}"]
    if d.get("truncated"):
        extra.append("note: output was truncated by the sandbox")
    if d.get("signal"):
        extra.append(f"signal: {d['signal']}")
    return _format(d.get("exitCode"), d.get("stdout") or "", d.get("stderr") or "", extra)


@mcp.tool(
    name="show_file",
    description=(
        "Give the user a file from your workspace. Images (PNG, JPEG, GIF, WebP up to 8 MB) are shown in the chat; "
        "every file also gets a download link that opens on this computer's Sandbox Console (the user signs in there; "
        "the file never goes to the internet).\n"
        "1. Save the file in ./shared/out/ in your workspace.\n"
        "2. Get its absolute path in the same shell: realpath shared/out/<file>  "
        "(it looks like /home/librechat-code/conversations/<id>/<64 hex>/shared/out/<file>).\n"
        "3. Call show_file with that path. Call it once per file.\n"
        "4. Put the returned download link in your reply as a markdown link, for example [result.mp4](<link>). "
        "Never invent a link; use only the one this tool returns."
    ),
)
async def show_file(
    path: Annotated[str, Field(description="Absolute path printed by `realpath shared/out/<file>` in your workspace shell.")],
) -> list:
    p = posixpath.normpath((path or "").strip())
    m = HANDOVER_RE.match(p)
    if not m or "/.." in p or "\x00" in p:
        return [TextContent(type="text", text=(
            "show_file failed: give the absolute path of a file in shared/out/, as printed by `realpath shared/out/<file>` "
            "in your workspace shell (it starts with /home/librechat-code/conversations/)."))]
    if not CONSOLE_FILE_TOKEN:
        return [TextContent(type="text", text="show_file failed: CONSOLE_FILE_TOKEN is not configured on the MCP server.")]
    ws, rel = m.group(1), m.group(2)
    hdr = {"Authorization": f"Bearer {CONSOLE_FILE_TOKEN}"}
    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=5.0)) as client:
        try:
            r = await client.get(f"{CONSOLE_INTERNAL_URL}/internal/file", params={"ws": ws, "path": rel, "mode": "stat"}, headers=hdr)
        except httpx.HTTPError as e:
            return [TextContent(type="text", text=f"show_file failed: the Sandbox Console did not answer ({type(e).__name__}).")]
        info = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code != 200:
            return [TextContent(type="text", text=f"show_file failed: {info.get('error') or f'HTTP {r.status_code}'} ({rel}).")]
        size, mime, url = int(info.get("size") or 0), info.get("mime") or "application/octet-stream", info.get("url")
        lines = [f"File: {info.get('name')} ({size:,} bytes, {mime})."]
        lines.append(f"Download link (put it in your reply as a markdown link): {url}" if url else
                     "No download link: CONSOLE_PUBLIC_URL is not set on the console. Tell the user the file is in shared/out/.")
        out: list = []
        if mime in INLINE_IMAGES and 0 < size <= INLINE_IMAGE_MAX_BYTES:
            try:
                d = await client.get(f"{CONSOLE_INTERNAL_URL}/internal/file", params={"ws": ws, "path": rel, "mode": "data"}, headers=hdr)
                if d.status_code == 200:
                    out.append(ImageContent(type="image", data=base64.b64encode(d.content).decode(), mimeType=mime))
                    lines.append("The image is shown in the chat.")
            except httpx.HTTPError:
                pass
        elif mime in INLINE_IMAGES:
            lines.append(f"The image is larger than {INLINE_IMAGE_MAX_BYTES // (1024 * 1024)} MB, so it is not shown inline; give the link.")
        else:
            lines.append("This kind of file cannot be shown in the chat; give the user the link.")
    return out + [TextContent(type="text", text="\n".join(lines))]


@mcp.tool(
    name="share_audio",
    description=(
        "Make an audio file from your workspace hearable: hands it to HyprScaylr and returns a song id. Pass that id to "
        "listen_to_song (a model that hears audio describes or judges it) and analyze_song (tempo, key, level, clipping, silences). "
        "Works for any audio: recordings, downloads, speech, stems, your own renders and edits.\n"
        f"1. In your workspace shell, convert it to WAV in ./shared/out/:  mkdir -p shared/out && {TO_WAV}\n"
        "   (longer than 10 minutes: use -ac 1 -ar 22050, or cut the part you need with -ss <start> -t <seconds>; video files work too).\n"
        "2. Get its absolute path in the same shell: realpath shared/out/<name>.wav\n"
        "3. Call share_audio with that path, then listen_to_song / analyze_song with the song id it returns."
    ),
)
async def share_audio(
    path: Annotated[str, Field(description="Absolute path printed by `realpath shared/out/<name>.wav` in your workspace shell.")],
) -> str:
    p = posixpath.normpath((path or "").strip())
    m = HANDOVER_RE.match(p)
    if not m or "/.." in p or "\x00" in p:
        return ("share_audio failed: give the absolute path of a WAV file in shared/out/, as printed by `realpath shared/out/<name>.wav` "
                f"in your workspace shell. To make one: {TO_WAV}")
    if not (CONSOLE_FILE_TOKEN and HYPRSCAYLR_URL):
        return "share_audio failed: CONSOLE_FILE_TOKEN or HYPRSCAYLR_URL is not configured on the MCP server."
    ws, rel = m.group(1), m.group(2)
    name = rel.rsplit("/", 1)[-1]
    verify = ssl.create_default_context(cafile=HYPRSCAYLR_CA if os.path.isfile(HYPRSCAYLR_CA) else None)
    where = "the Sandbox Console"
    try:
        async with (httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=5.0)) as console,
                    httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=5.0), verify=verify) as hub,
                    console.stream("GET", f"{CONSOLE_INTERNAL_URL}/internal/file", params={"ws": ws, "path": rel, "mode": "data"},
                                   headers={"Authorization": f"Bearer {CONSOLE_FILE_TOKEN}"}) as src):
            if src.status_code != 200:
                await src.aread()
                err = src.json().get("error") if src.headers.get("content-type", "").startswith("application/json") else ""
                return f"share_audio failed: {err or f'HTTP {src.status_code}'} ({rel})."
            chunks = src.aiter_bytes(1 << 18)
            head = await anext(chunks, b"")
            if head[:4] != b"RIFF" or head[8:12] != b"WAVE":
                return f"share_audio failed: {name} is not a WAV file. Convert it: {TO_WAV}"

            async def body():
                yield head
                async for c in chunks:
                    yield c
            where = "HyprScaylr"
            r = await hub.post(f"{HYPRSCAYLR_URL}/api/music/import", params={"name": name}, content=body(),
                               headers={"Content-Type": "audio/wav", **({"X-API-Key": HYPRSCAYLR_API_KEY} if HYPRSCAYLR_API_KEY else {})})
    except (httpx.HTTPError, ssl.SSLError) as e:
        return f"share_audio failed: {where} did not answer ({type(e).__name__}). Try again in a minute."
    j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if r.status_code != 200:
        return f"share_audio failed: HyprScaylr answered {r.status_code}: {j.get('detail') or 'no details'}"
    song = j["song"]
    return (f"Song id: {song['id']}\n{name} ({song['size'] / 1e6:.1f} MB) can now be heard. Call listen_to_song and/or analyze_song "
            "with this song id. It is a private copy: after editing the file, share it again to get a new id.")

MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
        ".pdf": "application/pdf", ".zip": "application/zip", ".wav": "audio/wav", ".mp3": "audio/mpeg", ".mp4": "video/mp4",
        ".csv": "text/csv", ".json": "application/json", ".txt": "text/plain", ".md": "text/markdown", ".html": "text/html"}


async def _read_bytes(instance: str, rel: str) -> bytes:
    """A whole file from the workspace: base64 into a helper file, read back in pages through the bridge's text API."""
    tmp = f"{SCRATCH}/{uuid.uuid4().hex}.b64"
    ok, out = await _sh(instance, (
        f"f={_q(rel)}; [ -f \"$f\" ] || {{ echo 'no such file'; exit 3; }}; n=$(stat -c %s -- \"$f\"); "
        f"[ \"$n\" -le {FILE_MAX_BYTES} ] || {{ echo \"$n bytes is above the {FILE_MAX_BYTES} byte limit\"; exit 4; }}; "
        f"mkdir -p {SCRATCH} && base64 -w {B64_LINE} -- \"$f\" > {tmp} && echo \"$n\""))
    if not ok:
        raise ValueError(out.splitlines()[-1] if out else "could not read the file")
    size = int(out.split()[-1])
    parts, line = [], 1
    try:
        while True:
            st, d = await _bridge({"operation": "read_file", "workspaceInstanceId": instance, "path": tmp,
                                   "startLine": line, "maxLines": 500})
            if st != 200:
                raise ValueError(f"reading failed: HTTP {st}: {d}")
            parts.append(d.get("content") or "")
            if not d.get("truncated"):
                break
            line = int(d["nextStartLine"])
    finally:
        await _sh(instance, f"rm -f -- {tmp}; rmdir {SCRATCH} 2>/dev/null; true")
    data = base64.b64decode("".join("".join(parts).split()))
    if len(data) != size:
        raise ValueError(f"the file changed while it was read ({size} bytes, got {len(data)}); try again")
    return data


@mcp.tool(
    name="write_file",
    description=(
        "Create or replace a file in your run_command workspace (the folder run_command works in).\n"
        "USE THIS WHEN: you have text or a file on your side (code, data, a document) and want to use it in the sandbox.\n"
        "- encoding='text' (default): content is written as UTF-8 text exactly as given.\n"
        "- encoding='base64': content is base64 and is decoded first; use it for binary files (images, archives, PDFs). "
        "One call carries about 3 MB of file (MCP messages stop at 4 MB); for bigger files download them inside the sandbox "
        "with run_command, or write parts (a.part1, a.part2) and join them with run_command (cat a.part* > a).\n"
        "- path is relative to the workspace, for example 'data/input.csv'; missing folders are created.\n"
        "RETURNS: the path and its size in bytes."
    ),
)
async def write_file(
    path: Annotated[str, Field(description="Where to write, relative to the workspace, for example 'src/main.py'.")],
    content: Annotated[str, Field(description="The file's content: plain text, or base64 when encoding='base64'.")],
    encoding: Annotated[Literal["text", "base64"], Field(description="'text' (default) or 'base64' for binary files.")] = "text",
    overwrite: Annotated[bool, Field(description="Replace the file if it exists (default true). False refuses to overwrite.")] = True,
) -> str:
    try:
        instance, scope = _workspace_instance()
        rel = _rel(path)
    except ValueError as e:
        return f"write_file failed: {e}"
    if encoding == "text":
        if len(content.encode()) > B64_CHUNK:
            content, encoding = base64.b64encode(content.encode()).decode(), "base64"
        else:
            parent = posixpath.dirname(rel)
            if parent:
                ok, out = await _sh(instance, f"mkdir -p -- {_q(parent)}")
                if not ok:
                    return f"write_file failed: {out}"
            st, d = await _bridge({"operation": "write_file", "workspaceInstanceId": instance, "path": rel, "content": content,
                                   "overwrite": overwrite})
            if st != 200:
                return f"write_file failed: HTTP {st}: {d}"
            return f"Wrote {rel} ({d.get('bytesWritten', len(content.encode())):,} bytes) in {scope}."
    b64 = "".join(content.split())
    try:
        raw_len = len(base64.b64decode(b64, validate=True))
    except (ValueError, TypeError):
        return "write_file failed: content is not valid base64."
    if raw_len > FILE_MAX_BYTES:
        return f"write_file failed: {raw_len:,} bytes is above the {FILE_MAX_BYTES:,} byte limit."
    if not overwrite:
        ok, _ = await _sh(instance, f"[ ! -e {_q(rel)} ]")
        if not ok:
            return f"write_file failed: {rel} exists and overwrite is false."
    tag = uuid.uuid4().hex
    names = []
    try:
        for i in range(0, len(b64), B64_CHUNK):
            name = f"{SCRATCH}/{tag}.{len(names):05d}"
            st, d = await _bridge({"operation": "write_file", "workspaceInstanceId": instance, "path": name,
                                   "content": b64[i:i + B64_CHUNK], "overwrite": True})
            if st != 200:
                return f"write_file failed: HTTP {st}: {d}"
            names.append(name)
        parent = posixpath.dirname(rel) or "."
        ok, out = await _sh(instance, f"mkdir -p -- {_q(parent)} && cat {SCRATCH}/{tag}.* | base64 -d > {_q(rel)} && stat -c %s -- {_q(rel)}")
        if not ok:
            return f"write_file failed: {out}"
    finally:
        await _sh(instance, f"rm -f -- {SCRATCH}/{tag}.*; rmdir {SCRATCH} 2>/dev/null; true")
    return f"Wrote {rel} ({raw_len:,} bytes) in {scope}."


@mcp.tool(
    name="read_file",
    description=(
        "Read a text file from your run_command workspace, a page of lines at a time.\n"
        "RETURNS: the lines, and when the file goes on, the start_line to ask for next. "
        "For images or binary files use get_file instead."
    ),
)
async def read_file(
    path: Annotated[str, Field(description="File to read, relative to the workspace, for example 'results/summary.txt'.")],
    start_line: Annotated[int, Field(ge=1, description="First line to return (1 = the beginning).")] = 1,
    max_lines: Annotated[int, Field(ge=1, le=500, description="How many lines to return (1-500, default 200).")] = 200,
) -> str:
    try:
        instance, _scope = _workspace_instance()
        rel = _rel(path)
    except ValueError as e:
        return f"read_file failed: {e}"
    st, d = await _bridge({"operation": "read_file", "workspaceInstanceId": instance, "path": rel,
                           "startLine": start_line, "maxLines": max_lines})
    if st != 200:
        return f"read_file failed: HTTP {st}: {d}"
    head = f"{rel}, lines {d.get('startLine')}-{d.get('endLine')}"
    more = f"\n[the file goes on: call read_file with start_line={d['nextStartLine']}]" if d.get("truncated") else ""
    return f"{head}:\n{_clip(d.get('content') or '')}{more}"


@mcp.tool(
    name="list_files",
    description="List the files in your run_command workspace (or one folder of it), recursively. RETURNS: one path per line.",
)
async def list_files(
    path: Annotated[str, Field(description="Folder to list, relative to the workspace. Empty = the whole workspace.")] = "",
    max_results: Annotated[int, Field(ge=1, le=1000, description="Most paths to return (default 200).")] = 200,
) -> str:
    try:
        instance, scope = _workspace_instance()
        body = {"operation": "list_files", "workspaceInstanceId": instance, "maxResults": max_results}
        if (path or "").strip() not in ("", ".", "./"):
            body["path"] = _rel(path)
    except ValueError as e:
        return f"list_files failed: {e}"
    st, d = await _bridge(body)
    if st != 200:
        return f"list_files failed: HTTP {st}: {d}"
    paths = [p for p in d.get("paths") or [] if not p.startswith(SCRATCH + "/")]
    if not paths:
        return f"No files in {scope}" + (f" under {body['path']}." if "path" in body else ".")
    tail = "\n[more files: list a sub-folder, or raise max_results]" if d.get("truncated") else ""
    return "\n".join(paths) + tail


@mcp.tool(
    name="get_file",
    description=(
        "Bring a whole file from your run_command workspace back to you: text files as text, images (PNG, JPEG, GIF, WebP) "
        f"shown inline, any other file as an embedded resource (base64). Up to {FILE_MAX_BYTES // (1024 * 1024)} MB.\n"
        "USE THIS WHEN: you made a file in the sandbox (a chart, a report, a download) and need it on your side. "
        "For long text files read_file pages through them more cheaply."
    ),
)
async def get_file(
    path: Annotated[str, Field(description="File to fetch, relative to the workspace, for example 'out/chart.png'.")],
) -> list:
    try:
        instance, _scope = _workspace_instance()
        rel = _rel(path)
        data = await _read_bytes(instance, rel)
    except ValueError as e:
        return [TextContent(type="text", text=f"get_file failed: {e}")]
    mime = MIME.get(posixpath.splitext(rel)[1].lower(), "application/octet-stream")
    name = posixpath.basename(rel)
    if mime in INLINE_IMAGES and len(data) <= INLINE_IMAGE_MAX_BYTES:
        return [ImageContent(type="image", data=base64.b64encode(data).decode(), mimeType=mime),
                TextContent(type="text", text=f"{rel} ({len(data):,} bytes, {mime}).")]
    if mime.startswith("text/") or mime == "application/json" or mime == "application/octet-stream":
        try:
            text = data.decode("utf-8")
            return [TextContent(type="text", text=f"{rel} ({len(data):,} bytes):\n{_clip(text)}")]
        except UnicodeDecodeError:
            pass
    return [EmbeddedResource(type="resource", resource=BlobResourceContents(
                uri=f"sandbox://workspace/{rel}", mimeType=mime, blob=base64.b64encode(data).decode())),
            TextContent(type="text", text=f"{name} ({len(data):,} bytes, {mime}) is attached as an embedded resource.")]


def _client_allowed(scope) -> bool:
    try:
        ip = ipaddress.ip_address((scope.get("client") or ("",))[0])
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return any(ip in net for net in ALLOWED_CLIENT_NETS)


async def _deny(send, status: int, body: bytes):
    headers = [(b"content-type", b"application/json")]
    if status == 401:
        headers.append((b"www-authenticate", b"Bearer"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BearerAuth:
    """Pure-ASGI guard: client must be on an allowed network AND carry the MCP API key."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            if not _client_allowed(scope):
                await _deny(send, 403, b'{"error":"client network not allowed"}')
                return
            auth = dict(scope.get("headers") or []).get(b"authorization", b"").decode()
            if not (auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip(), API_KEY)):
                await _deny(send, 401, b'{"error":"unauthorized"}')
                return
        await self.app(scope, receive, send)


if __name__ == "__main__":
    from starlette.middleware import Middleware

    app = mcp.http_app(path="/mcp", middleware=[Middleware(BearerAuth)])
    # HTTPS when a certificate and key are mounted (volume code_mcp_tls); otherwise plain HTTP as before
    cert, key = os.environ.get("MCP_TLS_CERT", "/tls/cert.pem"), os.environ.get("MCP_TLS_KEY", "/tls/key.pem")
    tls = {"ssl_certfile": cert, "ssl_keyfile": key} if os.path.isfile(cert) and os.path.isfile(key) else {}
    print(f"code_mcp: {'HTTPS' if tls else 'plain HTTP (no certificate at ' + cert + ')'} on port {os.environ.get('PORT', '3120')}", flush=True)
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "3120")), log_level="info", **tls)
