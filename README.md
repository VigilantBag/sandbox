<div align="center">

<img src="assets/banner.svg" alt="Sandbox: an internet-only code workspace for AI agents" width="100%">

<p>
<img alt="for" src="https://img.shields.io/badge/for-LibreChat%20agents-A08BFF?style=for-the-badge">
<img alt="licence" src="https://img.shields.io/badge/licence-Apache%202.0-D22128?style=for-the-badge&logo=apache&logoColor=white">
<img alt="runs on" src="https://img.shields.io/badge/runs%20on-Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white">
<img alt="network" src="https://img.shields.io/badge/network-internet%20only-63D9A8?style=for-the-badge">
<img alt="EDR" src="https://img.shields.io/badge/EDR-Falco%20%C2%B7%20ClamAV-FF7389?style=for-the-badge">
<img alt="MCP" src="https://img.shields.io/badge/MCP-code--sandboxes-72B6FF?style=for-the-badge">
</p>

<p>
<a href="#-repository">Set up</a> ·
<a href="#-pieces">Pieces</a> ·
<a href="#-network-policy-enforced-in-workerentrypointsh">Network policy</a> ·
<a href="#-mcp-server-code_mcp">MCP server</a> ·
<a href="#-sandbox-console-console-in-docker-composeedryml">Console</a>
</p>

</div>

# Sandbox: internet-only code workspaces for AI agents

Gives LibreChat agents a bash workspace (`execute_command`, file read/write, Bash PTC) that
can reach the **public internet but not the LAN**. Nothing in this repository's code or in the
existing stateless Code API was changed; everything here is extra config and containers.

<table>
<tr>
<td width="33%" valign="top"><h3>🐚 A real shell</h3>Agents get bash, files and a toolbox (ffmpeg, pandoc, gcc, git, yt-dlp...) in a workspace per conversation.</td>
<td width="33%" valign="top"><h3>🌐 Internet, not your LAN</h3>Public sites work; your network, the host and cloud metadata are blocked by the worker's firewall.</td>
<td width="33%" valign="top"><h3>🧱 Layered isolation</h3>bubblewrap inside a locked-down container with seccomp, AppArmor and a read-only root.</td>
</tr>
<tr>
<td valign="top"><h3>🛰️ Watched</h3>Falco rules, ClamAV scans and an automatic responder quarantine a workspace that misbehaves.</td>
<td valign="top"><h3>🖥️ Console</h3>A web console to browse workspaces, files, processes and alerts, and to release quarantines.</td>
<td valign="top"><h3>🔌 MCP tools</h3>Hand files to and from chat apps through an MCP server with per-conversation workspaces.</td>
</tr>
</table>

## 🚀 Repository

This repository is an add-on to LibreChat's Code Interpreter (Apache-2.0,
https://github.com/LibreChat-AI/code-interpreter), which is not included. It must live in the folder
`attached/` of a Code Interpreter checkout, because the compose files extend the upstream
`docker-compose.yaml`. Setting up from scratch:

```bash
git clone https://github.com/LibreChat-AI/code-interpreter.git ~/code-interpreter
cd ~/code-interpreter
git clone <this repository> attached
git checkout "$(cat attached/upstream/COMMIT)"
attached/install.sh            # everything else; --help for options
```

`install.sh` (Ubuntu 24.04 tested; safe to run again) checks Docker, Compose, AppArmor and KVM; applies
`upstream/code-interpreter.patch` (restart policies and the 31-minute job timeout); generates every secret below;
creates the XFS workspace disk (`/var/lib/code-workspaces.xfs`, mounted at `/srv/code-workspaces`, in `/etc/fstab`);
loads the AppArmor profile; builds the images (the first build takes a long time, the sandbox runner compiles its
language runtimes); makes a private certificate authority (`attached/tls/ca.crt`, trust it in browsers and MCP
clients; `--no-tls` for plain HTTP) and starts everything (`--no-edr` leaves out Falco, ClamAV, the kill switch and
the console). At the end it prints the MCP address and where the console password is.

`upstream/COMMIT` is the Code Interpreter commit this add-on is tested with, and
`upstream/code-interpreter.patch` the small change it needs there. Not in git, by design (`install.sh` makes them):

- `mcp/.env`: `MCP_API_KEY`, `MCP_JWT_KID`, `MCP_JWT_PRIVATE_KEY_PEM` (the public half is in
  `CODEAPI_JWT_JWKS_JSON` in `~/code-interpreter/.env`)
- `pair-broker/.env`: `PAIR_BROKER_SECRET` (any random string; mode 600)
- `console/.env`: `CONSOLE_PASSWORD`, `CONSOLE_SECRET`, `CONSOLE_FILE_TOKEN` (the same as in `mcp/.env`),
  `CONSOLE_TLS_HOSTS`, `CONSOLE_PUBLIC_URL`
- `librechat/librechat.env.generated`: the lines for LibreChat's `.env` (its signing key for the Code API and the bridge token)

The LibreChat side goes into your LibreChat folder; `librechat/` has the files and snippets:
`code-bridge-relay.cjs` and `start-librechat.sh` (copy them next to LibreChat's `deploy-compose.yml`),
`deploy-compose.override.example.yml` and `librechat.example.yaml` (merge them into yours), and
`CODE_MCP_API_KEY` in LibreChat's `.env`.

## 🧩 Pieces

| Piece | Where | What |
|---|---|---|
| `bridge_api`, `bridge_service_worker` | `docker-compose.attached.yml` | second Code API (images tagged 7454798), `remote-bridge` backend, `stateful` profile. Host port `127.0.0.1:3114` and `172.17.0.1:3114` only |
| `bridge_egress_gateway` | same | file relay for the worker; shares redis / file_server / tool_call_server |
| workspace storage | `/srv/code-workspaces` (XFS with reflink, loop image `/var/lib/code-workspaces.xfs`, `/etc/fstab`) | LibreChat's bash tool clones a workspace with `cp --reflink=always` for its dry run; ext4 cannot. The worker's home and `/tmp` (sticky) both live there |
| `code_worker` | same + `worker/` | `@librechat/code` worker built unmodified from `packages/code` (commit 7454798), wrapped in `worker/entrypoint.sh` |
| AppArmor profile | `apparmor/librechat-code-worker` | docker-default + `userns`/mount so bubblewrap works on Ubuntu 24.04 |
| LibreChat relay | `librechat/code-bridge-relay.cjs`, started by `librechat/start-librechat.sh` (both copied into your LibreChat folder) | LibreChat only accepts `http://` code environments on localhost; a small Node forwarder inside the LibreChat API container sends its `localhost:3114` to the bridge on the host. It runs in-process (restarted in a loop) because a separate sidecar container lost its route whenever the LibreChat container restarted |
| LibreChat config | LibreChat's `librechat.yaml` → `endpoints.agents.statefulCodeSessions` (`librechat/librechat.example.yaml`) | environment `internet-worker`, file writes and commands default to **ask** |

## 🧰 Tools in the sandbox

The worker image (`worker/Dockerfile`) adds command-line tools mirrored from the host: ffmpeg/ffprobe,
sox, lame, yt-dlp, poppler (pdftotext, pdfinfo), Ghostscript, pandoc + typst (document conversion
and PDF output, used instead of LibreOffice, whose Alpine package is GUI-only), zip/unzip/7z/xz/
zstd/bzip2/GNU tar, gcc/g++/make/cmake, perl, sqlite3, rsync, wget, tree, file, bc, less, vim,
nano, htop, lsof, strace, git-lfs, gh, ssh client, openssl, GNU coreutils/findutils/grep/sed/awk.
No GUI applications; ffmpeg, Ghostscript and poppler still link a few X11/VA/cairo libraries
because Alpine builds them that way. Tested from inside a sandbox (video encode/probe, audio,
md -> docx -> pdf, pdftotext, Ghostscript render, archives, gcc, sqlite3). `dig`/`nslookup` cannot
work inside the sandbox (no direct network; lookups go through the sandbox proxy), while curl,
wget, git, pip and yt-dlp resolve names normally. Image size about 1.4 GB.

## 🌐 Network policy (enforced in `worker/entrypoint.sh`)

Installed as root in the worker container's own network namespace, then the worker drops to
uid `librechat-code` with an empty capability bounding set and `no_new_privs`, so neither the
worker nor anything its sandbox runs can change the rules.

- allowed: loopback (Docker DNS), replies, `172.31.250.10:3112` (bridge API) and
  `172.31.250.11:3190` (bridge egress gateway): the worker needs both
- rejected: `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `127/8`, multicast,
  reserved/test ranges, and all IPv6
- allowed: everything else (the public internet)

- rejected: this site's own public IPv4 (looked up at start, the worker does not start until
  it is blocked, then rechecked every 5 min by PID 1)

The SRT `trusted-vm` preset lets sandboxed commands make any outbound connection; this
firewall is the boundary that removes the LAN from "any".

## 🚫 Exfiltration controls (sandbox)

- Internet egress: TCP ports 80/443 only (ssh, SMTP, FTP, odd ports refused) and no UDP.
- Upload cap: outbound packets of 200+ bytes to the internet share one budget, a 5 MB burst then
  2 KB/s (`UPLOAD_BURST`, `UPLOAD_RATE`). Downloads, pip/npm and API calls are unaffected; a large
  upload stalls (tested: 40 MB upload stopped after the burst, 2 MB went through).
- DNS: file hosts, paste sites, webhook/request catchers, tunnels and capture services
  (`dns/custom-blocklist.txt`), hagezi dynamic-DNS and badware-hoster lists; hostnames with a
  50+ character label and TXT/NULL/ANY/HINFO lookups are refused (DNS-tunnel exfiltration).
- Falco logs upload-looking commands (`Sandbox file upload command`, Warning).
- Residual: small amounts can still leave over HTTPS to a site not on any list, or encoded in
  short DNS labels; only an allowlist would close that.

## 🙈 Confidentiality of the security tools

Every component that can see sandbox data has no internet path: Falco (internal network),
kill switch and reaper (no network), ClamAV daemon and workspace scanner (internal `edr-scan`
network). Signature/rule downloads run in separate containers that never see a file
(`clamav_update`, `falcoctl`, `code_dns_lists`). Falco events (command lines) and DNS query logs
stay in local volumes and container logs. Code API tracing export is off (`OTEL_TRACING_ENABLED`
unset).

Egress audit (`edr/falco/rules.d/egress-audit.yaml`, Notice): logs every outbound IPv4
connection to a public address from any container and from host AI processes. Read with
`docker logs falco | grep "Outbound connection"`. An audit across a full restart of
both stacks saw only package/list/rule downloads, MinIO's update check (dl.min.io) and the worker's
own startup; nothing from a component that holds sandbox data.

## 🔒 Lockdown and why the exceptions exist

Two layers: every command runs in a bubblewrap sandbox (SRT) inside the container, and the
container itself is locked down. The inner sandbox keeps commands away from the worker's paired
identity key, its config and its unsandboxed network path; the container keeps everything
away from the host and LAN.

bubblewrap builds each command's sandbox from new user, PID, network and mount namespaces,
a private mount tree (`pivot_root`) and a fresh `/proc`. Docker blocks all of that by default,
so exactly these are opened, and each is compensated:

| Exception | Needed for | Compensation |
|---|---|---|
| seccomp: docker-default + `unshare clone clone3 mount umount2 pivot_root setns mount_setattr open_tree move_mount fsopen fsmount fsconfig fspick` (`seccomp/librechat-code-worker.json`) | creating the namespaces / mount tree | every other docker-default syscall rule kept; no capabilities, so these only act inside the sandbox's own user namespace |
| AppArmor `userns`, `mount`, `umount`, `pivot_root` | Ubuntu 24.04 only grants caps in new user namespaces to profiles that allow it | otherwise docker-default rules |
| `systempaths=unconfined` | the kernel refuses a fresh `/proc` mount while Docker's masks exist | Docker's masked / read-only `/proc` paths re-denied in the AppArmor profile |

Everything else is tightened beyond Docker's defaults: `cap_drop: ALL` (PID 1 keeps only
NET_ADMIN/SETUID/SETGID; the worker has an empty bounding set and `no_new_privs`),
`no-new-privileges`, read-only root filesystem (tmpfs `/tmp`, `/run`), pids 512, 12 GB memory,
4 CPUs, IPv6 disabled, no published ports, not attached to the default Code API network.

## 🔁 Boot and restarts

Nothing to run by hand after a reboot: Docker starts at boot and every service here is
`restart: unless-stopped`, so Docker brings each back on its own (LibreChat's containers likewise).
Docker ignores `depends_on` at boot and starts everything at once; that is fine: the worker fails
closed until the DNS filter answers and the block lists load, then installs the firewall and
starts (about 1-2 minutes). Tested by stopping the whole stack and starting every container at the
same time: all services healthy, all egress checks correct, LibreChat reaching the bridge.
Exceptions: a worker stopped by the kill switch stays stopped (by design); for the first seconds
after boot Falco and the kill switch may still be starting.

## 🛠️ Operate

```bash
cd ~/code-interpreter
docker compose -f docker-compose.yaml -f attached/docker-compose.attached.yml up -d --no-build \
  bridge_egress_gateway bridge_api bridge_service_worker code_worker
docker logs -f code_worker
```

Stop just the add-on: `docker compose -f docker-compose.yaml -f attached/docker-compose.attached.yml stop code_worker bridge_api bridge_service_worker bridge_egress_gateway`

### Automatic re-pairing (`code_pair_broker`, `pair-broker/broker.py`)

Code API's built-in machine recovery cannot work in this version (the recovery-challenge Redis
script in service/src/bridge/pairing.ts:130 compares a SET status reply to the string 'OK', which
is always false). Instead, a broker holding the bridge admin token mints a pairing code for
`internet-worker` (fixed binding, at most once a minute) for callers presenting
`PAIR_BROKER_SECRET` (`pair-broker/.env`, mode 600). The worker's root PID 1 reads that secret
and strips it from every child, so neither the worker nor sandboxed commands have it; sandboxed
commands also cannot connect to the broker at all. Tested: an expired credential re-paired at
start and the next command ran.

### Re-pair by hand (only if automatic re-pairing failed)

```bash
T=$(grep -E '^CODEAPI_BRIDGE_TOKEN=' .env | cut -d= -f2-)
CODE=$(curl -s http://127.0.0.1:3114/v1/bridge/pairings -H "Authorization: Bearer $T" \
  -H 'Content-Type: application/json' \
  --data '{"workerId":"internet-worker","binding":{"tenantId":"legacy","principal":{"type":"deployment","id":"internet-worker"}}}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["code"])')
docker run --rm --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=1 \
  --network code-interpreter_code-attached -v code-interpreter_code_worker_home:/home/librechat-code \
  -e HOME=/home/librechat-code -e "ALLOW_TCP=172.31.250.10:3112 172.31.250.11:3190" \
  librechat-code-worker-internet:7454798 pair http://172.31.250.10:3112/v1 "$CODE" --worker-id internet-worker
```

### Rebuild after updating the repo

```bash
docker build -t librechat-code-worker:<commit> packages/code
docker build --build-arg BASE=librechat-code-worker:<commit> -t librechat-code-worker-internet:<commit> attached/worker
```
Then update the image tag in `docker-compose.attached.yml`.

**Current version: 7454798 (2026-12-27).** The four bridge images (`code-interpreter-api`, `-service-worker`,
`-egress_gateway`, `librechat-code-worker-internet`) carry that tag; the stateless Code API and the file server keep
their older images. From this version chat uploads are copied into `.librechat/attachments/` of the workspace
(`import_file`). `install.sh` builds and tags these images from the checkout at `upstream/COMMIT`; an install made before
it (checkout at c854ab5) keeps its checkout and builds new images from a separate clone.
Swap in this order, with no command running: stop `code_worker`, wait until the bridge reports it offline, recreate
the bridge services, then start the worker. A command sent while the old registration is still live blocks the
new worker until that command's deadline passes. All three compose files are needed, the third being
`docker-compose.edr.yml`.

## 🗑️ Remove completely

1. `docker compose -f docker-compose.yaml -f attached/docker-compose.attached.yml rm -sf code_worker bridge_api bridge_service_worker bridge_egress_gateway`
   and `docker volume rm code-interpreter_code_worker_home`
2. In your LibreChat folder: delete the `statefulCodeSessions` block and `stateful_code_sessions` capability
   from `librechat.yaml`, and delete `code-bridge-relay.cjs`, its mount in `deploy-compose.override.yml` and
   the relay line in `start-librechat.sh`
   (or restore your backups of those files), then
   `docker compose -f deploy-compose.yml -f deploy-compose.override.yml up -d --force-recreate api`
3. Optional: `sudo apparmor_parser -R /etc/apparmor.d/librechat-code-worker && sudo rm /etc/apparmor.d/librechat-code-worker`

## 🚧 More egress controls (worker)

- **Country and network blocks** (optional, off by default): set them in the project's `.env`
  (next to `docker-compose.yaml`), then recreate `code_worker`.
  - `BLOCK_COUNTRIES`: ISO country codes; every IPv4 range registered to them (RIR data, via ipverse) is rejected.
    Registration country is not where a server physically is.
  - `BLOCK_ASNS`: network numbers; every range they announce is rejected, wherever it is registered.
  - `EXTRA_BLOCK_NETS` (fixed ranges) and `EXTRA_BLOCK_URLS` (lists to download).

  All go into one native nftables set, refreshed daily (`GEO_REFRESH_S`); when any is set, the worker
  does not start until the set is loaded. Example: `BLOCK_COUNTRIES="xx yy"`, `BLOCK_ASNS="64500 64501"`.
- **Domain block** (`dns/custom-blocklist.txt`): anonymous file hosts, paste sites, webhook/request
  catchers, tunnels and capture services, plus DNS-tunnel names. To block more sites, copy the file,
  add entries (`*.example.com`, or `/\.example$/` for a whole top-level domain), set
  `CODE_DNS_BLOCKLIST=./attached/dns/my-blocklist.txt` in the project's `.env` and recreate `code_dns`.
- **DNS filter** (`code_dns`, Blocky, `dns/blocky.yml`; lists prepared by `code_dns_lists`,
  `dns/fetch-lists.sh`, in wildcard form so subdomains are blocked too): the worker can only resolve names
  through it (direct DNS / DoT / mDNS are rejected). It returns NXDOMAIN for domains registered
  in the last ~35 days (hagezi NRD feeds), hagezi threat-intelligence (malware/phishing/C2), and
  DoH/VPN/proxy bypass endpoints; lists refresh every 6 h; it does not answer until every list
  loaded. Upstream: Quad9 over DoH (which also filters malicious domains).

## 🔌 MCP server (`code_mcp`)

`https://<host>:3120/mcp` (streamable HTTP over TLS), e.g. `https://<host>:3120/mcp`. Published on
all interfaces; the server itself only accepts clients from `ALLOWED_CLIENT_NETS` (default:
loopback, 10/8, 172.16/12, 192.168/16, Tailscale 100.64/10, IPv6 ULA/link-local; others get 403)
that send `Authorization: Bearer <MCP_API_KEY>` from `attached/mcp/.env` (mode 600). HTTPS with a
certificate from your own CA (for example one made with mkcert; cert/key in the `code_mcp_tls` volume at `/tls`;
without `/tls/key.pem` it falls back to plain HTTP). Clients must trust that CA (Node: `NODE_EXTRA_CA_CERTS`). Tools:

- `run_code(language, code, args?)`: existing offline, stateless Code API.
- `run_command(command, timeout_seconds<=300, cwd?)`: this internet-only worker.
- `show_file(path)`: hands a file in a workspace's `shared/out/` to the user. `path` is what
  `realpath shared/out/<file>` prints in the agent's workspace shell (LibreChat's attached
  workspace and this server's `run_command` use different workspaces for the same chat, so the
  tool takes the path rather than deriving it). Images (PNG/JPEG/GIF/WebP, up to 8 MB,
  `INLINE_IMAGE_MAX_BYTES`) come back inline; every file gets a Sandbox Console download link.
  The file is read by `sandbox_console` (`GET /internal/file` on port 3141, `CONSOLE_FILE_TOKEN` shared by
  `mcp/.env` and `console/.env`, only `shared/out/`, 10 MB cap for inline reads), never by this
  container, which cannot read the workspaces. LibreChat shows only images from MCP results;
  any other file type is dropped from the result, hence the link.

It signs its own short-lived Code API tokens with an Ed25519 key whose public half (kid
`mcp-code-tools-2026-11`) is in `CODEAPI_JWT_JWKS_JSON` in `~/code-interpreter/.env`; remove
that entry and recreate `api`/`bridge_api` to revoke it without touching LibreChat's key.

- `write_file(path, content, encoding=text|base64, overwrite)`, `read_file(path, start_line, max_lines)`,
  `list_files(path)`, `get_file(path)`: files in and out of the `run_command` workspace for clients other
  than LibreChat. Text up to 900 KB goes in one bridge write; binary (base64) and larger files are sent in
  pieces and joined in the workspace; one call carries about 3 MB of file, because MCP messages stop at 4 MB. `get_file` returns up to `FILE_MAX_BYTES` (20 MB). `get_file` returns images inline, text
  as text and anything else as an embedded resource (base64).

### Use it from any MCP client (no LibreChat needed)

The MCP server works on its own: LibreChat is one client among others. You need the Code Interpreter and this
add-on running (see Repository; skip the `librechat/` part) and `mcp/.env`.

| Client | Setup |
|---|---|
| Claude Code | `claude mcp add --transport http sandbox https://<host>:3120/mcp --header "Authorization: Bearer <MCP_API_KEY>" --header "X-Sandbox-Workspace: my-project"` |
| Cursor, VS Code, Windsurf and other clients with remote MCP | `{"type": "http", "url": "https://<host>:3120/mcp", "headers": {"Authorization": "Bearer <MCP_API_KEY>", "X-Sandbox-Workspace": "my-project"}}` |
| Clients that only start local (stdio) servers | run any Streamable-HTTP-to-stdio bridge with the URL and headers above |
| Scripts | any MCP SDK (Python `fastmcp`, TypeScript `@modelcontextprotocol/sdk`) with the same URL and headers |

- **Workspace:** `X-Sandbox-Workspace: <name>` (or `?workspace=<name>` on the URL, for clients that cannot set
  headers) picks a named, persistent workspace; without it the client uses `default`. Each name is its own
  private checkout, wiped after 24 h without a command like every other workspace.
- **Certificate:** with HTTPS from your own CA the client must trust that CA (Node-based clients:
  `NODE_EXTRA_CA_CERTS=/path/to/rootCA.pem`; Python: `SSL_CERT_FILE`).
- **Network:** the client's address must be in `ALLOWED_CLIENT_NETS` (private networks by default).
- `show_file` and `share_audio` need the Sandbox Console (and HyprScaylr for audio); every other tool works
  without them.

### Per-conversation workspaces

The worker runs with `--worker-dir /home/librechat-code/workspace-template` (a small git repo it
creates on first start) and `--conversation-worktree-root /home/librechat-code/conversations`:
every conversation gets its own private git checkout (up to 256; 4 run at once,
`CODEAPI_BRIDGE_MAX_WORKSPACE_LEASE_SLOTS=4`). A command's sandbox can write only its own
checkout and cannot read any other (tested: absolute path, `cd ..` and a filesystem-wide `find`
from one conversation found nothing of another's). The workspace path no longer depends on the
pairing identity, so re-pairing keeps the files.

- **Auto-deletion:** `workspace_reaper` (`reaper/reaper.sh`, in `docker-compose.edr.yml`) wipes a
  conversation's workspace after 24 h without a command (`IDLE_HOURS`). Last use comes from
  Falco's `Sandbox command started` events (one per command, with its working directory), so it
  covers MCP and agent commands alike; at start it back-fills from Falco's history and gives any
  unknown workspace a full 24 h. The wipe keeps the folder itself (the running worker caches it by
  inode) but removes every file and all git history beyond the template; the conversation's next
  command just gets a fresh copy. The worker entrypoint deletes wiped workspaces completely at its
  next start, which frees their slot in the 256 quota. Tested with a 90-second limit on test
  conversations only: idle one wiped, active one kept, wiped one usable at once, deleted at restart.
- LibreChat agents with stateful code sessions get this automatically (LibreChat sends a
  per-conversation `workspaceInstanceId`).
- The MCP server derives the id from `X-LibreChat-User-Id` + `X-LibreChat-Conversation-Id`
  (sent by LibreChat, see below). Other MCP clients (no LibreChat headers; the MCP protocol is
  stateless, so there is no session id) share one external workspace, separate from every chat;
  send `X-Sandbox-Workspace: <name>` to use a named one. Anyone holding the MCP key can address
  any workspace by sending those headers; the key is the trust boundary.

### In LibreChat

Registered in LibreChat's `librechat.yaml` as MCP server `code-sandboxes`
(`https://<host>:3120/mcp`, key from `CODE_MCP_API_KEY` in LibreChat's `.env`,
`requiresOAuth: false`, headers `X-LibreChat-User-Id: "{{LIBRECHAT_USER_ID}}"` and
`X-LibreChat-Conversation-Id: "{{LIBRECHAT_BODY_CONVERSATIONID}}"`). Every normal chat and every
agent can turn it on from the MCP menu. Because of the conversation placeholder, LibreChat opens
the connection per chat request (no tool listing at LibreChat startup; that is expected).
Tool calls through MCP run without LibreChat's ask-first approval (stateful code sessions on an
agent still ask).

## 🛰️ EDR (`docker-compose.edr.yml`)

Run with all three files: `-f docker-compose.yaml -f attached/docker-compose.attached.yml -f attached/docker-compose.edr.yml`.

| Service | Role |
|---|---|
| `falco` | eBPF runtime detection for the whole host; worker-specific rules in `edr/falco/rules.d/` |
| `falcoctl` | keeps the official rules (`falco-rules:5`) current, checks every 6 h |
| `edr_responder` | kill switch: stops `code_worker` on a `librechat_sandbox_kill` rule, a Critical+ event, or known escape/reverse-shell rules inside it, or on any ClamAV detection. No network; Docker socket only to stop that container. Log: volume `code-interpreter_edr_actions` (`actions.log`) |
| `clamav` | clamd; signatures updated every 2 h with a fresh install UUID each time |
| `clamav_scan` | scans the worker workspace every 5 min, moves infected files to volume `code-interpreter_clamav_quarantine` |

Worker kill rules: kernel module load, ptrace, namespace/mount syscalls by anything other than
bubblewrap, writes to `/proc/sys` `/sys` or `release_agent`, connections to mining-pool ports.
LAN connection attempts are logged (Warning) only.

### After the kill switch fires

The worker is left stopped. A command interrupted by the kill quarantines only its own
conversation's workspace; the bridge fences it until that command's 7-minute job deadline. Other
conversations keep their files. Tested 2026-11-24.

1. Read why: `docker run --rm -v code-interpreter_edr_actions:/l alpine cat /l/actions.log`
   and `docker logs falco | grep code_worker`.
2. Start the worker (console, Services). After the 7-minute deadline open the workspace in the console and hold
   **Release** (Workspaces tab, or the red bar on every tab). The console writes a request into volume
   `console_release_requests` and restarts the worker, whose entrypoint clears the local guard and resets the bridge
   fence for that workspace only. The console refuses while other commands run. If the bridge refuses, the
   workspace stays quarantined and the code_worker log says why (`[release] FAILED`).
   From a terminal, for all of them at once: `~/code-interpreter/attached/recover-quarantined.sh`. It finds
   every quarantine the worker recorded, clears the local guard and resets the bridge fence for
   exactly that workspace, then starts the worker. The files already in the
   workspace are kept (tested 2026-12-26); a workspace that was also wiped starts fresh. (Manual equivalent for one conversation, with `<id>` = the
   worker-side id, which is also that workspace's folder name:
   `clear-workspace-quarantine --worker-dir /home/librechat-code/conversations/<source>/<id>`,
   then the normal `run` arguments plus `--reset-workspace-quarantine primary
   --reset-workspace-instance <id>`. The id the MCP server sends is NOT that id.)
3. A long stop needs nothing extra: the worker re-pairs itself through `code_pair_broker`.

## 🖥️ Sandbox Console (`console/`, in `docker-compose.edr.yml`)

Dashboard at `https://<this computer>:3140` (loopback and LAN; other addresses are refused).
Sign in with `CONSOLE_PASSWORD` from `~/code-interpreter/attached/console/.env` (generated per
install, gitignored; change it there and run `docker restart sandbox_console`). Keys 1–8 switch tabs.

HTTPS: the certificate and key are in the `console_data` volume (`/data/tls/cert.pem`, `key.pem`, owned by
the console's uid 100, key mode 600; `CONSOLE_TLS_CERT` / `CONSOLE_TLS_KEY`). They come from your own CA (for example mkcert);
its root certificate is what browsers must trust. Set `LOCAL_CA_CERT` in the project's `.env` to that
root certificate so `share_audio` trusts a HyprScaylr hub with a certificate from the same CA.
With them in place port 3140 speaks TLS only: plain HTTP on it gets a 301 to https (only to the
certificate's names, `CONSOLE_TLS_HOSTS`), responses carry HSTS and the session cookie is `Secure`.
Without them the console falls back to plain HTTP. `code_mcp` reads hand-over files on a separate
plain port, 3141 (`/internal/file` only, token required, not published; Docker networks only).

| Tab | Shows | Actions |
|---|---|---|
| Overview | containment core (each defense layer's state, workspaces orbiting, live threats hitting the shield), KPIs, live feed, 48 h event chart | — |
| Workspaces | every conversation workspace: size, files, runs, last use, countdown to the 24 h wipe, file list, 48 h activity, its runs | hold to wipe now, hold to release from quarantine |
| Processes | live process tree inside `code_worker` (docker top); every run (sandboxed command) with its process graph, timeline and the exact submitted command / script; SHA-256 of each process's program, script and written files, and how common each hash is | open a run, inspect any node, open a hash |
| Falco | events per hour, top rules, kill-switch trips, live events (sandbox scope or all containers), upload attempts | — |
| ClamAV | signature databases, scan radar and countdown, detections, quarantine | scan now, update signatures now |
| Network | DNS filter counters and list sizes, egress policy, outbound connections by source and destination (Falco egress audit) | — |
| Services | state, health, uptime, CPU / memory of every sandbox container, logs | hold to restart / stop, start |

Design and security:
- Two containers from one image (Python standard library only). `sandbox_console` serves the page
  and API; it has no Docker access, reads the workspace volume, Falco events, EDR log and ClamAV
  volumes read-only, and writes only release requests (volume `console_release_requests`, see "After the kill switch fires") and "wipe now" request files (volume `console_wipe_requests`)
  that `workspace_reaper` carries out within 10 s.
- `sandbox_console_gate` is the only piece with the Docker socket: no network at all, answers a
  Unix socket in a shared volume with a fixed list of operations (state, stats, logs,
  start/stop/restart) on a fixed list of sandbox containers. No generic Docker API proxy.
- A sign-in lasts 400 days (the browsers' limit; `CONSOLE_SESSION_HOURS`, default 9600, sets less) and is renewed each time
  the console is opened, so it ends when cookies are cleared, on sign-out, or when `CONSOLE_PASSWORD` changes.
- Session cookie is HttpOnly + SameSite=Strict, actions also need an `X-Console` header, login is
  rate limited, strict CSP (scripts from the console only). Every font, script and graphic is
  served locally: the page and the console make no internet requests.
- The worker cannot reach the console (its firewall allows only the listed bridge/DNS addresses).
- DNS counters come from `code_dns` Prometheus metrics (`blocky.yml`), reset when it restarts.
- "Threats contained" counts real kill-switch stops (Docker 204) and ClamAV detections; repeated
  events while the worker was already stopped (Docker 304) are not counted.
- `clamav_update` has its own healthcheck (an update check succeeded in the last 6 h, marker
  `last-update` in the signature volume); the image's default check expects clamd.

Process graph (`console/telemetry.py`, Falco rules `edr/falco/rules.d/sandbox-telemetry.yaml`):
- Falco records, inside `code_worker` only, every process start and exit, every connection and
  every workspace/output file opened for writing by a sandboxed process (package caches, `.git`,
  `.venv`, `node_modules` excluded), each with pid / ppid. These are tagged
  `librechat_sandbox_telemetry` (NOTICE): they never trigger the kill switch and are kept out of
  the Falco tab's statistics. All alert rules now also carry pid / ppid.
- A run starts at each process bubblewrap launches; children join their parent's run. A forked
  child that acts before exec (a shell `>` redirect) is attributed to itself.
- Sandboxed programs reach the internet only through the worker's proxy (127.0.0.1:3128 / 1080
  inside the sandbox). Each connection the worker's proxy makes is credited to the sandboxed
  process whose proxy connection most recently preceded it, and named from the `code_dns` query
  log; blocked DNS lookups are credited the same way. Attribution is by timing, so two commands
  using the network in the same millisecond in different conversations can be swapped.
- The egress audit also counts non-blocking connects (`EINPROGRESS`); before, Node-based
  connections (the worker's proxy, LibreChat) were missed.
- The exact command comes from the sandbox wrapper's command line; for LibreChat's bash tool the
  run script (`main.sh`) is copied from the worker's `/tmp` while it exists and kept in volume
  `console_data` (local only, last 600 runs). Everything else is rebuilt from Falco's event file
  when the console starts.
- Falco's `events.json` has no rotation; with process telemetry it grows by roughly 100 events
  (~150 KB) per sandboxed command. Watch its size (`docker exec falco ls -la /var/log/falco`).

Audio for HyprScaylr (`share_audio` in `mcp/server.py`): an agent converts any audio to WAV in `shared/out/` and gets a
song id for HyprScaylr's `listen_to_song` / `analyze_song`. `code_mcp` streams the file from the console's `/internal/file`
(120 MB, `CONSOLE_INTERNAL_MAX_BYTES`) to `HYPRSCAYLR_URL/api/music/import`. The sandbox still has no way to the local
network, and only plain PCM WAV is passed on (HyprScaylr writes it again from its samples), so a crafted file never
reaches a complex decoder on the host.

Workspace file downloads (`console/wsfiles.py`):
- `/download/<workspace>/<path>` streams one file to the signed-in console user, always as an
  attachment (`application/octet-stream`, `Content-Security-Policy: sandbox`), so nothing a
  sandboxed program wrote can run on the console's origin. The Workspaces drawer links every
  file; agents' hand-overs (`shared/out/`) are listed first. Quarantined or wiped workspaces
  serve nothing. Paths are opened component by component with `O_NOFOLLOW`, so symlinks never
  lead out of the workspace (tested: file/dir links, FIFOs, `..`, `.git`).
- Links clicked in LibreChat arrive without the SameSite=Strict session cookie: the URL then
  serves a small page (`download.js`) that checks the session from the console's own origin and
  reloads the URL (cookie now sent), or goes to sign-in and back (`/login?next=`).
- `CONSOLE_PUBLIC_URL` (console/.env, for example `https://<host>:3140`) is the address the
  links use: change it if your browser reaches the console differently (e.g. Tailscale).
- `sandbox_console` is also on the project's default network so `code_mcp` can reach it; the
  worker is not on that network.

File hashes (`console/hashes.py`; Processes tab: a process's drawer, and the "File hashes" panel):
- SHA-256 of every sandboxed process's executable, of the script an interpreter was started with
  (`python x.py`, `node app.js`, or a `#!` script such as `yt-dlp`), and of every file it wrote
  (taken when the process exits; capped at 50 files per process and 512 MB per file).
- Hashed when the Falco event arrives, so a binary that is downloaded, run and deleted is still
  captured. If the hash was taken more than 60 s after the process started (e.g. a backfill
  after a console restart), the drawer says the file may have changed since.
- Workspace and `/tmp` files are read through the console's read-only `/ws` mount. Files from
  the worker image (`/usr/bin/...`) are hashed by `sandbox_console_gate` (`GET /hash?path=`),
  which reads them out of `code_worker` with the Docker archive API and returns only the
  digest, size and mtime; `/proc`, `/sys`, `/dev` and `/run` are refused.
- Prevalence per hash: processes, runs and workspaces it was seen in, first/last seen, names and
  paths. Rare = seen in 1–2 runs, common = 10+ runs or 3+ workspaces, uncommon in between
  (`HASH_RARE_RUNS`, `HASH_COMMON_RUNS`, `HASH_COMMON_WORKSPACES` in `console/.env`). Graph
  nodes whose program or script is rare or uncommon get an R / U badge.
- Kept in volume `console_data` (`hashes.json`; last 80 000 process results, 50 000 hashes).
  Nothing is looked up online. The baseline starts from the Falco history that exists, so on
  the first day everything counts as "new today".

### Rules tab: your own firewall, DNS and EDR rules

Tab 8 creates, edits and deletes rules on top of the fixed baseline; **Save and apply** validates them and
writes them to the `sandbox_rules` volume (prepared by the one-shot `rules_init` service). Only the console
writes there; every enforcing container mounts it read-only.

| Rule | Enforced by | Takes effect |
|---|---|---|
| Block countries, networks (ASN) and public IPv4 addresses/ranges | `code_worker` (nftables sets `blocked` and `user_nets`), added to `BLOCK_COUNTRIES` / `BLOCK_ASNS` / `EXTRA_BLOCK_NETS` | within ~10 s; country and network lists are downloaded first, and a failed download keeps the previous block |
| Block domains (and their subdomains; `*.x` = only the subdomains) | `code_dns`, deny list `console` | at once (the console asks blocky to reload) |
| Allow a domain a DNS list blocks by mistake | `code_dns` allow lists (win over every deny list) | at once |
| Your detections: a program runs, connects to an address or port, writes or reads under a path; then alert, or stop the worker | Falco (`falco/user-rules.yaml`, generated from fixed templates, never raw YAML) and `edr_responder` | Falco reloads in seconds |
| Built-in detections: stop the worker / alert only / off | `edr_responder` (`edr-alert-only.txt`) and Falco (`enabled: false` overrides) | at the next event |

Limits by design: private and reserved ranges are refused (already blocked, and blocking the worker's own
network would cut it off); a range must be smaller than /4; official Falco rules can be set to alert only but
not turned off; the telemetry rules and "Sandbox command started" stay on (the console and the workspace
reaper depend on them). The **Applied?** panel shows what `code_worker`, Falco and `code_dns` last logged.
After updating the repo, rebuild and recreate `sandbox_console`, `edr_responder`, `code_worker`, `code_dns`
and `falco` once (`docker compose ... up -d --build`).

## 📡 What this stack contacts on the internet

No accounts and no telemetry. Downloads only, except where noted:

| Who | Contacts | Sends |
|---|---|---|
| worker entrypoint | api.ipify.org (fallbacks icanhazip.com, checkip.amazonaws.com) every 5 min | nothing; the reply is your public IP |
| worker entrypoint | raw.githubusercontent.com (ipverse) daily, only when country or network blocks are set | nothing |
| `code_dns` | cdn.jsdelivr.net, raw.githubusercontent.com (lists) every 6 h; Quad9 DoH | the domain names the sandbox looks up go to Quad9 |
| `falcoctl` | ghcr.io every 6 h | anonymous image pull |
| `clamav` | database.clamav.net every 2 h | required user-agent: ClamAV version, OS, arch, CPU, a random UUID (new each update) |
| sandboxed commands | whatever the model runs, within the firewall | anything |

## 💜 Support

Sandbox is free and open source. If it is useful to you, you can support its development on
[Polar](https://buy.polar.sh/polar_cl_nwHAPr6Rolg9W1MFv2WZniqkHYksnEW7FiTH61uBZLv), once or monthly.

## 🤝 Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## 📜 Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 VBN Technologies LLC.
Sandbox builds on [LibreChat Code Interpreter](https://github.com/LibreChat-AI/code-interpreter)
(Apache-2.0), which is installed separately; it is not affiliated with or endorsed by LibreChat.
