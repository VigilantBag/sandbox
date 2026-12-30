<div align="center">

<img src="assets/banner.svg" alt="Sandbox: an internet-only code workspace for AI agents" width="100%">

<p>
<img alt="licence" src="https://img.shields.io/badge/licence-Apache%202.0-D22128?style=for-the-badge&logo=apache&logoColor=white">
<img alt="runs on" src="https://img.shields.io/badge/runs%20on-Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white">
<img alt="network" src="https://img.shields.io/badge/network-internet%20only-63D9A8?style=for-the-badge">
<img alt="MCP" src="https://img.shields.io/badge/MCP-ready-72B6FF?style=for-the-badge">
</p>

</div>

# Sandbox

A shell for AI agents that reaches the **public internet but not your network**. Works with LibreChat and any MCP
client (Claude Code, Cursor, VS Code, scripts).

- 🐚 **Real shell:** bash, files and tools (ffmpeg, pandoc, gcc, git, yt-dlp...) in a private workspace per conversation.
- 🌐 **Internet only:** your LAN, the host and cloud metadata are blocked; DNS filtering stops known bad and new domains.
- 🧱 **Isolated:** bubblewrap inside a locked-down container (seccomp, AppArmor, read-only root, no capabilities).
- 🛰️ **Watched:** Falco and ClamAV; a kill switch stops the worker on an escape attempt or malware.
- 🖥️ **Console:** browse workspaces, files, processes and alerts; write your own firewall, DNS and detection rules.

## Install

Needs Linux (Ubuntu 24.04 tested), Docker with Compose 2.24.4+, and sudo.

```bash
git clone https://github.com/LibreChat-AI/code-interpreter.git ~/code-interpreter
cd ~/code-interpreter
git clone https://github.com/VigilantBag/sandbox.git attached
git checkout "$(cat attached/upstream/COMMIT)"
attached/install.sh            # --help for options
```

`install.sh` checks the host, generates every secret, creates the workspace disk, builds the images (the first build
takes 10-20 minutes) and starts everything. It ends by printing the MCP address and where the console password is.
Trust `attached/tls/ca.crt` in your browser and MCP clients.

## Connect a client

| Client | Setup |
|---|---|
| Claude Code | `claude mcp add --transport http sandbox https://<host>:3120/mcp --header "Authorization: Bearer <MCP_API_KEY>"` |
| Cursor, VS Code, others | `{"type": "http", "url": "https://<host>:3120/mcp", "headers": {"Authorization": "Bearer <MCP_API_KEY>"}}` |
| LibreChat | the snippets in [`librechat/`](librechat/) |

`MCP_API_KEY` is in `attached/mcp/.env`. Add `X-Sandbox-Workspace: <name>` for a named workspace. Workspaces are wiped
after 24 hours without a command.

**Tools:** `run_command`, `run_code`, `write_file`, `read_file`, `list_files`, `get_file`, `show_file`.

## What is blocked

- Private networks, the host, cloud metadata and IPv6.
- Ports other than 80 and 443, and UDP.
- Large uploads: 5 MB burst, then 2 KB/s.
- Paste sites, file hosts, tunnels, newly registered and malicious domains.

Small amounts of data can still leave over HTTPS to an unlisted site. Only an allowlist closes that.

## Console

`https://<host>:3140`. The password is `CONSOLE_PASSWORD` in `attached/console/.env`.

## If the kill switch fires

The worker stops and the affected workspace is quarantined; other workspaces keep their files. Read why in the
console's Falco tab, start the worker from Services, then release the workspace from Workspaces.

## More

[docs/REFERENCE.md](docs/REFERENCE.md): every component, setting, network rule and procedure (operating, updating,
removing, rules, what the stack contacts online).

## Support, contributing, licence

Free and open source. Support development on
[Polar](https://buy.polar.sh/polar_cl_nwHAPr6Rolg9W1MFv2WZniqkHYksnEW7FiTH61uBZLv). See
[CONTRIBUTING.md](CONTRIBUTING.md); report vulnerabilities as in [SECURITY.md](SECURITY.md).

Apache License 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)), © 2026 VBN Technologies LLC. Builds on
[LibreChat Code Interpreter](https://github.com/LibreChat-AI/code-interpreter) (Apache-2.0), installed separately; not
affiliated with or endorsed by LibreChat.
