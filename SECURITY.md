# Security policy

Sandbox runs code written by AI models, so escapes and filter bypasses matter to us.

## Reporting a vulnerability

Please report privately through GitHub: the repository's **Security** tab → **Report a
vulnerability**. Do not open a public issue for a security problem.

Include what you ran, from where (inside the sandbox, from the LAN, from a chat client), what
happened and what you expected. A minimal command sequence is the most useful thing you can send.

We aim to confirm a report within 7 days and to agree on a disclosure date with you once a fix
is ready.

## In scope

- leaving the sandbox (container or bubblewrap escape, reaching the host's processes or files);
- reaching the local network, the host, Docker networks or cloud metadata from a sandbox;
- getting data out past the upload cap, the DNS filter or the blocked routes;
- reading another conversation's workspace;
- the console, MCP server and pair broker (authentication, path handling, file downloads).

## Out of scope

- what a model does with ordinary internet access the firewall allows;
- vulnerabilities in LibreChat, the upstream Code Interpreter, Docker, Falco, ClamAV or Blocky
  themselves (report those to their projects), unless our configuration causes them.
