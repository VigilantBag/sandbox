# Contributing to Sandbox

Thanks for helping. Bug reports, fixes and new hardening ideas are all welcome.

## Before you open a pull request

- **Security issues go through [SECURITY.md](SECURITY.md)**, never a public issue or pull request.
- Open an issue first for larger changes, so we can agree on the approach.
- Keep the security model intact: the worker must never reach the local network, the host or
  cloud metadata, and the components that see sandbox data must keep having no internet path.
  If a change relaxes a rule, say so in the pull request and explain why.
- Test what you changed on a real stack (`docker compose ... config -q` at the least; for
  firewall, Falco or seccomp changes, show the command you ran inside a sandbox and its result).
- Python: `python -m py_compile` on what you touched; shell: `sh -n`.
- No personal hosts, paths, addresses or credentials in code, comments or docs: use
  placeholders such as `<host>` and settings in `.env` files.

## Licence of contributions

Sandbox is licensed under the Apache License 2.0. By submitting a contribution you agree that it
is licensed under the same terms (section 5 of the licence), and that you have the right to
submit it.
