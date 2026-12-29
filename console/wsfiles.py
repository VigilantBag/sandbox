"""Workspace files out of the sandbox, to this machine's user only.

Two ways out, both from the read-only /ws mount:
  * /download/<workspace>/<path>  - the console user's browser (console sign-in required). Any file
    in the workspace, always as an attachment (application/octet-stream), so nothing a sandboxed
    program wrote can run as a page on the console's origin.
  * /internal/file                - the sandbox MCP server (code_mcp), with CONSOLE_FILE_TOKEN.
    Only files under the workspace's shared/out/ (the folder agents use for hand-overs); it reads
    an image for the chat or checks that a file exists before the agent gives out a download link.

Paths are opened one component at a time with O_NOFOLLOW relative to the previous directory, so
a symlink (or a directory swapped for one mid-request) inside a workspace never leads outside it.
Workspaces that ClamAV quarantined, or that were wiped, serve nothing.
"""
from __future__ import annotations

import mimetypes
import os
import re
import stat
from pathlib import Path
from urllib.parse import quote

HEX64 = re.compile(r"^[a-f0-9]{64}$")
MAX_PATH = 1024
SHARED_PREFIX = "shared/out/"
INLINE_IMAGES = {"image/png", "image/jpeg", "image/gif", "image/webp"}


class FileError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def clean_rel(rel: str) -> str:
    rel = rel.strip()
    if not rel or len(rel) > MAX_PATH or "\x00" in rel or rel.startswith("/") or "\\" in rel:
        raise FileError(400, "bad path")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts) or ".git" in parts:
        raise FileError(400, "bad path")
    return rel


def find_workspace(items: list[dict], wid: str) -> dict:
    if not HEX64.match(wid or ""):
        raise FileError(404, "unknown workspace")
    item = next((i for i in items if i["id"] == wid), None)
    if item is None:
        raise FileError(404, "unknown workspace")
    if item.get("quarantined"):
        raise FileError(403, "this workspace is quarantined; its files are not served")
    if item.get("wiped"):
        raise FileError(410, "this workspace was wiped")
    return item


def open_in(root: Path, rel: str) -> tuple[int, os.stat_result]:
    """An fd for root/rel, refusing symlinks anywhere along the way. The caller closes it."""
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        dfd = os.open(root, flags_dir)
    except OSError:
        raise FileError(404, "not found") from None
    try:
        parts = rel.split("/")
        for p in parts[:-1]:
            try:
                nfd = os.open(p, flags_dir, dir_fd=dfd)
            except OSError:
                raise FileError(404, "not found") from None
            os.close(dfd)
            dfd = nfd
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        except OSError:
            raise FileError(404, "not found") from None
    finally:
        os.close(dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise FileError(404, "not a regular file")
    return fd, st


def mime_of(name: str) -> str:
    return mimetypes.guess_type(name)[0] or "application/octet-stream"


def download_url(public: str, wid: str, rel: str) -> str:
    return f"{public}/download/{wid}/{quote(rel, safe='/')}"


def content_disposition(name: str) -> str:
    ascii_name = re.sub(r'[^A-Za-z0-9._ -]', "_", name)[:150] or "file"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"
