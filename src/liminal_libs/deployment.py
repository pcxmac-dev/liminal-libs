"""D61. Process policy for servers. A native application never calls start_serving.

A server must opt into desktop AND prove a local seat. Neither a loopback
listener nor an absence of known tunnels proves that the operator is present.
See docs/hosted.md for the checks and what they cannot prove.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path
from typing import Literal

Mode = Literal["desktop", "hosted"]
_mode: Mode | None = None
_lock = threading.Lock()
_log = logging.getLogger(__name__).info


def mode() -> Mode:
    """The current policy. No deployment setting is read on a native desktop."""
    return _mode or "desktop"


def hosted() -> bool:
    return mode() == "hosted"


def serving() -> bool:
    return _mode is not None


def plugin_enabled(name: str) -> bool:
    """Reserved for operator grants to individual broker-backed plugins. No grants yet."""
    return False


def check_setting(name: str, value):
    """Call at the consumer of a program, context, path, SQL, URL or SSH target.

    The caller identifies a sensitive field by its semantics. There is no list of
    spellings to bypass. Even an empty value could select the service's defaults.
    Never put the supplied value into a refusal.
    """
    if hosted():
        raise PermissionError(f"{name} cannot select a host resource in hosted mode")
    return value


def _linux_seat(folder: Path, uid: int) -> bool:
    # logind's session files, never XDG_* supplied by the caller.
    for path in folder.iterdir():
        try:
            fields = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        except FileNotFoundError:  # a session just ended
            continue
        if (fields.get("UID") == str(uid) and fields.get("SEAT")
                and fields.get("ACTIVE") == "1" and fields.get("REMOTE") == "0"):
            return True
    return False


def _windows_console() -> bool:
    import ctypes
    from ctypes import wintypes
    from .logbook import winacl

    kernel = ctypes.WinDLL("kernel32")
    user = ctypes.WinDLL("user32")
    kernel.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
    active = kernel.WTSGetActiveConsoleSessionId()
    session = wintypes.DWORD()
    if (active in (0, 0xFFFFFFFF)
            or not kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)) or session.value != active):
        return False
    user.GetShellWindow.restype = wintypes.HWND
    user.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    shell = user.GetShellWindow()
    pid = wintypes.DWORD()
    return bool(shell and user.GetWindowThreadProcessId(shell, ctypes.byref(pid))
                and winacl.process_sid(pid.value) == winacl.user_sid())


def _local_presence() -> bool:
    if sys.platform == "win32":
        return _windows_console()
    return sys.platform.startswith("linux") and _linux_seat(Path("/run/systemd/sessions"), os.geteuid())


_PROXIES = frozenset({"socat", "ssh", "autossh", "plink", "cloudflared", "ngrok", "tailscale", "tailscaled",
                      "tailscale-ipn", "caddy", "nginx", "haproxy", "frpc", "stunnel", "traefik"})
_REMOTE_ENV = frozenset({"SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "TUNNEL_TOKEN", "NGROK_AUTHTOKEN",
                         "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})


def _programs() -> set[str]:
    if sys.platform == "win32":
        from .resources import WindowsProbe

        return {exe.lower().removesuffix(".exe") for _, _, _, exe in WindowsProbe()._snapshot()}
    names = set()
    for path in Path("/proc").iterdir():
        if path.name.isdecimal():
            try:
                names.add((path / "comm").read_text(errors="replace").strip().lower())
            except (FileNotFoundError, ProcessLookupError):
                continue
    return names


def _tunnel() -> bool:
    if any(name.upper() in _REMOTE_ENV and value for name, value in os.environ.items()):
        return True
    names = _programs()
    return not names or bool(_PROXIES.intersection(names))


def _euid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None


def start_serving(*, address: str, scope_kind: str = "local", log=None) -> Mode:
    """Call before initializing a server's plugins and again for any further listener.

    The first call reads the environment and probes the host once. Later calls
    can only add evidence for hosted. No request or plugin can restore desktop.
    """
    global _mode, _log
    from .web import loopback

    if _euid() == 0:
        raise PermissionError("refusing to serve clients as root")
    with _lock:
        if log is not None:
            _log = log
        previous = _mode
        if scope_kind != "local" or not loopback(address):
            _mode = "hosted"
        elif previous is None:
            try:
                local = (os.environ.get("LIMINAL_DEPLOYMENT") == "desktop"
                         and _local_presence() and not _tunnel())
            except (OSError, ValueError, AttributeError):
                local = False
            _mode = "desktop" if local else "hosted"
        current = _mode
    if previous != current or log is not None:
        _log(f"serving clients in {current} mode")
    return current


def front_seen() -> None:
    """A front can first appear after startup. Revoke trust before dispatch."""
    global _mode
    with _lock:
        if _mode == "hosted":
            return
        _mode = "hosted"
    _log("front detected, serving clients in hosted mode until restart")
