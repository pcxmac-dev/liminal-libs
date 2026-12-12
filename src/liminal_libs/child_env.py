"""D61. Every child starts with a fresh environment, including short probes.

Keep this module light. Both the console helper and the process ledger use it.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

# Exact names only. In particular no service credentials, agents, proxy URLs, language
# startup files, loader settings, engine contexts or inherited plugin configuration.
_BASIC = frozenset("PATH LANG LC_ALL LC_CTYPE TERM COLORTERM SYSTEMROOT WINDIR".split())
_DESKTOP = _BASIC.union(
    "HOME USER LOGNAME SHELL TMPDIR TMP TEMP USERPROFILE USERNAME HOMEDRIVE HOMEPATH "
    "APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES PROGRAMFILES(X86) PROGRAMW6432 COMSPEC PATHEXT "
    "DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR XDG_CONFIG_HOME DBUS_SESSION_BUS_ADDRESS".split()
)


def inherited(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Select from an ambient environment. A supplied copy gets the same filtering."""
    from . import deployment

    allowed = _BASIC if deployment.hosted() else _DESKTOP
    source = os.environ if env is None else env
    return {str(k): str(v) for k, v in source.items() if str(k).upper() in allowed}


def require_desktop() -> None:
    """No hosted user program runs under this account. A broker is future work."""
    from . import deployment

    if deployment.hosted():
        raise PermissionError("Starting a program on this machine is disabled when hosted.")


def command_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """The base for an unbrokered command. Add only values selected for that launch."""
    require_desktop()
    return inherited(env)
