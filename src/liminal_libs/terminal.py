"""The Terminal base (D23 §1.1; the user, plan D23: "each app and plugin should have terminal app inherited, the
terminal code itself should be lightweight and the bulk of its code be in libs"): what every app, plugin, host, command
and Xiu inherits. A plain base class with no abstract method: every member has a default, so a plugin written for
today's contract needs no change.

| member | what |
|---|---|
| `terminal_identity()` | who this is: its source, its kind, the app holding it, the system and instance, the pid and the process's start |
| `log` | its emitter (logbook.Emitter): callable as `log("text")`, with `.trace` `.debug` `.info` `.warn` `.error` `.fatal` (text, **fields), `.exception`, `.bind`, `.span`, `.timed` |

No member hosts, and none reads the log (reading is Xiu's alone). `terminal_start(identity, ships=True)` and
`terminal_end()` start and end a process's Terminal: the first frame of a process calls them (an App, a Host,
nodes.serve, a command line, the link helper with ships=False, or a shim). The bulk is liminal_libs.logbook.

The platform's PTY class had this name (liminal_libs.machines.terminal.Terminal): it is `Pty` there now, the old name an
alias for one release."""
from __future__ import annotations

import os

from .logbook import CURRENT, Emitter, Identity, current, terminal_end, terminal_start  # noqa: F401
from .logbook.emitter import state as _state

__all__ = ["Terminal", "Identity", "Emitter", "CURRENT", "current", "terminal_start", "terminal_end"]


class Terminal:
    """The base every app, plugin, host, command and Xiu inherits. `log` is a class attribute, left unannotated (so a
    record plugin's dataclass never takes it for a field): CURRENT until a frame gives the object its own emitter."""

    log = CURRENT

    def terminal_identity(self) -> dict:
        """Who this is: its source, kind and app (its emitter's), the system and instance, the pid and the process's
        start (the running Terminal's, once one runs)."""
        em = self.log if isinstance(self.log, Emitter) else current()
        st = _state()
        proc = dict(st.proc) if st is not None else {"pid": os.getpid()}
        return {"source": em.source, "kind": em.kind, "app": em.app, "system": proc.get("system"),
                "instance": proc.get("instance"), "pid": proc.get("pid"), "start": proc.get("start")}
