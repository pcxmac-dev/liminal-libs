"""The log's Python face (D23, T37; Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md): records with three
times, the emitter, the queue, the log thread with its floors, syncs and `end` line, process files with their headers,
redaction, the bridges, the settings. No shipper and no network yet (T39); nothing here hosts or reads for Xiu.

A process's first frame (an App, a Host, nodes.serve, a command line, the link helper, a shim: logs.Logger, log_to,
install) starts its Terminal (`terminal_start`): that fixes its identity and its process file,
`log/<main source>/<main source>.<start>-<pid>.jsonl` under the log folder (settings.read: LIMINAL_LOG_DIR, else
`log/` in the project folder). Later frames register their sources with it. `terminal_end` ends it gracefully (what is
queued written within 2 s, the `end` line, a sync); it also runs at the process's exit. Before any frame starts it, an
emitter behaves as `print` does today: it prints when stdout goes somewhere, writes no file and reaches no one.

The user's rules it keeps: "Keep all logs until an agent analyzes them" (nothing here removes, renames, cuts or
overwrites a log file); every record carries ISO 8601 local time with microseconds and the UTC offset (`t`, `tz`)
and monotonic nanoseconds (`mono`); the caller never waits and is never raised into (a full queue, the disk below its
floor, a folder that cannot be written)."""
from __future__ import annotations

import atexit
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import records, redact
from . import settings as settings_
from .emitter import CURRENT, DEFAULT, Emitter, Queue, current, use
from .emitter import state as _state

__all__ = ["CURRENT", "Emitter", "Identity", "current", "use", "terminal_start", "terminal_end", "flush",
           "emitter_for", "register_legacy", "source_of", "running", "folder"]

KINDS = ("app", "login", "plugin", "host", "command", "xiu", "program")
_lock = threading.RLock()
_atexit_done = [False]


@dataclass(frozen=True)
class Identity:
    """Who a process's Terminal is (D23 §1.1): its source, its kind (app, login, plugin, host, command, xiu), the app
    holding it, and fields every record of its main source carries (a command line's `command`, a keeper's `task`)."""

    source: str
    kind: str = "app"
    app: str | None = None
    fields: dict = field(default_factory=dict)


# -- the source table (D23 §1.2: "One source table for both changes") --------------------------------------------------
APPS = ("charts", "integrator", "platform", "login", "xiu")
_PACKAGES = {"liminal_charts": "charts", "liminal_integrator": "integrator", "liminal_platform": "platform",
             "liminal_login": "login", "liminal_xiu": "xiu"}
_COMMANDS_OF = {"auditor": "integrator", "service": "integrator"}
# `fetcher` is 1.115.0's name of the fetcher host's process (the integrator's `host` action, charts' `host fetcher`, the
# fetcher's own default log): D23's resident host host-fetcher
_FIXED = {"fetcher": ("host-fetcher", "host"), "keep": ("keep", "command"), "serve": ("launch", "command"),
          "launch": ("launch", "command"),
          "link": ("link", "command"), "xiu": ("xiu", "xiu"), "xiu-html": ("xiu-html", "xiu"),
          "xiu-log": ("xiu-log", "xiu"), "mongod": ("mongod", "program")}


def app_of_caller(depth: int = 2) -> str | None:
    """The app whose code is calling (its package: liminal_charts -> charts), None when it is the library's own or
    unknown."""
    try:
        f = sys._getframe(depth)
    except ValueError:
        return None
    while f is not None:
        top = (f.f_globals.get("__name__") or "").split(".", 1)[0]
        if top in _PACKAGES:
            return _PACKAGES[top]
        if top not in ("liminal_libs", "functools", "contextlib"):
            return None
        f = f.f_back
    return None


def source_of(name: str | None, app: str | None = None) -> tuple[str, str, dict]:
    """1.115.0's short name as D23's source: (source, kind, fields). charts -> app-charts (app); an app's command line
    (sync, history, derive, auditor, ...) -> app-<NAME>, kind command, the command in fields.command (`app`: whose
    command, else read from the table or the caller's package); host-*, plugin-* and app-* stay; fetcher (the fetcher
    host's process) -> host-fetcher; serve -> launch; a name no table or package places stays as it is."""
    name = str(name or "").strip() or "liminal"
    if name.startswith(("app-", "host-", "plugin-")):
        kind = name.split("-", 1)[0]
        if name.startswith("app-") and name.endswith("-login"):
            kind = "login"
        return name, kind, {}
    if name in _FIXED:
        src, kind = _FIXED[name]
        return src, kind, {}
    if name in APPS:
        return f"app-{name}", "app" if name != "xiu" else "xiu", {}
    owner = _COMMANDS_OF.get(name) or app
    if owner:
        return f"app-{owner}", "command", {"command": name}
    return name, "command", {}


# -- the process's Terminal --------------------------------------------------------------------------------------------
def _under_pytest(env) -> bool:
    return bool(env.get("PYTEST_CURRENT_TEST")) or "_pytest" in sys.modules


def _folder_for(s: settings_.Settings, env=None) -> settings_.Settings:
    """Under a test run whose folder no guard or fixture pinned (LIMINAL_LOG_PINNED=1), never the real folder: a
    folder of the test process's own in the system's temporary folder. An unpinned LIMINAL_LOG_DIR is no test's own:
    Windows copies your saved one into every new process (the T37 review's security M4); your saved values are never
    read under pytest either (settings.effective)."""
    env = os.environ if env is None else env
    if not s.pinned and _under_pytest(env):
        from dataclasses import replace

        return replace(s, folder=Path(tempfile.gettempdir()) / "liminal-test-log" / str(os.getpid()))
    return s


def _proc_facts() -> dict:
    """The process as its header names it: pid, start (raw: `ft:<FILETIME>` on Windows, `lx:<boot id>:<ticks>` on
    Linux), t0 (its start, ns since 1970), system, instance, program (its name, no arguments)."""
    pid = os.getpid()
    from .. import claims, proc

    try:
        raw = proc.started(pid)
    except Exception:  # noqa: BLE001
        raw = None
    t0 = None
    start = None
    if raw is not None and sys.platform == "win32":
        start = f"ft:{raw}"
        t0 = (int(raw) - 116444736000000000) * 100
    elif raw is not None:
        try:
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            boot = "?"
        start = f"lx:{boot}:{raw}"
        try:
            btime = next(int(x.split()[1]) for x in Path("/proc/stat").read_text().splitlines()
                         if x.startswith("btime "))
            t0 = btime * 1_000_000_000 + int(raw) * 1_000_000_000 // os.sysconf("SC_CLK_TCK")
        except (OSError, StopIteration, ValueError, AttributeError):
            t0 = None
    if t0 is None or t0 <= 0:
        t0 = time.time_ns()
    try:
        instance = claims.instance()
    except Exception:  # noqa: BLE001
        instance = "?"
    return {"pid": pid, "start": start or f"t:{t0}", "t0": t0, "system": claims.os_name(), "instance": instance,
            "program": Path(sys.executable or "python").name}


def _timed_line(row: dict) -> dict:
    """A `sources` or `legacy` line with its time (`t`, `tz`: every line carries one; the T37 review's n2 and L6), taken
    now; its `at` and its JSON are made on the log thread (take_pending: records.json_line, 1.116.3)."""
    from ..logs import record_time

    now = record_time()
    return {"t": now["t"], "tz": now["tz"], **row}


class _State:
    """A process's Terminal: its identity, settings, queue, log thread and process file."""

    def __init__(self, identity: Identity, ships: bool, settings: settings_.Settings, *, clock=None, free=None,
                 read_settings=None, console=None):
        from .files import ProcessFile, scope_digest, sink_address
        from .thread import LogThread

        self.identity = identity
        self.ships = ships  # (the shipper is T39's: no file says it ships yet)
        self.settings = settings
        self.ended = False
        self.sources: dict[str, str] = {identity.source: identity.kind}
        self.legacy: list[str] = []
        self._announced: set = set()
        self._pending: list[dict] = []  # `sources` and `legacy` lines, made into JSON by the log thread
        self._plock = threading.Lock()
        self.main = Emitter(identity.source, app=identity.app, kind=identity.kind, fields=identity.fields)
        self.queue = Queue(int(settings.size("queue")), int(settings.size("queue_bytes")),
                           int(settings.size("reserve")))
        self._thresholds: dict[str, int] = {}
        self.proc = _proc_facts()
        self.console = console
        self._scope, self._sink = scope_digest, sink_address
        self.file = ProcessFile(settings.folder, identity.source, self.proc["t0"], self.proc["pid"], self.header,
                                int(settings.size("file")))
        self.thread = LogThread(self, clock=clock or time.monotonic, free=free, read_settings=read_settings)

    def header(self) -> dict:
        with self._plock:
            self._announced = set(self.sources) | {("legacy", p) for p in self.legacy}
            self._pending.clear()
            sources, legacy = list(self.sources), list(self.legacy)
        folder = self.settings.folder
        from ..logs import record_time

        now = record_time()
        out = {"v": 1, "format": 1, "t": now["t"], "tz": now["tz"], "proc": dict(self.proc), "sources": sources,
               "ships": False,
               "folder": str(folder), "scope": self._scope(folder), "sink": self._sink(folder)}
        if legacy:
            out["legacy"] = legacy
        return records.timed(out)  # (`at` beside `t`, 1.116.3: made here, on the log thread, as each file begins)

    def threshold(self, source: str) -> int:
        got = self._thresholds.get(source)
        if got is None:
            got = records.NUMBERS[self.settings.threshold(source)]
            if len(self._thresholds) < 4096:
                self._thresholds[source] = got
        return got

    def put(self, rec: dict, echoed: bool = False) -> None:
        if rec["source"] not in self.sources:
            self.register(rec["source"], "plugin" if rec["source"].startswith("plugin-") else "app")
        self.queue.put(rec, echoed)
        self.thread.ensure()

    def register(self, source: str, kind: str) -> None:
        with self._plock:
            if source in self.sources:
                return
            self.sources[source] = kind
            if self.file.opened and source not in self._announced:
                self._announced.add(source)
                self._pending.append(_timed_line({"sources": [source]}))

    def add_legacy(self, path: str) -> None:
        with self._plock:
            if path in self.legacy or len(self.legacy) >= 64:
                return
            self.legacy.append(path)
            if self.file.opened and ("legacy", path) not in self._announced:
                self._announced.add(("legacy", path))
                self._pending.append(_timed_line({"legacy": [path]}))
        self.queue.wake.set()

    def take_pending(self) -> list[str]:
        """The `sources` and `legacy` lines waiting, as their JSON (`at` beside `t`): called on the log thread."""
        with self._plock:
            out, self._pending = self._pending, []
        return [records.json_line(row) for row in out]

    def apply(self, s: settings_.Settings) -> None:
        """Settings read again: thresholds from now; a new folder begins a new file there."""
        s = _folder_for(s)
        old = self.settings
        self.settings = s
        self._thresholds = {}
        if s.folder != old.folder:
            from .files import ProcessFile

            self.file.close()
            self.file = ProcessFile(s.folder, self.identity.source, self.proc["t0"], self.proc["pid"], self.header,
                                    int(s.size("file")))
        try:
            from . import bridges

            bridges.relevel(s)
        except Exception:  # noqa: BLE001
            pass


def running() -> bool:
    st = _state()
    return st is not None and not st.ended


def folder() -> Path:
    """The log folder this process writes (or would)."""
    st = _state()
    return st.settings.folder if st is not None else _folder_for(settings_.read()).folder


def _console():
    out = sys.stdout
    try:
        return out if out is not None and out.isatty() else None
    except (AttributeError, ValueError, OSError):
        return None


def terminal_start(identity: Identity | str, ships: bool = True, *, settings: settings_.Settings | None = None,
                   clock=None, free=None, read_settings=None, bridges: bool = True, console=None) -> Emitter:
    """The process's Terminal started (once: a later call registers its source with the running one and returns its
    emitter). Never raises: a Terminal that cannot be made leaves the process as before (emitters print)."""
    if isinstance(identity, str):
        src, kind, fields = source_of(identity)
        identity = Identity(src, kind, None, fields)
    try:
        with _lock:
            st = _state()
            if st is not None and not st.ended:
                st.register(identity.source, identity.kind)
                if identity.source == st.main.source:
                    return st.main
                return Emitter(identity.source, app=identity.app, kind=identity.kind, fields=identity.fields)
            s = _folder_for(settings or settings_.read())
            st = _State(identity, ships, s, clock=clock, free=free, read_settings=read_settings,
                        console=console if console is not None else _console())
            from . import emitter as emitter_

            with emitter_._counts_lock:  # (drops counted before any Terminal ran: said in its first gap record, m4 c)
                early, emitter_._counts = dict(emitter_._counts), emitter_.Counter()
            for reason, n in early.items():
                st.queue.count(f"{reason} (before the Terminal started)", "info", n)
            emitter_._set_state(st)
            _register_at_exit()
            if bridges:
                from . import bridges as bridges_

                bridges_.install(st)
            return st.main
    except Exception:  # noqa: BLE001 - never into the caller: emitters go on as print does
        return DEFAULT


def terminal_end(within: float = 2.0) -> bool:
    """The process's Terminal ended gracefully: what is queued written within `within` seconds, the `end` line, a sync;
    its bridges taken out. True when the end line was written."""
    with _lock:
        st = _state()
        if st is None:
            return False
        try:  # (the bridges out first: a windowless stdout's last partial line reaches the queue, n1)
            from . import bridges

            bridges.uninstall(st)
        except Exception:  # noqa: BLE001
            pass
        try:
            done = st.thread.end(within)  # (sets `ended` once the last records are taken: m4 a)
        except Exception:  # noqa: BLE001
            done = False
        st.ended = True
        from .emitter import _set_state

        _set_state(None)
        return done


def flush(within: float = 2.0) -> bool:
    """Everything queued written and synced, waiting at most `within` seconds (KILL's path before os._exit; an
    uncaught exception's hook). True when done, or when no Terminal runs."""
    st = _state()
    if st is None or st.ended:
        return True
    try:
        return st.thread.flush(within)
    except Exception:  # noqa: BLE001
        return False


def _at_exit() -> None:
    try:
        terminal_end(2.0)
    except Exception:  # noqa: BLE001
        pass


def _register_at_exit() -> None:
    """The graceful end at the process's exit, registered once. Registered when logbook is imported (and again
    asked when a Terminal starts): atexit runs the last registered first, so the handlers of modules imported later
    (claims, storage.link, machines.etw: imported when a Terminal starts) run before the end line, and their lines
    are written (the T37 review's m4 b)."""
    if not _atexit_done[0]:
        _atexit_done[0] = True
        atexit.register(_at_exit)


def _after_fork() -> None:
    """A forked child's Terminal is its own, made when a frame starts it: the parent's state, and the locks a parent's
    thread may have held at the fork, made anew (n5)."""
    from . import emitter as emitter_

    emitter_._set_state(None)
    try:
        emitter_._counts_lock = threading.Lock()
        emitter_._guard = threading.local()
        redact._lock = threading.Lock()
        global _lock
        _lock = threading.RLock()
        from . import recent

        recent._lock = threading.Lock()
    except Exception:  # noqa: BLE001
        pass


AT_FORK = hasattr(os, "register_at_fork")
if AT_FORK:
    os.register_at_fork(after_in_child=_after_fork)
_register_at_exit()


def emitter_for(source: str, *, kind: str | None = None, app: str | None = None, extras: tuple = (),
                echoed: bool = False, fields: dict | None = None) -> Emitter:
    """An emitter for `source`, registered with the running Terminal (when one runs)."""
    kind = kind or (source.split("-", 1)[0] if "-" in source else "app")
    st = _state()
    if st is not None and not st.ended:
        st.register(source, kind)
    return Emitter(source, app=app, kind=kind, extras=extras, echoed=echoed, fields=fields)


def enabled(source, level: str = "debug") -> bool:
    """Whether a record of `source` at `level` is made now: a Terminal runs and `level` is at or above the source's
    threshold. A caller with work to do before it gives a line (a child's lines split and parsed) asks first (1.118.0,
    the T43 review's n1). Never raises: True when it cannot tell."""
    st = _state()
    if st is None or st.ended:
        return False
    try:
        return records.NUMBERS[level] >= st.threshold(str(source))
    except Exception:  # noqa: BLE001
        return True


def is_emitter(log) -> bool:
    return isinstance(log, Emitter) or log is CURRENT


def frame(source: str, kind: str, given=None, *, app: str | None = None, fields: dict | None = None,
          start: bool = True) -> Emitter:
    """A frame's emitter (D23 §1.2): an App's, a Host's, the login object's. `given` (its `log=`): an emitter is used
    as it is (CURRENT: the one current now); a shim (logs.Logger) stands for the frame's own source and is no extra
    output; any other callable (print, a test's list) stays an extra output, called with the text, as before D23.
    The process's Terminal is started with this frame's identity when none runs (`start`)."""
    if isinstance(given, Emitter):
        return given
    if given is CURRENT:
        return current() if running() else Emitter(source, app=app, kind=kind, fields=fields)
    extras = () if given is None or getattr(given, "liminal_shim", False) else (given,)
    if start and not running():
        terminal_start(Identity(source, kind, app, dict(fields or {})))
    return emitter_for(source, kind=kind, app=app, extras=extras, fields=fields)


def register_legacy(path) -> None:
    """An old text log whose lines this process's shims now write to its process file (logbook.recent follows them
    for the apps' panels)."""
    st = _state()
    if st is None or st.ended or path is None:
        return
    try:
        st.add_legacy(os.path.normcase(str(Path(path).resolve())))
    except (OSError, ValueError):
        pass


def register_secret(value) -> bool:
    """A value masked wherever it appears in a record (redact.register)."""
    return redact.register(value)
