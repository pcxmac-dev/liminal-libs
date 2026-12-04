"""The log's settings (D23 §4.9): plugin-xiu-log's KeyVars, kept in your user environment, changed only by the admin in
Xiu. Read when a process's Terminal starts, and your saved ones again every READ_AGAIN_S (60 s), so a change reaches
every running process within a minute.

For `LIMINAL_LOG_*` alone your saved value wins over the copy a process inherited (Windows copies the saved variables
into a new process's environment, and an old process passes its old copy on), unless the process is pinned:
`LIMINAL_LOG_PINNED=1` in its environment (only the test guard sets it) keeps its own values. Saved values are read
from Windows' user Environment key, REG_EXPAND_SZ expanded (apps.authorization.saved_variables(expand=True)); on Linux
from ~/.liminal/environment (N5 (a): `NAME=value` lines, read only when the file is its owner's alone). They are per
system: never declared to config.UserEnvironment, never read through the link.

| variable | what | default |
|---|---|---|
| LIMINAL_LOG_DIR | the folder | `log/` in the project folder (layout.home()), else ~/LiminalData/log |
| LIMINAL_LOG_LEVELS | `*=info,plugin-ollama=debug@2026-12-04T13:00Z` (`@` ends a raised level) | `*=info` |
| LIMINAL_LOG_FLOOR | `floor=50GiB,margin=5GiB,stop=10GiB,drive=C:` | N1's sizes; the drive C: |
| LIMINAL_LOG_SIZES | `file=8MiB,queue=2048,queue_bytes=2MiB,reserve=256,batch=512,batch_bytes=256KiB,batch_ms=250,sync_s=5,fold_s=60` | as here |
| LIMINAL_LOG_NET | on or off (the shipper's, from T39) | on |
| LIMINAL_LOG_COMPRESS | the store's (T40) | zstd:3 |
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from . import records

PREFIX = "LIMINAL_LOG_"
DIR, LEVELS, FLOOR, SIZES, NET, COMPRESS = (PREFIX + n for n in ("DIR", "LEVELS", "FLOOR", "SIZES", "NET", "COMPRESS"))
PINNED = "LIMINAL_LOG_PINNED"  # not a setting: the test guard's pin (a process keeps its own values)
READ_AGAIN_S = 60.0
GiB, MiB, KiB = 1 << 30, 1 << 20, 1 << 10
# N1 (picked 2026-12-04 under "Claude please auto approve"): the floor 50 GiB, its margin 5 GiB, the stop floor 10 GiB,
# a sync at least every 5 s (errors at once), repeats folded within 60 s below the floor
DEFAULT_FLOOR = {"floor": 50 * GiB, "margin": 5 * GiB, "stop": 10 * GiB}
DEFAULT_SIZES = {"file": 8 * MiB, "queue": 2048, "queue_bytes": 2 * MiB, "reserve": 256, "batch": 512,
                 "batch_bytes": 256 * KiB, "batch_ms": 250, "sync_s": 5, "fold_s": 60, "raised_s": 3600}
# the least each size takes (the T37 review's L7: `file=1` would make a file a batch, `queue=1` drop every info record)
SIZE_LEAST = {"file": 64 * KiB, "queue": 64, "queue_bytes": 64 * KiB, "reserve": 8, "batch": 8, "batch_bytes": 4 * KiB,
              "batch_ms": 10, "sync_s": 1, "fold_s": 1}
_UNITS = {"": 1, "b": 1, "k": KiB, "kb": KiB, "kib": KiB, "m": MiB, "mb": MiB, "mib": MiB, "g": GiB, "gb": GiB,
          "gib": GiB, "t": 1 << 40, "tb": 1 << 40, "tib": 1 << 40}


@dataclass(frozen=True)
class Settings:
    folder: Path
    levels: Mapping[str, tuple[str, float | None]] = field(default_factory=lambda: {"*": ("info", None)})
    floor: int = DEFAULT_FLOOR["floor"]
    margin: int = DEFAULT_FLOOR["margin"]
    stop: int = DEFAULT_FLOOR["stop"]
    drive: str = "C:"
    sizes: Mapping[str, float] = field(default_factory=lambda: dict(DEFAULT_SIZES))
    net: bool = True
    pinned: bool = False

    def size(self, name: str) -> float:
        return self.sizes.get(name, DEFAULT_SIZES[name])

    def threshold(self, source: str, now: float | None = None) -> str:
        """The level below which `source`'s records are not made: its own, else `*`'s; a raised level past its end
        (`@` time, seconds since 1970) falls back to `*`'s, else info."""
        import time

        now = time.time() if now is None else now
        for key in (source, "*"):
            got = self.levels.get(key)
            if got is None:
                continue
            level, until = got
            if until is not None and now >= until:
                continue
            return level
        return "info"

    def lowest(self, now: float | None = None) -> str:
        """The lowest threshold of any source (the root logger's level for the logging bridge)."""
        names = {self.threshold(k, now) for k in self.levels} or {"info"}
        return min(names, key=records.number)


def parse_bytes(text: str) -> int | None:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*", str(text or ""))
    if not m or m.group(2).lower() not in _UNITS:
        return None
    return int(float(m.group(1)) * _UNITS[m.group(2).lower()])


def parse_levels(text: str) -> dict[str, tuple[str, float | None]]:
    """`*=info,plugin-ollama=debug@2026-12-04T13:00Z`: {source: (level, until or None)}; a part that cannot be read
    is left out."""
    out: dict[str, tuple[str, float | None]] = {}
    for part in str(text or "").split(","):
        name, eq, value = part.strip().partition("=")
        if not eq or not name.strip():
            continue
        level, at, until = value.strip().partition("@")
        if level.strip().lower() not in records.NUMBERS and level.strip().lower() not in ("warning", "critical"):
            continue
        ends = None
        if at:
            try:
                when = datetime.fromisoformat(until.strip().replace("Z", "+00:00"))
                ends = (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
            except ValueError:
                continue
        out[name.strip()] = (records.level_of(level), ends)
    out.setdefault("*", ("info", None))
    return out


def _pairs(text: str) -> dict[str, str]:
    out = {}
    for part in str(text or "").split(","):
        k, eq, v = part.strip().partition("=")
        if eq and k.strip():
            out[k.strip().lower()] = v.strip()
    return out


def default_folder() -> Path:
    """`log/` in the project folder (layout.home()), else ~/LiminalData/log."""
    from .. import layout

    root = layout.home()
    return (root / "log") if root is not None else Path.home() / "LiminalData" / "log"


# -- your saved values -------------------------------------------------------------------------------------------------
def linux_saved(path: Path | None = None) -> dict[str, str]:
    """N5 (a): the saved store on Linux, ~/.liminal/environment (`NAME=value` lines; `#` comments), only `LIMINAL_LOG_*`
    names, read only when the file is its owner's alone (0600); {} when it is not there or cannot be read."""
    path = path or Path.home() / ".liminal" / "environment"
    try:
        st = path.stat()
        if os.name != "nt" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            return {}
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {}
    out = {}
    for row in text.splitlines():
        row = row.strip()
        if not row or row.startswith("#"):
            continue
        name, eq, value = row.partition("=")
        name = name.strip()
        if eq and name.startswith(PREFIX):
            out[name] = value.strip().strip('"').strip("'")
    return out


def saved_values() -> dict[str, str]:
    """Your saved `LIMINAL_LOG_*` values on this system ({} when none, or they cannot be read). Never raises."""
    try:
        if os.name == "nt":
            from ..apps.authorization import saved_variables

            return {k: v for k, v in saved_variables(expand=True).items() if k.upper().startswith(PREFIX)}
        return linux_saved()
    except Exception:  # noqa: BLE001 - settings that cannot be read are the defaults
        return {}


def under_pytest(env: Mapping[str, str] | None = None) -> bool:
    """Whether this process is a test run (pytest loaded, or a test running)."""
    import sys

    env = os.environ if env is None else env
    return bool(env.get("PYTEST_CURRENT_TEST")) or "_pytest" in sys.modules


def effective(env: Mapping[str, str] | None = None, saved: Callable[[], Mapping[str, str]] | None = None) -> dict:
    """The `LIMINAL_LOG_*` values this process uses: the saved value over the inherited one, unless pinned."""
    env = os.environ if env is None else env
    own = {k: v for k, v in dict(env).items() if k.upper().startswith(PREFIX)}
    if str(env.get(PINNED) or "").strip() == "1":
        return own
    if saved is None and under_pytest(env):
        return own  # (no test reads your saved values: the T37 review's security M4 and L11)
    try:
        got = dict((saved or saved_values)() or {})
    except Exception:  # noqa: BLE001
        got = {}
    return {**own, **{k: v for k, v in got.items() if v not in (None, "")}}


def read(env: Mapping[str, str] | None = None, saved: Callable[[], Mapping[str, str]] | None = None) -> Settings:
    """The settings now (never raises: what cannot be read is its default)."""
    env_ = os.environ if env is None else env
    values = effective(env_, saved)
    pinned = str(env_.get(PINNED) or "").strip() == "1"
    named = (values.get(DIR) or "").strip()
    try:
        folder = Path(os.path.expandvars(named)).expanduser() if named else default_folder()
        if not folder.is_absolute():  # (a boot task's working folder is System32: a relative folder is the project's)
            folder = default_folder().parent / folder
    except Exception:  # noqa: BLE001
        folder = Path.home() / "LiminalData" / "log"
    s = Settings(folder=folder, pinned=pinned)
    if values.get(LEVELS):
        s = replace(s, levels=parse_levels(values[LEVELS]))
    if values.get(FLOOR):
        p = _pairs(values[FLOOR])
        floor = {k: parse_bytes(p[k]) for k in ("floor", "margin", "stop") if k in p}
        s = replace(s, **{k: v for k, v in floor.items() if v is not None}, drive=p.get("drive") or s.drive)
    if values.get(SIZES):
        sizes = dict(DEFAULT_SIZES)
        for k, v in _pairs(values[SIZES]).items():
            if k in sizes:
                n = parse_bytes(v)
                if n is not None and n > 0:
                    sizes[k] = max(n, SIZE_LEAST.get(k, 1))
        s = replace(s, sizes=sizes)
    if values.get(NET):
        s = replace(s, net=values[NET].strip().lower() not in ("off", "0", "no", "false"))
    return s
