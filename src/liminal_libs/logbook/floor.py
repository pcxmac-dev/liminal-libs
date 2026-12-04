"""The free-space checks (D23 §4.6, N1, N9): the log thread's own, every 60 s, so the rule holds while Xiu is closed.

- the floor (50 GiB free on the log folder's volume): below it a writer keeps warn and above only, and folds repeats;
- the stop floor (10 GiB): below it only fatal, and one "writing stopped" record;
- back to all only above the floor plus its margin (5 GiB);
- inside WSL the lower of two readings: ext4's own, and the free space of the Windows drive that holds the
  distribution's disk (`/mnt/c` by default; LIMINAL_LOG_FLOOR's `drive=` names another), since that disk grows into a
  file there (§5.5).
Nothing here removes a file: removal is Xiu's, of analyzed segments only (T40)."""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

OK, LOW, STOP = "ok", "low", "stop"


def in_wsl(env=None) -> bool:
    env = os.environ if env is None else env
    if not sys.platform.startswith("linux"):
        return False
    if env.get("WSL_DISTRO_NAME"):
        return True
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        return False


def _existing(path: Path) -> Path:
    path = Path(path)
    for p in (path, *path.parents):
        if p.exists():
            return p
    return path


def free_bytes(folder: Path, drive: str = "C:", wsl: bool | None = None, usage=shutil.disk_usage) -> int | None:
    """The free bytes the floor is judged by: the folder's volume (its nearest existing parent's); inside WSL the
    lower of that and the Windows drive's (`/mnt/<letter>`). None when nothing can be read."""
    readings = []
    try:
        readings.append(usage(str(_existing(folder))).free)
    except OSError:
        pass
    if in_wsl() if wsl is None else wsl:
        letter = (str(drive or "C:").strip().rstrip(":\\/") or "c").lower()[-1:]
        try:
            readings.append(usage(f"/mnt/{letter}").free)
        except OSError:
            pass
    return min(readings) if readings else None


def judge(free: int | None, before: str, floor: int, margin: int, stop: int) -> str:
    """The state now: STOP below the stop floor, LOW below the floor; from LOW or STOP back to OK only above the floor
    plus its margin (between the floor and that, a state stays LOW). An unreadable reading changes nothing."""
    if free is None:
        return before
    if free < stop:
        return STOP
    if free < floor:
        return LOW
    if before != OK and free < floor + margin:
        return LOW
    return OK
