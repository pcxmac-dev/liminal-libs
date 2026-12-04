"""The user's download folders, and the one-level search in them for the files a manual-only feed wants (1.114.0).

The user, 2026-12-03: "in the case where downloading automatically is forbidden, allow for the plugin tab, to either
download them manually, or to proxy to a browser to allow manually downloading, and then searching the computer for
the recent download". A feed whose source's terms forbid automated collection (sources/manual.py: B3's COTAHIST files)
downloads nothing: its page lists the files it wants as links the person opens in their own browser, which saves them
in its download folder. This module finds them there, and only there:

  - the folders (`folders`): Windows' Downloads known folder (SHGetKnownFolderPath, FOLDERID_Downloads: it follows a
    Downloads moved to OneDrive or another drive), else ~/Downloads; on Linux XDG_DOWNLOAD_DIR (the environment, then
    user-dirs.dirs), else ~/Downloads; under WSL also the Windows user's Downloads when it can be reached; then the
    folders the person added, kept as theirs through the Login interface (a preference pair when their login keeps
    settings, else the variable LIMINAL_DOWNLOAD_FOLDERS through Login.save): never a settings file;
  - the search (`find`): one level of each folder (never a subfolder), files changed in the last few days whose names
    the feed accepts, a browser's renaming taken ("COTAHIST_D30102026 (1).ZIP"); names and stat only, nothing opened.
    Skipped: a download still under way (.crdownload, .part, ... or the empty name beside one), a link or junction or
    any reparse point, a cloud placeholder (reading it would make OneDrive download it), anything not a plain file,
    anything whose real path leaves the folder, and a file bigger than its kind's cap;
  - a found file found again before it is imported (`again`: the same folder, name, size and change time), and a
    path the person typed (`plain_file`: absolute, a plain file, no link).

Every fact of the machine can be handed in (`env`, `home`, `system`, `known`/`api`, `osrelease`, `wsl_conf`,
`mount_root`, `stat`), so a test reads no real profile, registry, /proc or Downloads. Nothing here writes a file of
the person's, and no path or file name is ever logged: the answers go to this computer's pages alone.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat as stat_mod
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

PAIR, VARIABLE = "download-folders", "LIMINAL_DOWNLOAD_FOLDERS"  # where the folders a person added are kept
FOLDERS_MAX, FOUND_MAX = 8, 100  # folders a person may add; files a search answers (the rest counted)
RECENT_DAYS = 7  # a search's default: files changed in the last week
PATH_MAX = 512  # a typed path or folder at most (characters)
PARTIAL = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp")  # a download still under way
SIBLINGS = (".part", ".crdownload", ".download")  # beside a final name, it is still being written (Firefox)
FOLDERID_DOWNLOADS = "{374DE290-123F-4565-9164-39C4925E467B}"
KF_FLAG_DONT_VERIFY = 0x4000
# st_file_attributes (Windows): a reparse point (link, junction, a cloud file's), and a cloud placeholder's marks
REPARSE_POINT, OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS = 0x400, 0x1000, 0x40000, 0x400000
CLOUD = OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS
WSL_NOT_USERS = frozenset({"public", "default", "default user", "all users"})
WSL_LABEL = "Windows' Downloads (from Linux)"


class Refused(Exception):
    """What a page is answered when a download folder, a found file or a file to import is refused: words, and an
    HTTP status (400 malformed, 404 gone, 409 changed or not now, 413 too big, 422 not its file, 507 no room)."""

    def __init__(self, words: str, status: int = 422):
        super().__init__(words)
        self.words = str(words)
        self.status = int(status)


@dataclass(frozen=True)
class Folder:
    """A folder looked in: its token (the page names it by this, never by its path), its label, where it came from
    (windows, xdg, home, wsl, you), its path, and whether it is there."""
    token: str
    label: str
    origin: str
    path: Path
    exists: bool

    def as_dict(self) -> dict:
        return {"token": self.token, "label": self.label, "origin": self.origin, "path": str(self.path),
                "exists": self.exists, "removable": self.origin == "you"}


@dataclass(frozen=True)
class Found:
    """A file found: the folder's token and label, its name, size and change time (ns). `path` stays in the server."""
    token: str
    where: str
    name: str
    size: int
    mtime_ns: int
    path: Path


def token_of(path) -> str:
    """A folder's token: its real path's sha256 (as this system compares paths), the first 16 hex digits."""
    real = os.path.normcase(os.path.realpath(str(path)))
    return hashlib.sha256(real.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _real(path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _system() -> str:
    if sys.platform == "win32":
        return "windows"
    return "linux" if sys.platform.startswith("linux") else "other"


# -- the folders ------------------------------------------------------------------------------------------------------

def _guid(text: str):
    import ctypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16), ("Data3", ctypes.c_uint16),
                    ("Data4", ctypes.c_ubyte * 8)]

    u = uuid.UUID(text)
    g = GUID()
    g.Data1, g.Data2, g.Data3 = u.time_low, u.time_mid, u.time_hi_version
    for i, b in enumerate(u.bytes[8:]):
        g.Data4[i] = b
    return g


def windows_downloads(api=None) -> Path | None:
    """The Downloads known folder (SHGetKnownFolderPath, FOLDERID_Downloads, KF_FLAG_DONT_VERIFY), wherever the person
    moved it; None when it cannot be told. `api`: (SHGetKnownFolderPath, CoTaskMemFree), a test's stand-ins; without
    it, shell32's and ole32's on Windows, and None anywhere else."""
    import ctypes

    if api is None:
        if sys.platform != "win32":
            return None
        try:
            get = ctypes.windll.shell32.SHGetKnownFolderPath
            get.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            get.restype = ctypes.c_long
            free = ctypes.windll.ole32.CoTaskMemFree
            free.argtypes = [ctypes.c_void_p]
            free.restype = None
        except (AttributeError, OSError):
            return None
    else:
        get, free = api
    out = ctypes.c_void_p()
    try:
        hr = get(ctypes.byref(_guid(FOLDERID_DOWNLOADS)), KF_FLAG_DONT_VERIFY, None, ctypes.byref(out))
    except (OSError, ValueError, TypeError):
        return None
    try:
        if hr != 0 or not out.value:
            return None
        text = ctypes.wstring_at(out.value)
        return Path(text) if text else None
    finally:
        if out.value:
            free(out)


def _xdg(env: Mapping[str, str], home: Path) -> tuple[Path | None, str]:
    """XDG_DOWNLOAD_DIR: (the folder, "xdg") from the environment or user-dirs.dirs; (None, "xdg") when it says none
    ("$HOME/" alone, or a relative path); (home/Downloads, "home") when neither says."""
    def value_of(raw: str) -> Path | None:
        raw = raw.strip()
        if len(raw) >= 2 and raw[0] == raw[-1] == '"':
            raw = raw[1:-1]
        if raw in ("$HOME", "$HOME/", "${HOME}", "${HOME}/"):
            return None  # the specification's "no such folder"
        for prefix in ("$HOME/", "${HOME}/"):
            if raw.startswith(prefix):
                return home / raw[len(prefix):]
        return Path(raw) if raw.startswith("/") else None

    given = env.get("XDG_DOWNLOAD_DIR")
    if given:
        return value_of(given), "xdg"
    config = Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "user-dirs.dirs"
    try:
        text = config.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^XDG_DOWNLOAD_DIR\s*=\s*(.+)$", line)
        if m:
            return value_of(m.group(1)), "xdg"
    return home / "Downloads", "home"


def xdg_downloads(env: Mapping[str, str], home: Path) -> Path | None:
    """The XDG download folder (see _xdg); None when the person's settings say there is none."""
    return _xdg(env, home)[0]


def _is_wsl(env: Mapping[str, str], osrelease: str | None) -> bool:
    if env.get("WSL_DISTRO_NAME"):
        return True
    if osrelease is None:
        try:
            osrelease = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8", errors="replace")
        except OSError:
            osrelease = ""
    return "microsoft" in osrelease.lower()


def _automount_root(wsl_conf: str | None) -> str:
    """/etc/wsl.conf's [automount] root (default /mnt/), ending in /."""
    if wsl_conf is None:
        try:
            wsl_conf = Path("/etc/wsl.conf").read_text(encoding="utf-8", errors="replace")
        except OSError:
            wsl_conf = ""
    section, root = "", "/mnt/"
    for line in wsl_conf.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
        elif section == "automount" and "=" in line:
            k, v = (x.strip() for x in line.split("=", 1))
            if k.lower() == "root" and v:
                root = v.strip('"').strip("'")
    return root if root.endswith("/") else root + "/"


def wsl_downloads(env: Mapping[str, str], home: Path, *, osrelease: str | None = None, wsl_conf: str | None = None,
                  mount_root: str | Path | None = None) -> Path | None:
    """Under WSL, the Windows user's Downloads when it can be reached: USERPROFILE passed by WSLENV (a Linux path),
    then <root>c/Users/<the Linux user>/Downloads, then the one user folder under <root>c/Users that has one; None
    outside WSL and when none is found (the page says to add it as a folder)."""
    if not _is_wsl(env, osrelease):
        return None
    root = Path(str(mount_root)) if mount_root is not None else Path(_automount_root(wsl_conf))
    tried: list[Path] = []
    profile = env.get("USERPROFILE") or ""
    if "USERPROFILE" in (env.get("WSLENV") or "") and profile and Path(profile).is_absolute():
        tried.append(Path(profile) / "Downloads")
    user = env.get("USER") or env.get("LOGNAME") or home.name
    if user:
        tried.append(root / "c" / "Users" / user / "Downloads")
    for p in tried:
        try:
            if p.is_dir():
                return p
        except OSError:
            continue
    users = root / "c" / "Users"
    try:
        found = [d / "Downloads" for d in users.iterdir()
                 if d.name.lower() not in WSL_NOT_USERS and (d / "Downloads").is_dir()]
    except OSError:
        return None
    return found[0] if len(found) == 1 else None


def added(login) -> list[Path]:
    """The folders the person added, read through their login: the preference pair `download-folders` (a JSON list)
    when their login keeps settings, else the variable LIMINAL_DOWNLOAD_FOLDERS (split on os.pathsep). [] with no
    login, or when it cannot say."""
    if login is None:
        return []
    from .apps.authorization import keeps

    try:
        if keeps(login):
            value = login.setting(PAIR)
            items = value if isinstance(value, list) else []
        else:
            items = (login.variables([VARIABLE]).get(VARIABLE) or "").split(os.pathsep)
    except Exception:  # noqa: BLE001 - a login that cannot say: no folders of the person's
        return []
    return [Path(x.strip()) for x in items if isinstance(x, str) and x.strip()][:FOLDERS_MAX]


def kept_where(login) -> str:
    """Where the folders a person adds are kept, in words (said on the page before anything is added)."""
    from .apps.authorization import EnvironmentLogin, keeps

    if login is None:
        return "nowhere: no login here"
    if keeps(login):
        return "with your sign-in (your login keeps them)"
    if isinstance(login, EnvironmentLogin) and login.env is None:
        return ("in your user environment variables (LIMINAL_DOWNLOAD_FOLDERS)" if os.name == "nt"
                else "in this process's environment only, until it ends (LIMINAL_DOWNLOAD_FOLDERS)")
    return "in your login's variables (LIMINAL_DOWNLOAD_FOLDERS)"


def keep_added(login, paths: list[Path]) -> str:
    """The person's folders kept through their login (the pair when it keeps settings, else Login.save of the
    variable); where, in words. Refused (409) when the login keeps nothing."""
    from .apps.authorization import PREFERENCE, Unauthorized, keeps

    if login is None:
        raise Refused("there is no login here to keep your folders with", 409)
    values = [str(p) for p in paths]
    try:
        if keeps(login):
            login.keep_setting(PAIR, values, PREFERENCE, "Folders Liminal looks in for files you downloaded")
            return "with your sign-in (your login keeps them)"
        where = login.save(VARIABLE, os.pathsep.join(values) if values else None)
        return f"in {where}"
    except Unauthorized as e:
        raise Refused(f"your folders could not be kept: {e}", 409) from None


def folders(login=None, *, env: Mapping[str, str] | None = None, home: Path | None = None, system: str | None = None,
            known: Callable[[], Path | None] | None = None, osrelease: str | None = None, wsl_conf: str | None = None,
            mount_root: str | Path | None = None) -> list[Folder]:
    """The folders a search looks in, each once (by its real path), in order: the system's Downloads, the Windows
    user's from WSL, then the person's own (`login`)."""
    env = os.environ if env is None else env
    home = Path.home() if home is None else Path(home)
    system = system or _system()
    rows: list[tuple[Path, str, str]] = []
    if system == "windows":
        p = (known or windows_downloads)()
        rows.append((p, "Downloads", "windows") if p else (home / "Downloads", "Downloads", "home"))
    elif system == "linux":
        p, origin = _xdg(env, home)
        if p is not None:
            rows.append((p, "Downloads", origin))
        w = wsl_downloads(env, home, osrelease=osrelease, wsl_conf=wsl_conf, mount_root=mount_root)
        if w is not None:
            rows.append((w, WSL_LABEL, "wsl"))
    else:
        rows.append((home / "Downloads", "Downloads", "home"))
    rows += [(p, "a folder you added", "you") for p in added(login)]
    out: list[Folder] = []
    seen: set[str] = set()
    for path, label, origin in rows:
        real = _real(path)
        if real in seen:
            continue
        seen.add(real)
        try:
            exists = path.is_dir()
        except OSError:
            exists = False
        out.append(Folder(token_of(path), label, origin, path, exists))
    return out


def _clean_path(text, what: str) -> Path:
    text = str(text if text is not None else "").strip().strip('"')
    if not text or "\0" in text or len(text) > PATH_MAX:
        raise Refused(f"give the full path of {what} (at most {PATH_MAX} characters)", 400)
    p = Path(os.path.expanduser(text))
    if not p.is_absolute():
        raise Refused(f"give the full path of {what}, from the drive or / (not one relative to somewhere)", 400)
    return p


def add_folder(login, text, **where) -> tuple[list[Folder], str]:
    """A folder the person adds: an absolute path to a folder that is there, not looked in already, at most
    FOLDERS_MAX of theirs; kept through their login. (the folders now, where they are kept, in words)"""
    p = _clean_path(text, "a folder")
    try:
        if not p.is_dir():
            raise Refused("that is not a folder on this computer (or it cannot be reached)", 404)
    except OSError:
        raise Refused("that folder cannot be reached", 404) from None
    mine = added(login)
    if len(mine) >= FOLDERS_MAX:
        raise Refused(f"at most {FOLDERS_MAX} folders of yours: remove one first", 409)
    if _real(p) in {_real(f.path) for f in folders(login, **where)}:
        raise Refused("that folder is looked in already", 409)
    kept = keep_added(login, [*mine, p])
    return folders(login, **where), kept


def remove_folder(login, text, **where) -> tuple[list[Folder], str]:
    """A folder of the person's no longer looked in (an exact match of one they added); nothing in it is touched."""
    p = _clean_path(text, "a folder")
    mine = added(login)
    left = [x for x in mine if str(x) != str(p)]
    if len(left) == len(mine):
        raise Refused("that is not a folder you added", 404)
    kept = keep_added(login, left)
    return folders(login, **where), kept


# -- the search -------------------------------------------------------------------------------------------------------

def _attributes(st) -> int:
    return int(getattr(st, "st_file_attributes", 0) or 0)


def _lstat(path):
    return os.stat(path, follow_symlinks=False)


def find(found_in: list[Folder], accept: Callable[[str], object], *, days: int = RECENT_DAYS,
         now: float | None = None, limit: int = FOUND_MAX, stat: Callable | None = None) -> tuple[list[Found], dict]:
    """The files in one level of each folder whose names `accept` takes, changed in the last `days`, newest first (at
    most `limit`, the rest counted). `accept(name)` answers falsy for a name not wanted, else True or the kind's cap
    in bytes (a bigger file is skipped as "big"). Names and stat only: nothing is opened or read. The said dict:
    {"looked": [{folder, where, files, matched, error}], "skipped": {reason: n}, "more": n}."""
    stat = stat or _lstat
    now = time.time() if now is None else now
    cutoff = now - max(1, int(days)) * 86_400
    skipped = {"partial": 0, "link": 0, "cloud": 0, "older": 0, "big": 0, "other": 0}
    looked: list[dict] = []
    out: list[Found] = []
    for f in found_in:
        row = {"folder": f.token, "where": f.label, "files": 0, "matched": 0, "error": ""}
        looked.append(row)
        if not f.exists:
            row["error"] = "not there"
            continue
        try:
            with os.scandir(f.path) as it:
                entries = list(it)
        except OSError as e:
            row["error"] = f"cannot be listed ({type(e).__name__})"
            continue
        folder_real = _real(f.path)
        names = {e.name.lower() for e in entries}
        for entry in entries:
            name = entry.name
            row["files"] += 1
            lower = name.lower()
            partial = next((s for s in PARTIAL if lower.endswith(s)), None)
            if partial is not None:
                if accept(name[: -len(partial)]):
                    skipped["partial"] += 1
                continue
            cap = accept(name)
            if not cap:
                continue
            row["matched"] += 1
            try:
                if entry.is_symlink() or (getattr(entry, "is_junction", None) and entry.is_junction()):
                    skipped["link"] += 1
                    continue
                st = stat(entry.path)
            except OSError:
                skipped["other"] += 1
                continue
            attrs = _attributes(st)
            if attrs & REPARSE_POINT or stat_mod.S_ISLNK(st.st_mode):
                skipped["link"] += 1
                continue
            if attrs & CLOUD:
                skipped["cloud"] += 1
                continue
            if not stat_mod.S_ISREG(st.st_mode):
                skipped["other"] += 1
                continue
            if st.st_size == 0 or any(lower + s in names for s in SIBLINGS):
                skipped["partial"] += 1  # still being written
                continue
            if st.st_mtime < cutoff:
                skipped["older"] += 1
                continue
            if cap is not True and isinstance(cap, int) and st.st_size > cap:
                skipped["big"] += 1
                continue
            if os.path.dirname(_real(entry.path)) != folder_real:
                skipped["link"] += 1  # its real path leaves the folder
                continue
            out.append(Found(f.token, f.label, name, int(st.st_size), int(st.st_mtime_ns), Path(entry.path)))
    out.sort(key=lambda x: (-x.mtime_ns, x.name))
    more = max(0, len(out) - limit)
    return out[:limit], {"looked": looked, "skipped": skipped, "more": more}


def _plain_name(name) -> str:
    name = str(name or "")
    if not name or name in (".", "..") or any(c in name for c in "/\\\0:") or Path(name).name != name:
        raise Refused("not a file's name", 400)
    return name


def _check_plain(path: Path, st) -> None:
    attrs = _attributes(st)
    if stat_mod.S_ISLNK(st.st_mode) or attrs & REPARSE_POINT:
        raise Refused("that is a link or a junction: give the file itself", 422)
    if attrs & CLOUD:
        raise Refused("that file is only in the cloud: open it once so it is on this computer, then import it", 409)
    if not stat_mod.S_ISREG(st.st_mode):
        raise Refused("that is not a file", 422)


def again(found_in: list[Folder], token: str, name: str, size: int, mtime_ns: int) -> tuple[Path, os.stat_result]:
    """A file a search found, found again before it is imported: in the folder of that token, of that name, size and
    change time, still a plain file there. Refused when the folder is no longer looked in (404), the file is gone
    (404), changed (409), or no longer plain."""
    name = _plain_name(name)
    folder = next((f for f in found_in if f.token == str(token)), None)
    if folder is None:
        raise Refused("that folder is not looked in any more: find your downloads again", 404)
    path = folder.path / name
    try:
        st = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        raise Refused("that file is not there any more: find your downloads again", 404) from None
    except OSError as e:
        raise Refused(f"that file cannot be read ({type(e).__name__})", 409) from None
    _check_plain(path, st)
    if int(st.st_size) != int(size) or int(st.st_mtime_ns) != int(mtime_ns):
        raise Refused("that file changed since it was found: find your downloads again", 409)
    if os.path.dirname(_real(path)) != _real(folder.path):
        raise Refused("that file is not in the folder it was found in", 409)
    return path, st


def plain_file(text) -> tuple[Path, os.stat_result]:
    """A path the person typed: absolute, there, a plain file (no link, junction, reparse point or cloud
    placeholder). Not limited to the download folders: the person named it."""
    p = _clean_path(text, "the file")
    try:
        st = os.stat(p, follow_symlinks=False)
    except FileNotFoundError:
        raise Refused("there is no file at that path", 404) from None
    except OSError as e:
        raise Refused(f"that path cannot be read ({type(e).__name__})", 409) from None
    _check_plain(p, st)
    return p, st
