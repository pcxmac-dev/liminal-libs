"""The person's download folders and the one-level search in them (1.114.0, liminal_libs.downloads; the user,
2026-12-03: "... and then searching the computer for the recent download"). Every folder is a tmp folder standing in
for Downloads: no real profile, registry, /proc or Downloads is read, nothing is sent, nothing is started."""
from __future__ import annotations

import builtins
import ctypes
import os
import socket
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from liminal_libs import downloads
from liminal_libs.apps.authorization import PREFERENCE, EnvironmentLogin, Login, Unauthorized
from liminal_libs.downloads import Folder, Refused

NAME = "COTAHIST_D30102026.ZIP"


@pytest.fixture(autouse=True)
def nothing_sent(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a test of the downloads sent something")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def accept(name: str):
    return 8 << 20 if name.upper().startswith("COTAHIST_D") and name.upper().endswith(".ZIP") else None


def _folder(path: Path, origin="windows") -> Folder:
    return Folder(downloads.token_of(path), "Downloads", origin, path, path.is_dir())


def _file(folder: Path, name: str, data: bytes = b"zip", age_days: float = 0.0) -> Path:
    p = folder / name
    p.write_bytes(data)
    t = time.time() - age_days * 86_400
    os.utime(p, (t, t))
    return p


class KeepingLogin(Login):
    """A login that keeps the signed-in person's settings (liminal-login's user login does)."""
    keeps_settings = True

    def __init__(self):
        self.kept: dict = {}

    def user(self):
        return {"name": "someone"}

    def vector(self, name):
        raise Unauthorized("no pairs", 404)

    def setting(self, name):
        return self.kept.get(name)

    def keep_setting(self, name, value, kind=PREFERENCE, label=""):
        self.kept[name] = value
        return {"name": name, "kind": kind}


# -- the folders ------------------------------------------------------------------------------------------------------

def test_windows_known_folder_through_a_stand_in_api_and_its_fallback(tmp_path):
    where = tmp_path / "OneDrive" / "Downloads"
    where.mkdir(parents=True)
    buffer = ctypes.create_unicode_buffer(str(where))
    freed = []

    def get(guid, flags, token, out):
        assert flags == downloads.KF_FLAG_DONT_VERIFY and token is None
        out._obj.value = ctypes.addressof(buffer)
        return 0

    assert downloads.windows_downloads((get, lambda p: freed.append(p.value))) == where
    assert freed == [ctypes.addressof(buffer)]  # the shell's memory given back
    assert downloads.windows_downloads((lambda *a: -2147024894, lambda p: freed.append(p))) is None  # it fails
    home = tmp_path / "home"
    got = downloads.folders(None, env={}, home=home, system="windows", known=lambda: None)
    assert [(f.path, f.origin, f.label) for f in got] == [(home / "Downloads", "home", "Downloads")]
    got = downloads.folders(None, env={}, home=home, system="windows", known=lambda: where)
    assert [(f.path, f.origin, f.exists) for f in got] == [(where, "windows", True)]


def test_xdg_download_dir_from_the_environment_or_user_dirs(tmp_path):
    home = tmp_path / "home"
    conf = home / ".config"
    conf.mkdir(parents=True)
    assert downloads.xdg_downloads({}, home) == home / "Downloads"  # no file: the default
    (conf / "user-dirs.dirs").write_text('# written by xdg-user-dirs-update\nXDG_DESKTOP_DIR="$HOME/Desktop"\n'
                                         'XDG_DOWNLOAD_DIR="$HOME/Baixados"\n')
    assert downloads.xdg_downloads({}, home) == home / "Baixados"
    (conf / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="/data/dl"\n')
    assert downloads.xdg_downloads({}, home) == Path("/data/dl")
    (conf / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/"\n')
    assert downloads.xdg_downloads({}, home) is None  # the specification's "none"
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/From config home"\n')
    assert downloads.xdg_downloads({"XDG_CONFIG_HOME": str(other)}, home) == home / "From config home"
    assert downloads.xdg_downloads({"XDG_DOWNLOAD_DIR": "$HOME/env"}, home) == home / "env"
    got = downloads.folders(None, env={"XDG_DOWNLOAD_DIR": "$HOME/env"}, home=home, system="linux", osrelease="")
    assert [(f.path, f.origin) for f in got] == [(home / "env", "xdg")]


def test_under_wsl_the_windows_users_downloads_when_it_can_be_reached(tmp_path):
    home = tmp_path / "home" / "ana"
    home.mkdir(parents=True)
    root = tmp_path / "mnt"
    users = root / "c" / "Users"
    for name in ("Public", "Default", "Ana"):
        (users / name / "Downloads").mkdir(parents=True)
    env = {"WSL_DISTRO_NAME": "Ubuntu", "USER": "zed"}
    # the Linux user's name, when Windows has a user folder of that name
    assert downloads.wsl_downloads({**env, "USER": "Ana"}, home, mount_root=root) == users / "Ana" / "Downloads"
    # no user folder of that name: the one user folder that has Downloads (Public and Default are not people)
    assert downloads.wsl_downloads(env, home, mount_root=root) == users / "Ana" / "Downloads"
    # WSLENV passing USERPROFILE as a Linux path wins
    profile = tmp_path / "profile"
    (profile / "Downloads").mkdir(parents=True)
    assert downloads.wsl_downloads({**env, "WSLENV": "USERPROFILE/p", "USERPROFILE": str(profile)}, home,
                                   mount_root=root) == profile / "Downloads"
    # detected by osrelease's words too; the automount root read from a stand-in wsl.conf
    conf = f"[automount]\nroot = {root.as_posix()}/\n"
    assert downloads.wsl_downloads({"USER": "x"}, home, osrelease="5.15.167.4-microsoft-standard-WSL2",
                                   wsl_conf=conf) == users / "Ana" / "Downloads"
    # two people: which one cannot be told; none found then (the page says to add it)
    (users / "Bo" / "Downloads").mkdir(parents=True)
    assert downloads.wsl_downloads(env, home, mount_root=root) is None
    assert downloads.wsl_downloads({}, home, osrelease="6.1.0-generic", mount_root=root) is None  # not WSL
    got = downloads.folders(None, env={**env, "USER": "Ana", "XDG_DOWNLOAD_DIR": "$HOME/Downloads"}, home=home,
                            system="linux", mount_root=root)
    assert [(f.origin, f.label) for f in got] == [("xdg", "Downloads"), ("wsl", downloads.WSL_LABEL)]


def test_folders_you_add_are_kept_through_your_login_never_a_file(tmp_path):
    home = tmp_path / "home"
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    where = dict(env={}, home=home, system="windows", known=lambda: None)
    login = KeepingLogin()
    got, kept = downloads.add_folder(login, str(a), **where)
    assert login.kept == {"download-folders": [str(a)]} and "sign-in" in kept
    assert [(f.path, f.origin, f.as_dict()["removable"]) for f in got][1:] == [(a, "you", True)]
    # an environment login (a test's dict): the variable, written into it
    env: dict = {}
    login2 = EnvironmentLogin(env=env)
    got, kept = downloads.add_folder(login2, str(b), **where)
    assert env == {"LIMINAL_DOWNLOAD_FOLDERS": str(b)} and kept == "in the login's variables"
    assert downloads.added(login2) == [b]
    # refused: relative, missing, not a folder, looked in already
    with pytest.raises(Refused, match="full path") as e:
        downloads.add_folder(login, "Downloads", **where)
    assert e.value.status == 400
    with pytest.raises(Refused, match="not a folder") as e:
        downloads.add_folder(login, str(tmp_path / "missing"), **where)
    assert e.value.status == 404
    (tmp_path / "f.txt").write_text("x")
    with pytest.raises(Refused, match="not a folder"):
        downloads.add_folder(login, str(tmp_path / "f.txt"), **where)
    with pytest.raises(Refused, match="already") as e:
        downloads.add_folder(login, str(a), **where)
    assert e.value.status == 409
    # at most FOLDERS_MAX of them
    for i in range(downloads.FOLDERS_MAX - 1):
        (tmp_path / f"m{i}").mkdir()
        downloads.add_folder(login, str(tmp_path / f"m{i}"), **where)
    (tmp_path / "one-more").mkdir()
    with pytest.raises(Refused, match=f"at most {downloads.FOLDERS_MAX}"):
        downloads.add_folder(login, str(tmp_path / "one-more"), **where)
    # removed by an exact match; nothing in it touched
    (a / NAME).write_bytes(b"x")
    got, _ = downloads.remove_folder(login, str(a), **where)
    assert str(a) not in login.kept["download-folders"] and (a / NAME).read_bytes() == b"x"
    with pytest.raises(Refused, match="not a folder you added"):
        downloads.remove_folder(login, str(a), **where)
    with pytest.raises(Refused):
        downloads.keep_added(None, [])


def test_each_folder_once_by_its_real_path(tmp_path):
    home = tmp_path / "home"
    (home / "Downloads").mkdir(parents=True)
    login = KeepingLogin()
    login.kept["download-folders"] = [str(home / "Downloads"), str(home / "Downloads" / ".")]
    got = downloads.folders(login, env={}, home=home, system="windows", known=lambda: home / "Downloads")
    assert len(got) == 1 and got[0].origin == "windows"


# -- the search -------------------------------------------------------------------------------------------------------

def test_one_level_recent_files_its_names_newest_first(tmp_path):
    d = tmp_path / "Downloads"
    d.mkdir()
    _file(d, NAME, age_days=1)
    _file(d, "cotahist_d29102026.zip", age_days=2)  # any case
    _file(d, "COTAHIST_D28102026 (1).ZIP", age_days=3)  # a browser's renaming: accept decides it (manual.match does)
    _file(d, "COTAHIST_D27102026.ZIP", age_days=8)  # older than a week
    _file(d, "COTAHIST_D26102026.ZIP", age_days=6)
    _file(d, "notes.txt")
    (d / "sub").mkdir()
    _file(d / "sub", "COTAHIST_D25102026.ZIP")  # one level only: never found
    folder = _folder(d)
    found, said = downloads.find([folder], accept, now=time.time())
    assert [f.name for f in found] == [NAME, "cotahist_d29102026.zip", "COTAHIST_D28102026 (1).ZIP",
                                       "COTAHIST_D26102026.ZIP"]
    assert said["skipped"]["older"] == 1 and said["looked"][0]["files"] == 7 and said["looked"][0]["matched"] == 5
    assert found[0].token == folder.token and found[0].size == 3 and found[0].path == d / NAME
    found, _ = downloads.find([folder], accept, days=30)
    assert "COTAHIST_D27102026.ZIP" in [f.name for f in found]
    found, said = downloads.find([folder], accept, limit=2)
    assert len(found) == 2 and said["more"] == 2


def test_downloads_under_way_links_and_strangers_are_skipped(tmp_path):
    d = tmp_path / "Downloads"
    d.mkdir()
    _file(d, "COTAHIST_D30102026.ZIP.crdownload")  # Chrome
    _file(d, "COTAHIST_D29102026.ZIP.part")  # Firefox: the part, and the empty final name beside it
    _file(d, "COTAHIST_D29102026.ZIP", b"")
    _file(d, "COTAHIST_D28102026.ZIP", b"x" * 20)
    _file(d, "COTAHIST_D28102026.ZIP.download")  # Safari's still beside it: being written
    _file(d, "COTAHIST_D27102026.ZIP", b"x" * (9 << 20))  # bigger than its kind ever is
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    _file(outside, "COTAHIST_D26102026.ZIP")
    linked = True
    try:
        os.symlink(outside / "COTAHIST_D26102026.ZIP", d / "COTAHIST_D26102026.ZIP")
    except (OSError, NotImplementedError):
        linked = False  # no right to make links here
    junction = False
    if sys.platform == "win32":
        try:
            import _winapi

            _winapi.CreateJunction(str(outside), str(d / "COTAHIST_D25102026.ZIP"))
            junction = True
        except (ImportError, OSError, AttributeError):
            pass
    found, said = downloads.find([_folder(d)], accept)
    assert found == []
    s = said["skipped"]
    assert s["partial"] == 5 and s["big"] == 1
    assert s["link"] == int(linked) + int(junction)


def test_reparse_points_and_cloud_placeholders_by_their_attributes(tmp_path):
    d = tmp_path / "Downloads"
    d.mkdir()
    for n in ("COTAHIST_D30102026.ZIP", "COTAHIST_D29102026.ZIP", "COTAHIST_D28102026.ZIP", "COTAHIST_D27102026.ZIP"):
        _file(d, n)
    attrs = {"COTAHIST_D30102026.ZIP": downloads.REPARSE_POINT, "COTAHIST_D29102026.ZIP": downloads.RECALL_ON_DATA_ACCESS,
             "COTAHIST_D28102026.ZIP": downloads.OFFLINE}

    def stat(path):
        st = os.stat(path, follow_symlinks=False)
        return SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size, st_mtime=st.st_mtime, st_mtime_ns=st.st_mtime_ns,
                               st_file_attributes=attrs.get(os.path.basename(path), 0))

    found, said = downloads.find([_folder(d)], accept, stat=stat)
    assert [f.name for f in found] == ["COTAHIST_D27102026.ZIP"]
    assert said["skipped"]["link"] == 1 and said["skipped"]["cloud"] == 2


def test_a_missing_folder_is_said_not_raised_and_nothing_is_opened(tmp_path, monkeypatch):
    d = tmp_path / "Downloads"
    d.mkdir()
    _file(d, NAME)
    gone = Folder("t", "a folder you added", "you", tmp_path / "gone", False)

    def no(*a, **k):
        raise AssertionError("the search opened a file")

    monkeypatch.setattr(builtins, "open", no)
    monkeypatch.setattr(os, "open", no)
    found, said = downloads.find([gone, _folder(d)], accept)
    monkeypatch.undo()
    assert [f.name for f in found] == [NAME] and said["looked"][0]["error"] == "not there"


def test_a_found_file_is_found_again_before_it_is_imported(tmp_path):
    d = tmp_path / "Downloads"
    d.mkdir()
    p = _file(d, NAME, b"abc")
    folder = _folder(d)
    st = p.stat()
    path, again = downloads.again([folder], folder.token, NAME, st.st_size, st.st_mtime_ns)
    assert path == p and again.st_size == 3
    for token, name, size, mtime, status in ((folder.token, NAME, 4, st.st_mtime_ns, 409),
                                             (folder.token, NAME, 3, st.st_mtime_ns + 1, 409),
                                             ("unknown", NAME, 3, st.st_mtime_ns, 404),
                                             (folder.token, "../" + NAME, 3, st.st_mtime_ns, 400),
                                             (folder.token, "a\\" + NAME, 3, st.st_mtime_ns, 400)):
        with pytest.raises(Refused) as e:
            downloads.again([folder], token, name, size, mtime)
        assert e.value.status == status
    p.unlink()
    with pytest.raises(Refused, match="not there any more") as e:
        downloads.again([folder], folder.token, NAME, 3, st.st_mtime_ns)
    assert e.value.status == 404


def test_a_typed_path_is_a_plain_file_named_in_full(tmp_path):
    p = _file(tmp_path, NAME)
    assert downloads.plain_file(f'  "{p}" ')[0] == p
    for text, status in (("", 400), (NAME, 400), (str(tmp_path / "missing.zip"), 404), (str(tmp_path), 422),
                         ("x" * 600, 400), ("C:\\a\0b", 400)):
        with pytest.raises(Refused) as e:
            downloads.plain_file(text)
        assert e.value.status == status, text
