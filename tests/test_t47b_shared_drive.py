"""T47b (1.118.3): Linux appends to no file on another system's drive. The O17 probe
(Desktop/planning/logs/2026-12-07/O17-followups/probe/o_append.md) found O_APPEND over WSL's 9p mount of Windows' drive
(/mnt/c) not atomic across Linux processes (73.6% of four writers' bytes lost) and blind to a Windows writer's appends
(all of them lost); on ext4 nothing was lost. So off Windows a log named there is written as this system's own copy on
its own disk (`logs.own_path`), by every writer of the library (append_only, move_aside, keep, serve's notes, a child's
log, the calls log, the link's error file) and found there by its readers (children.last_lines).

The other system's drive is a folder of the test's own, judged so by a stand-in for `logs._another_systems`; the POSIX
branch runs on Windows through test_log_rotation's `os` stand-in. No process is started, nothing is written outside the
test's folders. Each test fails with its fix undone (the undo runs: Desktop/planning/logs/2026-12-07/T47b/)."""
from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from liminal_libs import logbook, logs
from liminal_libs.machines import children, keep, launch, protocol
from liminal_libs.storage import link as lk
from liminal_libs.storage.link import Link, LinkError
from test_log_rotation import _posix, every_line


@pytest.fixture
def drive(tmp_path, monkeypatch):
    """Windows' drive as Linux sees it (/mnt/c): `tmp_path/mnt/c`, judged another system's; this system's own copies
    under `tmp_path/linux/log/foreign` (the log folder's, as `_own_roots` gives it first). Off Windows: the POSIX
    branch (on Windows, test_log_rotation's stand-in for `os`)."""
    _posix(monkeypatch)
    there = tmp_path / "mnt" / "c"
    there.mkdir(parents=True)

    def another(path) -> bool:  # (links followed, as mounts.foreign judges)
        p = Path(os.path.realpath(path))
        return p == there or there in p.parents

    monkeypatch.setattr(logs, "_another_systems", another)
    monkeypatch.setattr(logs, "_own_roots", lambda: iter([tmp_path / "linux" / "log" / logs.FOREIGN]))
    return there


def own(tmp_path, path) -> Path:
    """Where this system's own copy of `path` is: the file's whole path below the root (links followed; no mount
    table here, so no letter case folded)."""
    full = Path(os.path.realpath(path))
    return tmp_path / "linux" / "log" / logs.FOREIGN / full.relative_to(full.anchor)


def made_on(there: Path) -> list[str]:
    """Everything below the other system's drive."""
    return sorted(str(p.relative_to(there)) for p in there.rglob("*"))


def test_a_log_on_another_systems_drive_is_appended_to_on_this_systems_own_disk(tmp_path, drive):
    """append_only (every appender's open): the bytes land in this system's own copy, nothing on the other drive;
    a path already this system's own is its own copy."""
    log = drive / "Users" / "you" / "store" / "data" / "logs" / "link-linux.log"
    with logs.append_only(log, buffering=0) as f:
        f.write(b"the first line\n")
    with logs.append_only(log, read=True) as f:
        f.write(b"the second line\n")
        f.seek(0)
        assert f.read() == b"the first line\nthe second line\n"
    assert own(tmp_path, log).read_bytes() == b"the first line\nthe second line\n"
    assert made_on(drive) == []
    assert logs.own_path(log) == own(tmp_path, log) and logs.own_path(own(tmp_path, log)) == own(tmp_path, log)
    mine = tmp_path / "linux" / "elsewhere.log"
    assert logs.own_path(mine) == mine


def test_a_full_log_on_another_systems_drive_is_moved_aside_where_it_is_written(tmp_path, drive):
    """move_aside given the name on the other drive moves this system's own copy: every line kept, the moved files
    beside it, nothing on the other drive."""
    log = drive / "data" / "logs" / "serve.log"
    for i in range(60):
        logs.move_aside(log, most=200)
        with logs.append_only(log, buffering=0) as f:
            f.write(b"line %02d of a log named on Windows' drive\n" % i)
    copy = own(tmp_path, log)
    assert len(logs.rotated(copy)) >= 5
    assert every_line(copy) == ["line %02d of a log named on Windows' drive" % i for i in range(60)]
    assert made_on(drive) == []


def test_keeps_notes_and_its_commands_words_on_another_systems_drive_are_kept_here(tmp_path, drive, monkeypatch):
    """keep: its notes, its rotation and its command's handle all use this system's own copy (rotated past its size,
    every line kept); nothing is made on the other drive, not even the log's folder."""
    log = drive / "data" / "platform" / "logs" / "platform-boot.log"
    for i in range(80):
        keep.rotate(log, most=300)
        keep.note(log, f"run {i:02d}")

    class Ran:
        pid, returncode = 4321, 1

        def __init__(self, *a, stderr=None, **kw):
            stderr.write(b"Traceback: the command's words\n")
            stderr.flush()

        def wait(self, timeout=None):
            return 1

    monkeypatch.setattr(keep.subprocess, "Popen", Ran)
    assert keep.run_once(["pythonw.exe"], log) == 1
    copy = own(tmp_path, log)
    lines = every_line(copy)
    assert [logs.parse(x).text for x in lines[:-1]] == [f"keep: run {i:02d}" for i in range(80)]
    assert lines[-1] == "Traceback: the command's words"
    assert len(logs.rotated(copy)) >= 5
    assert made_on(drive) == []


def test_serves_notes_on_another_systems_drive_are_kept_here(tmp_path, drive):
    """serve's notes (launch.note) land in this system's own copy; no folder is made on the other drive."""
    log = drive / "data" / "platform" / "ai" / "ollama" / "logs" / "default.boot.log"
    launch.note(log, "the server did not start: its port is held")
    assert "liminal: serve: the server did not start" in own(tmp_path, log).read_text(encoding="utf-8")
    assert made_on(drive) == []


def test_a_childs_log_on_another_systems_drive_is_written_and_read_here(tmp_path, drive):
    """A child's log (and the calls log, a _Log too) named on the other drive: written as this system's own copy,
    moved aside there past its size, its last lines read from there (children.last_lines, as a plugin's page reads
    them); nothing on the other drive."""
    path = drive / "data" / "platform" / "logs" / "default.log"
    log = children._Log(path, most=300)
    log.open()
    for i in range(100):
        log.write(b"line %03d of a model server\n" % i)
    log.close()
    copy = own(tmp_path, path)
    assert log.path == copy and len(logs.rotated(copy)) >= 5
    assert every_line(copy) == ["line %03d of a model server" % i for i in range(100)]
    assert children.last_lines(path, 3) == ["line %03d of a model server" % i for i in (97, 98, 99)]
    calls = drive / "data" / "platform" / "logs" / protocol.CALLS_LOG
    for i in range(20):
        one = children._Log(calls, 400)
        one.open()
        one.write(b'{"call":%d}\n' % i)
        one.close()
    assert every_line(own(tmp_path, calls)) == ['{"call":%d}' % i for i in range(20)]
    assert made_on(drive) == []


def test_the_link_log_of_a_data_folder_on_another_systems_drive_is_kept_here(tmp_path, drive, monkeypatch):
    """The link's error file: LIMINAL_DB on Windows' drive (the WSL suite's integrator and charts) puts it beside
    liminal.log there by default; it is this system's own copy instead, one file every start appends to, moved past
    its size there; no logs/ folder is made on the other drive."""

    class Ended:
        def __init__(self, args, stderr=None, **kw):
            stderr.write(b"No module named liminal_libs.storage.link (start %d)\n" % len(starts))
            stderr.flush()
            starts.append(1)
            self.stdin, self.stdout = io.BytesIO(), io.BytesIO(b"")

        def kill(self):
            pass

    starts: list = []
    data = drive / "Users" / "you" / "source" / "liminal" / "store" / "data"
    data.mkdir(parents=True)
    before = made_on(drive)  # (the data folder alone)
    monkeypatch.setattr(lk.subprocess, "Popen", Ended)
    monkeypatch.delenv(lk.LOG_VAR, raising=False)
    monkeypatch.setenv("LIMINAL_DB", str(data / "liminal.db"))
    for i in range(3):
        with pytest.raises(LinkError, match=rf"\(start {i}\)"):
            Link.start("pythonw.exe -m liminal_libs.storage.link", name="Windows")
    copy = own(tmp_path, data / "logs" / f"link-{logs._system()}.log")
    text = copy.read_text(encoding="utf-8")
    assert text.count("link: the helper on Windows started by pid") == 3 and "(start 2)" in text
    assert made_on(drive) == before
    monkeypatch.setattr(lk, "LINK_LOG_MAX", 10)
    with pytest.raises(LinkError):
        Link.start("pythonw.exe -m liminal_libs.storage.link", name="Windows")
    moved = logs.rotated(copy)
    assert len(moved) == 1 and moved[0].read_text(encoding="utf-8") == text
    assert not (data / "logs").exists()


def test_the_roots_this_systems_own_copies_go_under(tmp_path, monkeypatch):
    """The log folder's foreign/ first (a test's own under pytest), then ~/.liminal/logs/foreign when the log folder is
    on the other drive too; when both are, the name itself, as 1.118.2 wrote (the T47b review's M1: a file of the
    process's own there was named again by every caller). On Windows nothing is mapped."""
    _posix(monkeypatch)
    there = tmp_path / "mnt" / "c"
    judged = {"there": [there]}

    def another(path) -> bool:
        p = Path(os.path.abspath(path))
        return any(p == d or d in p.parents for d in judged["there"])

    monkeypatch.setattr(logs, "_another_systems", another)
    log = there / "data" / "logs" / "x.log"
    full = Path(os.path.realpath(log))
    rel = full.relative_to(full.anchor)
    assert logs.own_path(log) == logbook.folder() / logs.FOREIGN / rel
    judged["there"].append(Path(os.path.abspath(logbook.folder())))
    assert logs.own_path(log) == Path.home() / ".liminal" / "logs" / logs.FOREIGN / rel
    judged["there"].append(Path(os.path.abspath(Path.home())))
    assert logs.own_path(log) == log
    monkeypatch.setattr(logs, "os", os)  # (Windows: a share seen from it is not judged here)
    if os.name == "nt":
        assert logs.own_path(log) == log
