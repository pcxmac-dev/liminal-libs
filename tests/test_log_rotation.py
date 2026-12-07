"""T47 (1.115.1; the user: "Keep all logs until an agent analyzes them"): every rotation keeps every file. A full log
moves to a new dated name (`<stem>.<UTC end>.<suffix>`) by a rename that never replaces a file, and is never cut; the
numbered files of before (liminal.log.1 to .5) are left as they are; the link helper's error output lands in a named
file; the readers follow the new names. Each test here fails against the rotation of 1.115.0."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import pytest

from liminal_libs import logs
from liminal_libs.machines import children, keep, protocol
from liminal_libs.storage import link as lk
from liminal_libs.storage.link import Link, LinkError

DATED = re.compile(r"^(?P<stem>.+)\.\d{8}T\d{6}\.\d{6}Z(?:-\d+)?(?P<suffix>\.log)$")


class _TextLog:
    """A text log rotated as 1.115.1's Logger rotated liminal.log: each line appended in one step (logs.append_only),
    the file moved aside past LOG_MAX_BYTES (logs.move_aside, `most`), a file that cannot be moved tried again RETRY_S
    later. 1.116.0 (D23, T37): Logger is a shim writing the process's records and no file, so the move's guarantees
    are tested through this writer; the text files that stay (a child's log, the calls log, a keeper's log, the link
    helper's error file) move by the same logs.move_aside."""

    def __init__(self, path, source: str):
        self.path, self.source = path, source
        self._retry_at = float("-inf")

    def __call__(self, msg: str) -> None:
        self.write(msg)

    def write(self, msg: str, console: bool = True) -> None:  # noqa: ARG002 - (Logger's signature)
        self._rotate()
        with logs.append_only(self.path, buffering=0) as f:
            f.write(logs.as_bytes(logs.line(self.source, msg) + "\n"))

    def _rotate(self) -> None:
        try:
            if self.path.stat().st_size < logs.LOG_MAX_BYTES:
                return
        except OSError:
            return
        if logs._clock() < self._retry_at:
            return
        if logs.move_aside(self.path, most=logs.LOG_MAX_BYTES) is None:
            try:
                full = self.path.stat().st_size >= logs.LOG_MAX_BYTES
            except OSError:
                full = False
            if full:
                self._retry_at = logs._clock() + logs.RETRY_S


def every_line(path) -> list[str]:
    """Every line of a log and of every file it was moved to, the oldest first."""
    out: list[str] = []
    for file in reversed(logs.files_of(path)):
        out += file.read_text(encoding="utf-8").splitlines()
    return out


def numbered(path, n: int = 5) -> dict:
    """The numbered files of before 1.115.1 (`<log>.1` newest), as a rotation of 1.115.0 left them."""
    made = {}
    for i in range(1, n + 1):
        older = path.with_name(f"{path.name}.{i}")
        older.write_bytes(f"from before T47, file {i}\n".encode() * 3)
        made[older] = older.read_bytes()
    return made


def test_the_log_pushed_past_its_size_many_times_loses_no_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 400)
    path = tmp_path / "logs" / "liminal.log"
    path.parent.mkdir()
    before = numbered(path)
    log = _TextLog(path, source="t47")
    for i in range(300):
        log(f"line {i:04d}")
    capsys.readouterr()
    said = [logs.parse(line).text for line in every_line(path) if "from before T47" not in line]
    assert said == [f"line {i:04d}" for i in range(300)]  # every line, once, in order
    moved = logs.rotated(path)
    assert len(moved) > 20 and all(DATED.match(p.name).group("stem") == "liminal" for p in moved[:-5])
    assert {p: p.read_bytes() for p in before} == before  # the numbered files of before: untouched
    assert moved[-5:] == [path.with_name(f"liminal.log.{i}") for i in range(1, 6)]  # and read as the oldest
    assert logs.LOG_KEEP == 5  # (a name liminal-charts imports; it caps nothing now)


def test_two_writers_that_rotate_one_log_lose_no_line(tmp_path, monkeypatch, capsys):
    """Two processes' Loggers on one file (charts and the integrator on liminal.log), each rotating it as it passes its
    size: every line of both is kept."""
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 300)
    path = tmp_path / "liminal.log"
    one, two = _TextLog(path, source="one"), _TextLog(path, source="two")
    for i in range(150):
        one(f"one {i:03d}")
        two(f"two {i:03d}")
    capsys.readouterr()
    said = [logs.parse(line).text for line in every_line(path)]
    assert said == [f"{who} {i:03d}" for i in range(150) for who in ("one", "two")]


def test_a_move_never_replaces_a_file_and_the_one_that_loses_a_race_writes_on(tmp_path, capsys):
    path = tmp_path / "liminal.log"
    at = datetime(2026, 12, 4, 9, 15, 30, 123456, tzinfo=timezone.utc)
    taken = logs.moved_name(path, at)
    assert taken.name == "liminal.20261204T091530.123456Z.log"
    taken.write_bytes(b"another process moved its log there in this very microsecond\n")
    path.write_bytes(b"this log's lines\n")
    moved = logs.move_aside(path, at)
    assert moved.name == "liminal.20261204T091530.123456Z-1.log" and moved.read_bytes() == b"this log's lines\n"
    assert taken.read_bytes() == b"another process moved its log there in this very microsecond\n"
    assert not path.exists()
    # the second of two processes that saw the log full at once: it is gone already, nothing is moved, it writes on
    assert logs.move_aside(path, at) is None
    _TextLog(path, source="late")("written on")
    capsys.readouterr()
    assert logs.parse(path.read_text(encoding="utf-8")).text == "written on"
    assert logs.rotated(path) == [moved, taken]


def test_a_held_log_is_written_on_and_moved_later(tmp_path, monkeypatch, capsys):
    """A log another process holds open as it passes its size (Windows moves no file held open) is written on,
    never cut, and moved at a later line."""
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 100)
    path = tmp_path / "liminal.log"
    path.write_bytes(b"x" * 120 + b"\n")
    real, held, now = logs._rename_new, [True], [0.0]

    def rename(source, target):
        if held[0]:
            raise PermissionError("another process holds it")
        real(source, target)
    monkeypatch.setattr(logs, "_rename_new", rename)
    monkeypatch.setattr(logs, "_clock", lambda: now[0])
    log = _TextLog(path, source="t47")
    log("while it is held")
    assert path.read_text(encoding="utf-8").startswith("x" * 120) and logs.rotated(path) == []
    held[0] = False
    now[0] += logs.RETRY_S  # (tried again RETRY_S later)
    log("once it is free")
    capsys.readouterr()
    moved = logs.rotated(path)
    assert len(moved) == 1 and moved[0].read_text(encoding="utf-8").startswith("x" * 120)
    assert "while it is held" in moved[0].read_text(encoding="utf-8")
    assert logs.parse(path.read_text(encoding="utf-8")).text == "once it is free"


def test_a_boot_log_kept_by_keep_loses_no_line(tmp_path):
    log = tmp_path / "default.boot.log"
    before = numbered(log, 1)
    for i in range(200):
        keep.rotate(log, most=300)
        keep.note(log, f"run {i:03d}")
    said = [logs.parse(line).text for line in every_line(log) if "from before T47" not in line]
    assert said == [f"keep: run {i:03d}" for i in range(200)]
    assert {p: p.read_bytes() for p in before} == before
    assert all(DATED.match(p.name).group("stem") == "default.boot" for p in logs.rotated(log)[:-1])


def test_a_childs_log_pushed_past_its_size_many_times_loses_no_line(tmp_path):
    path = tmp_path / "default.log"
    before = numbered(path, 1)
    log = children._Log(path, most=300)
    log.open()
    for i in range(300):
        log.write(b"line %04d of a model server\n" % i)
    log.close()
    said = [line for line in every_line(path) if "from before T47" not in line]
    assert said == [f"line {i:04d} of a model server" for i in range(300)]
    assert {p: p.read_bytes() for p in before} == before


def test_the_calls_log_loses_no_line(tmp_path):
    """The calls log, written as protocol.py writes it: a _Log opened, written and closed for each call."""
    path = tmp_path / "logs" / protocol.CALLS_LOG
    for i in range(300):
        log = children._Log(path, 400)
        log.open()
        log.write(b'{"call":%d}\n' % i)
        log.close()
    assert every_line(path) == ['{"call":%d}' % i for i in range(300)]
    assert len(logs.rotated(path)) > 5


def test_the_link_helpers_error_output_lands_in_a_named_file_that_outlives_the_link(tmp_path, monkeypatch):
    """Before, it went to a file with no name, gone when the link closed (unless LIMINAL_LINK_LOG named one)."""
    import io

    class Ended:
        """A helper that wrote why to its standard error and ended: nothing on its output."""

        def __init__(self, args, stderr=None, **kw):
            stderr.write(b"C:\\app\\.venv\\Scripts\\pythonw.exe: No module named liminal_libs.storage.link\n")
            stderr.flush()
            self.stdin, self.stdout = io.BytesIO(), io.BytesIO(b"")

        def kill(self):
            pass

    monkeypatch.setattr(lk.subprocess, "Popen", Ended)
    monkeypatch.delenv(lk.LOG_VAR, raising=False)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("LIMINAL_DB", str(data / "liminal.db"))
    with pytest.raises(LinkError, match="No module named"):
        Link.start("pythonw.exe -m liminal_libs.storage.link", cwd=str(data), name="Windows")
    files = [p for p in (data / "logs").iterdir() if not p.name.startswith(".")]  # beside liminal.log
    assert [p.name for p in files] == [f"link-{logs._system()}.log"]
    assert b"No module named liminal_libs.storage.link" in files[0].read_bytes()
    # a second start: appended to the same file, what the first wrote kept as it is
    first = files[0].read_bytes()
    with pytest.raises(LinkError):
        Link.start("pythonw.exe -m liminal_libs.storage.link", cwd=str(data), name="Windows")
    assert files[0].read_bytes().startswith(first) and len(files[0].read_bytes()) > len(first)
    # one that could not be started at all says so in its file
    monkeypatch.setattr(lk.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(OSError("no such program")))
    with pytest.raises(LinkError, match="could not be started"):
        Link.start("missing.exe", log_dir=tmp_path / "elsewhere")
    said = [p.read_text(encoding="utf-8") for p in (tmp_path / "elsewhere").iterdir() if not p.name.startswith(".")]
    assert len(said) == 1 and "link: the helper could not be started (missing.exe): no such program" in said[0]
    # LIMINAL_LINK_LOG still names one, appended to
    named = tmp_path / "named.log"
    named.write_bytes(b"kept\n")
    monkeypatch.setenv(lk.LOG_VAR, str(named))
    with pytest.raises(LinkError):
        Link.start("missing.exe", log_dir=tmp_path / "unused")
    assert named.read_bytes().startswith(b"kept\n") and b"could not be started" in named.read_bytes()
    assert not (tmp_path / "unused").exists()


def test_the_tail_of_a_log_follows_the_newest_moved_file(tmp_path, monkeypatch, capsys):
    """`logs.tail` (an app's log panel) and `children.last_lines` read on from the file the log was just moved to."""
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 200)
    path = tmp_path / "liminal.log"
    log = _TextLog(path, source="t47")
    for i in range(40):
        log(f"line {i:02d}")
    capsys.readouterr()
    assert logs.move_aside(path) is not None  # moved a moment ago, nothing written since
    assert [logs.parse(line).text for line in logs.tail(path, 3)] == ["line 37", "line 38", "line 39"]
    assert [logs.parse(line).text for line in children.last_lines(path, 3)] == ["line 37", "line 38", "line 39"]
    log("line 40")
    capsys.readouterr()
    assert [logs.parse(line).text for line in logs.tail(path, 3)] == ["line 38", "line 39", "line 40"]
    assert [logs.parse(line).text for line in logs.tail(path, 41)] == [f"line {i:02d}" for i in range(41)]


# -- the T47 review's fixes (1.115.1): each test fails with its fix undone ---------------------------------------------
WINDOWS = os.name == "nt"


class _PosixOs:
    """`os` as logs' POSIX branch sees it (its name 'posix'), the real calls beneath (NTFS has hard links too); POSIX's
    rename replaces, as Windows' does not. `link`/`unlink` stand in where given. Linux's renameat2 is left out by the
    tests that use it (`_renameat2` False), so the link-and-unlink fallback is what runs, on every system."""

    name = "posix"

    def __init__(self, real, link=None, unlink=None):
        self._real, self._link, self._unlink = real, link, unlink

    def __getattr__(self, attr):
        return getattr(self._real, attr)

    def link(self, src, dst):
        return (self._link or self._real.link)(src, dst)

    def unlink(self, path):
        return (self._unlink or self._real.unlink)(path)

    def rename(self, src, dst):
        return self._real.replace(src, dst)


def _posix(monkeypatch, **kw):
    monkeypatch.setattr(logs, "os", _PosixOs(os, **kw))
    monkeypatch.setattr(logs, "_renameat2", lambda source, target: False)


def test_two_posix_rotators_never_remove_the_fresh_log_nor_name_one_file_twice(tmp_path, monkeypatch, capsys):
    """B1 (P1): B has linked the full log to its new name and pauses before its unlink; A, rotating the same log,
    waits for B (the rotation lock), then finds it moved and writes on; a line written meanwhile is kept. Without the
    lock A linked and unlinked, a fresh log was made, and B's unlink removed it with its line."""
    import threading
    import time

    path = tmp_path / "liminal.log"
    path.write_bytes(b"x" * 200 + b"\n")
    b_linked, go_on = threading.Event(), threading.Event()

    def link(src, dst):
        os.link(src, dst)
        if threading.current_thread().name == "B":
            b_linked.set()  # B made its new name and pauses before it removes the old one
            go_on.wait(5)

    _posix(monkeypatch, link=link)
    got = {}
    b = threading.Thread(name="B", target=lambda: got.setdefault(
        "b", logs.move_aside(path, datetime(2026, 12, 4, 9, 0, 0, 2, tzinfo=timezone.utc), most=100)))
    a = threading.Thread(name="A", target=lambda: got.setdefault(
        "a", logs.move_aside(path, datetime(2026, 12, 4, 9, 0, 0, 1, tzinfo=timezone.utc), most=100)))
    b.start()
    assert b_linked.wait(5)
    a.start()
    a.join(0.5)  # A waits for B's lock (without it, A has moved the log by now)
    _TextLog(path, source="w").write("a line written while B is paused", console=False)
    go_on.set()
    b.join(10)
    a.join(15)
    _TextLog(path, source="w").write("a line written after both", console=False)
    text = "".join(p.read_text(encoding="utf-8") for p in logs.files_of(path))
    assert "a line written while B is paused" in text and "a line written after both" in text
    assert path.exists() and logs.parse(path.read_text(encoding="utf-8")).text == "a line written after both"
    moved = logs.rotated(path)
    assert len(moved) == 1 and moved[0].read_bytes().startswith(b"x" * 200)  # one new name, no second one
    assert [got["a"], got["b"]].count(None) == 1


def test_a_posix_move_whose_unlink_is_refused_makes_no_second_name(tmp_path, monkeypatch, capsys):
    """B1 (P2): the new name made and the old one's removal refused (drvfs while a Windows program holds the file):
    the next try finishes that move and makes no other name, and a reader of every file reads each line once."""
    path = tmp_path / "liminal-linux.log"
    refused = [True]

    def unlink(p):
        if refused[0] and os.path.normcase(str(p)) == os.path.normcase(str(path)):
            raise PermissionError(13, "refused (held)")
        return os.unlink(p)

    _posix(monkeypatch, unlink=unlink)
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 100)
    monkeypatch.setattr(logs, "RETRY_S", 0.0)  # tried at every line here
    log = _TextLog(path, source="wsl")
    for i in range(10):
        log.write(f"line {i}", console=False)
    names = logs.rotated(path)
    assert len(names) == 1 and os.path.samefile(names[0], path)  # one name, the move half done
    assert sum(p.read_text(encoding="utf-8").count("line 9") for p in logs.files_of(path)) == 1
    assert [logs.parse(t).text for t in logs.tail(path, 3)] == ["line 7", "line 8", "line 9"]
    refused[0] = False
    log.write("line 10", console=False)  # the move finished: the old name removed, a fresh log
    assert len(logs.rotated(path)) == 1 and not os.path.samefile(logs.rotated(path)[0], path)
    said = [logs.parse(t).text for p in reversed(logs.files_of(path)) for t in p.read_text(encoding="utf-8").splitlines()]
    assert said == [f"line {i}" for i in range(11)]


def test_a_posix_move_without_hard_links_never_replaces_a_name_that_appears(tmp_path, monkeypatch):
    """The fallback on a file system without hard links: the new name is made first (O_EXCL), so one that appears
    just before the move (another program's file) is never replaced: the next name is taken."""
    path = tmp_path / "liminal.log"
    path.write_bytes(b"the log\n")
    at = datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc)
    first = logs.moved_name(path, at)

    def link(src, dst):
        if not first.exists():
            first.write_bytes(b"another program's file\n")  # appears between any look and the rename
        raise PermissionError(1, "no hard links here")  # EPERM

    _posix(monkeypatch, link=link)
    moved = logs.move_aside(path, at)
    assert moved == logs.moved_name(path, at, 1) and moved.read_bytes() == b"the log\n"
    assert first.read_bytes() == b"another program's file\n" and not path.exists()


@pytest.mark.skipif(not os.sys.platform.startswith("linux"), reason="renameat2 is Linux's")
def test_linux_moves_in_one_step_that_never_replaces(tmp_path):
    path = tmp_path / "liminal.log"
    at = datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc)
    taken = logs.moved_name(path, at)
    taken.write_bytes(b"taken\n")
    path.write_bytes(b"the log\n")
    with pytest.raises(FileExistsError):
        logs._renameat2(path, taken)
    assert logs.move_aside(path, at) == logs.moved_name(path, at, 1) and taken.read_bytes() == b"taken\n"


def test_a_writer_that_finds_the_log_moved_a_moment_ago_writes_on(tmp_path):
    """move_aside's `most`: looked at again just before the move, so the fresh log another writer's line just made is
    not moved again (a tiny file for every writer that saw it full)."""
    path = tmp_path / "liminal.log"
    path.write_bytes(b"one fresh line\n")
    assert logs.move_aside(path, most=100) is None and path.exists() and logs.rotated(path) == []


def test_the_logger_shim_never_moves_writes_or_removes_its_old_file(tmp_path, monkeypatch, capsys):
    """1.116.0 (D23, T37): Logger is a shim. The file it names is no longer written, never moved and never removed:
    its lines are the process's records (liminal_libs.logbook), whatever the old file's size."""
    path = tmp_path / "liminal.log"
    path.write_bytes(b"x" * 200 + b"\n")
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 100)
    tries = []
    monkeypatch.setattr(logs, "move_aside", lambda p, at=None, most=None: tries.append(p))
    log = logs.Logger(path, source="t")
    for i in range(20):
        log.write(f"line {i}", console=False)
    capsys.readouterr()
    assert tries == [] and path.read_bytes() == b"x" * 200 + b"\n" and logs.rotated(path) == []


def test_tail_never_puts_an_older_files_end_before_a_cut_window(tmp_path):
    """M1 (P3): a log larger than the window, beside a moved file: the window alone, its cut first line left out
    (before, the moved file's end, days old, came first and the log's middle was skipped)."""
    path = tmp_path / "liminal.log"
    logs.moved_name(path, datetime(2026, 12, 1, tzinfo=timezone.utc)).write_text(
        "".join(f"old {i:05d}\n" for i in range(100)), encoding="utf-8")
    path.write_bytes("".join(f"new {i:05d} {'n' * 80}\n" for i in range(3000)).encode())
    got = logs.tail(path, 1500, 64 * 1024)
    assert got and all(line.startswith("new ") for line in got)
    assert got[-1].startswith("new 02999") and len(got[0]) == len(got[-1])  # no cut line at its start
    assert len(got) == 64 * 1024 // len(got[-1] + "\n")


def test_tail_lists_the_folder_only_past_the_log_itself(tmp_path, monkeypatch):
    """M2 (P4): the live log that holds every line asked is read alone; the folder is listed only for more."""
    path = tmp_path / "liminal.log"
    path.write_text("".join(f"line {i}\n" for i in range(500)), encoding="utf-8")
    lists, real = [], os.listdir
    monkeypatch.setattr(logs.os, "listdir", lambda p: lists.append(p) or real(p))
    assert logs.tail(path, 10)[-1] == "line 499" and children.last_lines(path, 10)[-1] == "line 499"
    assert lists == []
    logs.tail(path, 600)
    assert len(lists) == 1


def test_appenders_at_once_never_write_over_each_other(tmp_path):
    """H2 (P5): two writers appending to one log at once (Python's "a" mode on Windows seeks, then writes: 44.6% of the
    bytes were lost in the review's probe); through `logs.append_only` every byte is kept."""
    import threading

    path = tmp_path / "shared.log"
    n, size = 20000, 64

    def writer(tag):
        with logs.append_only(path, buffering=0) as f:
            record = (tag * (size - 1)).encode() + b"\n"
            for _ in range(n):
                f.write(record)

    threads = [threading.Thread(target=writer, args=(t,)) for t in "AB"]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert path.stat().st_size == 2 * n * size
    lines = path.read_bytes().splitlines()
    assert sorted(set(lines)) == [b"A" * 63, b"B" * 63] and len(lines) == 2 * n


def test_every_log_writer_appends_in_one_step(tmp_path, monkeypatch, capsys):
    """H2: Logger, keep's notes and its command's handle, serve's notes and a child's log all open through
    `logs.append_only` (a child's and a command's handle not shared for a move: moved closed)."""
    from liminal_libs.machines import launch

    opened = []
    real = logs.append_only

    def recorded(path, **kw):
        opened.append((os.path.basename(str(path)), kw.get("share_delete", True)))
        return real(path, **kw)

    monkeypatch.setattr(logs, "append_only", recorded)
    logs.Logger(tmp_path / "liminal.log", source="t")("a line")  # (1.116.0: a shim, which opens no file)
    keep.note(tmp_path / "boot.log", "a note")
    launch.note(tmp_path / "serve.log", "a note")
    child = children._Log(tmp_path / "child.log")
    child.open()
    child.write(b"a line\n")
    child.close()

    class Ran:
        pid, returncode = 4321, 0

        def __init__(self, *a, stderr=None, **kw):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(keep.subprocess, "Popen", Ran)
    keep.run_once(["x"], tmp_path / "run.log")
    capsys.readouterr()
    texts = [o for o in opened if not o[0].endswith(".jsonl")]  # (the process file the shim's record went to: D23's)
    assert texts == [("boot.log", True), ("serve.log", True), ("child.log", False), ("run.log", False)]
    if WINDOWS:  # Windows' text mode wrote CR LF: kept so, one form in a file
        assert (tmp_path / "boot.log").read_bytes().endswith(b"keep: a note\r\n")


@pytest.mark.skipif(not WINDOWS, reason="a handle's own position, given to a child: Windows' C runtime has no append")
def test_a_keepers_note_while_its_command_runs_is_never_written_over(tmp_path, monkeypatch):
    """M3 (P6): run_once gives the command its log as standard error; the keeper notes a line while it runs; the
    command's next words (written at its handle's own position, as its C runtime does) land after the note."""
    import _winapi
    import msvcrt

    log = tmp_path / "platform-boot.log"
    keep.note(log, "starting pythonw.exe -m liminal_platform serve")

    class Command:
        """What CreateProcess hands the command: its own handle to the log, written with no append flag."""

        pid, returncode = 4321, 0

        def __init__(self, *a, stderr=None, **kw):
            me = _winapi.GetCurrentProcess()
            self.fd = msvcrt.open_osfhandle(_winapi.DuplicateHandle(
                me, msvcrt.get_osfhandle(stderr.fileno()), me, 0, False, _winapi.DUPLICATE_SAME_ACCESS), os.O_WRONLY)

        def wait(self, timeout=None):
            os.write(self.fd, b"Traceback (most recent call last): the command's words on its standard error " + b"." * 60
                     + b"\n")
            os.close(self.fd)
            return 1

    monkeypatch.setattr(keep.subprocess, "Popen", Command)
    monkeypatch.setattr(keep, "_hold", lambda job, proc: False)  # so run_once notes a line while the command runs
    assert keep.run_once(["pythonw.exe"], log, job=object()) == 1
    text = log.read_text(encoding="utf-8")
    assert "it could not be held in a job" in text and "Traceback" in text
    assert text.index("it could not be held in a job") < text.index("Traceback")


def test_the_link_log_is_one_file_beside_liminal_log_never_a_new_one_each_start(tmp_path, monkeypatch):
    """M2, L4: the helper's error output goes to the data folder's logs/link-<system>.log (beside liminal.log, not
    wherever the first SQLite file a process reached was), one file each start appends to, after a stamped line
    naming it; moved by size like the others; a start's last words are its own; no reader takes it for a moved
    `link.log`."""
    import io

    class Ended:
        def __init__(self, args, stderr=None, **kw):
            stderr.write(b"No module named liminal_libs.storage.link (start %d)\n" % len(starts))
            stderr.flush()
            starts.append(1)
            self.stdin, self.stdout = io.BytesIO(), io.BytesIO(b"")

        def kill(self):
            pass

    starts: list = []
    data, elsewhere = tmp_path / "data", tmp_path / "feeds"
    elsewhere.mkdir(parents=True)
    monkeypatch.setattr(lk.subprocess, "Popen", Ended)
    monkeypatch.delenv(lk.LOG_VAR, raising=False)
    monkeypatch.setenv("LIMINAL_DB", str(data / "liminal.db"))
    for i in range(3):
        with pytest.raises(LinkError, match=rf"\(start {i}\)"):
            Link.start("pythonw.exe -m liminal_libs.storage.link", cwd=str(elsewhere), name="Windows")
    files = sorted(p.name for p in (data / "logs").iterdir() if not p.name.startswith("."))  # (a POSIX rotation lock)
    assert files == [f"link-{logs._system()}.log"] and not (elsewhere / "logs").exists()
    text = (data / "logs" / files[0]).read_text(encoding="utf-8")
    assert text.count("link: the helper on Windows started by pid") == 3 and "(start 2)" in text
    assert logs.rotated(data / "logs" / "link.log") == []
    monkeypatch.setattr(lk, "LINK_LOG_MAX", 10)
    with pytest.raises(LinkError):
        Link.start("pythonw.exe -m liminal_libs.storage.link", name="Windows")
    moved = logs.rotated(data / "logs" / files[0])
    assert len(moved) == 1 and moved[0].read_text(encoding="utf-8") == text  # moved past its size, kept whole


# -- 1.118.2: the T47 review's L6 (Desktop/planning/logs/2026-12-04/t47/review.md) -------------------------------------
def test_moves_under_a_clock_stepped_back_are_read_in_the_order_they_were_moved(tmp_path):
    """L6: a log moved at 10:00, then (the wall clock stepped back an hour: NTP, a hand) moved again at 09:05: the
    second file's name is never before the first's, so rotated() gives it first and tail() reads it before the older
    one; a move in the same microsecond as the newest is still its `-1`. Undone (the name's time the clock's alone),
    the file moved later sorts as the older, and tail() shows the older lines last."""
    path = tmp_path / "liminal.log"
    first_at = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    path.write_bytes((logs.line("t", "moved first") + "\n").encode())
    first = logs.move_aside(path, first_at)
    path.write_bytes((logs.line("t", "moved second, the clock stepped back") + "\n").encode())
    second = logs.move_aside(path, datetime(2026, 12, 4, 9, 5, 0, tzinfo=timezone.utc))
    assert second.name == "liminal.20261204T100000.000001Z.log"
    assert logs.rotated(path) == [second, first]
    assert [logs.parse(x).text for x in logs.tail(path, 10, follow=False)] == [
        "moved first", "moved second, the clock stepped back"]
    path.write_bytes(b"third\n")  # (a tie: the same microsecond as the newest, its -1)
    third = logs.move_aside(path, datetime(2026, 12, 4, 10, 0, 0, 1, tzinfo=timezone.utc))
    assert third.name == "liminal.20261204T100000.000001Z-1.log" and logs.rotated(path) == [third, second, first]


# -- 1.118.2: the O17 review (Desktop/planning/logs/2026-12-07/O17-followups/libs/review.md) ---------------------------
def test_the_newest_dated_name_sets_the_floor_not_the_oldest(tmp_path):
    """The review's 3 (its RP4): moves at 10:00 and 12:00, then one at 11:00 (the clock stepped back an hour): the
    third is named after the newest, 12:00, so the three read in the order they were moved. Undone (the oldest name,
    10:00, the floor), the third is named 11:00 and sorts before the second."""
    path = tmp_path / "liminal.log"
    at = [datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc), datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc),
          datetime(2026, 12, 4, 11, 0, tzinfo=timezone.utc)]
    moved = []
    for n, when in enumerate(at):
        path.write_bytes((logs.line("t", f"moved {n}") + "\n").encode())
        moved.append(logs.move_aside(path, when))
    assert moved[2].name == "liminal.20261204T120000.000001Z.log"
    assert logs.rotated(path) == list(reversed(moved))
    assert [logs.parse(x).text for x in logs.tail(path, 10, follow=False)] == ["moved 0", "moved 1", "moved 2"]


STRAYS = ["liminal.20261399T000000.000000Z.log", "liminal.99991231T235959.999999Z.log"]


@pytest.mark.parametrize("stray", STRAYS, ids=["no time", "the last time"])
def test_a_stray_dated_name_never_makes_a_move_raise(tmp_path, stray):
    """The review's 1 (its RP1): a file beside the log named in the dated form, that is no time (a month 13) or the
    last time a datetime holds, never makes move_aside raise (it never does): the log is moved, its bytes whole.
    Undone (the newest dated name parsed and added to as it is), move_aside raises ValueError or OverflowError."""
    path = tmp_path / "liminal.log"
    path.write_bytes(b"the log\n")
    (tmp_path / stray).write_bytes(b"a stray file in the dated form\n")
    got = logs.move_aside(path, datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc))
    assert got is not None and got.read_bytes() == b"the log\n" and not path.exists()
    assert got.name == "liminal.20261207T120000.000000Z.log"


@pytest.mark.parametrize("stray", [s.replace("liminal.", "child.") for s in STRAYS], ids=["no time", "the last time"])
def test_a_childs_log_past_its_size_loses_no_line_beside_a_stray_dated_name(tmp_path, stray):
    """The review's 1 (its RP1b, RP1c): a child's log (_Log, moved past `most` bytes) beside such a stray name keeps
    every line, and its write never raises (the reader thread's only call: it would end, and the child's output be
    read no more). Undone, the month-13 name closes the log for good after its first move (lines lost), and the last
    time's raises OverflowError out of write()."""
    where = tmp_path / "logs"
    where.mkdir()
    (where / stray).write_bytes(b"a stray file in the dated form\n")
    log = children._Log(where / "child.log", most=100)
    log.open()
    try:
        for i in range(10):
            log.write(f"line {i} {'x' * 30}\n".encode())
    finally:
        log.close()
    kept = b"".join(p.read_bytes() for p in where.glob("child*.log") if p.name != stray)
    assert [i for i in range(10) if f"line {i} ".encode() not in kept] == []
