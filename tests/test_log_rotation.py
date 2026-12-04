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
    log = logs.Logger(path, source="t47")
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
    one, two = logs.Logger(path, source="one"), logs.Logger(path, source="two")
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
    logs.Logger(path, source="late")("written on")
    capsys.readouterr()
    assert logs.parse(path.read_text(encoding="utf-8")).text == "written on"
    assert logs.rotated(path) == [moved, taken]


def test_a_held_log_is_written_on_and_moved_later(tmp_path, monkeypatch, capsys):
    """A log another process holds open as it passes its size (Windows moves no file held open) is written on,
    never cut, and moved at a later line."""
    monkeypatch.setattr(logs, "LOG_MAX_BYTES", 100)
    path = tmp_path / "liminal.log"
    path.write_bytes(b"x" * 120 + b"\n")
    real, held = logs._rename_new, [True]

    def rename(source, target):
        if held[0]:
            raise PermissionError("another process holds it")
        real(source, target)
    monkeypatch.setattr(logs, "_rename_new", rename)
    log = logs.Logger(path, source="t47")
    log("while it is held")
    assert path.read_text(encoding="utf-8").startswith("x" * 120) and logs.rotated(path) == []
    held[0] = False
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
    with pytest.raises(LinkError, match="No module named"):
        Link.start("pythonw.exe -m liminal_libs.storage.link", cwd=str(data), name="Windows")
    files = list((data / "logs").iterdir())  # beside liminal.log: the database's logs folder
    assert len(files) == 1
    assert re.fullmatch(rf"link\.\d{{8}}T\d{{6}}\.\d{{6}}Z-{os.getpid()}\.log", files[0].name)
    assert b"No module named liminal_libs.storage.link" in files[0].read_bytes()
    # a second start: a file of its own, the first one kept as it is
    first = files[0].read_bytes()
    with pytest.raises(LinkError):
        Link.start("pythonw.exe -m liminal_libs.storage.link", cwd=str(data), name="Windows")
    assert len(list((data / "logs").iterdir())) == 2 and files[0].read_bytes() == first
    # one that could not be started at all says so in its file
    monkeypatch.setattr(lk.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(OSError("no such program")))
    with pytest.raises(LinkError, match="could not be started"):
        Link.start("missing.exe", log_dir=tmp_path / "elsewhere")
    said = [p.read_text(encoding="utf-8") for p in (tmp_path / "elsewhere").iterdir()]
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
    log = logs.Logger(path, source="t47")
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
