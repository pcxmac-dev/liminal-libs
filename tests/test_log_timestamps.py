"""Every log line's start (the user, 2026-12-04: "Make sure timestamps on all logs for performance review"): ISO 8601
local time with microseconds and its UTC offset, the writer's pid and source; `timed`; both forms read back."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
from datetime import datetime, timedelta, timezone

import pytest

from liminal_libs import logs
from liminal_libs.machines import children, keep, launch

STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d"
PID = os.getpid()


@pytest.fixture(autouse=True)
def _warnings_as_they_were():
    """install() sends warnings to logging (once per process in an app): put back after each test here."""
    yield
    logging.captureWarnings(False)


def test_a_stamp_is_local_time_with_microseconds_and_its_offset():
    at = datetime(2026, 12, 4, 0, 49, 16, 123456).astimezone()  # this machine's zone
    z = at.strftime("%z")
    assert logs.stamp(at) == f"2026-12-04T00:49:16.123456{z[:3]}:{z[3:]}"
    assert logs.stamp(at.replace(microsecond=0)) == f"2026-12-04T00:49:16.000000{z[:3]}:{z[3:]}"  # always six digits
    elsewhere = datetime(2026, 12, 4, 8, 49, 16, tzinfo=timezone.utc)  # a time of another zone: shown in local time
    assert datetime.fromisoformat(logs.stamp(elsewhere)) == elsewhere
    now = logs.stamp()
    assert re.fullmatch(STAMP, now)
    assert datetime.fromisoformat(now).utcoffset() == datetime.now().astimezone().utcoffset()  # this machine's zone


def test_the_prefix_names_the_pid_and_the_source():
    at = datetime(2026, 12, 4, 0, 49, 16, 5).astimezone()
    z = at.strftime("%z")
    assert logs.prefix("integrator", 1234, at) == f"2026-12-04T00:49:16.000005{z[:3]}:{z[3:]} [pid 1234 integrator]"
    assert re.fullmatch(rf"{STAMP} \[pid {PID} platform\]", logs.prefix("platform"))


def test_a_message_of_several_lines_is_one_entry_its_further_lines_indented():
    text = logs.line("host-feed", "it failed:\nTraceback (most recent call last):\r\n  boom")
    first, *rest = text.split("\n")
    assert re.fullmatch(rf"{STAMP} \[pid {PID} host-feed\] it failed:", first)
    assert rest == ["  Traceback (most recent call last):", "    boom"]
    assert logs.parse(rest[0]) is None  # a continuation line belongs to the line before


def _records(where) -> list[dict]:
    """The records of the process files under `where` (1.116.0: the shims write them, D23)."""
    out = []
    for p in sorted(where.rglob("*.jsonl")):
        out += [json.loads(x) for x in p.read_text("utf-8").splitlines() if x.startswith('{"t"')]
    return out


@pytest.fixture
def own_log(tmp_path, monkeypatch):
    from liminal_libs import logbook

    logbook.terminal_end()
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(tmp_path / "log"))
    yield tmp_path / "log"
    logbook.terminal_end()


def test_the_logger_prints_the_prefix_and_its_record_holds_the_line(tmp_path, capsys, own_log):
    from liminal_libs import logbook

    log = logs.Logger(tmp_path / "logs" / "liminal.log", source="integrator")
    log("fetcher: pass\nsecond line")
    printed = capsys.readouterr().out.splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} app-integrator\] fetcher: pass", printed[0])
    assert printed[1] == "  second line"
    log.write("quiet", console=False)
    assert capsys.readouterr().out == ""
    assert logbook.terminal_end()
    got = _records(own_log)
    assert [r["msg"] for r in got] == ["fetcher: pass\nsecond line", "quiet"]
    assert got[0]["source"] == "app-integrator" and not (tmp_path / "logs" / "liminal.log").exists()
    from liminal_libs.logbook import records

    shown = records.line(got[0], levels=False).splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} app-integrator\] fetcher: pass", shown[0]) and shown[1] == "  second line"


def test_the_source_is_given_else_the_variable_else_the_files_name_mapped_by_d23s_table(tmp_path, monkeypatch,
                                                                                         own_log):
    monkeypatch.delenv(logs.SOURCE_VAR, raising=False)
    assert logs.Logger(tmp_path / "platform.log").source == "app-platform"
    assert logs.Logger(None).source == "liminal"
    assert logs.log_to(tmp_path / "liminal.db", source="auditor").source == "app-integrator"
    monkeypatch.setenv(logs.SOURCE_VAR, "host-feed")
    assert logs.Logger(tmp_path / "liminal.log").source == "host-feed"
    assert logs.Logger(tmp_path / "liminal.log", source="charts").source == "app-charts"
    assert logs.Logger(tmp_path / "liminal.log", source="charts").short == "charts"


def test_both_forms_are_read_back():
    new = logs.parse("2026-12-04T00:49:16.123456-08:00 [pid 1234 integrator] fetcher: pass: 812.4 ms")
    assert new.at == datetime(2026, 12, 4, 8, 49, 16, 123456, tzinfo=timezone.utc)
    assert (new.pid, new.source, new.text) == (1234, "integrator", "fetcher: pass: 812.4 ms")
    old = logs.parse("2026-12-04T00:49:16 sync massive: 12 rows saved\n")  # seconds, no offset: this machine's time
    assert old.at == datetime(2026, 12, 4, 0, 49, 16).astimezone() and old.at.tzinfo is not None
    assert (old.pid, old.source, old.text) == (None, None, "sync massive: 12 rows saved")
    assert logs.parse("2026-12-04T00:49:16 keep: starting").text == "keep: starting"
    docker = logs.parse("2026-11-25T10:00:01.123456789Z first")  # Docker's nanoseconds, cut to microseconds
    assert docker.at == datetime(2026, 11, 25, 10, 0, 1, 123456, tzinfo=timezone.utc) and docker.text == "first"
    raw = logs.parse("listening on 127.0.0.1:11434")
    assert raw == logs.Entry(None, None, None, "listening on 127.0.0.1:11434")
    assert logs.parse("  continued") is None and logs.parse("\tcontinued") is None


def test_json_lines_are_read_by_their_time():
    mongod = json.dumps({"t": {"$date": "2026-12-04T00:49:16.123-08:00"}, "s": "I", "c": "NETWORK", "msg": "Listening"})
    read = logs.parse(mongod)
    assert read.at == datetime(2026, 12, 4, 8, 49, 16, 123000, tzinfo=timezone.utc)
    assert (read.source, read.text) == ("NETWORK", "Listening")
    call = logs.parse(json.dumps({"at": "2026-12-04T00:49:16.000001-08:00", "pid": 77, "method": "tools/call"}))
    assert call.pid == 77 and call.at.microsecond == 1


def test_a_docker_stamp_is_shown_in_the_logs_form():
    shown = logs.shown("2026-11-25T10:00:01.123456789Z")
    assert re.fullmatch(STAMP, shown)
    assert datetime.fromisoformat(shown) == datetime(2026, 11, 25, 10, 0, 1, 123456, tzinfo=timezone.utc)
    assert logs.shown("not a stamp") == "not a stamp"


class Clock:
    def __init__(self, *readings):
        self.readings = list(readings)

    def __call__(self):
        return self.readings.pop(0)


def test_timed_logs_a_steps_milliseconds():
    said: list[str] = []
    with logs.timed(said.append, "derive", clock=Clock(10.0, 10.1234)) as t:
        pass
    assert said == ["derive: 123.4 ms"] and t.ms == pytest.approx(123.4)


def test_timed_says_a_failed_step_and_raises_it_on():
    said: list[str] = []
    with pytest.raises(TypeError):
        with logs.timed(said.append, "import b3.zip", clock=Clock(1.0, 1.5)):
            raise TypeError("bad")
    assert said == ["import b3.zip: failed after 500.0 ms (TypeError)"]


def test_timed_as_a_decorator_measures_each_call():
    said: list[str] = []
    clock = Clock(0.0, 0.002, 1.0, 1.25)

    @logs.timed(said.append, "pass", clock=clock)
    def work(n):
        return n * 2

    assert work(2) == 4 and work(3) == 6 and work.__name__ == "work"
    assert said == ["pass: 2.0 ms", "pass: 250.0 ms"]


def test_timed_with_no_log_only_measures_and_a_failing_log_changes_nothing():
    with logs.timed(None, "x", clock=Clock(0.0, 0.001)) as t:
        pass
    assert t.ms == pytest.approx(1.0)

    def broken(_):
        raise OSError("disk full")

    with logs.timed(broken, "y", clock=Clock(0.0, 0.0)):
        pass  # the step's outcome is its own


def test_install_stamps_the_logging_modules_records_and_uncaught_tracebacks(tmp_path, capsys, monkeypatch,
                                                                            own_log):
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    root = logging.getLogger()
    before, level = list(root.handlers), root.level
    log = logs.Logger(tmp_path / "liminal.log", source="host-feed")
    try:
        logs.install("host-feed", log)
        logs.install("host-feed", log)  # once: a second install replaces the first
        assert sum(getattr(h, "liminal_installed", False) for h in root.handlers) == 1
        logging.getLogger("liminal_libs.facts").info("facts read")
        logging.getLogger("urllib3.connectionpool").info("a library's chatter")  # below WARNING: left out
        logging.getLogger("urllib3.connectionpool").warning("retrying")
        try:
            raise ValueError("boom")
        except ValueError:
            sys.excepthook(*sys.exc_info())
        from liminal_libs import logbook

        assert logbook.terminal_end()  # (1.116.0: the records written, the bridges taken out)
    finally:
        for h in [h for h in root.handlers if h not in before]:
            root.removeHandler(h)
        root.setLevel(level)
    got = _records(own_log)
    assert not (tmp_path / "liminal.log").exists()  # (1.116.0: the shim writes the process's records)
    assert [(r["source"], r["level"], r.get("target"), r["msg"]) for r in got] == [
        ("host-feed", "info", "liminal_libs.facts", "facts read"),
        ("host-feed", "warn", "urllib3.connectionpool", "retrying"),
        ("host-feed", "error", "excepthook", "uncaught ValueError: boom")]
    assert got[2]["exc"].startswith("Traceback") and got[2]["exc"].endswith("ValueError: boom")
    err = capsys.readouterr().err.splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} host-feed\] uncaught ValueError:", err[0])


def test_a_childs_lines_are_stamped_as_they_arrive_with_its_pid(tmp_path):
    out = children._Log(tmp_path / "c.log", stamp_lines=True, name="ollama default")
    out.open()
    out.pid = 4321
    out.write(b"listening\npartial ")
    out.write(b"line\n\n")
    out.write(logs.line("integrator", "already stamped").encode() + b"\n")  # a child logging through Logger
    out.close()
    lines = (tmp_path / "c.log").read_text("utf-8").splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid 4321 ollama default\] listening", lines[0])
    assert re.fullmatch(rf"{STAMP} \[pid 4321 ollama default\] partial line", lines[1])  # one stamp a line
    assert lines[2] == ""  # a blank line stays blank
    assert re.fullmatch(rf"{STAMP} \[pid {PID} integrator\] already stamped", lines[3])  # not stamped twice


def test_a_log_not_stamping_writes_its_rows_as_they_are(tmp_path):
    out = children._Log(tmp_path / "calls.log")  # the calls log: one JSON object a line
    out.open()
    out.write(b'{"at":"x"}\n')
    out.close()
    assert (tmp_path / "calls.log").read_bytes() == b'{"at":"x"}\n'


def test_the_keepers_and_serves_own_lines_carry_the_prefix(tmp_path):
    keep.note(tmp_path / "boot.log", "starting tool/default")
    launch.note(tmp_path / "boot.log", "no plugin named ghost")
    first, second = (tmp_path / "boot.log").read_text("utf-8").splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} keep\] keep: starting tool/default", first)
    assert re.fullmatch(rf"{STAMP} \[pid {PID} serve\] liminal: serve: no plugin named ghost", second)


def test_mongod_is_told_to_date_its_log_in_local_iso_8601(tmp_path):
    from liminal_libs import mongo

    argv = mongo.args(tmp_path)
    assert argv[argv.index("--timeStampFormat") + 1] == "iso8601-local"


def test_a_record_time_has_wall_clock_offset_and_monotonic_nanoseconds():
    t = logs.record_time()
    assert isinstance(t["t"], int) and isinstance(t["mono"], int) and re.fullmatch(r"[+-]\d\d:\d\d", t["tz"])


# -- the review's fixes (2026-12-04) ------------------------------------------------------------------------------------
def test_a_childs_own_utc_stamp_gets_our_prefix_before_it(tmp_path):
    out = children._Log(tmp_path / "c.log", stamp_lines=True, name="codex")
    out.open()
    out.pid = 77
    out.write(b"2026-12-04T08:49:16.123456Z  INFO codex_core: session started\n")
    out.write(b"2026-12-04T00:49:16 old form\n")
    out.close()
    first, second = (tmp_path / "c.log").read_text("utf-8").splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid 77 codex\] 2026-12-04T08:49:16\.123456Z  INFO codex_core: session started",
                        first)
    assert re.fullmatch(rf"{STAMP} \[pid 77 codex\] 2026-12-04T00:49:16 old form", second)


def test_a_line_in_our_form_split_between_two_reads_is_stamped_once(tmp_path):
    ours = logs.line("integrator", "split in two").encode() + b"\n"
    for cut in (1, 10, 20, logs.OURS_LENGTH - 1, logs.OURS_LENGTH, logs.OURS_LENGTH + 3):
        path = tmp_path / f"c{cut}.log"
        out = children._Log(path, stamp_lines=True, name="child")
        out.open()
        out.pid = 5
        out.write(ours[:cut])
        out.write(ours[cut:])
        out.close()
        assert path.read_bytes() == ours, cut


def test_a_short_unended_line_held_for_the_check_is_written_at_the_close(tmp_path):
    out = children._Log(tmp_path / "c.log", stamp_lines=True, name="child")
    out.open()
    out.pid = 5
    out.write(b"2026")  # could still be ours: held
    out.close()
    assert re.fullmatch(rf"{STAMP} \[pid 5 child\] 2026", (tmp_path / "c.log").read_text("utf-8"))


def test_progress_lines_drawn_with_a_carriage_return_are_each_stamped(tmp_path):
    out = children._Log(tmp_path / "c.log", stamp_lines=True, name="pull")
    out.open()
    out.pid = 9
    out.write(b"10%\r50%\r")
    out.write(b"\n100%\r\ndone\n")
    out.close()
    shown = children.last_lines(tmp_path / "c.log")
    assert len(shown) == 4 and all(re.match(rf"{STAMP} \[pid 9 pull\] ", one) for one in shown), shown
    assert [one.split("] ", 1)[1] for one in shown] == ["10%", "50%", "100%", "done"]


def test_reading_never_raises_on_odd_or_early_times():
    assert logs.shown("0001-01-01T00:00:00Z").startswith("0001-01-01T00:00:00")
    assert logs.shown("1960-06-01T12:00:00.5Z").startswith("1960-06-01T")
    assert logs.when("2026-12-04T00:49:16+25:00") is None  # an offset of a day or more: not a time
    assert logs.parse("2026-12-04T00:49:16+25:00 text").at is None
    assert logs.parse("0001-01-01T00:00:00 year one").at is not None
    assert logs.parse("9999-12-31T23:59:59 the last day").text == "the last day"


def test_warnings_are_stamped_once_installed(tmp_path, monkeypatch, own_log):
    import warnings

    root = logging.getLogger()
    shown = warnings.showwarning
    handlers, level, excepthook, threadhook = list(root.handlers), root.level, sys.excepthook, threading.excepthook
    log = logs.Logger(tmp_path / "liminal.log", source="sync")
    try:
        logs.install("sync", log)
        warnings.showwarning("a frame's dtype will change", FutureWarning, "frame.py", 12)  # what warn() calls
        from liminal_libs import logbook

        assert logbook.terminal_end()
    finally:
        logging.captureWarnings(False)
        warnings.showwarning = shown
        root.handlers[:] = handlers
        root.setLevel(level)
        sys.excepthook, threading.excepthook = excepthook, threadhook
    got = _records(own_log)
    assert [(r["level"], r["target"]) for r in got] == [("warn", "py.warnings")]
    assert "FutureWarning: a frame's dtype" in got[0]["msg"]
    assert got[0]["source"] == "sync"  # (a command's name, called from no app's package: kept as it is)


def test_the_keeper_and_serve_stamp_their_own_writers_when_run(monkeypatch):
    said = []
    monkeypatch.setattr(logs, "install", lambda source, log=None: said.append(source))
    monkeypatch.setattr(keep, "keep", lambda *a, **k: 0)
    monkeypatch.setattr(launch, "serve", lambda *a: 0)
    assert keep.main(["--log", "x.log", "--", "tool"]) == 0
    assert launch.main(["serve", "ollama", "default"]) == 0
    assert said == ["keep", "serve"]


def _times(lines: list, label: str) -> bool:
    return any(re.fullmatch(rf"{re.escape(label)}: \d+\.\d ms", str(one)) for one in lines)


def test_the_slow_paths_are_timed_in_their_log(monkeypatch):
    from liminal_libs import collector, derive, runner

    class _Builder:
        def __init__(self, store, log):
            pass

        def run(self, *a):
            return 7

    said = []
    monkeypatch.setattr(derive, "Builder", _Builder)
    assert derive.run(object(), log=said.append) == 7
    assert _times(said, "derive")

    class _Collector:
        def __init__(self, *a, **k):
            pass

        def run(self, **k):
            return "done"

    said.clear()
    monkeypatch.setattr(collector, "Collector", _Collector)
    source = type("S", (), {"name": "massive"})()
    assert collector.sync(source, object(), None, log=said.append) == "done"
    assert _times(said, "sync massive")

    said.clear()
    monkeypatch.setattr(runner.Runner, "_pass", lambda self, *a: {"done": 1})
    assert runner.Runner(lambda: None, None, said.append).plugin("acme", [], object()) == {"done": 1}
    assert _times(said, "acme: its pass")


def test_an_import_is_timed_by_either_path(monkeypatch, tmp_path):
    from liminal_libs.sources import manual

    monkeypatch.setattr(manual, "_imported", lambda *a, **k: "imported")
    said = []
    src = tmp_path / "XNAS-2026-11 (1).csv"
    assert manual._import(None, None, None, src, None, log=said.append) == "imported"
    assert _times(said, "import (a feed)")
    said.clear()
    monkeypatch.setattr(manual.downloads, "again", lambda *a: (src, None))
    assert manual.import_found(None, None, None, None, folder="f", name=src.name, size=1, mtime_ns=1,
                               log=said.append) == "imported"
    assert _times(said, "import (a feed)")


def test_the_ledgers_wait_is_said_in_milliseconds(monkeypatch):
    import sqlite3

    from liminal_libs.storage import pulls

    monkeypatch.setattr(pulls, "_pause", lambda seconds: None)
    tries = []

    def write():
        tries.append(1)
        if len(tries) == 1:
            raise sqlite3.OperationalError("database is locked")
        return "written"

    notes = []
    assert pulls._waited(write, notes=notes) == "written"
    assert len(notes) == 1 and re.search(r"busy database 1 time \(\d+\.\d ms\)", notes[0]), notes


def test_the_libraries_version_is_the_packages():
    import liminal_libs

    text = (__import__("pathlib").Path(__file__).parents[1] / "pyproject.toml").read_text("utf-8")
    assert f'version = "{liminal_libs.__version__}"' in text
