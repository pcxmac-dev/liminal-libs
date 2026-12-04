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


def test_the_logger_writes_the_prefix_to_its_file_and_its_console(tmp_path, capsys):
    log = logs.Logger(tmp_path / "logs" / "liminal.log", source="integrator")
    log("fetcher: pass\nsecond line")
    written = (tmp_path / "logs" / "liminal.log").read_text("utf-8").splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} integrator\] fetcher: pass", written[0])
    assert written[1] == "  second line"
    printed = capsys.readouterr().out.splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} integrator\] fetcher: pass", printed[0]) and printed[1] == "  second line"
    log.write("quiet", console=False)
    assert capsys.readouterr().out == "" and (tmp_path / "logs" / "liminal.log").read_text("utf-8").endswith("quiet\n")


def test_the_source_is_given_else_the_variable_else_the_files_name(tmp_path, monkeypatch):
    monkeypatch.delenv(logs.SOURCE_VAR, raising=False)
    assert logs.Logger(tmp_path / "platform.log").source == "platform"
    assert logs.Logger(None).source == "liminal"
    assert logs.log_to(tmp_path / "liminal.db", source="auditor").source == "auditor"
    monkeypatch.setenv(logs.SOURCE_VAR, "host-feed")
    assert logs.Logger(tmp_path / "liminal.log").source == "host-feed"
    assert logs.Logger(tmp_path / "liminal.log", source="charts").source == "charts"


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


def test_install_stamps_the_logging_modules_records_and_uncaught_tracebacks(tmp_path, capsys, monkeypatch):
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
    finally:
        for h in [h for h in root.handlers if h not in before]:
            root.removeHandler(h)
        root.setLevel(level)
    text = (tmp_path / "liminal.log").read_text("utf-8")
    lines = text.splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {PID} host-feed\] INFO liminal_libs\.facts: facts read", lines[0])
    assert "chatter" not in text and re.fullmatch(rf"{STAMP} \[pid {PID} host-feed\] WARNING urllib3.*retrying",
                                                  lines[1])
    assert re.fullmatch(rf"{STAMP} \[pid {PID} host-feed\] uncaught ValueError:", lines[2])
    assert lines[3].startswith("  Traceback") and lines[-1] == "  ValueError: boom"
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
