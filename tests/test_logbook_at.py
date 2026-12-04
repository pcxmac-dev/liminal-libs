"""1.116.3 (T37b; the user's decision of 2026-12-04, and the T37 security review's L6): every raw line of a process file
carries `at`, its `t` as ISO 8601 local time with microseconds and the offset `tz`, made from the same `t` and `tz` on
the log thread; the readers (logs.tail, logbook.recent, logs.parse, the text form) take lines with and without it, and
every form of `sources` and `legacy` line written since 1.116.0. No test starts a process or opens a port; every folder
is the test's own; each test fails with its change undone (CHANGELOG 1.116.3)."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import pytest

from liminal_libs import logbook, logs
from liminal_libs.logbook import emitter, files, records, recent, redact
from liminal_libs.logbook import settings as settings_

AT = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """The test's own log folder, pinned; the process's Terminal ended after."""
    logbook.terminal_end(2.0)
    where = tmp_path / "log"
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(where))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    redact.reset()
    yield where
    logbook.terminal_end(2.0)
    redact.reset()


def start(source="app-at", kind="app"):
    return logbook.terminal_start(logbook.Identity(source, kind))


def lines_of(paths) -> list[str]:
    out = []
    for p in paths:
        out += Path(p).read_text(encoding="utf-8").splitlines()
    return out


def _after_t(row: dict) -> None:
    keys = list(row)
    assert keys[keys.index("t") + 1] == "at", keys


def test_every_line_carries_at_made_from_its_t_and_tz_beside_t(folder, monkeypatch):
    """Records, the header (again at the head of a continuation file), a later `sources` and `legacy` line and the
    end line: each has `at` right after `t`, equal to its `t` and `tz` as the text form shows them."""
    monkeypatch.setattr(settings_, "SIZE_LEAST", {})  # (a test's small sizes)
    monkeypatch.setenv("LIMINAL_LOG_SIZES", "file=2000")
    log = start("app-at")
    log.warn("first", rows=3)
    assert logbook.flush(2.0)
    logbook.emitter_for("plugin-late", kind="plugin")("a later source")
    assert logbook.flush(2.0)
    logbook.register_legacy(folder.parent / "liminal.log")
    assert logbook.flush(2.0)
    for i in range(12):
        log(f"line {i}")
        assert logbook.flush(2.0)
    st = emitter.state()
    assert logbook.terminal_end()
    assert len(st.file.paths) >= 2  # (a continuation file, its header written again)
    rows = [json.loads(x) for x in lines_of(st.file.paths)]
    heads = [r for r in rows if "proc" in r]
    assert len(heads) == len(st.file.paths)
    assert any("sources" in r and "proc" not in r for r in rows) and any("legacy" in r and "proc" not in r
                                                                         for r in rows)
    assert "end" in rows[-1]
    for row in rows:
        body = row.get("end", row)
        assert re.fullmatch(AT, body["at"]), row
        assert body["at"] == records.stamp_of(body) == records.local_time(body["t"], body["tz"]).isoformat(
            timespec="microseconds")
        assert body["at"].endswith(body["tz"])
        _after_t(body)
    rec = next(r for r in rows if r.get("msg") == "first")
    assert list(rec)[:4] == ["t", "at", "tz", "mono"]


def test_format_json_carries_at_and_the_line_format_in_words(folder):
    log = start("app-fmt")
    log("one")
    assert logbook.terminal_end()
    mark = json.loads((folder / files.FORMAT).read_text(encoding="utf-8"))
    assert mark["format"] == 1 and mark["at"] == mark["created"] == records.stamp_of(mark)
    _after_t(mark)
    assert mark["lines"] == files.LINES and "at (t as ISO 8601 local time" in mark["lines"]


def test_at_is_made_on_the_log_thread_never_the_callers(folder, monkeypatch):
    """The cost of `at` is the log thread's: a record, a header and a `sources` or `legacy` line registered on the
    caller's thread are given theirs there (the end line is made by whoever ends the Terminal)."""
    made: list[str] = []
    real = records.iso_at

    def watched(t, tz):
        made.append(threading.current_thread().name)
        return real(t, tz)

    monkeypatch.setattr(records, "iso_at", watched)
    log = start("app-thread")
    for i in range(5):
        log(f"from the caller {i}")
    assert logbook.flush(2.0)  # (the file open: what is registered now is a line of its own)
    logbook.emitter_for("plugin-other", kind="plugin")("another source, after the header")
    logbook.register_legacy(folder.parent / "platform.log")
    log("after the legacy line")
    assert logbook.flush(2.0)
    assert made and set(made) == {"liminal-log"}, made
    assert logbook.terminal_end()
    rows = [json.loads(x) for x in lines_of(sorted(folder.rglob("*.jsonl")))]
    assert all("at" in r.get("end", r) for r in rows)
    assert [r["sources"] for r in rows if "sources" in r and "proc" not in r] == [["plugin-other"]]
    assert len([r for r in rows if "legacy" in r and "proc" not in r]) == 1


def _old_file(folder: Path, legacy: Path) -> Path:
    """A process file as 1.116.2 wrote it (its `legacy` line after the header, `t` first, spaced; records without
    `at`), followed by records 1.116.3 wrote (with `at`): one process's file across the upgrade."""
    path = folder / "app-platform" / "app-platform.20261204T190631Z-4242.jsonl"
    path.parent.mkdir(parents=True)
    t0 = 1796411191000000000
    head = {"v": 1, "format": 1, "t": t0, "tz": "-08:00", "proc": {"pid": 4242}, "sources": ["app-platform"]}

    def rec(n, msg, at: bool):
        r = records.make("app-platform", "info", msg, times={"t": t0 + n * 1000, "tz": "-08:00", "mono": n})
        r["seq"] = n
        if at:
            return records.dumps(r)
        return json.dumps(records.ordered(r), separators=(",", ":"))  # (1.116.2's line: no `at`)

    text = [json.dumps(head, separators=(",", ":")),
            rec(1, "before its legacy line", False),
            json.dumps({"t": t0 + 1500, "tz": "-08:00", "sources": ["plugin-docker"]}),  # (1.116.2: spaced)
            json.dumps({"t": t0 + 1600, "tz": "-08:00", "legacy": [recent.key_of(legacy)]}),
            rec(2, "a line without at", False),
            rec(3, "a line with at", True),
            json.dumps({"end": {"t": t0 + 4000, "tz": "-08:00", "seq": 3, "dropped": 0}}, separators=(",", ":"))]
    path.write_text("\n".join(text) + "\n", encoding="utf-8")
    return path


def test_the_panels_read_lines_with_and_without_at_and_every_legacy_line_form(folder, tmp_path):
    """A file written by 1.116.2 and then 1.116.3: its later `{"t": ..., "legacy": ...}` line is followed (1.116.1 and
    1.116.2 looked only for lines beginning `{"legacy"`), its `sources` line is no record (it was shown as an empty
    one), and its records with and without `at` are shown alike, by time."""
    legacy = tmp_path / "platform" / "logs" / "platform.log"
    _old_file(folder, legacy)
    shown = logs.tail(legacy, 10)
    assert [logs.parse(x).text for x in shown] == ["before its legacy line", "a line without at", "a line with at"]
    assert all(logs.parse(x).pid == 4242 and logs.parse(x).source == "app-platform" for x in shown)
    assert all(re.match(AT, x) for x in shown)


def test_a_record_reads_the_same_with_at_and_without(folder):
    rec = records.make("app-x", "warn", "the same line", times={"t": 1796411196861111300, "tz": "-08:00", "mono": 1})
    rec["seq"] = 7
    new = json.loads(records.dumps(rec))
    old = {k: v for k, v in new.items() if k != "at"}
    assert new["at"] == "2026-12-04T11:06:36.861111-08:00"
    assert records.line(new, pid=1) == records.line(old, pid=1)
    assert recent.is_record(new) and recent.is_record(old)
    assert not recent.is_record({"t": 1, "tz": "-08:00", "sources": ["x"]})
    assert not recent.is_record({"t": 1, "at": "x", "tz": "-08:00", "legacy": ["x"]})
    one, two = logs.parse(json.dumps(new)), logs.parse(json.dumps(old))
    assert one.at == two.at and one.at.isoformat(timespec="microseconds") == new["at"]
    assert one.text == two.text == "the same line" and one.source == two.source == "app-x"
    given = json.loads(records.dumps({**rec, "at": "1999-01-01T00:00:00.000000+00:00"}))
    assert given["at"] == new["at"]  # (an `at` given is made again from `t` and `tz`: they never disagree)


def test_the_sources_and_legacy_lines_are_written_compact_as_records_are(folder):
    """1.116.4 (T37c; the T37b verify's L19): a later `sources` line and a `legacy` line are written compact, as records
    are (no space after a separator), as 1.116.3's CHANGELOG says. Undone (json's own separators), each is spaced."""
    log = start("app-compact")
    log("first")
    assert logbook.flush(2.0)
    logbook.emitter_for("plugin-compact-late", kind="plugin")("a later source")
    assert logbook.flush(2.0)
    logbook.register_legacy(folder.parent / "liminal.log")
    assert logbook.flush(2.0)
    st = emitter.state()
    assert logbook.terminal_end()
    raw = [x for x in lines_of(st.file.paths) if ('"sources"' in x or '"legacy"' in x) and '"proc"' not in x]
    assert any('"sources"' in x for x in raw) and any('"legacy"' in x for x in raw)
    for x in raw:
        assert x == json.dumps(json.loads(x), ensure_ascii=False, separators=(",", ":")), x


def test_the_last_resort_stand_in_line_carries_at_too(folder, monkeypatch):
    """1.116.3 (the T37b review's n2): a record that cannot become a line, and whose stand-in cannot either, is
    written as a last-resort line; it carries `at` right after `t`, as every other line does."""
    log = start("app-at-n2")
    real = records.dumps

    def cannot(rec):
        raise ValueError("cannot")
    monkeypatch.setattr(records, "dumps", cannot)
    log("poison")
    assert logbook.flush(2.0)
    monkeypatch.setattr(records, "dumps", real)
    assert logbook.terminal_end(2.0)
    rows = [json.loads(x) for x in lines_of(sorted(folder.rglob("*.jsonl")))]
    stand = [r for r in rows if r.get("msg") == "a record could not be written"]
    assert len(stand) == 1
    _after_t(stand[0])
    assert stand[0]["at"] == records.iso_at(stand[0]["t"], stand[0]["tz"]) == "1970-01-01T00:00:00.000000+00:00"


def test_parse_takes_t_and_tz_in_nanoseconds_alone_and_an_offset_without_its_colon():
    """1.116.3 (the T37b review's n5): logs.parse reads a line by its `t` and `tz` only where `t` is in nanoseconds (a
    process file's), never another program's seconds or milliseconds (no time, as before 1.116.3); an offset written
    `+HHMM` is read with its minutes (it read +HH:00)."""
    assert logs.parse(json.dumps({"t": 1796411196, "tz": "+05:30", "msg": "seconds"})).at is None
    assert logs.parse(json.dumps({"t": 1796411196861, "tz": "+05:30", "msg": "milliseconds"})).at is None
    got = logs.parse(json.dumps({"t": 1796411196861111300, "tz": "+05:30", "level": "info", "source": "x",
                                 "msg": "ns"}))
    assert got.at.isoformat(timespec="microseconds") == "2026-12-05T00:36:36.861111+05:30" and got.source == "x"
    assert records.iso_at(0, "+0530") == "1970-01-01T05:30:00.000000+05:30"
    assert records.iso_at(0, "-0800") == records.iso_at(0, "-08:00") == "1969-12-31T16:00:00.000000-08:00"
    assert records.iso_at(0, "+05:3") == records.iso_at(0, "zone") == "1970-01-01T00:00:00.000000+00:00"
