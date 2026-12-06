"""1.116.1: the T37 reviews' fixes (Desktop/planning/logs/2026-12-04/t37/review-correctness.md and
review-security-ops.md), each test failing with its fix undone. No test starts a process or opens a port; every folder
is the test's own; a test that could hang does its work in a thread joined with a timeout and fails on the timeout."""
from __future__ import annotations

import dataclasses
import io
import json
import logging
import os
import re
import sys
import threading
import time
from collections import deque
from pathlib import Path

import pytest

from liminal_libs import logbook
from liminal_libs.logbook import bridges, emitter, files, records, redact
from liminal_libs.logbook import pytest_plugin as guard
from liminal_libs.logbook import settings as settings_
from liminal_libs.logbook import thread as thread_

GiB = 1 << 30
HANG_S = 10.0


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


def lines_of(where: Path) -> list[str]:
    out = []
    for p in sorted(where.rglob("*.jsonl")):
        out += p.read_text(encoding="utf-8").splitlines()
    return out


def recs(where: Path) -> list[dict]:
    out = []
    for line in lines_of(where):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "t" in row and "seq" in row:
            out.append(row)
    return out


def start(source="app-test", kind="app", **kw):
    return logbook.terminal_start(logbook.Identity(source, kind), **kw)


def within(fn, seconds: float = HANG_S):
    """`fn` run in a thread: what it returned, or a failure when it has not ended within `seconds` (a hang)."""
    out = {}

    def run():
        try:
            out["value"] = fn()
        except BaseException as e:  # noqa: BLE001
            out["error"] = e

    t = threading.Thread(target=run, daemon=True, name="test-within")
    t.start()
    t.join(seconds)
    assert not t.is_alive(), f"hung: {fn} had not ended within {seconds} s"
    if "error" in out:
        raise out["error"]
    return out.get("value")


class Hooked(deque):
    """A level's deque whose `append` or `popleft` runs `hook` once, under the queue's lock: as a finalizer that logs,
    run by a GC pass there, would."""

    def __init__(self, *a, on: str, hook):
        super().__init__(*a)
        self.on, self.hook, self.fired = on, hook, False

    def _fire(self):
        if not self.fired:
            self.fired = True
            self.hook()

    def append(self, item):
        super().append(item)
        if self.on == "append":
            self._fire()

    def popleft(self):
        item = super().popleft()
        if self.on == "popleft":
            self._fire()
        return item


def _finalizer_logs():
    logging.getLogger("liminal_libs.finalizer").error("Task was destroyed but it is pending!")


# -- B1: re-entrance under the queue's lock ---------------------------------------------------------------------------
def test_a_finalizer_that_logs_inside_the_queues_put_never_hangs(folder):
    log = start("app-b1")
    st = emitter.state()
    st.queue._levels["info"] = Hooked(on="append", hook=_finalizer_logs)
    within(lambda: log("a line whose put runs a finalizer"))
    within(lambda: log("and the next one"))
    assert logbook.terminal_end()
    got = recs(folder)
    assert [r["msg"] for r in got if r["msg"].endswith("one") or r["msg"].endswith("finalizer")] == [
        "a line whose put runs a finalizer", "and the next one"]
    assert any("entered again on its own thread" in r["msg"] for r in got)  # (the re-entered record, counted)


def test_a_finalizer_that_logs_inside_the_log_threads_take_never_hangs(folder):
    log = start("app-b1-take")
    st = emitter.state()
    st.thread.ensure = lambda: None  # (the test runs the cycles)
    st.queue._levels["info"] = Hooked(on="popleft", hook=_finalizer_logs)
    log("taken by the log thread")
    within(st.thread.cycle)
    within(st.thread.cycle)
    del st.thread.ensure
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert "taken by the log thread" in msgs and "Task was destroyed but it is pending!" in msgs


def test_a_print_inside_a_windowless_write_never_hangs(folder):
    start("host-b1", "host")
    w = bridges.LineWriter("stdout")
    real = w._line
    fired = []

    def line(one):
        if not fired:
            fired.append(1)
            w.write("printed by a finalizer\n")  # (re-entered on the same thread, inside the writer's lock)
        real(one)

    w._line = line
    within(lambda: w.write("the outer line\n"))
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["the outer line", "printed by a finalizer"]


def test_the_queue_finds_the_lowest_level_without_a_scan(folder):
    q = emitter.Queue(most=10, most_bytes=1 << 20, reserve=2)
    for i in range(6):
        q.put({"level": "warn", "msg": f"w{i}"})
    for i in range(6):
        q.put({"level": "info", "msg": f"i{i}"})
    q.put({"level": "error", "msg": "e"})
    got, dropped = q.take(100, 1 << 30)
    assert [r[0]["msg"] for r in got] == ["w0", "w1", "w2", "w3", "w4", "w5", "i3", "i4", "i5", "e"]
    assert dropped == {("the queue was full", "info"): 3}


# -- B1 across two threads (1.116.2; the T37 verify §2) ----------------------------------------------------------------
def both(first, second, seconds: float = HANG_S) -> None:
    """`first` and `second` on two threads (named A and B), each joined with a timeout: a failure when either has not
    ended (the two wait on each other for good)."""
    errors = []

    def run(fn):
        try:
            fn()
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    ts = [threading.Thread(target=run, args=(fn,), daemon=True, name=name) for fn, name in ((first, "A"),
                                                                                            (second, "B"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(seconds)
    assert not [t.name for t in ts if t.is_alive()], f"hung: thread(s) still waiting after {seconds} s"
    if errors:
        raise errors[0]


def test_a_finalizer_under_one_threads_put_and_another_threads_logging_never_wait_on_each_other(folder):
    """A holds the queue's lock in `put`, where a GC pass runs a finalizer that logs through `logging`; meanwhile B logs
    through `logging`, inside `Handler.handle`, waiting for the queue's lock. With a handler lock of its own, B held it
    and A's finalizer waited for it: both for good."""
    log = start("app-b1-two")
    a_holds = threading.Event()

    def finalizer():
        a_holds.set()  # (A holds the queue's lock now)
        time.sleep(0.5)  # (B gets into logging.Handler.handle and waits for the queue's lock)
        _finalizer_logs()

    emitter.state().queue._levels["info"] = Hooked(on="append", hook=finalizer)

    def b():
        assert a_holds.wait(HANG_S)
        logging.getLogger("liminal.b").error("thread B's line, through logging")

    both(lambda: log("thread A's line, through the emitter"), b)
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert "thread A's line, through the emitter" in msgs and "thread B's line, through logging" in msgs


def test_a_finalizer_that_prints_under_the_log_threads_take_never_waits_on_a_printing_thread(folder):
    """The log thread (A) holds the queue's lock in `take`, where a finalizer prints to a windowless stdout; meanwhile
    B prints there, its record waiting for the queue's lock. A LineWriter that put its records under its own lock
    held it while B waited, and A's print waited for it: both for good."""
    start("host-b1-two", "host")
    st = emitter.state()
    st.thread.ensure = lambda: None  # (the test runs the cycle, on thread A)
    w = bridges.LineWriter("stdout")
    a_holds = threading.Event()

    def finalizer():
        a_holds.set()
        time.sleep(0.5)  # (B takes the writer's lock and waits for the queue's)
        w.write("printed by a finalizer on the log thread\n")

    w.write("a line for the log thread to take\n")
    st.queue._levels["info"] = Hooked(st.queue._levels["info"], on="popleft", hook=finalizer)

    def b():
        assert a_holds.wait(HANG_S)
        w.write("printed by a request thread\n")

    both(st.thread.cycle, b)
    within(st.thread.cycle)
    del st.thread.ensure
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert {"a line for the log thread to take", "printed by a finalizer on the log thread",
            "printed by a request thread"} <= set(msgs)


class Peeked(deque):
    """A level's deque whose first look at its head runs `hook` once, under the queue's lock, inside `take`."""

    def __init__(self, *a, hook):
        super().__init__(*a)
        self.hook, self.fired = hook, False

    def __getitem__(self, i):
        if not self.fired:
            self.fired = True
            self.hook()
        return super().__getitem__(i)


def test_a_finalizers_put_that_empties_a_level_inside_take_loses_nothing():
    """A finalizer run inside `take` (the log thread's GC pass) puts a record; its trim empties the level `_oldest`
    already chose. 1.116.1 read that level's head again: an IndexError ended the cycle (the T37 verify §2)."""
    q = emitter.Queue(most=2, most_bytes=1 << 20, reserve=0)
    q._levels["warn"] = Peeked(hook=lambda: q.put({"level": "warn", "msg": "put by a finalizer"}))
    q.put({"level": "info", "msg": "the oldest, trimmed"})
    q.put({"level": "warn", "msg": "w"})
    got, dropped = q.take(100, 1 << 30)
    assert [r[0]["msg"] for r in got] == ["w", "put by a finalizer"]
    assert dropped == {("the queue was full", "info"): 1} and len(q) == 0


# -- M1: text UTF-8 cannot hold ----------------------------------------------------------------------------------------
def test_odd_text_in_a_batch_loses_nothing(folder):
    log = start("app-m1")
    st = emitter.state()
    st.thread.ensure = lambda: None  # (one batch: the test runs the cycle)
    linux_name = b"caf\xe9.csv".decode("utf-8", "surrogateescape")
    log("before")
    log("a lone surrogate \ud800 in a message")
    log(f"a Linux file name {linux_name}")
    log.warn("a field", path=linux_name, **{"k\udc80": "v"})
    log("after")
    st.thread.cycle()
    del st.thread.ensure
    assert logbook.terminal_end()
    got = recs(folder)
    msgs = [r["msg"] for r in got]
    assert msgs == ["before", "a lone surrogate \\ud800 in a message", "a Linux file name caf\\udce9.csv",
                    "a field", "after"]
    assert got[3]["fields"]["path"] == "caf\\udce9.csv"
    assert [r["seq"] for r in got] == [1, 2, 3, 4, 5]
    assert json.loads(lines_of(folder)[-1])["end"]["dropped"] == 0


def test_a_record_that_cannot_become_a_line_is_a_stand_in_and_a_lost_batch_counts_each(folder, monkeypatch):
    log = start("app-m1b")
    st = emitter.state()
    st.thread.ensure = lambda: None
    real = redact.record

    def record(rec):
        if rec.get("msg") == "poison":
            raise ValueError("cannot")
        return real(rec)

    monkeypatch.setattr(redact, "record", record)
    log("one")
    log("poison")
    log("two")
    st.thread.cycle()
    st.thread._write = lambda items, now: 1 / 0  # a whole cycle fails with 3 in hand
    for i in range(3):
        log(f"lost {i}")
    st.thread.cycle()
    del st.thread._write
    del st.thread.ensure
    assert logbook.terminal_end()
    got = recs(folder)
    assert [r["msg"] for r in got[:3]] == ["one", "a record could not be written: ValueError: cannot", "two"]
    gap = [r for r in got if "dropped" in r["msg"]]
    assert gap and gap[0]["fields"]["dropped"] == 3 and "the log thread failed" in gap[0]["msg"]


# -- M3: the machine's free disk ---------------------------------------------------------------------------------------
def test_the_plain_write_path_keeps_info_with_little_free_disk(folder, monkeypatch):
    from liminal_libs.logbook import floor

    monkeypatch.setattr(floor, "free_bytes", lambda *a, **k: 14 * GiB)  # (a CI runner's disk)
    log = start("app-ci")
    log("an info line")
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["an info line"]  # (the guard stands in an ample reading)


# -- M4: a short write -------------------------------------------------------------------------------------------------
class Short:
    """A raw file whose next write takes half the data, and the one after raises (a filling disk)."""

    def __init__(self, real):
        self.real, self.calls = real, 0

    def write(self, data):
        self.calls += 1
        if self.calls == 1:
            half = bytes(data)[: len(data) // 2]
            return self.real.write(half)
        if self.calls == 2:
            raise OSError(28, "No space left on device")
        return self.real.write(data)

    def fileno(self):
        return self.real.fileno()

    def close(self):
        self.real.close()


def test_a_short_write_never_glues_a_record_to_a_torn_line(folder):
    now = [0.0]
    log = start("app-m4", clock=lambda: now[0])
    st = emitter.state()
    st.thread.ensure = lambda: None
    log("first")
    st.thread.cycle()
    st.file._f = Short(st.file._f)
    log("whole")
    log("x" * 400 + " a long line")
    st.thread.cycle()  # (part written, then the disk refuses)
    now[0] += 10  # (past the wait before trying again)
    log("after")
    st.thread.cycle()
    del st.thread.ensure
    assert logbook.terminal_end()
    lines = lines_of(folder)
    parsed, torn = [], []
    for line in lines:
        try:
            parsed.append(json.loads(line))
        except ValueError:
            torn.append(line)
    assert len(torn) == 1 and torn[0].startswith('{"t"') and len(torn[0]) < 400  # the cut line, alone on its line
    got = [r for r in parsed if "seq" in r]
    msgs = [r["msg"] for r in got]
    assert "after" in msgs and "first" in msgs
    gap = [r for r in got if "a record was cut by a failed write" in r["msg"]]
    assert gap and gap[0]["fields"]["dropped"] >= 1
    seqs = [r["seq"] for r in got]
    assert len(seqs) == len(set(seqs))  # (no number given twice)


def test_a_vanished_log_folder_is_made_again(folder):
    import shutil

    log = start("app-m5")
    st = emitter.state()
    st.thread.ensure = lambda: None
    log("one")
    st.thread.cycle()
    st.file.close()  # (as a failed write leaves it)
    shutil.move(str(folder / "app-m5"), str(folder.parent / "moved-away"))
    log("two")
    st.thread.cycle()
    del st.thread.ensure
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["two"]
    assert [r["msg"] for r in recs(folder.parent / "moved-away")] == ["one"]


@pytest.mark.skipif(os.name != "nt", reason="Windows' sharing modes")
def test_an_open_process_file_cannot_be_moved_or_removed(folder):
    log = start("app-l9")
    log("held")
    assert logbook.flush(2.0)
    path = emitter.state().file.path
    with pytest.raises(PermissionError):
        os.rename(path, path.with_name("moved.jsonl"))


def test_a_source_becomes_a_safe_file_name(folder):
    assert files.safe_name("plugin-a/../b") == "plugin-a_.._b" and files.safe_name("..") == "_"
    assert files.safe_name("CON") == "_CON" and files.safe_name("x:y*z") == "x_y_z"
    start("app/../../escape")("a line")
    assert logbook.terminal_end() is True
    assert [p.parent.name for p in folder.rglob("*.jsonl")] == ["app_.._.._escape"]
    assert recs(folder)[0]["source"] == "app/../../escape" and not (folder.parent / "escape").exists()


def test_the_built_in_administrator_written_la_is_you_not_others(monkeypatch):
    """1.118.1: a list read back names a machine's built-in Administrator (RID 500) `LA`: when that is you (as on the
    CI runners), it is not among the others."""
    from liminal_libs.logbook import winacl

    me = "S-1-5-21-1-2-3-500"
    guest = "S-1-5-21-1-2-3-501"
    assert winacl.sddl_names(me) == {me, "LA"} and winacl.sddl_names(guest) == {guest, "LG"}
    assert winacl.sddl_names("S-1-5-21-1-2-3-1001") == {"S-1-5-21-1-2-3-1001"}
    assert winacl.sddl_names("S-1-5-32-500") == {"S-1-5-32-500"}  # (only a machine's or domain's own accounts)
    monkeypatch.setattr(winacl, "user_sid", lambda: me)
    monkeypatch.setattr(winacl, "sddl_of", lambda path: "D:P(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)")
    assert winacl.others(Path("x")) == ["BU"]


@pytest.mark.skipif(os.name != "nt", reason="Windows' access lists")
def test_log_folders_are_owner_only_on_windows(tmp_path):
    from liminal_libs.logbook import winacl

    made = tmp_path / "log" / "app-x"
    files.make_folder(made)
    for p in (tmp_path / "log", made):
        sddl = winacl.sddl_of(p)
        assert sddl.startswith("D:P"), sddl  # protected: nothing inherited from above
        assert ";ID;" not in sddl and "(A;ID" not in sddl
        assert winacl.others(p) == []
        assert any(f";;;{name})" in sddl for name in winacl.user_names())  # (LA: you, the built-in Administrator)
    plain = tmp_path / "plain"
    plain.mkdir()
    assert not winacl.sddl_of(plain).startswith("D:P")  # (what a plain mkdir under %TEMP% would have given)


def test_the_format_mark_is_made_once_and_never_replaced(folder):
    start("app-format")
    logbook.current()("a line")
    assert logbook.terminal_end()
    mark = folder / files.FORMAT
    first = json.loads(mark.read_text(encoding="utf-8"))
    assert first["format"] == 1 and re.fullmatch(r"[+-]\d\d:\d\d", first["tz"])
    assert files.ensure_format(folder) is False and json.loads(mark.read_text(encoding="utf-8")) == first
    other = folder.parent / "other"
    other.mkdir()
    results = []
    threads = [threading.Thread(target=lambda: results.append(files.ensure_format(other))) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert results.count(True) == 1 and json.loads((other / files.FORMAT).read_text(encoding="utf-8"))["format"] == 1
    assert [p.name for p in other.iterdir()] == [files.FORMAT]  # (no temporary copy left)


# -- M6: the backstop and pid reuse ------------------------------------------------------------------------------------
def test_the_backstop_counts_only_this_runs_files(tmp_path, monkeypatch):
    real = tmp_path / "real-log" / "app-charts"
    real.mkdir(parents=True)
    pid = os.getpid()
    old = real / f"app-charts.20260101T080000Z-{pid}.jsonl"
    old.write_text("{}\n")
    monkeypatch.setattr(guard, "RUN_START", [time.time()])
    assert guard._ours_under(tmp_path / "real-log") == []  # (an older process that had this pid)
    new = real / f"app-charts.{files.start_label(time.time_ns())}-{pid}.jsonl"
    new.write_text("{}\n")
    assert guard._ours_under(tmp_path / "real-log") == [new]


def test_the_guard_empties_the_register_a_first_test():
    redact.register("a-value-one-test-registered")
    assert redact.text("a-value-one-test-registered") == redact.PLACEHOLDER


def test_the_guard_empties_the_register_b_the_next_test():
    assert redact.known() == 0 and redact.text("a-value-one-test-registered") == "a-value-one-test-registered"


# -- security M4: a test run and your saved folder ---------------------------------------------------------------------
def test_an_unpinned_test_run_never_writes_the_folder_its_environment_names(tmp_path, monkeypatch):
    real = tmp_path / "real"
    env = {"LIMINAL_LOG_DIR": str(real)}  # (as Windows copies a saved value into every new process)
    s = logbook._folder_for(settings_.read(env, lambda: {}), env)
    assert s.folder != real and "liminal-test-log" in str(s.folder)
    pinned = {**env, "LIMINAL_LOG_PINNED": "1"}
    assert logbook._folder_for(settings_.read(pinned, lambda: {}), pinned).folder == real
    monkeypatch.setattr(settings_, "saved_values", lambda: {"LIMINAL_LOG_DIR": str(real)})
    assert settings_.effective({}) == {}  # (your saved values are never read under pytest)


# -- H1: only secrets are registered -----------------------------------------------------------------------------------
def test_only_the_secrets_a_login_hands_out_are_registered():
    from liminal_libs.apps import authorization as az

    login = az.EnvironmentLogin(env={"MASSIVE_API_KEY": "Zx9Qw8Er7Ty6Ui5O", "MASSIVE_MAX_REQUESTS_PER_DAY": "1000",
                                     "TIINGO_PLAN": "power-plan", "NAMECHEAP_API_USER": "ciara",
                                     "LIMINAL_SMTP_PASSWORD": "hunter2hunter2"})
    got = login.variables(["MASSIVE_API_KEY", "MASSIVE_MAX_REQUESTS_PER_DAY", "TIINGO_PLAN", "NAMECHEAP_API_USER",
                           "LIMINAL_SMTP_PASSWORD"])
    assert len(got) == 5
    text = "Zx9Qw8Er7Ty6Ui5O 10000 rows, 1000 calls, power-plan, C:\\Users\\ciara\\x hunter2hunter2"
    assert redact.text(text) == (f"{redact.PLACEHOLDER} 10000 rows, 1000 calls, power-plan, C:\\Users\\ciara\\x "
                                 f"{redact.PLACEHOLDER}")

    class Vault(az.Login):  # (any realization: the login app's session, another login's pairs)
        def user(self):
            return {"name": "me"}

        def vector(self, name):
            return {"ollama-account-api-key": "ollama-key-0123456789", "ollama-account-name": "my-account-name"}[name]

    v = Vault()
    v.key("ollama")
    v.account("ollama")
    assert redact.text("ollama-key-0123456789 my-account-name") == f"{redact.PLACEHOLDER} my-account-name"


def test_a_login_clients_session_token_is_registered(monkeypatch):
    from liminal_libs.apps import login as login_

    login_.LoginClient(url="http://127.0.0.1:1", token="given-token-0123456789")
    client = login_.LoginClient(url="http://127.0.0.1:1")
    monkeypatch.setattr(client, "_call", lambda *a, **k: {"token": "signed-in-token-9876543210", "user": {}})
    client.sign_in("me", "pw")
    assert redact.text("given-token-0123456789 signed-in-token-9876543210") == \
        f"{redact.PLACEHOLDER} {redact.PLACEHOLDER}"


def test_a_registered_value_is_masked_only_where_it_stands_alone():
    redact.register("1000")  # (too short: never looked for)
    redact.register("12345678")
    assert redact.text("1000 and 123456789 and 12345678.") == f"1000 and 123456789 and {redact.PLACEHOLDER}."


# -- H2 and M3: reprs and cuts -----------------------------------------------------------------------------------------
def test_a_dict_or_a_dataclass_field_hides_its_secret_values(folder):
    @dataclasses.dataclass
    class Config:
        api_key: str
        rows: int

    shown = records.safe({"Authorization": "Token abcdef123456", "Accept": "json"})  # (before any shape is applied)
    assert "abcdef123456" not in shown and "'Accept': 'json'" in shown
    assert "abc123def456" not in records.safe(Config("abc123def456", 3))
    log = start("app-h2")
    log.warn("calling", headers={"Authorization": "Token abcdef123456", "Accept": "json"},
             config=Config("abc123def456", 3), **{"api-key": "k-123", "accessToken": "t-456"})
    assert logbook.terminal_end()
    f = recs(folder)[0]["fields"]
    assert "abcdef123456" not in f["headers"] and "'Accept': 'json'" in f["headers"]
    assert "abc123def456" not in f["config"] and "rows=3" in f["config"]
    assert f["api-key"] == redact.PLACEHOLDER and f["accessToken"] == redact.PLACEHOLDER


def test_a_key_cut_by_a_cap_or_by_its_caller_keeps_no_head_of_it(folder):
    key = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lz"
    redact.register(key)
    log = start("app-m3")
    log("x" * (records.CAPS["msg"] - 20) + " " + key)  # (the cap falls inside the key)
    log("sent " + key[:14])  # (its caller cut it)
    assert logbook.terminal_end()
    for r in recs(folder):
        assert key[:6] not in r["msg"], r["msg"][-60:]


# -- the minor ones ----------------------------------------------------------------------------------------------------
def test_folded_repeats_are_written_when_writing_resumes(folder):
    free = [40 * GiB]
    now = [1000.0]
    log = start("app-m1-fold", free=lambda: free[0], clock=lambda: now[0])
    for _ in range(3):
        log.warn("the same warning")
    assert logbook.flush(2.0)
    free[0], now[0] = 60 * GiB, now[0] + 61  # back above the floor and its margin, before the fold window wrote them
    log("back")
    assert logbook.terminal_end()
    got = recs(folder)
    folded = [r for r in got if r["msg"] == "the same warning" and (r.get("fields") or {}).get("repeated")]
    assert folded and folded[0]["fields"]["repeated"] == 2
    msgs = [r["msg"] for r in got]
    assert msgs.index("the same warning", msgs.index("the same warning") + 1) < \
        next(i for i, m in enumerate(msgs) if m.startswith("writing resumed"))


def test_use_current_never_recurses(folder):
    start("app-m3-use")
    plugin = logbook.emitter_for("plugin-m3", kind="plugin")
    with logbook.use(logbook.CURRENT):
        logbook.CURRENT("through CURRENT")
        logbook.CURRENT.warn("and its warn")
    with logbook.use(plugin):
        with logbook.use(logbook.CURRENT):  # (CURRENT stands for the emitter current now: the plugin's)
            logbook.CURRENT("the plugin's still")
    assert logbook.terminal_end()
    assert [(r["source"], r["msg"]) for r in recs(folder)] == [
        ("app-m3-use", "through CURRENT"), ("app-m3-use", "and its warn"), ("plugin-m3", "the plugin's still")]


def test_records_logged_during_the_end_are_written(folder, monkeypatch):
    log = start("app-m4a")
    st = emitter.state()
    real = st.thread.flush

    def flush(within=2.0):
        log("logged by another thread while the Terminal ends")
        return real(within)

    monkeypatch.setattr(st.thread, "flush", flush)
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["logged by another thread while the Terminal ends"]


def test_drops_counted_before_a_terminal_are_said_in_its_first_gap_record(folder):
    emitter.count("the emitter failed", "info", 2)
    log = start("app-m4c")
    log("then a line")
    assert logbook.terminal_end()
    got = recs(folder)
    assert "before the Terminal started" in got[0]["msg"] and got[0]["fields"]["dropped"] == 2


def test_the_end_is_registered_for_the_exit_and_writes_the_end_line(folder, monkeypatch):
    import atexit

    seen = []
    monkeypatch.setattr(atexit, "register", seen.append)
    monkeypatch.setattr(logbook, "_atexit_done", [False])
    logbook._register_at_exit()
    logbook._register_at_exit()
    assert seen == [logbook._at_exit]
    start("app-exit")("before the exit")
    logbook._at_exit()
    assert json.loads(lines_of(folder)[-1])["end"]["seq"] == 1


def test_a_windowless_stream_keeps_its_file_api(folder):
    start("host-m6", "host")
    with open(os.devnull, "w") as null:
        w = bridges.LineWriter("stdout", null)
        assert w.fileno() == null.fileno() and w.buffer.fileno() == null.fileno()
        assert w.reconfigure(line_buffering=True) is None and w.errors == "replace" and w.encoding == "utf-8"
        w.buffer.write("bytes through the buffer\n".encode())
        assert pytest.raises(io.UnsupportedOperation, bridges.LineWriter("stdout").fileno)
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["bytes through the buffer"]


def test_the_bridge_never_raises_the_roots_level_and_follows_a_settings_change(folder):
    root = logging.getLogger()
    before = root.level
    root.setLevel(logging.DEBUG)
    try:
        start("app-m10")
        assert root.level == logging.DEBUG  # (a debug run's level kept)
        logbook.terminal_end()
        root.setLevel(logging.WARNING)
        start("app-relevel")
        assert root.level == logging.INFO
        emitter.state().apply(settings_.Settings(folder=folder, pinned=True,
                                                 levels=settings_.parse_levels("*=info,app-relevel=debug")))
        assert root.level == logging.DEBUG  # (a settings change moves it)
        logbook.terminal_end()
        assert root.level == logging.WARNING
    finally:
        root.setLevel(before)


def test_a_threads_records_carry_its_name(folder):
    start("app-m11")
    t = threading.Thread(target=lambda: logbook.CURRENT("from a plugin's own thread"), name="poller")
    t.start()
    t.join(5)
    logbook.CURRENT("from the main thread")
    assert logbook.terminal_end()
    got = recs(folder)
    assert got[0]["source"] == "app-m11" and got[0]["fields"] == {"thread": "poller"}
    assert "fields" not in got[1]


def test_every_line_of_a_process_file_carries_its_time(folder):
    log = start("app-n2")
    log("one")
    assert logbook.flush(2.0)
    logbook.emitter_for("plugin-late", kind="plugin")("a later source")
    logbook.register_legacy(folder.parent / "liminal.log")
    assert logbook.terminal_end()
    for line in lines_of(folder):
        row = json.loads(line)
        body = row.get("end", row)
        assert isinstance(body.get("t"), int) and re.fullmatch(r"[+-]\d\d:\d\d", body.get("tz") or ""), line


def test_the_excepthooks_stderr_copy_to_a_file_is_masked(folder, monkeypatch):
    class FileLike(io.StringIO):
        def isatty(self):
            return False

        def fileno(self):
            raise io.UnsupportedOperation("fileno")  # (a file: goes somewhere, not the null device)

    err = FileLike()
    monkeypatch.setattr(sys, "stderr", err)
    redact.register("Zx9Qw8Er7Ty6Ui5O")
    start("app-l1")
    try:
        raise ValueError("refused key Zx9Qw8Er7Ty6Ui5O")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    assert "Zx9Qw8Er7Ty6Ui5O" not in err.getvalue() and redact.PLACEHOLDER in err.getvalue()


def test_a_relative_folder_is_the_projects_and_sizes_have_floors(tmp_path):
    s = settings_.read({"LIMINAL_LOG_DIR": "logs-here", "LIMINAL_LOG_SIZES": "file=1,queue=1,batch_ms=1",
                        "LIMINAL_LOG_PINNED": "1"})
    assert s.folder.is_absolute() and s.folder == settings_.default_folder().parent / "logs-here"
    assert s.size("file") == settings_.SIZE_LEAST["file"] and s.size("queue") == settings_.SIZE_LEAST["queue"]
    assert s.size("batch_ms") == settings_.SIZE_LEAST["batch_ms"]


def test_the_libraries_log_defaults_are_current():
    import inspect

    from liminal_libs import publications, runner
    from liminal_libs.sources import manual

    for fn in (runner.Runner.__init__, runner.run_plugin, runner.run_all, publications.Reader.__init__,
               manual._import, manual._imported, manual.import_path):
        assert inspect.signature(fn).parameters["log"].default is logbook.CURRENT, fn


# -- M5: the features whose tests passed with them undone --------------------------------------------------------------
def test_an_error_is_fsynced_at_once(folder, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd))[1])
    log = start("app-fsync")
    st = emitter.state()
    st.thread.ensure = lambda: None
    log("info")
    st.thread.cycle()
    before = len(synced)
    log.error("an error")
    st.thread.cycle()
    del st.thread.ensure
    assert len(synced) == before + 1


def test_an_exception_in_a_thread_is_an_error_record(folder):
    start("app-thread-hook")

    def boom():
        raise KeyError("in a thread")

    t = threading.Thread(target=boom, name="worker")
    t.start()
    t.join(5)
    assert logbook.terminal_end()
    got = recs(folder)
    assert got and got[0]["level"] == "error" and got[0]["msg"].startswith("uncaught KeyError in thread worker")


def test_the_excepthook_writes_its_record_before_it_returns(folder):
    start("app-hook-flush")
    emitter.state().thread.ensure = lambda: None  # (no log thread: only the hook's flush writes the record)
    try:
        raise ValueError("flushed")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    assert [r["msg"] for r in recs(folder)] == ["uncaught ValueError: flushed"]  # (before any end)


def test_settings_load_and_secrets_get_register_their_secrets(monkeypatch):
    from liminal_libs import config, secrets

    config.Settings.load(env={"MASSIVE_API_KEY": "from-settings-0123456789", "MASSIVE_MAX_REQUESTS_PER_DAY": "50000"},
                         env_file=None)

    class Store:
        def get(self, name):
            return "from-the-store-0123456789"

    monkeypatch.setattr(secrets, "store", lambda: Store())
    assert secrets.get("x") == "from-the-store-0123456789"
    assert redact.text("from-settings-0123456789 50000 from-the-store-0123456789") == \
        f"{redact.PLACEHOLDER} 50000 {redact.PLACEHOLDER}"


def test_an_unwritable_folder_is_tried_again_after_five_seconds_not_before(folder, monkeypatch, tmp_path):
    now = [0.0]
    log = start("app-retry", clock=lambda: now[0])
    st = emitter.state()
    st.thread.ensure = lambda: None
    tries = []
    real = st.file.write

    def write(lines):
        tries.append(now[0])
        if now[0] < 1:
            raise OSError(13, "refused")
        return real(lines)

    monkeypatch.setattr(st.file, "write", write)
    log("refused")
    st.thread.cycle()
    now[0] = 4.0
    log("within the wait")
    st.thread.cycle()
    assert tries == [0.0]
    now[0] = 5.5
    log("after the wait")
    st.thread.cycle()
    assert tries == [0.0, 5.5]


def test_a_forked_childs_terminal_is_its_own(folder):
    start("app-fork")
    assert emitter.state() is not None
    logbook._after_fork()
    assert emitter.state() is None and not logbook.running()
    if os.name != "nt":
        assert logbook.AT_FORK


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork here (Windows)")
def test_a_real_forks_child_has_no_terminal_and_free_logging_locks(folder):
    """The registration itself (os.register_at_fork(after_in_child=_after_fork); the T37 verify's M5 case, 1.116.2):
    a child forked while the parent's Terminal runs has none, and logging's own lock is free in it (logging remakes
    every handler's lock in a child: the bridge's no-op lock takes that call). The child only reads and writes a pipe,
    then ends at once (os._exit); the parent waits for it with a deadline."""
    import select
    import signal
    import warnings

    start("app-forked")
    logging.getLogger("liminal.parent").info("the parent's bridge is in place")
    assert emitter.state() is not None
    r, w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # (fork with threads running: the child touches nothing)
        pid = os.fork()
    if pid == 0:  # the child
        code = 1
        try:
            own = emitter.state() is None and not logbook.running()
            free = logging._lock.acquire(timeout=2)
            os.write(w, f"own={own} free={free}".encode())
            code = 0
        finally:
            os._exit(code)
    os.close(w)
    try:
        ready, _, _ = select.select([r], [], [], HANG_S)
        said = os.read(r, 200).decode() if ready else "(nothing within the deadline)"
    finally:
        os.close(r)
        deadline = time.monotonic() + HANG_S
        while os.waitpid(pid, os.WNOHANG) == (0, 0):
            if time.monotonic() > deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                break
            time.sleep(0.02)
    assert said == "own=True free=True"


def test_below_the_floor_one_gap_record_a_fold_window(folder):
    now = [0.0]
    log = start("app-gap", free=lambda: 40 * GiB, clock=lambda: now[0])
    st = emitter.state()
    st.thread.ensure = lambda: None
    log("dropped one")
    log.warn("kept one")
    st.thread.cycle()
    now[0] = 10.0
    log("dropped two")
    log.warn("kept two")
    st.thread.cycle()
    del st.thread.ensure
    gaps = [r for r in recs(folder) if "dropped" in r["msg"] and "record" in r["msg"]]
    assert len(gaps) == 1


def test_the_secrets_a_service_or_a_run_is_given_are_registered():
    from types import SimpleNamespace

    from liminal_libs.machines import ai, containerhost

    holder = SimpleNamespace(_svc=SimpleNamespace(lock=threading.Lock(), secrets=[]),
                             _rt=SimpleNamespace(lock=threading.Lock(), secrets=[]))
    containerhost.ContainerHost._keep_secret(holder, "generated-pw-0123456789")
    ai.AiPlugin._keep_secret(holder, "a-runs-token-0123456789")
    assert redact.text("generated-pw-0123456789 a-runs-token-0123456789") == \
        f"{redact.PLACEHOLDER} {redact.PLACEHOLDER}"


_CHECK_ACCESS = thread_.LogThread._check_access  # (the real one: the guard stands in a quiet one for each test)


@pytest.mark.skipif(os.name != "nt", reason="Windows' access lists")
def test_a_log_folder_others_may_read_is_said_once(folder, monkeypatch):
    from liminal_libs.logbook import winacl

    folder.parent.mkdir(parents=True, exist_ok=True)
    winacl.make_with(folder, f"D:P(A;OICI;FA;;;{winacl.user_sid()})(A;OICI;FR;;;BU)")  # (users may read it)
    assert winacl.others(folder) == ["BU"]
    monkeypatch.setattr(thread_.LogThread, "_check_access", _CHECK_ACCESS)
    log = start("app-acl")
    log("one")
    assert logbook.flush(2.0)
    log("two")
    assert logbook.terminal_end()
    said = [r for r in recs(folder) if "may be read by others" in r["msg"]]
    assert len(said) == 1 and said[0]["level"] == "warn"


def test_a_cut_falling_inside_a_token_drops_the_token():
    key = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lz"
    assert records.cut("sent " + key, 20) == "sent " + records.CUT_MARK
    assert records.cut("a" * 400, 50) == "a" * (50 - len(records.CUT_MARK)) + records.CUT_MARK  # (a blob keeps its head)


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses to move a folder whose file is open")
def test_a_file_moved_away_while_open_is_noticed_and_a_new_one_begun(folder):
    import shutil

    log = start("app-moved")
    log("one")
    assert logbook.flush(2.0)
    shutil.move(str(folder / "app-moved"), str(folder.parent / "moved-away"))
    log("two")  # (lands in the moved file; its sync notices the move)
    assert logbook.flush(2.0)
    log("three")
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder.parent / "moved-away")] == ["one", "two"]
    assert [r["msg"] for r in recs(folder)] == ["three"]


# -- m7: the three times across a zone change and a clock stepping back -----------------------------------------------
@pytest.mark.skipif(not hasattr(time, "tzset"), reason="a zone set for this process alone (TZ and tzset) is POSIX's")
def test_each_record_carries_the_offset_of_its_own_instant_across_both_changes(monkeypatch):
    from liminal_libs import logs

    import posix

    # (set in the process's real environment, which tzset reads: os.environ is the conftest's stand-in, a dict, so
    # monkeypatch.setenv never reached it and the runner's own zone, UTC, was read; the zone's rule written out,
    # POSIX's way, needs no tzdata files)
    before = posix.environ.get(b"TZ")
    os.putenv("TZ", "PST8PDT,M3.2.0,M11.1.0")
    time.tzset()
    try:
        def at(iso: str) -> dict:
            from datetime import datetime

            ns = int(datetime.fromisoformat(iso).timestamp()) * 1_000_000_000
            monkeypatch.setattr(logs.time, "time_ns", lambda: ns)
            return logs.record_time()

        assert at("2026-03-08T09:59:59+00:00")["tz"] == "-08:00" and at("2026-03-08T10:00:01+00:00")["tz"] == "-07:00"
        first, second = at("2026-11-01T08:30:00+00:00"), at("2026-11-01T09:30:00+00:00")  # the two 01:30s
        assert (first["tz"], second["tz"]) == ("-07:00", "-08:00")
        assert records.stamp_of(first).startswith("2026-11-01T01:30:00") and \
            records.stamp_of(second).startswith("2026-11-01T01:30:00")
        assert records.local_time(first["t"], first["tz"]) < records.local_time(second["t"], second["tz"])
    finally:
        os.putenv("TZ", os.fsdecode(before)) if before is not None else os.unsetenv("TZ")
        time.tzset()


def test_a_wall_clock_stepping_back_keeps_seq_and_mono_in_order(folder, monkeypatch):
    from liminal_libs import logs

    # (back an hour after the first record; in 2026: Windows before 3.13 cannot take a local time near 1970, where
    # astimezone looks a day back, so 1970's seconds made the emitter fail there)
    base = 1_796_000_000
    walls = iter([(base + 10_000) * 10**9, (base + 6_400) * 10**9, (base + 6_401) * 10**9])
    real = logs.time.time_ns
    log = start("app-m7")
    st = emitter.state()
    st.thread.ensure = lambda: None  # (no log thread taking a time meanwhile: the three are the records')
    monkeypatch.setattr(logs.time, "time_ns", lambda: next(walls, None) or real())
    for i in range(3):
        log(f"line {i}")
    del st.thread.ensure
    assert logbook.terminal_end()
    got = recs(folder)
    assert [r["msg"] for r in got] == ["line 0", "line 1", "line 2"]
    assert got[1]["t"] < got[0]["t"]  # (the wall clock went back)
    assert [r["seq"] for r in got] == [1, 2, 3] and got[0]["mono"] < got[1]["mono"] < got[2]["mono"]


# -- 1.116.5: the T37d review's M1 (Desktop/planning/logs/2026-12-04/t37d/review.md): a kept container log goes through
# redact.text a line at a time, so what it looks at is narrowed to what can match, with the same answer --------------
def _reference(value: str) -> str:
    """redact.text as 1.116.4 had it: every value, every cut first characters and every shape looked for each time."""
    if not value:
        return value
    out = value
    for known_value, alone in redact._sorted:
        if known_value in out:
            out = out.replace(known_value, redact.PLACEHOLDER) if alone is None else alone.sub(redact.PLACEHOLDER, out)
    if redact._long:
        out = redact._cut_prefixes(out)
    for pattern, repl in redact._SHAPES:
        out = pattern.sub(repl, out)
    return out


def _fuzz(rnd, values) -> str:
    bits = ["key", "KEY", "Secret", "tOkEn", "PassWord", "passwd", "_pass", "pwd", "auth", "Cookie", "sig", "signature",
            "credentials", "Bearer ", "basic ", "://", "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            "hooks.slack.com/services/", "discord.com/api/webhooks/", "api.telegram.org/bot", "=", ": ", "@", "/", "?",
            "&", "'", '"', " ", "	", "x", "abc", "12345", "user", "ſecret", "Key", "İ", "é",
            "中", "Authorization:", "X-Api-Key", "set-cookie", "apikey=", "db_password=", "a:b@host", ","]
    for v in values:
        bits += [v, v[:8], v[:11], v[:9] + "-", v.upper()]
    return "".join(rnd.choice(bits) for _ in range(rnd.randint(0, 14)))


@pytest.mark.parametrize("known", [0, 3, 40])
def test_the_redaction_narrowed_to_what_can_match_answers_the_same(known):
    """1.116.5 (the T37d review's M1): values are looked for only in a text holding one of their first characters
    (redact._heads), shapes only in one holding a word every match of theirs holds (_SHAPE_WORDS, ASCII alone; any
    other character looks through them all). The answer is the reference's (1.116.4's) for the corpus and for texts
    made at random of those words, in any letter case, values and their cut first characters, and characters that
    match a letter of them by case folding."""
    import random

    rnd = random.Random(20261204 + known)
    redact.reset()
    try:
        values = [f"value-{i:03d}-" + "".join(rnd.choice("abcdefghijk0123456789")
                                              for _ in range(rnd.choice((2, 6, 20)))) for i in range(known)]
        for v in values:
            redact.register(v)
        corpus = json.loads((Path(redact.__file__).parent / "corpus" / "redaction.json").read_text(encoding="utf-8"))
        texts = [c["text"] for c in corpus["cases"]] + [_fuzz(rnd, values) for _ in range(4000)]
        for text in texts:
            assert redact.text(text) == _reference(text), text
    finally:
        redact.reset()


def test_a_text_that_can_match_nothing_is_not_looked_through(monkeypatch):
    """1.116.5 (the T37d review's M1): a text with none of a registered value's first characters is not looked through
    for values or their cut first characters, and one with none of the shapes' words not for a shape (the slow part of
    redacting every line of a kept container log). Undone, each is looked for in every text."""
    redact.reset()
    try:
        redact.register("a-long-registered-value-0123456789")
        looked = {"prefixes": 0, "shapes": 0}
        real = redact._cut_prefixes

        def cut(out, long_=None):
            looked["prefixes"] += 1
            return real(out, long_)
        monkeypatch.setattr(redact, "_cut_prefixes", cut)

        class Spy:
            def __init__(self, pattern):
                self.pattern = pattern

            def sub(self, repl, out):
                looked["shapes"] += 1
                return self.pattern.sub(repl, out)
        monkeypatch.setattr(redact, "_SHAPES", [(Spy(p), r) for p, r in redact._SHAPES])
        line = "2026-12-04T10:00:00.1Z INFO handled request 42 in 7 ms (GET /api/v1/items?id=42)"
        assert redact.text(line) == line and looked == {"prefixes": 0, "shapes": 0}
        assert redact.text(line + " a-long-registered") == line + " " + redact.PLACEHOLDER
        assert looked["prefixes"] == 1  # (then its mask holds "key": the shapes are looked for)
        looked.update(shapes=0)
        assert redact.text("token=abc") == f"token={redact.PLACEHOLDER}" and looked["shapes"] == len(redact._SHAPES)
        assert redact.text("ſecret=abc") == _reference("ſecret=abc")
    finally:
        redact.reset()


def test_the_registers_generation_changes_with_what_it_masks():
    """1.116.5 (the T37d review's M1): redact.generation() changes at each value registered and at a reset, never at
    a value refused, so that a container log's keeping takes a block the check found unmasked as read only while
    nothing more is masked. Undone (not changed), a value registered meanwhile is kept in clear."""
    redact.reset()
    try:
        first = redact.generation()
        assert redact.register("a-value-registered-now-01")
        second = redact.generation()
        assert second != first
        assert not redact.register("short") and not redact.register("a-value-registered-now-01")
        assert redact.generation() == second
        redact.reset()
        assert redact.generation() not in (first, second)
    finally:
        redact.reset()


# 1.116.5 (the T37d verify's not-blocking 1): a text for each of the shapes' words that only that word lets through
# redact.text's narrowing (_SHAPE_WORDS), masked as its shape masks it
_ONE_WORD = [
    ("secret", "secret=abc123def456", f"secret={redact.PLACEHOLDER}"),
    ("secret", "client_secret: abc123def456", f"client_secret: {redact.PLACEHOLDER}"),
    ("secret", "export CLIENT_SECRET='abc123def456'", f"export CLIENT_SECRET='{redact.PLACEHOLDER}'"),
    ("_pass", "db_pass=hunter2xyz", f"db_pass={redact.PLACEHOLDER}"),
    ("_pass", "connecting with smtp_pass=hunter2xyz", f"connecting with smtp_pass={redact.PLACEHOLDER}"),
    ("pwd", "pwd=hunter2xyz", f"pwd={redact.PLACEHOLDER}"),
    ("pwd", "GET /login?user=a&pwd=hunter2xyz HTTP/1.1", f"GET /login?user=a&pwd={redact.PLACEHOLDER} HTTP/1.1"),
    ("credential", '{"credentials": "abc123def456"}', f'{{"credentials": "{redact.PLACEHOLDER}"}}'),
    ("credential", "credentials='abc123def456'", f"credentials='{redact.PLACEHOLDER}'"),
    ("-----begin", "-----BEGIN CERTIFICATE-----", redact.PLACEHOLDER),
    ("-----begin", "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----", redact.PLACEHOLDER),
]


@pytest.mark.parametrize("word, given, masked", _ONE_WORD, ids=[f"{w}-{i}" for i, (w, _g, _m) in enumerate(_ONE_WORD)])
def test_each_shape_word_lets_its_own_texts_be_masked(word, given, masked):
    """1.116.5 (the T37d verify's not-blocking 1, its M05, M08, M09, M13 and M17): 'secret', '_pass', 'pwd',
    'credential' and '-----begin' are each the one word of _SHAPE_WORDS such a text holds (a secret=, a db_pass=, a
    pwd=, a JSON "credentials", a certificate's PEM header), so each is masked only through it, in log records and kept
    container logs alike. Undone (the word left out of _SHAPE_WORDS), the text is kept in clear."""
    redact.reset()
    try:
        assert [w for w in redact._SHAPE_WORDS if w in given.lower()] == [word]
        assert redact.text(given) == masked
    finally:
        redact.reset()
