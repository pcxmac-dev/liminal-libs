"""T37 of D23 (1.116.0; Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md): the Terminal base and the log's
Python face, with no network. Records with three times, the emitter, the queue, the log thread with its floors, syncs
and `end` line, process files with their headers, redaction, the bridges, the settings (your saved value first, the
pin), the shims, CURRENT, the nodes.serve emitter and the KILL flush, the link helper files-only, the source table and
the test guard. No test starts a process or opens a port; every folder is the test's own; every test here fails with
its feature undone (checked by undoing each, CHANGELOG 1.116.0)."""
from __future__ import annotations

import io
import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

from liminal_libs import logbook, logs, nodes, terminal
from liminal_libs.logbook import bridges, emitter, files, floor, records, recent, redact
from liminal_libs.logbook import settings as settings_
from liminal_libs.logbook import pytest_plugin as guard

GiB = 1 << 30
STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d"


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


def rows(where: Path) -> list[dict]:
    """Every line of every process file under `where`, in each file's order (the files by name)."""
    out = []
    for p in sorted(where.rglob("*.jsonl")):
        for line in p.read_text(encoding="utf-8").splitlines():
            out.append(json.loads(line))
    return out


def recs(where: Path) -> list[dict]:
    return [r for r in rows(where) if "t" in r and "seq" in r]


def start(source="app-test", kind="app", **kw):
    return logbook.terminal_start(logbook.Identity(source, kind), **kw)


# -- records -----------------------------------------------------------------------------------------------------------
def test_a_record_has_its_keys_in_order_and_three_times(folder):
    log = start()
    log.warn("hello", rows=3)
    assert logbook.terminal_end()
    rec = recs(folder)[0]
    assert list(rec) == ["t", "at", "tz", "mono", "source", "level", "msg", "seq", "fields", "src"]  # (`at`: 1.116.3)
    assert isinstance(rec["t"], int) and isinstance(rec["mono"], int) and re.fullmatch(r"[+-]\d\d:\d\d", rec["tz"])
    assert abs(rec["t"] / 1e9 - time.time()) < 60 and rec["seq"] == 1 and rec["fields"] == {"rows": 3}
    assert re.fullmatch(rf"{STAMP} \[pid {os.getpid()} app-test\] WARN hello \{{rows=3\}}", records.line(rec))


def test_values_are_capped_and_made_safe_never_refused():
    class Bad:
        def __str__(self):
            raise RuntimeError("no")

        __repr__ = __str__

    rec = records.make("s" * 100, "info", "m" * 20000, times={"t": 1, "tz": "+00:00", "mono": 2},
                       fields={"obj": Bad(), "nan": float("nan"), "big": 2 ** 80, **{f"k{i}": i for i in range(40)}},
                       exc=Bad())
    assert len(rec["source"].encode()) <= 64 and rec["msg"].endswith(records.CUT_MARK)
    assert len(rec["msg"].encode()) <= records.CAPS["msg"]
    assert rec["fields"]["obj"] == "<unprintable Bad>" and rec["fields"]["nan"] == "nan"
    assert isinstance(rec["fields"]["big"], str) and len(rec["fields"]) <= records.FIELDS_MOST + 1
    assert rec["exc"] == "<unprintable Bad>"
    assert len(records.dumps(rec).encode()) <= records.RECORD_BYTES
    assert records.cut("é" * 10, 7).endswith(records.CUT_MARK)  # a cut at a character's boundary, never inside one


def test_the_levels_map_both_ways():
    assert [records.level_of(n) for n in (5, 10, 20, 30, 40, 50)] == list(records.LEVELS)
    assert records.level_of("WARNING") == "warn" and records.level_of("critical") == "fatal"
    assert [records.level_of(s) for s in ("F", "E", "W", "I", "D1", "D3")] == ["fatal", "error", "warn", "info",
                                                                                "debug", "trace"]


def test_untrusted_text_is_shown_safely():
    rec = records.make("s", "info", "a\nb\x1b[31mred\u202ex", times={"t": 0, "tz": "+00:00", "mono": 0})
    shown = records.line(rec, pid=1)
    assert "\n  b\\x1b[31mredx" in shown and "\u202e" not in shown and "\x1b" not in shown


# -- the emitter -------------------------------------------------------------------------------------------------------
def test_before_any_frame_the_emitter_prints_and_writes_nothing(folder, capsys):
    logbook.CURRENT("as print does")
    logbook.current().warn("still printed")
    assert capsys.readouterr().out == "as print does\nstill printed\n"
    assert not folder.exists() and logbook.CURRENT is not None and bool(logbook.CURRENT)


def test_the_emitter_is_callable_and_current_follows_the_innermost_terminal(folder):
    main = start("app-charts")
    plugin = logbook.emitter_for("plugin-massive", kind="plugin", app="app-charts")
    logbook.CURRENT("from the app")
    with logbook.use(plugin):
        logbook.CURRENT("from the plugin")
        logbook.CURRENT.warn("a plugin's warning", feed="massive")
    seen = {}
    t = threading.Thread(target=lambda: seen.setdefault("src", logbook.current().source))
    t.start()
    t.join()
    assert logbook.terminal_end()
    got = [(r["source"], r.get("app"), r["msg"]) for r in recs(folder)]
    assert got == [("app-charts", None, "from the app"), ("plugin-massive", "app-charts", "from the plugin"),
                   ("plugin-massive", "app-charts", "a plugin's warning")]
    assert seen["src"] == main.source  # a thread a plugin starts itself lands under the main source


def test_app_ask_attach_and_a_nodes_request_set_the_plugins_emitter(folder):
    from liminal_libs.apps.app import App
    from liminal_libs.sources.plugin import IntegratorPlugin

    class P(IntegratorPlugin):
        name, title, KIND = "probe", "Probe", "feed"

        def interface(self):
            return {"name": self.name, "kind": self.KIND, "hooks": {"hello": "()"}}

        def hello(self):
            logbook.CURRENT("hello from inside")
            return logbook.current().source

    class A(App):
        NAME = "testapp"

    app = A(log=None)
    p = P()
    app.attach(p)
    assert isinstance(p.log, logbook.Emitter) and p.log.source == "plugin-probe" and p.log.app == "app-testapp"
    assert app.ask("probe", "hello") == "plugin-probe"
    hill = nodes.PluginHillock(p, app)
    assert hill.request({"pid": 1}, "hello", [], {}) == "plugin-probe"
    app.detach("probe")
    assert p.log.source == "plugin-probe" and p.log.app is None  # its source kept, with no app
    assert logbook.terminal_end()
    sources = [r["source"] for r in recs(folder) if r["msg"] == "hello from inside"]
    assert sources == ["plugin-probe", "plugin-probe"]
    assert {"app-testapp", "plugin-probe"} <= {r["source"] for r in recs(folder)}


def test_an_apps_given_callable_stays_an_extra_output_and_an_emitter_is_used_as_it_is(folder):
    from liminal_libs.apps.app import App

    class A(App):
        NAME = "extra"

    said = []
    app = A(log=said.append)
    app.log("one line")
    em = logbook.emitter_for("plugin-x", kind="plugin", app="node")
    assert A(log=em).log is em
    assert logbook.terminal_end()
    assert said == ["one line"] and [r["msg"] for r in recs(folder)] == ["one line"]


def test_the_login_object_is_its_own_source(folder):
    from liminal_libs.apps.app import App

    made = {}

    class Login:
        def __init__(self, log, superclass):
            made["log"] = log

    class A(App):
        NAME = "charts"
        LOGIN_CLASS = Login

    A(log=None).make_login()
    assert made["log"].source == "app-charts-login" and made["log"].kind == "login"


# -- the process file --------------------------------------------------------------------------------------------------
def test_the_process_file_its_name_header_order_and_end_line(folder):
    log = start("host-feed-massive", "host")
    for i in range(5):
        log(f"line {i}")
    logbook.emitter_for("plugin-massive", kind="plugin")("a plugin's line")
    logbook.register_legacy(folder.parent / "store" / "data" / "logs" / "liminal.log")
    assert logbook.terminal_end()
    [path] = list(folder.rglob("*.jsonl"))
    assert path.parent == folder / "host-feed-massive"
    assert re.fullmatch(rf"host-feed-massive\.\d{{8}}T\d{{6}}Z-{os.getpid()}\.jsonl", path.name)
    lines = rows(folder)
    head = lines[0]
    assert head["v"] == 1 and head["format"] == 1 and head["proc"]["pid"] == os.getpid()
    assert head["proc"]["start"].startswith(("ft:", "lx:")) and head["ships"] is False
    assert head["folder"] == str(folder) and head["scope"] == files.scope_digest(folder)
    assert head["sink"] == files.sink_address(folder) and head["sources"] == ["host-feed-massive", "plugin-massive"]
    seqs = [r["seq"] for r in lines if "seq" in r]
    assert seqs == list(range(1, 7))
    assert any(r.get("legacy") for r in lines)  # registered after the header: a `legacy` line
    assert lines[-1]["end"]["seq"] == 6 and lines[-1]["end"]["dropped"] == 0
    if os.name != "nt":
        assert (path.stat().st_mode & 0o777) == 0o600 and (path.parent.stat().st_mode & 0o777) == 0o700


def test_a_hard_end_leaves_no_end_line_and_the_kill_path_flushes_first(folder):
    log = start("plugin-probe", "plugin")
    emitter.state().thread.ensure = lambda: None  # (no log thread of its own: only the flush writes the record)
    log("before the kill")
    exited = []

    class Plugin:
        name = "probe"

        def interface(self):
            return {"hooks": {}}

    class App:
        def plugin(self, name):
            return None

    hill = nodes.PluginHillock(Plugin(), App(), own_process=True,
                               exit=lambda code: exited.append((code, [r["msg"] for r in recs(folder)])))
    hill._stop("KILL", exit_code=nodes.KILL_EXIT)
    assert exited == [(nodes.KILL_EXIT, ["before the kill"])]  # written and synced before os._exit
    assert not any("end" in r for r in rows(folder))  # a hard end: no end line (os._exit runs nothing more)


def test_a_full_file_continues_in_the_next_and_a_taken_name_is_never_written(folder, monkeypatch):
    monkeypatch.setattr(settings_, "SIZE_LEAST", {})  # (a test's small sizes)
    monkeypatch.setenv("LIMINAL_LOG_SIZES", "file=600")
    log = start("app-x")
    st = emitter.state()
    taken = folder / "app-x" / files.name_of("app-x", st.proc["t0"], st.proc["pid"], 1)
    taken.parent.mkdir(parents=True)
    taken.write_text("another run of this pid, this second\n", encoding="utf-8")
    for i in range(20):
        log(f"line {i:02d}")
        assert logbook.flush(2.0)  # (a batch is never split: one a line here)
    assert logbook.terminal_end()
    assert taken.read_text(encoding="utf-8") == "another run of this pid, this second\n"
    made = sorted(st.file.paths)
    assert len(made) > 2 and taken not in made
    assert all(json.loads(p.read_text(encoding="utf-8").splitlines()[0])["format"] == 1 for p in made)
    said = [json.loads(x)["msg"] for p in st.file.paths for x in p.read_text(encoding="utf-8").splitlines()
            if x.startswith('{"t"')]
    assert said == [f"line {i:02d}" for i in range(20)]


def test_a_process_never_removes_renames_or_cuts_its_own_files(folder, monkeypatch):
    folder.mkdir(parents=True)
    (folder / files.FORMAT).write_text('{"format": 1}\n')  # (the format mark's own temporary copy is no log)
    removed = []
    for name in ("remove", "unlink", "rename", "replace", "truncate"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, lambda *a, _n=name, **k: removed.append((_n, a)))
    monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: removed.append(("unlink", self)))
    monkeypatch.setattr(settings_, "SIZE_LEAST", {})
    monkeypatch.setenv("LIMINAL_LOG_SIZES", "file=400")
    log = start("app-keep")
    for i in range(50):
        log(f"line {i}")
        assert logbook.flush(2.0)
    assert logbook.terminal_end()
    assert removed == [] and len(list(folder.rglob("*.jsonl"))) > 3


# -- never blocking, never raising -------------------------------------------------------------------------------------
def test_a_full_queue_drops_the_oldest_of_the_lowest_level_counted_and_said(folder, monkeypatch):
    monkeypatch.setattr(settings_, "SIZE_LEAST", {})
    monkeypatch.setenv("LIMINAL_LOG_SIZES", "queue=50,reserve=10")
    log = start("app-q")
    st = emitter.state()
    st.thread.ensure = lambda: None  # a log thread that does not run: the queue fills
    for i in range(100):
        log(f"info {i}")
    log.error("an error kept")
    assert len(st.queue) <= 50
    del st.thread.ensure
    assert logbook.terminal_end()
    got = recs(folder)
    assert got[0]["level"] == "warn" and "dropped: the queue was full" in got[0]["msg"]
    # 40 places for info (50, 10 kept for warn and above): the oldest 60 went, the newest 40 and the error stayed
    assert got[0]["fields"]["dropped"] == 60 and got[0]["fields"]["dropped_info"] == 60
    assert [r["msg"] for r in got[1:]][-1] == "an error kept" and got[1]["msg"] == "info 60"
    assert [r["seq"] for r in got] == list(range(1, len(got) + 1))


def test_the_caller_never_waits_on_a_stalled_log_thread(folder, monkeypatch):
    log = start("app-stall")
    st = emitter.state()
    gate = threading.Event()
    real = st.file.write
    monkeypatch.setattr(st.file, "write", lambda lines: (gate.wait(10), real(lines)))
    began = time.monotonic()
    for i in range(5000):
        log(f"line {i}")
    assert time.monotonic() - began < 5.0  # (the queue's cap: never a wait for the disk)
    gate.set()


def test_an_unwritable_folder_never_raises_and_is_said_once_it_can_be_written(folder, monkeypatch, tmp_path):
    blocked = tmp_path / "a file, not a folder"
    blocked.write_text("x")
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(blocked / "log"))
    log = start("app-ro")
    log("lost: the folder cannot be made")
    assert logbook.flush(2.0) is not None
    st = emitter.state()
    st.thread._retry_at = float("-inf")
    st.apply(settings_.Settings(folder=folder, pinned=True))
    log("written once it can be")
    assert logbook.terminal_end()
    got = recs(folder)
    assert "dropped: the log folder could not be written" in got[0]["msg"] and got[0]["fields"]["dropped"] == 1
    assert got[-1]["msg"] == "written once it can be"


def test_a_closed_console_and_a_reentrant_logging_record_never_raise(folder, monkeypatch):
    out = io.StringIO()
    log = start("app-console", console=out)
    out.close()
    log("echoed to a closed console")

    class Loud:
        def __str__(self):
            logging.getLogger("liminal_libs.loud").warning("logged from inside a record")
            return "loud"

    log(Loud())
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert "echoed to a closed console" in msgs and "loud" in msgs
    assert any("entered again on its own thread" in m for m in msgs)  # the loop stopped, and counted


def test_the_console_gets_each_record_once(folder):
    out = io.StringIO()
    log = start("app-echo", console=out)
    log("from the emitter")
    logs.Logger(folder.parent / "liminal.log", source="app-echo").write("from the shim", console=False)
    assert logbook.flush(2.0)
    text = out.getvalue()
    assert text.count("from the emitter") == 1 and "from the shim" not in text  # (the shim prints its own copy)
    assert re.fullmatch(rf"{STAMP} \[pid {os.getpid()} app-echo\] from the emitter\n", text)


# -- the floors --------------------------------------------------------------------------------------------------------
def test_below_the_floor_warn_and_above_kept_repeats_folded_drops_counted_before_numbering(folder):
    free = [40 * GiB]
    now = [1000.0]
    log = start("app-floor", free=lambda: free[0], clock=lambda: now[0])
    log("info dropped")
    log.warn("disk warn")
    log.warn("disk warn")
    log.warn("disk warn")
    assert logbook.flush(2.0)
    now[0] += 61  # the fold window passes
    log.error("an error")
    assert logbook.flush(2.0)
    got = recs(folder)
    assert got[0]["msg"].startswith("writing reduced") and got[0]["level"] == "warn"
    msgs = [r["msg"] for r in got]
    assert "info dropped" not in msgs and msgs.count("disk warn") == 2
    folded = [r for r in got if r["msg"] == "disk warn" and r.get("fields", {}).get("repeated")]
    assert folded and folded[0]["fields"]["repeated"] == 2
    gap = [r for r in got if "dropped" in r["msg"]]
    assert gap and gap[0]["fields"]["dropped_info"] == 1
    assert [r["seq"] for r in got] == list(range(1, len(got) + 1))


def test_below_the_stop_floor_only_fatal_and_one_writing_stopped_record(folder):
    free = [5 * GiB]
    now = [0.0]
    log = start("app-stop", free=lambda: free[0], clock=lambda: now[0])
    for i in range(3):
        log.error(f"error {i}")
        log.fatal(f"fatal {i}")
    assert logbook.flush(2.0)
    msgs = [r["msg"] for r in recs(folder)]
    assert sum(m.startswith("writing stopped") for m in msgs) == 1
    assert [m for m in msgs if not m.startswith("writing")] == ["fatal 0", "fatal 1", "fatal 2"]
    free[0], now[0] = 60 * GiB, 61.0  # back above the floor plus its margin
    log("back")
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert any(m.startswith("writing resumed") for m in msgs) and msgs[-1] == "back"
    assert rows(folder)[-1]["end"]["dropped"] == 3


def test_the_floor_judges_with_its_margin_and_wsl_takes_the_lower_of_two_disks(tmp_path):
    assert floor.judge(60 * GiB, floor.OK, 50 * GiB, 5 * GiB, 10 * GiB) == floor.OK
    assert floor.judge(49 * GiB, floor.OK, 50 * GiB, 5 * GiB, 10 * GiB) == floor.LOW
    assert floor.judge(52 * GiB, floor.LOW, 50 * GiB, 5 * GiB, 10 * GiB) == floor.LOW  # within the margin
    assert floor.judge(56 * GiB, floor.LOW, 50 * GiB, 5 * GiB, 10 * GiB) == floor.OK
    assert floor.judge(9 * GiB, floor.OK, 50 * GiB, 5 * GiB, 10 * GiB) == floor.STOP

    class U:
        def __init__(self, free):
            self.free = free

    usage = {str(tmp_path): U(900 * GiB), "/mnt/d": U(20 * GiB)}
    assert floor.free_bytes(tmp_path, "D:", wsl=True, usage=lambda p: usage[p]) == 20 * GiB
    assert floor.free_bytes(tmp_path, "D:", wsl=False, usage=lambda p: usage[p]) == 900 * GiB
    assert settings_.DEFAULT_FLOOR == {"floor": 50 * GiB, "margin": 5 * GiB, "stop": 10 * GiB}  # N1
    assert settings_.DEFAULT_SIZES["sync_s"] == 5 and settings_.DEFAULT_SIZES["fold_s"] == 60


def test_an_error_is_synced_at_once_and_the_rest_within_the_sync_interval(folder, monkeypatch):
    now = [0.0]
    log = start("app-sync", clock=lambda: now[0])
    st = emitter.state()
    synced = []
    real = st.file.sync
    monkeypatch.setattr(st.file, "sync", lambda: (synced.append(now[0]), real()))
    log("info, not yet synced")
    st.thread.cycle()
    assert synced == []
    log.error("an error")
    st.thread.cycle()
    assert synced == [0.0]
    log("more info")
    st.thread.cycle()
    now[0] = 5.0
    st.thread.cycle()
    assert synced == [0.0, 5.0]


# -- settings ----------------------------------------------------------------------------------------------------------
def test_your_saved_value_wins_over_an_inherited_copy_and_a_pin_keeps_its_own(tmp_path):
    env = {"LIMINAL_LOG_LEVELS": "*=warn", "LIMINAL_LOG_DIR": str(tmp_path / "old")}
    saved = {"LIMINAL_LOG_LEVELS": "*=debug", "LIMINAL_LOG_DIR": str(tmp_path / "new")}
    s = settings_.read(env, lambda: saved)
    assert s.threshold("anyone") == "debug" and s.folder == tmp_path / "new"
    pinned = settings_.read({**env, "LIMINAL_LOG_PINNED": "1"}, lambda: saved)
    assert pinned.threshold("anyone") == "warn" and pinned.folder == tmp_path / "old"


def test_a_saved_change_reaches_a_running_process_within_a_minute(folder, monkeypatch):
    now = [0.0]
    saved = {"LIMINAL_LOG_LEVELS": "*=info"}
    monkeypatch.delenv("LIMINAL_LOG_PINNED")
    monkeypatch.setattr(logbook, "_under_pytest", lambda env: False)  # (as a process outside a test run)
    log = start("app-raise", clock=lambda: now[0], read_settings=lambda: settings_.read(saved=lambda: dict(saved)))
    st = emitter.state()
    log.debug("not made")
    saved["LIMINAL_LOG_LEVELS"] = "*=info,app-raise=debug"
    now[0] = 59.0
    st.thread.cycle()
    log.debug("still not made")
    now[0] = 61.0
    st.thread.cycle()
    log.debug("made")
    assert logbook.terminal_end()
    assert [r["msg"] for r in recs(folder)] == ["made"]


def test_levels_parse_with_a_raised_levels_end():
    levels = settings_.parse_levels("*=info,plugin-ollama=debug@2026-12-04T13:00Z,bad,x=nonsense")
    s = settings_.Settings(folder=Path("."), levels=levels)
    end = levels["plugin-ollama"][1]
    assert s.threshold("plugin-ollama", end - 1) == "debug" and s.threshold("plugin-ollama", end + 1) == "info"
    assert "x" not in levels and s.lowest(end - 1) == "debug"


def test_the_environment_login_reads_your_saved_log_settings_first(monkeypatch):
    from liminal_libs.apps import authorization as az

    monkeypatch.setenv("LIMINAL_LOG_DIR", "inherited")
    monkeypatch.setenv("OTHER_VAR", "inherited")
    monkeypatch.delenv("LIMINAL_LOG_PINNED", raising=False)
    login = az.EnvironmentLogin(saved=lambda: {"LIMINAL_LOG_DIR": "saved", "OTHER_VAR": "saved"})
    values = login._values()
    assert values["LIMINAL_LOG_DIR"] == "saved" and values["OTHER_VAR"] == "inherited"
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    assert login._values()["LIMINAL_LOG_DIR"] == "inherited"


@pytest.mark.skipif(os.name != "nt", reason="Windows' user Environment key")
def test_reg_expand_sz_is_expanded_for_the_log_settings(monkeypatch):
    import winreg

    from liminal_libs.apps import authorization as az

    values = [("LIMINAL_LOG_DIR", r"%USERPROFILE%\logs", winreg.REG_EXPAND_SZ),
              ("PATHLIKE", r"%USERPROFILE%\bin", winreg.REG_EXPAND_SZ)]

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(winreg, "OpenKey", lambda *a, **k: Key())
    monkeypatch.setattr(winreg, "EnumValue", lambda key, i: values[i] if i < len(values) else (_ for _ in ()).throw(
        OSError("no more")))
    monkeypatch.setattr(winreg, "ExpandEnvironmentStrings", lambda v: v.replace("%USERPROFILE%", r"C:\Users\me"))
    got = az.saved_variables()
    assert got["LIMINAL_LOG_DIR"] == r"C:\Users\me\logs" and got["PATHLIKE"] == r"%USERPROFILE%\bin"


def test_the_linux_saved_store_is_read_only_when_it_is_its_owners_alone(tmp_path):
    p = tmp_path / "environment"
    p.write_text("# saved\nLIMINAL_LOG_LEVELS=*=debug\nOTHER=x\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(p, 0o644)
        assert settings_.linux_saved(p) == {}
        os.chmod(p, 0o600)
    assert settings_.linux_saved(p) == {"LIMINAL_LOG_LEVELS": "*=debug"}


# -- redaction ---------------------------------------------------------------------------------------------------------
CORPUS = json.loads((Path(redact.__file__).parent / "corpus" / "redaction.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CORPUS["cases"], ids=[c["name"] for c in CORPUS["cases"]])
def test_the_redaction_corpus(case):
    redact.reset()
    try:
        for value in case["known"]:
            redact.register(value)
        assert redact.text(case["text"]) == case["want"]
    finally:
        redact.reset()


def test_fields_named_like_keys_are_hidden():
    for f in CORPUS["fields"]:
        assert redact.field_hidden(f["name"]) is f["hidden"], f["name"]


def test_values_from_a_login_the_settings_and_the_key_file_are_registered(folder, monkeypatch, tmp_path):
    from liminal_libs import host
    from liminal_libs.apps import authorization as az

    login = az.EnvironmentLogin(env={"MASSIVE_API_KEY": "from-the-login-123"})
    assert login.vector("massive-api-key") == "from-the-login-123"
    monkeypatch.setenv("LIMINAL_IPC_DIR", str(tmp_path / "ipc"))
    key = host.key().decode()
    redact.register_variable("TIINGO_API_KEY", "from-the-settings-456")
    redact.register_variable("ROWS", "not-a-secret-789")
    log = start("app-r")
    log(f"a {key} b from-the-login-123 c from-the-settings-456 d not-a-secret-789")
    try:
        raise ValueError("inside a traceback: from-the-login-123")
    except ValueError:
        log.exception("failed")
    assert logbook.terminal_end()
    got = recs(folder)
    assert got[0]["msg"] == f"a {redact.PLACEHOLDER} b {redact.PLACEHOLDER} c {redact.PLACEHOLDER} d not-a-secret-789"
    assert "from-the-login-123" not in got[1]["exc"] and redact.PLACEHOLDER in got[1]["exc"]


def test_the_register_has_a_cap_and_says_so_once(folder, monkeypatch):
    monkeypatch.setattr(redact, "REGISTER_MOST", 3)
    for i in range(5):
        redact.register(f"value-{i:04d}")
    assert redact.known() == 3
    log = start("app-cap")
    log("one")
    log("two")
    assert logbook.terminal_end()
    msgs = [r["msg"] for r in recs(folder)]
    assert sum("redaction register is full" in m for m in msgs) == 1


# -- the bridges -------------------------------------------------------------------------------------------------------
def test_the_logging_bridge_replaces_the_old_handler_and_takes_levelno_not_the_text(folder):
    root = logging.getLogger()

    class Old(logging.Handler):
        liminal_installed = True

        def emit(self, record):
            pass

    other = logging.NullHandler()
    old = Old()
    root.addHandler(old)
    root.addHandler(other)
    try:
        start("app-bridge")
        ours = [h for h in root.handlers if getattr(h, "liminal_installed", False)]
        assert len(ours) == 1 and isinstance(ours[0], bridges.Handler) and other in root.handlers
        logging.getLogger("liminal_libs.facts").info("facts read")
        logging.getLogger("urllib3.connectionpool").info("a library's chatter")
        logging.getLogger("urllib3.connectionpool").warning("retrying", extra={"tries": 2})
        rec = logging.LogRecord("liminal_libs.x", 40, __file__, 1, "said ERROR but levelno 40", None, None)
        rec.levelname = "INFO"
        root.handle(rec)
        assert logbook.terminal_end()
    finally:
        root.removeHandler(other)
    got = recs(folder)
    assert [(r["level"], r["target"], r["msg"]) for r in got] == [
        ("info", "liminal_libs.facts", "facts read"), ("warn", "urllib3.connectionpool", "retrying"),
        ("error", "liminal_libs.x", "said ERROR but levelno 40")]
    assert got[1]["fields"] == {"tries": 2}
    assert not any(getattr(h, "liminal_installed", False) for h in root.handlers)  # taken out at the end


def test_an_uncaught_exception_is_an_error_record(folder, capsys):
    start("app-boom")
    try:
        raise ValueError("boom")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    assert logbook.terminal_end()
    got = recs(folder)
    assert got[0]["level"] == "error" and got[0]["msg"] == "uncaught ValueError: boom"
    assert got[0]["exc"].endswith("ValueError: boom")
    assert sys.excepthook is not bridges._main_hook


def test_a_windowless_stdout_and_stderr_become_records(folder, monkeypatch):
    monkeypatch.setattr(sys, "stdout", None)
    devnull = open(os.devnull, "w")
    monkeypatch.setattr(sys, "stderr", devnull)
    try:
        assert bridges.goes_nowhere(None) and bridges.goes_nowhere(devnull)
        start("host-x", "host")
        assert isinstance(sys.stdout, bridges.LineWriter) and isinstance(sys.stderr, bridges.LineWriter)
        print("a print from a host")
        sys.stderr.write("Traceback (most recent call last):\n  File \"x.py\", line 1\nKeyError: 'k'\n")
        sys.stderr.write("a plain stderr line\n")
        logbook.current()("an emitter's own line")
        assert logbook.terminal_end()
    finally:
        devnull.close()
    got = [(r["level"], r.get("target"), r["msg"]) for r in recs(folder)]
    assert got == [("info", "stdout", "a print from a host"), ("error", "stderr", "KeyError: 'k'"),
                   ("info", "stderr", "a plain stderr line"), ("info", None, "an emitter's own line")]


def test_an_apps_print_echo_in_a_windowless_process_is_not_a_second_record(folder, monkeypatch):
    from liminal_libs.apps.app import App

    monkeypatch.setattr(sys, "stdout", open(os.devnull, "w"))

    class A(App):
        NAME = "echo"

    app = A(log=print)
    app.log("one line, once")
    assert logbook.terminal_end()
    sys.stdout.close()
    assert [r["msg"] for r in recs(folder)] == ["one line, once"]


def test_a_console_a_person_reads_is_never_taken_over(folder, monkeypatch):
    import stat as stat_

    class Tty(io.StringIO):
        """A console: a character device with a console mode (Windows) or a terminal (elsewhere), as the NUL device
        is a character device too."""

        def isatty(self):
            return True

        def fileno(self):
            return 99

    real_fstat = os.fstat
    monkeypatch.setattr(bridges.os, "fstat", lambda fd: os.stat_result((stat_.S_IFCHR,) + (0,) * 9) if fd == 99
                        else real_fstat(fd))
    monkeypatch.setattr(bridges, "_console_mode", lambda fd: fd == 99)
    monkeypatch.setattr(bridges.os, "isatty", lambda fd: fd == 99)
    tty = Tty()
    monkeypatch.setattr(sys, "stdout", tty)
    start("app-tty")
    assert sys.stdout is tty and not bridges.goes_nowhere(tty)


# -- the shims and the source table ------------------------------------------------------------------------------------
def test_the_source_table_maps_115s_names():
    t = logbook.source_of
    assert t("charts") == ("app-charts", "app", {}) and t("login") == ("app-login", "app", {})
    assert t("fetcher") == ("host-fetcher", "host", {})  # (1.115.0's name of the fetcher host's process)
    assert t("auditor") == ("app-integrator", "command", {"command": "auditor"})
    assert t("sync", "charts") == ("app-charts", "command", {"command": "sync"})
    assert t("host-feed-massive") == ("host-feed-massive", "host", {})
    assert t("plugin-massive") == ("plugin-massive", "plugin", {})
    assert t("serve") == ("launch", "command", {}) and t("keep") == ("keep", "command", {})
    assert t("link") == ("link", "command", {}) and t("xiu") == ("xiu", "xiu", {})
    assert t("app-charts-login")[1] == "login"


def test_the_logger_shim_writes_records_not_its_old_file_and_prints_its_line(folder, capsys, tmp_path):
    old = tmp_path / "logs" / "liminal.log"
    log = logs.Logger(old, source="charts")
    log("fetcher: pass\nsecond line")
    printed = capsys.readouterr().out.splitlines()
    assert re.fullmatch(rf"{STAMP} \[pid {os.getpid()} app-charts\] fetcher: pass", printed[0])
    assert printed[1] == "  second line"
    log.write("quiet", console=False)
    assert capsys.readouterr().out == ""
    assert logbook.terminal_end()
    assert not old.exists() and not old.parent.exists()  # the old file is no longer written (nor made)
    got = recs(folder)
    assert [r["msg"] for r in got] == ["fetcher: pass\nsecond line", "quiet"]
    assert got[0]["source"] == "app-charts" and rows(folder)[0]["legacy"] == [recent.key_of(old)]


def test_log_to_and_install_are_shims(folder, monkeypatch):
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    logs.install("auditor")  # (first: it starts the process's Terminal)
    logging.getLogger("liminal_libs.facts").info("a logging record")
    log = logs.log_to(folder.parent / "liminal.db", source="auditor")
    assert log.source == "app-integrator" and log.short == "auditor"
    logs.install("auditor", log)
    assert sum(getattr(h, "liminal_installed", False) for h in logging.getLogger().handlers) == 1
    assert logbook.terminal_end()
    got = recs(folder)
    assert got[0]["source"] == "app-integrator" and got[0]["msg"] == "a logging record"
    assert rows(folder)[0]["proc"]["pid"] == os.getpid()


def test_timed_writes_its_milliseconds_as_fields_and_its_failure_as_warn(folder):
    class Clock:
        def __init__(self, *ts):
            self.ts = list(ts)

        def __call__(self):
            return self.ts.pop(0)

    start("app-timed")
    with logs.timed(logbook.CURRENT, "derive", clock=Clock(1.0, 1.25)):
        pass
    with pytest.raises(KeyError):
        with logbook.current().timed("import b3.zip", clock=Clock(1.0, 1.5)):
            raise KeyError("x")
    said = []
    with logs.timed(said.append, "plain", clock=Clock(0.0, 0.001)):
        pass
    assert logbook.terminal_end()
    got = recs(folder)
    assert (got[0]["level"], got[0]["msg"], got[0]["fields"]) == ("info", "derive: 250.0 ms",
                                                                   {"ms": 250.0, "label": "derive"})
    assert got[1]["level"] == "warn" and got[1]["fields"]["raised"] == "KeyError"
    assert said == ["plain: 1.0 ms"]


def test_the_panels_follow_the_process_files_once_the_old_file_stops(folder, tmp_path):
    old = tmp_path / "store" / "data" / "logs" / "liminal.log"
    old.parent.mkdir(parents=True)
    old.write_text(logs.line("charts", "an old line, before T37") + "\n", encoding="utf-8")
    other = tmp_path / "platform" / "logs" / "platform.log"
    theirs = folder / "app-platform" / "app-platform.20261204T000000Z-4242.jsonl"  # another process's file
    theirs.parent.mkdir(parents=True)
    head = {"v": 1, "format": 1, "proc": {"pid": 4242}, "sources": ["app-platform"], "legacy": [recent.key_of(other)]}
    rec = records.make("app-platform", "info", "the platform's line", times=logs.record_time())
    theirs.write_text(json.dumps(head) + "\n" + records.dumps({**rec, "seq": 1}) + "\n", encoding="utf-8")
    log = logs.log_to(old.parent.parent / "liminal.db", source="charts")
    log.write("a new line, after T37", console=False)
    assert logbook.flush(2.0)
    shown = logs.tail(old, 10)
    assert [logs.parse(x).text for x in shown] == ["an old line, before T37", "a new line, after T37"]
    assert [logs.parse(x).text for x in logs.tail(other, 10)] == ["the platform's line"]
    assert logs.parse(logs.tail(other, 10)[0]).pid == 4242
    assert logbook.terminal_end()
    assert logs.parse(logs.tail(old, 1)[0]).text == "a new line, after T37"


# -- the Terminal base, the node ABC, the guard ------------------------------------------------------------------------
def test_the_terminal_base_and_the_hillocks():
    from liminal_libs.apps.platform import DatabasesHillock
    from liminal_libs.net import Hillock
    from liminal_libs.sources.plugin import Plugin
    from liminal_libs.stop import SignalCommand

    assert issubclass(Plugin, terminal.Terminal) and Plugin.log is logbook.CURRENT
    for cls in (nodes.PluginHillock, nodes.AppHillock, DatabasesHillock, SignalCommand):
        assert issubclass(cls, Hillock)
    with pytest.raises(TypeError):
        nodes.make_node("x", "plugin", object(), {}, node_factory=lambda *a: None)
    from liminal_libs.machines import terminal as pty

    assert pty.Terminal is pty.Pty


def test_an_app_a_host_and_a_plugin_are_terminals_and_say_who_they_are(folder, tmp_path):
    """D23 §1.2: `App(Terminal)`, `Host(Terminal)`, `Plugin(Terminal)` (1.116.2; the T37 verify §3 item 1)."""
    from liminal_libs.apps.app import App
    from liminal_libs.host import Host
    from liminal_libs.sources.plugin import IntegratorPlugin

    class A(App):
        NAME = "whoapp"

    class P(IntegratorPlugin):
        name, title, KIND = "whoprobe", "Who probe", "feed"

        def interface(self):
            return {"name": self.name, "kind": self.KIND, "hooks": {}}

    app = A(log=None)
    host = Host("whohost", tmp_path / "who.db", log=None)
    plugin = P()
    app.attach(plugin)
    assert all(isinstance(x, terminal.Terminal) for x in (app, host, plugin))
    proc = emitter.state().proc
    who = {k: x.terminal_identity() for k, x in (("app", app), ("host", host), ("plugin", plugin))}
    assert [(w["source"], w["kind"], w["app"]) for w in who.values()] == [
        ("app-whoapp", "app", None), ("host-whohost", "host", None), ("plugin-whoprobe", "plugin", "app-whoapp")]
    for w in who.values():
        assert w["pid"] == os.getpid() and w["start"] == proc["start"] and w["system"] == proc.get("system")
    app.detach("whoprobe")
    assert logbook.terminal_end()


def test_a_plugin_that_defines_its_own_log_does_not_conform():
    from liminal_libs.sources import conformance
    from liminal_libs.sources.plugin import IntegratorPlugin

    class Own(IntegratorPlugin):
        name = "own"
        log = print

    assert any("defines a `log` of its own" in p for p in conformance._lifecycle("own", Own()))
    assert not any("`log`" in p for p in conformance._lifecycle("plain", IntegratorPlugin.__new__(IntegratorPlugin)))


def test_the_guard_points_the_logs_at_the_runs_own_folder_and_pins_it():
    assert guard.GUARD_VARS["LIMINAL_LOG_PINNED"] == "1"
    assert os.environ["LIMINAL_LOG_DIR"] == guard.GUARD_VARS["LIMINAL_LOG_DIR"]
    assert os.environ["LIMINAL_IPC_DIR"] == guard.GUARD_VARS["LIMINAL_IPC_DIR"]
    assert guard.sink_differs()
    assert files.sink_address(Path(guard.GUARD_VARS["LIMINAL_LOG_DIR"])) != files.sink_address(guard.REAL_FOLDER[0])


def test_an_unguarded_test_run_never_writes_the_real_folder(monkeypatch):
    monkeypatch.delenv("LIMINAL_LOG_PINNED", raising=False)
    monkeypatch.delenv("LIMINAL_LOG_DIR", raising=False)
    s = logbook._folder_for(settings_.Settings(folder=Path("C:/real/log")))
    assert "liminal-test-log" in str(s.folder)


def test_nothing_here_loads_liminal_net():
    """The link helper never ships (ships=False), so it never loads the bridge: nothing the log's Python face is made
    of imports liminal_net (T37 ships nothing at all)."""
    root = Path(logbook.__file__).parent
    for p in [*root.glob("*.py"), root.parent / "terminal.py", root.parent / "net.py", root.parent / "logs.py"]:
        text = p.read_text(encoding="utf-8")
        assert not re.search(r"^\s*(?:import liminal_net|from liminal_net)", text, re.M), p
    link = (root.parent / "storage" / "link.py").read_text(encoding="utf-8")
    assert 'logbook.terminal_start(logbook.Identity("link", "command"), ships=False)' in link


def test_serve_gives_a_served_plugin_its_own_records(folder, monkeypatch):
    from liminal_libs.sources import registry
    from liminal_libs.sources.plugin import IntegratorPlugin

    class P(IntegratorPlugin):
        name, title, KIND = "served", "Served", "feed"

        def interface(self):
            return {"name": self.name, "kind": self.KIND, "hooks": {}}

    for group in ("providers", "publishers", "assistants", "machines", "databases", "auditors"):
        monkeypatch.setattr(registry, group, lambda _g=group: {"served": P()} if _g == "providers" else {})
    monkeypatch.setattr(nodes.lifecycle, "install_handlers", lambda hillock: (lambda: None))

    class Node:
        def __init__(self, *a):
            pass

        def serve(self):
            logbook.CURRENT("serving")
            return "nobody attached"

        def stop(self, why):
            pass

        def fire(self, *a):
            pass

    assert nodes.serve("served", folder.parent, node_factory=Node) == "nobody attached"
    got = recs(folder)
    assert (folder / "plugin-served").is_dir() and "serving" in [r["msg"] for r in got]
    assert all(r["source"] == "plugin-served" for r in got) and any(r.get("app") == "node" for r in got)
    assert rows(folder)[-1].get("end")  # its graceful end wrote the end line
