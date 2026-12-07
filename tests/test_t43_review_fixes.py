"""The T43 review's fixes in liminal-libs 1.118.0 (Desktop/planning/logs/2026-12-05/t43/review.md):

- M1 (2): a plugin told to stop by its app (`Plugin.signal`) stops inside its own emitter: what it logs as it stops
  (its `app_stopping`, and what the library ends for it) is its record, whichever app stops it.
- M2 (2), Q2 (a) and Q3 (a): a container plugin's `hosted_logs` and a protocol plugin's `calls` are LOG_HOOKS.
- m6: the conformance check reads LOG_HOOKS: a tuple of hook names, each one of its HOOKS.
- n1: a child's lines below their source's threshold are not split or parsed (`logbook.enabled`).
- n5: `logbook.files.make_folder` looks once at a folder made already, not at every parent.

The T43 verify's (Desktop/planning/logs/2026-12-05/t43/verify.md), below the last section:

- Blocking 2: a plugin an app lets go (`App.detach`: the platform's switch turned off) is let go inside its own emitter,
  its detach and the end of what the library started for it, as its attach is.
- VL1: a child's line written across a change of its source's threshold is never two lines joined in one record.
- VL3: a `logbook.enabled` that raises (its contract broken) never stops the child's own file.

Stand-ins alone: no process, no port; every folder is the test's own; the process's Terminal ended after each test."""
from __future__ import annotations

import json
import pathlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from liminal_libs import lifecycle, logbook
from liminal_libs.logbook import files
from liminal_libs.machines import MachinePlugin, children
from liminal_libs.machines import containers as C
from liminal_libs.machines.containedservice import ContainedService
from liminal_libs.machines.containerhost import ContainerHost
from liminal_libs.machines.protocol import ProtocolPlugin
from liminal_libs.sources import conformance


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """The test's own log folder, pinned, plugin-stopper's records at debug; the Terminal ended before and after."""
    logbook.terminal_end(2.0)
    where = tmp_path / "log"
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(where))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    monkeypatch.setenv("LIMINAL_LOG_LEVELS", "*=info,plugin-stopper=debug")
    yield where
    logbook.terminal_end(2.0)


def recs(where: Path) -> list[dict]:
    out = []
    for p in sorted(where.rglob("*.jsonl")):
        for line in p.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if "seq" in row and "level" in row:
                out.append(row)
    return out


class Stopper(MachinePlugin):
    """A stand-in machine plugin that logs as it is told to stop."""

    name, title, about, api, order = "stopper", "A stopper", "a stand-in that logs as it stops", "2.2", 960

    def app_stopping(self):
        logbook.CURRENT("stopping: its servers ended")
        logbook.CURRENT.debug("stopping: a line at debug")


# -- M1 (2): its stop, its records -------------------------------------------------------------------------------------
def test_a_plugin_told_to_stop_by_its_app_logs_under_its_own_source(folder):
    logbook.terminal_start(logbook.Identity("app-tester", "app"))
    app = SimpleNamespace(log_app="app-tester", NAME="tester")
    p = Stopper()
    p.attach(app, None)
    assert isinstance(p.log, logbook.Emitter) and p.log.source == "plugin-stopper"
    said = p.signal(lifecycle.Signal.TERM, lifecycle.deadline_in(5.0), sender=app)
    assert said["stopped"] is True
    assert logbook.terminal_end()
    got = [(r["source"], r["level"], r["msg"]) for r in recs(folder) if r["msg"].startswith("stopping:")]
    assert got == [("plugin-stopper", "info", "stopping: its servers ended"),
                   ("plugin-stopper", "debug", "stopping: a line at debug")]


# -- M2 (2): the log hooks declared ------------------------------------------------------------------------------------
def test_a_services_log_and_a_protocol_plugins_audit_ring_are_log_hooks():
    assert ContainerHost.LOG_HOOKS == (C.HOSTED_LOGS,) and C.HOSTED_LOGS in ContainerHost.HOOKS
    assert C.HOSTED_LOGS in ContainerHost.SERVICE_HOOKS  # (its owner asks it through the app: the platform lets it)
    assert ProtocolPlugin.LOG_HOOKS == ("calls",) and "calls" in ProtocolPlugin.HOOKS
    assert ContainedService.LOG_HOOKS == ("service_log",) and "service_log" in ContainedService.HOOKS  # (its relay)
    assert MachinePlugin.LOG_HOOKS == ()


# -- m6: LOG_HOOKS read by the conformance check -----------------------------------------------------------------------
class Reader(MachinePlugin):
    name, title, about, api, order = "reader", "A reader", "a stand-in with a log hook", "2.2", 961
    HOOKS = (*MachinePlugin.HOOKS, "log_of")
    READ_HOOKS = ("log_of",)
    LOG_HOOKS = ("log_of",)

    def log_of(self, name):
        return {"lines": []}


def _log_problems(p) -> list[str]:
    return [w for w in conformance.problems(p) if "LOG_HOOKS" in w]


@pytest.mark.parametrize("declared, words", [
    ("log_of", "LOG_HOOKS 'log_of' is not a tuple of hook names"),  # (a missed comma: its characters, read one by one)
    (["log_of"], "is not a tuple of hook names"),
    (("log_of", 3), "is not a tuple of hook names"),
    (("log_of", "logs"), "LOG_HOOKS names 'logs', none of its HOOKS")])
def test_log_hooks_that_are_no_tuple_of_its_hooks_are_a_problem(declared, words):
    assert _log_problems(Reader()) == []
    bad = type("Bad", (Reader,), {"LOG_HOOKS": declared})()
    got = _log_problems(bad)
    assert len(got) == 1 and words in got[0], got


def test_the_librarys_own_log_hooks_conform():
    for cls in (MachinePlugin, ContainerHost, ProtocolPlugin, ContainedService):
        assert isinstance(cls.LOG_HOOKS, tuple) and all(h in cls.HOOKS for h in cls.LOG_HOOKS), cls


# -- n1: a line below the threshold costs no split and no parse --------------------------------------------------------
def test_a_childs_lines_below_their_threshold_are_not_split_or_parsed(folder, tmp_path, monkeypatch):
    fed = []
    real = children._Lines.feed

    def counted(self, data):
        fed.append(data)
        return real(self, data)
    monkeypatch.setattr(children._Lines, "feed", counted)
    assert logbook.enabled("plugin-stopper", "debug") is False  # (no Terminal runs yet)
    logbook.terminal_start(logbook.Identity("app-tester", "app"))
    assert logbook.enabled("plugin-ollama", "debug") is False and logbook.enabled("plugin-ollama", "info") is True
    assert logbook.enabled("plugin-stopper", "debug") is True
    quiet = children._Log(tmp_path / "quiet.log", stamp_lines=True, name="x",
                          emit=children.child_emitter(logbook.emitter_for("plugin-ollama", kind="plugin"), "x"))
    quiet.open()
    for n in range(50):
        quiet.write(f"a line {n} nobody asked for\n".encode())
    quiet.close()
    assert fed == [] and "a line 49 nobody asked for" in (tmp_path / "quiet.log").read_text(encoding="utf-8")
    heard = children._Log(tmp_path / "heard.log", stamp_lines=True, name="y",
                          emit=children.child_emitter(logbook.emitter_for("plugin-stopper", kind="plugin"), "y"))
    heard.open()
    heard.write(b"a line asked for\n")
    heard.close()
    assert fed and logbook.terminal_end()
    assert [r["msg"] for r in recs(folder) if r.get("target") == "child:y"] == ["a line asked for"]


def test_a_stand_in_emitter_is_given_nothing_before_a_terminal_runs(tmp_path):
    """(1.118.0, T43: nothing is given before the process's Terminal runs. A stand-in emitter, no logbook.Emitter, is
    asked no threshold: _said's own look at the Terminal keeps it quiet.)"""
    logbook.terminal_end(2.0)
    heard = []
    log = children._Log(tmp_path / "duck.log", emit=SimpleNamespace(debug=heard.append))
    log.open()
    log.write(b"quiet\n")
    log.close()
    assert heard == [] and (tmp_path / "duck.log").read_text(encoding="utf-8") == "quiet\n"


# -- n5: a folder made already is looked at once -----------------------------------------------------------------------
def test_make_folder_looks_once_at_a_folder_made_already(tmp_path, monkeypatch):
    deep = tmp_path / "a" / "b" / "c" / "d"
    files.make_folder(deep)
    assert deep.is_dir()
    looked = []
    real = pathlib.Path.exists

    def counted(self, *a, **k):
        looked.append(self)
        return real(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "exists", counted)
    files.make_folder(deep)
    assert looked == []
    files.make_folder(deep / "e")  # (one not made yet: made, its parents looked at as before)
    assert (deep / "e").is_dir() and looked


# -- the T43 verify's blocking 2: a plugin let go by its app, its records ---------------------------------------------
def test_a_plugin_its_app_lets_go_is_let_go_inside_its_own_emitter(folder, monkeypatch):
    from liminal_libs.apps.app import App

    class A(App):
        NAME = "tester"

    class Leaver(Stopper):
        name = "leaver"

        def detach(self):
            logbook.CURRENT("stopping: it is let go")
            super().detach()

    def ended(name, sig, deadline):  # (the library's end of what it started for the plugin, standing in: it logs)
        logbook.CURRENT(f"stopping: what {name} started is ended")
        return []

    monkeypatch.setattr(lifecycle, "end_owned", ended)
    app = A(log=None)
    p = Leaver()
    app.attach(p)
    assert app.detach("leaver") is True
    assert logbook.terminal_end()
    got = [(r["source"], r["msg"]) for r in recs(folder) if r["msg"].startswith("stopping:")]
    assert got == [("plugin-leaver", "stopping: it is let go"),
                   ("plugin-leaver", "stopping: what leaver started is ended")], got


# -- the T43 verify's VL1 and VL3: a child's lines as its threshold changes, and a threshold that raises -------------
def _level(source: str, level: str) -> None:
    """The source's threshold changed now, as the 60 s reading of the saved settings changes it."""
    from liminal_libs.logbook import _state

    st = _state()
    st.settings.levels[source] = (level, None)
    st._thresholds.clear()


def test_a_childs_line_across_a_change_of_its_threshold_is_never_joined_to_another(folder, tmp_path):
    logbook.terminal_start(logbook.Identity("app-platform", "app"))
    em = children.child_emitter(logbook.emitter_for("plugin-vl", kind="plugin"), "x")
    log = children._Log(tmp_path / "x.log", stamp_lines=True, name="x", emit=em)
    log.open()
    _level("plugin-vl", "debug")
    log.write(b"one whole line\nalpha bet")  # "alpha bet" not ended
    _level("plugin-vl", "info")  # (the raised level ends: this piece is not looked at)
    log.write(b"a ends here\nbeta at info\nsecond pie")
    _level("plugin-vl", "debug")  # (raised again)
    log.write(b"ce ends here\ngamma\n")
    log.close()
    assert logbook.terminal_end()
    got = [r["msg"] for r in recs(folder) if r.get("target") == "child:x"]
    assert got == ["one whole line", "gamma"], got  # (never "alpha betce ends here", nor "ce ends here")
    lines = [line.rsplit("] ", 1)[-1] for line in (tmp_path / "x.log").read_text(encoding="utf-8").splitlines()]
    assert lines == ["one whole line", "alpha beta ends here", "beta at info", "second piece ends here", "gamma"]


def test_a_skipped_piece_ending_a_line_drops_nothing_after_it():
    heard = []
    lines = children._Lines(heard.append)
    lines.feed(b"held, then")
    lines.skip(b" its end\n")
    lines.feed(b"next\nand \xc3")
    lines.skip(b"\xa9 more\r")
    lines.feed(b"\nlast\n")
    lines.end()
    assert heard == ["next", "last"]


def test_a_threshold_that_raises_never_stops_the_childs_file(folder, tmp_path, monkeypatch):
    monkeypatch.setenv("LIMINAL_LOG_LEVELS", "*=info,plugin-vr=debug")
    logbook.terminal_start(logbook.Identity("app-platform", "app"))
    em = children.child_emitter(logbook.emitter_for("plugin-vr", kind="plugin"), "r")
    log = children._Log(tmp_path / "r.log", name="r", emit=em)
    log.open()
    log.write(b"first\n")

    def broken(*a, **k):  # (logbook.enabled never raises by contract: broken here on purpose)
        raise RuntimeError("enabled fails")

    real = logbook.enabled
    monkeypatch.setattr(logbook, "enabled", broken)
    log.write(b"second\n")
    log.write(b"third, not ended")
    log.close()
    monkeypatch.setattr(logbook, "enabled", real)
    assert (tmp_path / "r.log").read_text(encoding="utf-8").splitlines() == ["first", "second", "third, not ended"]


# -- 1.118.2: the T43 verify 3's items 5 and 7 (Desktop/planning/logs/2026-12-05/t43/verify3.md) -----------------------
def test_a_plugin_refused_at_its_attach_is_let_go_inside_its_own_emitter(folder):
    """Item 5: a plugin that does not keep the login its app attached it with is let go again and refused; what its
    detach logs as it is let go is its record, as at App.detach. Undone (that detach outside its emitter), the line is
    the app's (app-tester)."""
    from liminal_libs.apps.app import App

    class A(App):
        NAME = "tester"

    class Swapper(Stopper):
        name = "swapper"

        def attach(self, app, login):
            got = super().attach(app, login)
            object.__setattr__(self, "login", object())  # (another login in the place of the one it was given)
            return got

        def detach(self):
            logbook.CURRENT("stopping: refused, it is let go")
            super().detach()

    app = A(log=None)
    with pytest.raises(RuntimeError, match="did not keep the login"):
        app.attach(Swapper())
    assert logbook.terminal_end()
    got = [(r["source"], r["msg"]) for r in recs(folder) if r["msg"].startswith("stopping:")]
    assert got == [("plugin-swapper", "stopping: refused, it is let go")], got


def test_a_plugin_refused_at_its_attach_has_what_it_started_ended(folder, monkeypatch):
    """The O17 review's 11: a plugin refused at its attach (another login in its place) has what it started for its
    name ended, TERM within its STOP_DEADLINE_S, as App.detach does, inside its own emitter. Undone (the refusal's
    detach alone), nothing is ended."""
    from liminal_libs.apps.app import App

    class A(App):
        NAME = "tester"

    class Swapper(Stopper):
        name = "swapper"
        STOP_DEADLINE_S = 7.0

        def attach(self, app, login):
            got = super().attach(app, login)
            object.__setattr__(self, "login", object())
            return got

    ended = []
    monkeypatch.setattr(lifecycle, "end_owned", lambda owner, sig, deadline, **k: ended.append(
        (owner, sig, round(deadline - lifecycle.deadline_in(0.0)), logbook.current().source)) or [])
    app = A(log=None)
    with pytest.raises(RuntimeError, match="did not keep the login"):
        app.attach(Swapper())
    assert ended == [("swapper", lifecycle.Signal.TERM, 7, "plugin-swapper")], ended


def test_a_character_cut_in_two_after_a_skipped_piece_gives_no_record():
    """Item 7 (V3L3): a piece is skipped mid-line, then a piece with no line end stops inside a two-byte character, and
    the child closes: that line is dropped whole, its decoder's replacement character too. Undone (end() gives what
    its decoder holds while the skipped line is dropped), a record of U+FFFD is given."""
    heard = []
    lines = children._Lines(heard.append)
    lines.feed(b"first\n")
    lines.skip(b"a piece not looked at, its line not ended")
    lines.feed(b"its end not yet \xc3")
    lines.end()
    assert heard == ["first"]
    lines.feed(b"after \xc3\xa9\n")  # (a line after the end: given as any)
    assert heard == ["first", "after é"]
