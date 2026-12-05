"""The T43 review's fixes in liminal-libs 1.118.0 (Desktop/planning/logs/2026-12-05/t43/review.md):

- M1 (2): a plugin told to stop by its app (`Plugin.signal`) stops inside its own emitter: what it logs as it stops
  (its `app_stopping`, and what the library ends for it) is its record, whichever app stops it.
- M2 (2), Q2 (a) and Q3 (a): a container plugin's `hosted_logs` and a protocol plugin's `calls` are LOG_HOOKS.
- m6: the conformance check reads LOG_HOOKS: a tuple of hook names, each one of its HOOKS.
- n1: a child's lines below their source's threshold are not split or parsed (`logbook.enabled`).
- n5: `logbook.files.make_folder` looks once at a folder made already, not at every parent.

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
