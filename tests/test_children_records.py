"""T43 of D23 (1.118.0; Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md §3.6): a platform plugin's
children through the Terminal path. Each line a child prints stays in its own text file, stamped, and is also its
plugin's record at `debug`, target `child:<name>`, without the stamp (the record has its own times), its secrets
replaced; at the default `info` no record is made of it. A Child gives its lines to the emitter current when it is
started (the plugin's, inside an ask of it), or to the one it was given. Its plugin keeps the files under the log
folder (`children.folder_of`: plugin-<name>/children/), made owner-only; no file is replaced or cut there either.

Stand-ins alone: no process is started, no port opened (a Popen that hands back what a child would print); every
folder is the test's own. This file runs apart from test_children.py, whose stop tests hang on this PC."""
from __future__ import annotations

import io
import json
import os
import re
import stat
import threading
import types
from pathlib import Path

import pytest

from liminal_libs import logbook, logs, proc as proc_mod
from liminal_libs.logbook import redact
from liminal_libs.machines import children
from liminal_libs.machines.children import Child, Launch, Piped

SECRET = "sk-child-secret-0123456789"
STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """The test's own log folder, pinned, with plugin-ollama's records at debug; the process's Terminal ended after."""
    logbook.terminal_end(2.0)
    where = tmp_path / "log"
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(where))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    monkeypatch.setenv("LIMINAL_LOG_LEVELS", "*=info,plugin-ollama=debug")
    redact.reset()
    yield where
    logbook.terminal_end(2.0)
    redact.reset()


def recs(where: Path) -> list[dict]:
    """Every record in the process files under `where` (not the children's own text files)."""
    out = []
    for p in sorted(where.rglob("*.jsonl")):
        for line in p.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if "seq" in row and "level" in row:
                out.append(row)
    return out


def child_recs(where: Path) -> list[dict]:
    return [r for r in recs(where) if str(r.get("target", "")).startswith("child:")]


def started(source="app-platform"):
    return logbook.terminal_start(logbook.Identity(source, "app"))


def plugin(name="ollama"):
    return logbook.emitter_for(f"plugin-{name}", kind="plugin", app="app-platform")


def every_line(path: Path) -> str:
    """The log and every file it was moved to, oldest first."""
    return "".join(p.read_text(encoding="utf-8") for p in [*reversed(logs.rotated(path)), path] if p.exists())


# -- the child's log, line by line -------------------------------------------------------------------------------------
def test_a_childs_lines_are_its_plugins_debug_records_without_the_stamp(folder, tmp_path):
    started()
    log = children._Log(tmp_path / "default.log", hide=[SECRET], stamp_lines=True, name="ollama default",
                        emit=children.child_emitter(plugin(), "default"))
    log.open()
    log.pid = 4321
    key = SECRET.encode()
    for piece in (b"listening on 127.0.0.1:11434\n", b"caf\xc3", b"\xa9 ready\r\n", b"\n", b"api_key=" + key[:6],
                  key[6:] + b" loaded\n", b"pulling 10%\rpulling 20%\r", children._own("ollama default stopped"),
                  b"the last line, not ended"):
        log.write(piece)
    log.close()
    assert logbook.terminal_end()
    got = child_recs(folder)
    assert [r["msg"] for r in got] == [
        "listening on 127.0.0.1:11434", "café ready", f"api_key={children.PLACEHOLDER} loaded", "pulling 10%",
        "pulling 20%", "liminal: ollama default stopped", "the last line, not ended"]
    assert {(r["source"], r["level"], r["target"], r["app"]) for r in got} == {
        ("plugin-ollama", "debug", "child:default", "app-platform")}
    assert all(not re.match(STAMP, r["msg"]) and SECRET not in json.dumps(r) for r in got)
    text = (tmp_path / "default.log").read_text(encoding="utf-8")  # the file keeps its stamped lines, as before
    assert re.search(rf"^{STAMP} \[pid 4321 ollama default\] listening on 127\.0\.0\.1:11434\r?$", text, re.M)
    assert SECRET not in text and text.count(children.PLACEHOLDER) == 1


def test_at_info_a_childs_lines_make_no_record(folder, tmp_path, monkeypatch):
    monkeypatch.setenv("LIMINAL_LOG_LEVELS", "*=info")
    started()
    log = children._Log(tmp_path / "default.log", stamp_lines=True, name="x",
                        emit=children.child_emitter(plugin(), "default"))
    log.open()
    log.write(b"a line nobody asked for\n")
    log.close()
    plugin().info("the plugin's own line")
    assert logbook.terminal_end()
    assert child_recs(folder) == [] and [r["msg"] for r in recs(folder) if r["source"] == "plugin-ollama"] == [
        "the plugin's own line"]
    assert "a line nobody asked for" in (tmp_path / "default.log").read_text(encoding="utf-8")


def test_before_any_terminal_runs_a_childs_lines_are_neither_printed_nor_kept(tmp_path, capsys, monkeypatch):
    logbook.terminal_end(2.0)
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    log = children._Log(tmp_path / "default.log", emit=children.child_emitter(logbook.CURRENT, "default"))
    log.open()
    log.write(b"quiet\n")
    log.close()
    assert capsys.readouterr().out == "" and not (tmp_path / "log").exists()
    assert (tmp_path / "default.log").read_text(encoding="utf-8") == "quiet\n"


def test_a_log_that_cannot_be_written_still_gives_its_lines(folder, tmp_path):
    started()
    log = children._Log(tmp_path / "default.log", name="x", emit=children.child_emitter(plugin(), "default"))
    log.open()
    log.file.close()  # (the disk refused it: the next write closes the log and gives it up)
    log.write(b"one\n")
    log.write(b"two\n")
    log.close()
    assert logbook.terminal_end()
    assert [r["msg"] for r in child_recs(folder)] == ["one", "two"]


def test_a_log_pushed_past_its_size_many_times_loses_no_line_and_gives_each_once(folder, tmp_path):
    """T47's rule holds with the records beside it: no moved file is replaced or cut."""
    started()
    path = tmp_path / "default.log"
    log = children._Log(path, most=300, name="x", emit=children.child_emitter(plugin(), "default"))
    log.open()
    for n in range(120):
        log.write(f"line {n:03d}\n".encode())
    log.close()
    assert logbook.terminal_end()
    assert len(logs.rotated(path)) >= 3
    assert re.findall(r"line \d{3}", every_line(path)) == [f"line {n:03d}" for n in range(120)]
    assert [r["msg"] for r in child_recs(folder)] == [f"line {n:03d}" for n in range(120)]


def test_child_emitter_keeps_the_source_drops_the_extras_and_names_the_target():
    shown = []
    em = logbook.Emitter("plugin-ollama", app="app-platform", kind="plugin", extras=(shown.append,),
                         fields={"instance": "a"})
    got = children.child_emitter(em, "default")
    assert (got.source, got.app, got.kind, got.target, got.fields, got.extras) == (
        "plugin-ollama", "app-platform", "plugin", "child:default", {"instance": "a"}, ())
    assert children.child_emitter(print, "x") is None and children.child_emitter(None, "x") is None
    with logbook.use(em):
        assert children.child_emitter(logbook.CURRENT, "y").source == "plugin-ollama"
    assert len(children.child_emitter(em, "n" * 300).target) == 128


# -- where the files are -----------------------------------------------------------------------------------------------
def test_a_plugins_children_files_are_under_the_log_folder_made_owner_only(folder):
    where = children.folder_of("ollama")
    assert where == folder / "plugin-ollama" / "children" and not where.exists()  # (named, not made, by a read)
    assert children.folder_of("a/b") == folder / "plugin-a_b" / "children"  # (a file-safe name)
    log = children._Log(where / "default.log")
    log.open()
    log.write(b"x\n")
    log.close()
    assert (where / "default.log").read_bytes() == b"x\n"
    if os.name != "nt":
        assert stat.S_IMODE(where.stat().st_mode) == 0o700 and stat.S_IMODE(where.parent.stat().st_mode) == 0o700
    else:
        made = []
        from liminal_libs.logbook import winacl

        real = winacl.make_private

        def watched(p):
            made.append(Path(p))
            return real(p)
        try:
            winacl.make_private = watched
            children._Log(children.folder_of("vllm") / "a.log").open()
        finally:
            winacl.make_private = real
        assert made[-2:] == [folder / "plugin-vllm", folder / "plugin-vllm" / "children"]
    from liminal_libs.machines import launch

    note = children.folder_of("lmdeploy") / "default.log"  # serve's own notes, in the same folder, made the same way
    if os.name == "nt":
        made.clear()
        try:
            winacl.make_private = watched
            launch.note(note, "default is not started now")
        finally:
            winacl.make_private = real
        assert made == [folder / "plugin-lmdeploy", folder / "plugin-lmdeploy" / "children"]
    else:
        launch.note(note, "default is not started now")
        assert stat.S_IMODE(note.parent.stat().st_mode) == 0o700
    assert note.read_text(encoding="utf-8").endswith("serve: default is not started now\n")


# -- a child started inside its plugin's ask ---------------------------------------------------------------------------
class _Out(io.RawIOBase):
    """What a stand-in child prints, all of it at once, then its end."""

    def __init__(self, data: bytes):
        self._data = data

    def readable(self):
        return True

    def read(self, n=-1):
        data, self._data = self._data, b""
        return data


class _Process:
    def __init__(self, argv, pid=4321, **kw):
        self.argv, self.kw, self.pid = list(argv), kw, pid
        self.stdout = _Out(b"model loaded\nlistening\n")
        self.stderr = _Out(b"a warning on stderr\n")
        self.stdin = io.BytesIO()
        self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


@pytest.fixture
def stand_ins(monkeypatch):
    monkeypatch.setattr(proc_mod, "started", lambda pid: None)
    monkeypatch.setattr(proc_mod, "pid_alive", lambda pid: False)
    monkeypatch.setattr(children, "atexit", types.SimpleNamespace(register=lambda f: None))
    monkeypatch.setattr(children, "_hooked", False)
    monkeypatch.setattr(children, "_all", [])
    yield
    left = [t.name for t in threading.enumerate() if t.name.startswith("child-") and t.is_alive()]
    assert not left


def _settled(child):
    for t in (child._reader, child._watcher, getattr(child, "_hearer", None)):
        if t is not None:
            t.join(10)
            assert not t.is_alive()


def test_a_child_started_inside_its_plugins_ask_gives_its_lines_to_that_plugin(folder, stand_ins):
    started()
    child = Child("default", Launch(("ollama", "serve")), children.folder_of("ollama") / "default.log",
                  folder.parent / "run" / "default.pid", popen=_Process, system="linux")
    with logbook.use(plugin()):
        child.start()
    _settled(child)
    assert logbook.terminal_end()
    got = child_recs(folder)
    assert [r["msg"] for r in got][-2:] == ["model loaded", "listening"]
    assert got[0]["msg"] == "liminal: default started (pid 4321): ollama serve"
    assert {(r["source"], r["target"]) for r in got} == {("plugin-ollama", "child:default")}
    assert "model loaded" in child.log.read_text(encoding="utf-8")


def test_a_child_given_an_emitter_uses_it_and_a_piped_ones_errors_are_records_too(folder, stand_ins):
    started()
    child = Child("a", Launch(("ollama", "serve")), folder.parent / "a.log", folder.parent / "a.pid",
                  popen=_Process, system="linux", emit=plugin())
    child.start()  # (no plugin current here: the one it was given)
    _settled(child)
    heard = []
    piped = Piped("mcp", Launch(("server",)), folder.parent / "m.log", folder.parent / "m.pid", popen=_Process,
                  system="linux", line=heard.append, emit=plugin())
    piped.start()
    _settled(piped)  # (it ended by itself: nothing is asked to stop here)
    assert logbook.terminal_end()
    got = child_recs(folder)
    assert {(r["source"], r["target"]) for r in got} == {("plugin-ollama", "child:a"), ("plugin-ollama", "child:mcp")}
    assert "model loaded" in [r["msg"] for r in got if r["target"] == "child:a"]
    assert "a warning on stderr" in [r["msg"] for r in got if r["target"] == "child:mcp"]
    assert heard == ["model loaded", "listening"]  # (its standard output is its plugin's, as before, not a record)
