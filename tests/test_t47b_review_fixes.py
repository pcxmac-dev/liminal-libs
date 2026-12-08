"""The T47b review's fixes (1.118.3; Desktop/planning/logs/2026-12-07/T47b/review.md and fix.md beside it), its
probes r1-r8 adopted as tests of the fixed behaviour:

- M1: when neither root is this system's own (the log folder and the home both on a share), the log is the name
  itself, as 1.118.2 wrote, not a file per process that every caller named again: own_path is idempotent, a child's
  log is moved aside, opened about once per move, read by another process, and keep's command and notes share it;
- m1: the copy's folders are owner-only whichever writer makes them (keep's notes and command, the link's error file,
  serve's notes, a child's log, append_only);
- m2: one file spelled several ways (a link, another letter case on a Windows drive) has one copy;
- m3, m4: every reader of a name (logs.tail, files_of, children.last_lines) reads the copy, then the name itself (the
  lines written there before the change).

Stand-ins as test_t47b_shared_drive's: the other system's drive is a folder of the test's own, judged so by a stand-in
for `logs._another_systems` (links followed, as mounts.foreign does); the roots are the test's own folders; the mount
table (m2) a file of the test's own. No process is started, no port opened, nothing written outside the test's
folders."""
from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from liminal_libs import logs, mounts
from liminal_libs.logbook import files
from liminal_libs.machines import children, keep, launch
from liminal_libs.storage import link as lk
from test_log_rotation import _posix, every_line


def _everything_foreign(tmp_path, monkeypatch):
    """A Linux host whose home (so its log folder and ~/.liminal too) is on a filesystem mounts.FOREIGN names: both
    roots judged another system's, so own_path's last way."""
    _posix(monkeypatch)
    monkeypatch.setattr(logs, "_another_systems", lambda path: True)
    home = tmp_path / "home"
    roots = [home / "liminal" / "log" / logs.FOREIGN, home / ".liminal" / "logs" / logs.FOREIGN]
    monkeypatch.setattr(logs, "_own_roots", lambda: iter(roots))
    there = tmp_path / "home" / "liminal" / "log" / "plugin-ollama" / "children"
    there.mkdir(parents=True)
    return there


def _drive(tmp_path, monkeypatch):
    """tmp_path/mnt/c is the other system's drive (links followed); the root tmp_path/linux/log/foreign."""
    _posix(monkeypatch)
    there = tmp_path / "mnt" / "c"
    there.mkdir(parents=True)

    def another(path) -> bool:
        p = Path(os.path.realpath(path))
        return p == there or there in p.parents

    monkeypatch.setattr(logs, "_another_systems", another)
    root = tmp_path / "linux" / "log" / logs.FOREIGN
    monkeypatch.setattr(logs, "_own_roots", lambda: iter([root]))
    return there, root


class _Ran:
    """A command that writes one line of its own words to the handle it is given and ends with 1."""
    pid, returncode = 4321, 1

    def __init__(self, *a, stderr=None, **kw):
        stderr.write(b"Traceback: the command's words\n")
        stderr.flush()

    def wait(self, timeout=None):
        return 1


# -- M1: the last way is the name itself ------------------------------------------------------------------------------

def test_m1_own_path_in_the_last_way_is_the_name_and_gives_the_same_answer_for_its_answer(tmp_path, monkeypatch):
    """r1: every caller maps the name and then calls a function that maps it again; the second mapping changes
    nothing, here as in the main way."""
    there = _everything_foreign(tmp_path, monkeypatch)
    once = logs.own_path(there / "default.log")
    assert once == there / "default.log" and logs.own_path(once) == once


def test_m1_a_childs_log_in_the_last_way_is_moved_aside_past_its_size_and_opened_once_a_move(tmp_path, monkeypatch):
    """r2, r2b: _Log keeps its log under `most` by moving it aside; _Log.path is the file written; for 100 lines of 27
    bytes with `most` 300 the log is opened about once per move (it was 90 times, every write past `most`)."""
    there = _everything_foreign(tmp_path, monkeypatch)
    opened, real = [], logs.append_only

    def counted(path, *a, **kw):
        opened.append(path)
        return real(path, *a, **kw)

    monkeypatch.setattr(logs, "append_only", counted)
    path = there / "default.log"
    log = children._Log(path, most=300)
    log.open()
    for i in range(100):
        log.write(b"line %03d of a model server\n" % i)
    log.close()
    assert log.path == path and len(logs.rotated(path)) >= 5
    assert every_line(path) == ["line %03d of a model server" % i for i in range(100)]
    assert len(opened) <= 12, len(opened)


def test_m1_a_childs_lines_in_the_last_way_are_read_by_another_process(tmp_path, monkeypatch):
    """r3: children.last_lines runs in another process than the server's (a plugin's page); with another pid it reads
    the file the server wrote."""
    there = _everything_foreign(tmp_path, monkeypatch)
    path = there / "default.log"
    log = children._Log(path, most=1 << 20)
    log.open()
    for i in range(10):
        log.write(b"line %03d of a model server\n" % i)
    log.close()
    monkeypatch.setattr(logs.os, "getpid", lambda: 4242)  # the page's process
    assert children.last_lines(path, 3) == ["line %03d of a model server" % i for i in (7, 8, 9)]


def test_m1_keeps_notes_and_its_commands_words_are_one_file_in_the_last_way(tmp_path, monkeypatch):
    """r4: the command's words and the keeper's own note about it land in one file, the name."""
    there = _everything_foreign(tmp_path, monkeypatch)
    log = there / "platform-boot.log"
    monkeypatch.setattr(keep.subprocess, "Popen", _Ran)
    monkeypatch.setattr(keep, "_hold", lambda job, proc: False)  # (not held in a job: a note of the keeper's)
    keep.run_once(["pythonw.exe"], log, job=object())
    assert sorted(p.name for p in there.iterdir()) == ["platform-boot.log"]
    text = log.read_text(encoding="utf-8")
    assert "Traceback: the command's words" in text and "it could not be held in a job" in text


# -- m1: the copy's folders owner-only, whichever writer makes them ---------------------------------------------------

def test_m1_the_copys_folders_are_owner_only_whichever_writer_makes_them(tmp_path, monkeypatch):
    """r7: keep's notes, keep's command, the link's error file, serve's notes, a child's log and append_only itself,
    each on a log of its own folder: every folder of the copies is made by files.make_folder (owner-only: 0700 on
    Linux, a protected list on Windows), never by a plain mkdir under the umask (0755 under ~/.liminal)."""
    there, root = _drive(tmp_path, monkeypatch)
    made, real = [], files.make_folder

    def recorded(folder):
        made.append(Path(folder))
        return real(folder)

    monkeypatch.setattr(files, "make_folder", recorded)
    monkeypatch.setattr(keep.subprocess, "Popen", _Ran)
    monkeypatch.delenv(lk.LOG_VAR, raising=False)
    old = os.umask(0o022) if os.name != "nt" else None
    try:
        keep.note(there / "note" / "logs" / "boot.log", "a note")
        keep.run_once(["pythonw.exe"], there / "run" / "logs" / "boot.log")
        lk.error_file(there / "link" / "logs").close()
        launch.note(there / "serve" / "logs" / "default.boot.log", "a note of serve's")
        child = children._Log(there / "child" / "logs" / "default.log")
        child.open()
        child.write(b"a line\n")
        child.close()
        with logs.append_only(there / "append" / "logs" / "x.log") as f:
            f.write(b"a line\n")
    finally:
        if old is not None:
            os.umask(old)
    copies = [logs.own_path(there / w / "logs" / n) for w, n in (
        ("note", "boot.log"), ("run", "boot.log"), ("link", f"link-{logs._system()}.log"),
        ("serve", "default.boot.log"), ("child", "default.log"), ("append", "x.log"))]
    assert all(c.is_file() for c in copies), [c for c in copies if not c.is_file()]
    assert [c.parent for c in copies if c.parent not in made] == []
    assert not any(there.rglob("*"))
    if os.name != "nt":
        folders = [p for p in [tmp_path / "linux", *(tmp_path / "linux").rglob("*")] if p.is_dir()]
        modes = {str(p.relative_to(tmp_path)): oct(stat.S_IMODE(p.stat().st_mode)) for p in folders}
        assert all(m == "0o700" for m in modes.values()), modes


# -- m2: one file, one copy, whatever its spelling --------------------------------------------------------------------

def _mount_table(tmp_path, monkeypatch, line: str) -> None:
    table = tmp_path / "mounts"
    table.write_text(line + "\n", encoding="utf-8")
    monkeypatch.setattr(mounts, "MOUNTS", str(table))


@pytest.mark.skipif(os.name == "nt", reason="a link and a POSIX mount table: Linux")
def test_m2_a_log_named_through_a_link_has_the_copy_of_the_file_it_names(tmp_path, monkeypatch):
    """r8 (a link): on a share (nfs here, no drive letter to fold), a log named through a link to its folder and by its
    own path is one file and has one copy: a line written under one name is read under the other."""
    there, root = _drive(tmp_path, monkeypatch)
    _mount_table(tmp_path, monkeypatch, f"server:/export {there} nfs4 rw 0 0")
    data = there / "Users" / "You" / "data"
    data.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(data, target_is_directory=True)
    by_path, by_link = data / "logs" / "link-linux.log", alias / "logs" / "link-linux.log"
    assert logs.own_path(by_link) == logs.own_path(by_path) == root.joinpath(*Path(os.path.realpath(by_path)).parts[1:])
    with logs.append_only(by_link, buffering=0) as f:
        f.write(b"a line written through the link\n")
    assert children.last_lines(by_path, 5) == ["a line written through the link"]
    assert sorted(str(p.relative_to(there)) for p in there.rglob("*")) == ["Users", "Users/You", "Users/You/data"]


@pytest.mark.skipif(os.name == "nt", reason="a POSIX mount table: Linux")
def test_m2_a_log_on_a_windows_drive_named_in_another_letter_case_has_one_copy(tmp_path, monkeypatch):
    """r8 (letter case): a Windows drive seen from WSL (9p, C:\\) ignores case, so /mnt/c/Users/You/... and
    /mnt/c/users/you/... are one file: one copy, named in one case below the drive's mount point."""
    there, root = _drive(tmp_path, monkeypatch)
    _mount_table(tmp_path, monkeypatch, f"C:\\134 {there} 9p rw,aname=drvfs 0 0")
    upper = there / "Users" / "You" / "data" / "logs" / "link-linux.log"
    lower = there / "users" / "you" / "data" / "logs" / "link-linux.log"
    assert mounts.owner_path(upper) == "C:\\Users\\You\\data\\logs\\link-linux.log"  # (the table is the test's)
    assert logs.own_path(upper) == logs.own_path(lower) == root.joinpath(*Path(os.path.realpath(lower)).parts[1:])
    with logs.append_only(upper, buffering=0) as f:
        f.write(b"a line written as Users/You\n")
    assert children.last_lines(lower, 5) == ["a line written as Users/You"]
    assert not any(there.rglob("*"))


# -- m3, m4: every reader of a name reads the copy, then the name ------------------------------------------------------

def test_m3_every_reader_of_a_name_reads_this_systems_own_copy(tmp_path, monkeypatch):
    """r5: logs.tail (an app's log panel), logs.files_of and children.last_lines, given the name on the other drive,
    all read the copy append_only wrote."""
    there, root = _drive(tmp_path, monkeypatch)
    name = there / "data" / "logs" / "serve.log"
    with logs.append_only(name, buffering=0) as f:
        for i in range(5):
            f.write(logs.as_bytes(logs.line("serve", f"line {i}") + "\n"))
    want = [f"line {i}" for i in range(5)]
    assert [logs.parse(x).text for x in children.last_lines(name, 5)] == want
    assert [logs.parse(x).text for x in logs.tail(name, 5, follow=False)] == want
    assert logs.files_of(name) == [logs.own_path(name)]
    assert [logs.parse(x).text for x in every_line(name)] == want


def test_m4_lines_written_at_the_name_before_the_change_are_still_shown_before_the_copys(tmp_path, monkeypatch):
    """r6: what 1.118.2 wrote at the name (and what a writer still on an older library writes there) is read after
    this system's own copy, so it comes before the copy's lines; nothing is lost from either."""
    there, root = _drive(tmp_path, monkeypatch)
    name = there / "data" / "platform" / "ai" / "ollama" / "logs" / "default.boot.log"
    name.parent.mkdir(parents=True)
    name.write_text("keep: starting tool/default\nkeep: it ended with 3 after 2 s: started again in 10 s\n",
                    encoding="utf-8")  # (as 1.118.2 left it)
    assert children.last_lines(name, 5) == ["keep: starting tool/default",
                                            "keep: it ended with 3 after 2 s: started again in 10 s"]
    with logs.append_only(name, buffering=0) as f:
        f.write(b"keep: a line of 1.118.3\n")
    want = ["keep: starting tool/default", "keep: it ended with 3 after 2 s: started again in 10 s",
            "keep: a line of 1.118.3"]
    assert children.last_lines(name, 5) == want
    assert logs.tail(name, 5, follow=False) == want
    assert logs.files_of(name) == [logs.own_path(name), name]
    assert name.read_text(encoding="utf-8").count("\n") == 2  # (the name itself not written)
