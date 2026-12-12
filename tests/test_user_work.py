"""D61. Two clients, a fake terminal and a fake job. No worker is started."""
from unittest.mock import Mock

import pytest

from liminal_libs import deployment
from liminal_libs.machines.terminal import Output, Pty, WorkRegistry

pytestmark = pytest.mark.usefixtures("no_outside")


class Term:
    def __init__(self, argv, title):
        self.argv, self.title = argv, title
        self.output = Output()
        self.output.write(title)
        self.alive, self.seen = True, 0

    def read(self, since=0, wait=0):
        return {"text": self.output.read(since)[0]}

    def write(self, data):
        self.output.write(data)

    def close(self):
        self.alive = False
        return True


def job(text):
    item = Mock(output=Output(), running=True)
    item.output.write(text)
    return item


def test_only_an_explicit_admin_can_select_another_owner():
    registry = WorkRegistry()
    for invalid in ("", None, "  "):
        with pytest.raises(PermissionError):
            registry.for_user(invalid, is_admin=True)
    for unverified in (1, "yes", False):
        with pytest.raises(PermissionError):
            registry.for_user("two", owner="one", is_admin=unverified)
        with pytest.raises(PermissionError):
            registry.for_user("two", is_admin=unverified).open_terminal("local", [], factory=Term)
    a = registry.for_user("one", is_admin=True)
    a.open_terminal("local", [], "a", factory=Term)
    a.start_job("local", job("own"))
    b = registry.for_user("two", is_admin=True)
    assert b.job("local") is None and not b.close_terminal("local")
    with pytest.raises(KeyError):
        b.read("local")
    with pytest.raises(KeyError):
        b.write("local", "x")
    inspect = registry.for_user("two", is_admin=True, owner="one")
    assert inspect.job("local").output.text == "own"
    inspect.write("local", "b")
    assert inspect.read("local") == a.read("local") == {"text": "ab"}
    registry.sign_out("two")
    with pytest.raises(PermissionError):
        inspect.read("local")
    assert a.close_terminal("local")


def test_same_names_keep_separate_output_cancellation_and_sign_out():
    registry = WorkRegistry()
    a, b = (registry.for_user(u, is_admin=True) for u in ("a", "b"))
    terms, jobs = [], []
    for work, name in ((a, "a"), (b, "b")):
        term = Term([], name)
        terms.append(term)
        assert work.open_terminal("local", [], factory=lambda *args: term) == {"text": name}
        work.write("local", "!")
        item = job(name)
        work.start_job("local", item)
        jobs.append(item)
        item.thread.start.assert_called_once_with()
    assert a.read("local") == {"text": "a!"} and b.read("local") == {"text": "b!"}
    assert a.job("local").output.text == "a" and b.job("local").output.text == "b"
    b.job("local").cancel()
    jobs[1].cancel.assert_called_once_with()
    jobs[0].cancel.assert_not_called()
    registry.sign_out("a")
    assert not terms[0].alive and terms[1].alive
    jobs[0].cancel.assert_called_once_with()
    for out in (terms[0].output, jobs[0].output):
        out.write("late output")
        assert out.cancelled and out.finished and not out.text
    assert registry.for_user("a", is_admin=True).job("local") is None
    for stale in (lambda: a.read("local"), lambda: a.write("local", "x"), lambda: a.start_job("local", job("x")),
                  lambda: a.open_terminal("local", [], factory=Term), lambda: a.job("local")):
        with pytest.raises(PermissionError):
            stale()
    assert b.read("local") == {"text": "b!"}
    registry.shutdown()
    assert not terms[1].alive


def test_no_shared_job_output_and_rollback_only_for_the_same_incarnation():
    registry = WorkRegistry()
    a, b = registry.for_user("a"), registry.for_user("b")
    first = job("kept")
    a.start_job("local", first)
    with pytest.raises(RuntimeError):
        a.start_job("local", job("second"))
    with pytest.raises(ValueError):
        b.start_job("local", first)
    term = Term([], "")
    term.output = first.output
    with pytest.raises(ValueError):
        registry.for_user("b", is_admin=True).open_terminal("local", [], factory=lambda *args: term)
    first.running = False
    refused = a.start_job("local", job("refused"))
    refused()
    assert a.job("local") is first
    a.start_job("local", job("another"))
    refused()
    assert a.job("local").output.text == "another"
    registry.sign_out("a")
    with pytest.raises(PermissionError):
        refused()


def test_long_poll_cannot_return_revoked_output():
    registry = WorkRegistry()
    work = registry.for_user("a", is_admin=True)
    term = Term([], "text")
    work.open_terminal("local", [], factory=lambda *args: term)

    def read(*args):
        registry.sign_out("a")
        return {"text": "stale"}

    term.read = read
    with pytest.raises(PermissionError):
        work.read("local", wait=10)
    work = registry.for_user("a")
    item = job("stale")
    work.start_job("local", item)
    item.output.wait = lambda *args: registry.sign_out("a")
    with pytest.raises(PermissionError):
        work.job("local", wait=10)


def test_sign_out_continues_after_a_failed_close():
    registry = WorkRegistry()
    work = registry.for_user("a", is_admin=True)
    failed = job("data")
    failed.cancel.side_effect = OSError()
    work.start_job("one", failed)
    term = Term([], "private")
    work.open_terminal("two", [], factory=lambda *args: term)
    with pytest.raises(RuntimeError):
        registry.sign_out("a")
    assert not term.alive and not failed.output.text


def test_server_terminal_requires_admin_and_never_runs_hosted():
    deployment.start_serving(address="127.0.0.1")
    popen = Mock()
    with pytest.raises(PermissionError):
        Pty(["tool"], popen=popen)
    work = WorkRegistry().for_user("a", is_admin=True)
    work.open_terminal("local", [], factory=Term)
    deployment.front_seen()
    with pytest.raises(PermissionError):
        Pty(["tool"], popen=popen, is_admin=True)
    popen.assert_not_called()
    for operation in (lambda: work.open_terminal("other", [], factory=Term), lambda: work.read("local"),
                      lambda: work.write("local", "x")):
        with pytest.raises(PermissionError):
            operation()
