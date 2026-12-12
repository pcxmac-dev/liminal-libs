"""Fixtures the library's test files share.

`no_outside`: a test that asks for it fails if the code under test starts a process, opens a connection, listens for
one, or resolves a name for real. The stand-ins raise `Reached`, a BaseException and not an Exception, so no `except
Exception` in the code under test can swallow it; and every reach is also noted and failed at the test's end, in case
something caught even that (1.62.0, after a review found two tests that reached the real thing and still passed).

A file whose code starts processes or opens sockets asks for it for every test of its own:

    pytestmark = pytest.mark.usefixtures("no_outside")

What it stands in for (REFUSED names each one this system has):
- a process: subprocess's Popen, run, call, check_call, check_output, getoutput and getstatusoutput; os.system,
  startfile, posix_spawn(p), spawnv(e/p/pe), fork, forkpty, execv and execve (the other exec* go through these two);
  and what Popen itself starts a process with, _winapi.CreateProcess on Windows and _posixsubprocess.fork_exec (with
  subprocess's own name for it) elsewhere, so that a Popen made before the guard (asyncio.windows_utils.Popen),
  multiprocessing and pty start nothing either;
- a socket: socket.create_connection, create_server and socketpair, and a socket's connect, connect_ex, bind, listen,
  sendto and sendmsg (a socket may be made, and closed: it reaches nothing until one of these is asked);
- a name: socket.getaddrinfo, gethostbyname, gethostbyname_ex, gethostbyaddr and getnameinfo.

It bites only where the code looks the names up when it runs (`subprocess.Popen`, `socket.create_connection`): a
name bound when a module was imported (`from subprocess import Popen`, a default argument `popen=subprocess.Popen`)
is out of its reach, so the code resolves such names at call time; what ctypes asks of the system itself is out of
its reach too. `requests` is imported here, before any test: urllib3 binds a socket of its own (::1, port 0) when it
is first imported, to learn whether IPv6 is there, which the guard would otherwise take for the test's doing.

`no_real_hosts` (1.65.0; B-critique B1), for every test, asked for by none: a firewall a test attaches reads its
recording setting through its login, and a login with no variables of its own reads this user's (the platform's
EnvironmentLogin, the saved ones under the process's), so once the user chose "always" such a test would start a
thread reading this machine's socket table into this machine's own hosts database. So each test runs with
LIMINAL_HOSTS_RECORDING set to "shown" in its process (which wins over a saved one), the socket reader refused (a
`Reached` again, noted and failed at its end: sockets.read, looked up when the code reads), and the hosts database
and the infrastructure layers' folder moved into the test's own folder (its tmp_path where it has one, else one made
the first time either is asked); each book made there is let go after it. A test that reads a socket table gives
the code a reader of its own, or calls the real one taken before any test (`READ = sockets.read`).

`stand_in_facts` (1.103.0), for every test, asked for by none: the needs judgement's facts of this machine are a
recorded machine's (needs_machines' this-pc), put in place as the one reader of the process and put back after.

`stand_in_environment` (1.100.0; for every test, asked for by none, since 1.113.0): a test runs in a stand-in for
this process's environment, which holds this user's own variables, API keys among them. pytest writes the arguments
of the frame an error is raised in and the values an assertion looked at, and a load test found a failing test's
output holding this user's whole environment (children.stream, given none, holds this process's whole in its `env`):
in a public repository's CI log it would be public. os.environ is then a small mapping of the test's own
(`Environment`: names told apart as this system tells them, and nothing set in it reaches the system's own), so what
the code reads through os.environ as this process's environment, what it hands a stand-in of it and what a test
asserts of it are the test's own, whether it fails or passes, with -l or -vv. It holds STAND_IN, a home of the test's
own (HOMES: `~` is a folder in its tmp_path, never this user's), the variable `no_real_hosts` sets, and pytest's name
for the test and its phase (CURRENT, PYTEST_CURRENT_TEST) from its start: pytest sets that in this process's own
environment before a test's fixtures, and again for its call and for its teardown in whatever os.environ is then, so
the stand-in is given it when it is made and pytest keeps it there. While it is set an app's stop event is named for
the test (lifecycle.stop_event_name, 1.88.2: a suite run once stopped the four running apps); a stand-in made without
it let a fixture set up after it name, and set, a running app's own (1.100.0's review). Until 1.113.0 a file asked
for it (47 of them did) and a test elsewhere by name; a test that did not, and whose code took this process's
environment for an `env` it was not given (`env = os.environ if env is None else env`, as some twenty places in the
library do), held the real one in that frame, and a failure there wrote it (with -l, its locals; by default, its
arguments). Being autouse here, it is set up before every fixture of a test file, so a file's own fixture that reads
or changes the environment finds the stand-in there; the files that still name it are given the same one.

On Windows the library also reads this user's saved variables from the registry, not through os.environ
(config.UserEnvironment.saved, apps.authorization.saved_variables). In the stand-in that key is not there
(`no_saved_variables`: winreg.OpenKey and OpenKeyEx asked for HKEY_CURRENT_USER's Environment by that name), so none
saved is read and none can be saved. That was not checked with a canary or a spy: it has its own test, no more.

What it covers, and what not. It is there from its setup, after the guards above (`no_real_hosts`, whose variable
it is given, and the fixtures pytest makes for it, tmp_path and monkeypatch), to the test's last teardown: a
fixture of a wider scope (a module's, the session's) is set up before it, and reads the real environment if it
reads any (none of this suite's does today: test_dkim's and test_ui_globe's module fixtures read none). It reaches
what is read through os.environ when the code runs: what a module reads when it is imported is read once, of
whatever os.environ is then (capture.py reads SystemRoot so), a name bound to os.environ at import (`from os
import environ`, a default argument `env=os.environ`: the library has none today) keeps the real one, and what C
code reads of the system's own environment is not Python's to stand in for. Two variables are still set in this
process's own environment while a test runs: `no_real_hosts`' LIMINAL_HOSTS_RECORDING ("shown", taken back after)
and pytest's PYTEST_CURRENT_TEST; the stand-in is given both. What was checked, and how, is in CHANGELOG.md
(1.100.0, 1.113.0): not every test of the suite under a canary, and tests/test_environment_everywhere.py fails
without the autouse."""
from __future__ import annotations

import os
import socket
import subprocess
import threading
from collections.abc import MutableMapping

import pytest

try:
    import requests  # noqa: F401 - imported before any guard: urllib3's own check binds a socket when first imported
except ImportError:  # (not every test run has it)
    pass
# 1.109.0: imported before any guard too. asyncio's first import makes `class Popen(subprocess.Popen)`
# (asyncio.windows_utils): under a stand-in that is a function it fails half way (TypeError) and leaves the
# interpreter's asyncio broken for every later test ("name 'base_events' is not defined"); Python 3.12's
# unittest.mock imports asyncio, so a test's own `import unittest.mock` did that on CI (item 14)
import asyncio  # noqa: F401,E402
import unittest.mock  # noqa: F401,E402

# 1.116.0: the log's test guard (D23 §6.1; the `pytest11` entry point liminal-log-guard once this version is installed):
# armed before any test module is imported, and registered here when the installed version has no entry point yet
from liminal_libs.logbook import pytest_plugin as _log_guard  # noqa: E402

_log_guard.arm()


def pytest_configure(config):
    if not config.pluginmanager.is_registered(_log_guard) and not config.pluginmanager.has_plugin("liminal-log-guard"):
        config.pluginmanager.register(_log_guard, "liminal-log-guard")


# (what holds the names, the words a reach is said by, the names)
STOOD_IN = [
    (subprocess, "subprocess", ("Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
                                "_fork_exec")),
    (os, "os", ("system", "startfile", "posix_spawn", "posix_spawnp", "spawnv", "spawnve", "spawnvp", "spawnvpe",
                "fork", "forkpty", "execv", "execve")),
    (socket, "socket", ("create_connection", "create_server", "socketpair", "getaddrinfo", "gethostbyname",
                        "gethostbyname_ex", "gethostbyaddr", "getnameinfo")),
    (socket.socket, "socket.socket", ("connect", "connect_ex", "bind", "listen", "sendto", "sendmsg")),
]
if os.name == "nt":
    import _winapi

    STOOD_IN.append((_winapi, "_winapi", ("CreateProcess",)))
else:
    import _posixsubprocess

    STOOD_IN.append((_posixsubprocess, "_posixsubprocess", ("fork_exec",)))
REFUSED = tuple(f"{said}.{name}" for owner, said, names in STOOD_IN for name in names if hasattr(owner, name))


class Reached(BaseException):
    """A test reached for real what it must stand in for."""


def as_class(refusing, name: str = "Popen") -> type:
    """A stand-in for a class (subprocess.Popen), itself a class (1.109.0): a module imported under the guard may
    subclass it (asyncio.windows_utils' `class Popen(subprocess.Popen)`), which a function refuses half way through
    the import; what makes one, or one of its subclasses, is refused as the function refuses it."""
    def __new__(cls, *args, **kwargs):
        return refusing(*args, **kwargs)
    return type(name, (), {"__new__": __new__, "__doc__": "The guard's stand-in: what makes one is refused."})


@pytest.fixture
def hook_admin():
    """Stand in for the admin's request in tests of the work behind a protected hook.

    Audience checks still apply. Tests of the authorization boundary supply their own sessions.
    """
    from liminal_libs.apps import App, asking

    class Login(App):
        def session(self, handler):
            return handler

        def is_admin(self, session):
            return session is admin

    admin = object()
    login = Login(log=lambda m: None)
    with login.authorize_hook(admin, login, "action", flags=(asking.ROOT,)):
        yield


@pytest.fixture
def no_outside(monkeypatch):
    reached: list[str] = []

    def refuse(what):
        def stand_in(*args, **kwargs):
            reached.append(f"{what} {args[:2]!r}"[:300])
            raise Reached(f"the test reached {what} for real: give the code a stand-in")
        return as_class(stand_in) if what == "subprocess.Popen" else stand_in

    for owner, said, names in STOOD_IN:
        for name in names:
            if hasattr(owner, name):
                monkeypatch.setattr(owner, name, refuse(f"{said}.{name}"))
    yield reached
    assert not reached, f"the test reached the outside for real: {reached}"


@pytest.fixture(autouse=True)
def no_real_hosts(monkeypatch, request, tmp_path_factory):
    """Every test: no recording all the time by the user's own setting, no socket table read for real, and the hosts
    database and the infrastructure layers kept in the test's own folder (the module's docstring). Yields the reads
    refused, so the guard's own test can clear the one it made on purpose."""
    from liminal_libs import hostbook, netpath, sockets
    from liminal_libs.machines import infrastructure, lookups, routes

    folder = request.getfixturevalue("tmp_path") if "tmp_path" in request.fixturenames else None
    lock = threading.Lock()

    def own():  # the test's own folder: made when first asked, from whichever thread asks
        nonlocal folder
        with lock:
            if folder is None:
                folder = tmp_path_factory.mktemp("no-real-hosts")
            return folder

    refused: list[str] = []

    def read(*args, **kwargs):
        refused.append(f"sockets.read {args[:1]!r}"[:300])
        raise Reached("the test read this machine's socket table for real: give the code a reader of its own")

    def probe(*args, **kwargs):  # 1.67.0: a route is never traced for real (Windows' ICMP API, the tracers)
        refused.append(f"netpath probe {args[:2]!r}"[:300])
        raise Reached("the test traced a route for real: give netpath.trace a probe and a run of its own")

    def tracer(args, timeout=None):
        refused.append(f"netpath tracer {list(args)[:1]!r}"[:300])
        return None  # as a tracer that is not there: nothing runs

    def thread(work):  # nor is the routes' thread started: a test steps its Routes itself
        refused.append("routes thread")

    monkeypatch.setenv(hostbook.VARIABLE, "shown")
    monkeypatch.setattr(sockets, "read", read)
    monkeypatch.setattr(netpath, "_icmp_probe", probe)
    monkeypatch.setattr(netpath, "_run", tracer)
    monkeypatch.setattr(netpath, "_trace_run", lambda args, timeout=None, stop=None: (tracer(args), ""))
    monkeypatch.setattr(routes.Routes, "_thread", staticmethod(thread))

    def reach(what):  # 1.72.0: a router is never looked up for real: neither its name nor its network
        def refuse(*args, **kwargs):
            refused.append(f"lookups {what} {args[:1]!r}"[:300])
            raise Reached(f"the test looked a router up for real ({what}): give the lookups stand-ins")
        return refuse
    monkeypatch.setattr(lookups, "_ptr", reach("reverse DNS"))
    monkeypatch.setattr(lookups, "_get", reach("RDAP"))
    monkeypatch.setattr(lookups.Lookups, "_thread", staticmethod(lambda work: None))  # not run: a test steps it
    monkeypatch.setattr(hostbook, "path", lambda: own() / "liminal-data" / hostbook.FOLDER / hostbook.FILE)
    monkeypatch.setattr(hostbook, "_BOOKS", {})
    monkeypatch.setattr(infrastructure, "folder", lambda: own() / "liminal-data" / infrastructure.FOLDER)
    yield refused
    for book in list(hostbook._BOOKS.values()):  # the books handed out in the test: written and let go
        try:
            book.close()
        except Exception:  # noqa: BLE001 - a test's own book that it broke on purpose
            pass
    assert not refused, f"the test read this machine's socket table for real: {refused}"


class Environment(MutableMapping):
    """os.environ as a test's stand-in (`stand_in_environment`): pairs of its own, none of this process's. On Windows
    a name is told apart without regard to case and kept upper-cased, as os.environ keeps it there; what is set in it
    never reaches the system's own environment."""

    def __init__(self, pairs=()):
        self._pairs: dict[str, str] = {}
        self.update(pairs)

    @staticmethod
    def _name(name) -> str:
        if not isinstance(name, str):
            raise TypeError(f"str expected, not {type(name).__name__}")
        return name.upper() if os.name == "nt" else name

    def __getitem__(self, name):
        return self._pairs[self._name(name)]

    def __setitem__(self, name, value):
        if not isinstance(value, str):
            raise TypeError(f"str expected, not {type(value).__name__}")
        self._pairs[self._name(name)] = value

    def __delitem__(self, name):
        del self._pairs[self._name(name)]

    def __iter__(self):
        return iter(list(self._pairs))

    def __len__(self):
        return len(self._pairs)

    def copy(self) -> dict[str, str]:
        return dict(self._pairs)

    def __repr__(self):
        return f"Environment({self._pairs!r})"


@pytest.fixture(autouse=True)
def serving_process(monkeypatch):
    """A fresh process per test. Existing server tests run at a stand-in desktop console."""
    from liminal_libs import deployment

    monkeypatch.setattr(deployment, "_mode", None)
    monkeypatch.setattr(deployment, "_log", lambda message: None)
    monkeypatch.setattr(deployment, "_euid", lambda: 1000)
    monkeypatch.setattr(deployment, "_local_presence", lambda: True)
    monkeypatch.setattr(deployment, "_programs", lambda: {"python"})


# What a test's stand-in environment holds at its start (USERNAME: getpass.getuser reads it, a login's user)
STAND_IN = {"PATH": "/usr/bin", "LANG": "C.UTF-8", "USERNAME": "someone", "LIMINAL_DEPLOYMENT": "desktop"}
HOMES = ("HOME", "USERPROFILE")  # where `~` is read from (elsewhere, on Windows): in a stand-in, the test's own folder
CURRENT = "PYTEST_CURRENT_TEST"  # pytest's name for the test and its phase: by it an app's stop event is the test's
SAVED = "Environment"  # under HKEY_CURRENT_USER: where Windows keeps this user's saved variables


def no_saved_variables(monkeypatch) -> None:
    """On Windows the library reads this user's saved variables too, from the registry and not through os.environ
    (config.UserEnvironment, apps.authorization.saved_variables: winreg.OpenKey, looked up when they read). For a
    test in the stand-in that key is not there, as winreg says it (FileNotFoundError): none saved is read, and none
    can be saved. Elsewhere there is no registry (the saved ones are asked over the link, by the stand-in's
    LIMINAL_DB). 1.116.0: the log's test guard's (liminal_libs.logbook.pytest_plugin), which every repo's tests get."""
    _log_guard.no_saved_variables(monkeypatch)


@pytest.fixture(autouse=True)
def stand_in_facts(no_real_hosts):
    """Every test (1.103.0): this machine's facts for the needs judgement are a recorded machine's, this PC's as the
    needs plan's map read it (liminal_libs.needs_machines "this-pc"), so nothing of the machine the suite runs on is
    read for any test, even one that missed its seam (the real reads refuse under a test as well: facts.refused). A
    test names another machine with facts.use(needs_machines.reader(NAME)); the one before is put back after."""
    from liminal_libs import facts, needs_machines

    before = facts.use(needs_machines.reader("this-pc"))
    try:
        yield
    finally:
        facts.use(before)


@pytest.fixture(autouse=True)
def stand_in_environment(monkeypatch, no_real_hosts, tmp_path):
    """This process's environment for every test (1.113.0: asked for by none; before, by the tests that asked): a
    stand-in holding STAND_IN, a home of the test's own (HOMES: the folder `home` in its tmp_path, which nothing
    makes), what the guards set and pytest's name for the test (the module's docstring); what the test sets in it is
    its own. A test or fixture that names it is given the same one."""
    from liminal_libs import hostbook

    stand_in = Environment(STAND_IN)
    stand_in.update(dict.fromkeys(HOMES, str(tmp_path / "home")))
    stand_in[hostbook.VARIABLE] = os.environ[hostbook.VARIABLE]  # (no_real_hosts set it in the real one before)
    stand_in[CURRENT] = os.environ[CURRENT]  # (pytest set it there before any fixture: without it, no stand-in)
    stand_in.update(_log_guard.GUARD_VARS)  # (1.116.0: the log's folder and IPC folder the run's own, pinned)
    monkeypatch.setattr(os, "environ", stand_in)
    no_saved_variables(monkeypatch)
    return stand_in


# Windows' Credential Manager as the library reaches it (liminal_libs.secrets), kept before any test stands in for it:
# test_secrets' check of the real one uses it, when asked (LIMINAL_TEST_REAL_CREDENTIALS=1), and the guard's own test
# refuses its every use
from liminal_libs import secrets as _secrets  # noqa: E402

REAL_CREDENTIAL_MANAGER = _secrets._CredentialManager

# The code's version as git says it (provenance.code_version), kept before every test stands in for it: its own test
# asks it with git stood in for (1.112.5)
from liminal_libs import provenance as _provenance  # noqa: E402

REAL_CODE_VERSION = _provenance.code_version


class KeptHere:
    """Windows' Credential Manager as a test has it (`_nothing_kept_in_this_users_credentials`): what a test puts is
    kept in this process alone, in a stand-in of the test's own, gone when the test ends."""

    def __init__(self):
        self.rows: dict = {}

    def write(self, target, user, blob):
        self.rows[target] = (user, bytes(blob))

    def read(self, target):
        return self.rows[target][1] if target in self.rows else None

    def delete(self, target):
        return self.rows.pop(target, None) is not None


@pytest.fixture(autouse=True)
def _nothing_kept_in_this_users_environment(monkeypatch):
    """Every test (1.112.4, Monday list item 12; the platform's suite has had its own since 2026-11-26, when two
    stand-in plugins' grants were found in the user's real environment): on Windows a setting saved through the user's
    environment (config.UserEnvironment.save, under config.save_user_variable and EnvironmentLogin.save: the login of
    an app given none of its own, and the one a plugin is lent before it is attached) is kept in this user's
    Environment key in the registry, so a test that saved one there wrote this user's real variables. In a test it is
    kept in this process's environment alone, and that is undone when the test ends. A stand-in registry a test hands
    the code is written as before, and off Windows nothing changes (no registry: ConfigError, as before)."""
    if os.name != "nt":
        return
    from liminal_libs import config

    save = config.UserEnvironment.save

    def kept_here(self, name, value):
        if not self.real:
            return save(self, name, value)  # a test's stand-in registry
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)

    monkeypatch.setattr(config.UserEnvironment, "save", kept_here)


@pytest.fixture(autouse=True)
def _nothing_kept_in_this_users_credentials(monkeypatch):
    """Every test (1.112.4, Monday list item 12): on Windows a secret the library keeps (liminal_libs.secrets: put,
    get, remove; the login's `mail setup` keeps the mail account's password so) is kept in this user's Credential
    Manager, where test_secrets wrote one of its own on every run (and removed it at its end). In a test the
    Credential Manager is a stand-in in this process (KeptHere), one for each test: a secret put is kept nowhere else,
    and none of this user's is read. Windows' own is tried only by test_secrets' check of it, when asked
    (LIMINAL_TEST_REAL_CREDENTIALS=1). Off Windows there is no store, as before."""
    if os.name != "nt":
        return
    from liminal_libs import secrets

    kept = KeptHere()
    monkeypatch.setattr(secrets, "_CredentialManager", lambda: kept)
    monkeypatch.setattr(secrets, "_STORE", None)  # made again, on the stand-in, when first asked


@pytest.fixture(autouse=True)
def _no_git_for_provenance(monkeypatch):
    """Every test (1.112.5, Monday list item 12's follow-up): a derived result records the code that computed it
    (provenance.code_version: `git rev-parse` and `git status` on the library's own checkout, asked once a process),
    so the first test of a run to record one (test_planning_classes' builder, or another by the order) started git
    for real. A test's code version is a stand-in's ("test"): no test starts git for it. Its own test asks the real
    one with git stood in for (REAL_CODE_VERSION)."""
    from liminal_libs import provenance

    monkeypatch.setattr(provenance, "code_version", lambda: "test")
