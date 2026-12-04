"""The test guard (D23 §6.1), a pytest plugin every repo's tests get (the `pytest11` entry point `liminal-log-guard`).

- At `pytest_load_initial_conftests`, before any conftest or test module is imported, it points LIMINAL_LOG_DIR and
  LIMINAL_IPC_DIR at the run's own temporary folder and sets LIMINAL_LOG_PINNED=1, so your saved values cannot win
  (settings.effective) and a node made at import time already sees the test's folders. GUARD_VARS holds them, for a
  conftest whose stand-in environment replaces os.environ (liminal-libs' own).
- It stands in for your saved variables: Windows' user Environment key is not there for a test (`no_saved_variables`,
  moved here from liminal-libs' conftest), so no test reads or writes your user environment.
- After each test it ends the process's Terminal (its log thread, and its shipper once there is one).
- A backstop: the run fails if a file with the test process's pid appears under the real log folder (the one the
  settings named before the guard changed them).
- A test's folder has its own sink pipe (the sink's scope is the folder, §4.3): `sink_differs()` says whether the
  guarded pipe's name differs from the real one."""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

import pytest

GUARD_VARS: dict[str, str] = {}
REAL_FOLDER: list = []  # the log folder the settings named before the guard
SAVED = "Environment"  # under HKEY_CURRENT_USER


def arm(env=None) -> dict[str, str]:
    """The guard's variables set in `env` (this process's environment), once a run; returns them."""
    env = os.environ if env is None else env
    if not GUARD_VARS:
        try:
            from . import settings as settings_

            REAL_FOLDER.append(settings_.read(env).folder)
        except Exception:  # noqa: BLE001
            pass
        run = Path(tempfile.mkdtemp(prefix="liminal-test-run-"))
        GUARD_VARS.update({"LIMINAL_LOG_DIR": str(run / "log"), "LIMINAL_IPC_DIR": str(run / "ipc"),
                           "LIMINAL_LOG_PINNED": "1"})
    for k, v in GUARD_VARS.items():
        env[k] = v
    return dict(GUARD_VARS)


def no_saved_variables(monkeypatch) -> None:
    """On Windows the library reads this user's saved variables from the registry, not through os.environ
    (config.UserEnvironment, apps.authorization.saved_variables: winreg.OpenKey, looked up when they read). For a
    test that key is not there, as winreg says it (FileNotFoundError): none saved is read, and none can be saved."""
    try:
        import winreg
    except ImportError:
        return

    def without(opener):
        def opened(key, sub_key, *args, **kwargs):
            if key == winreg.HKEY_CURRENT_USER and str(sub_key).strip("\\").lower() == SAVED.lower():
                raise FileNotFoundError(2, "a test's stand-in environment has no saved variables of this user's")
            return opener(key, sub_key, *args, **kwargs)
        return opened

    for name in ("OpenKey", "OpenKeyEx"):
        monkeypatch.setattr(winreg, name, without(getattr(winreg, name)))


def sink_differs() -> bool:
    """Whether the guarded folder's sink pipe differs from the real folder's (a test's shipper can never reach your
    Xiu)."""
    from .files import sink_address

    if not REAL_FOLDER or not GUARD_VARS:
        return False
    return sink_address(Path(GUARD_VARS["LIMINAL_LOG_DIR"])) != sink_address(REAL_FOLDER[0])


def _ours_under(folder: Path) -> list[Path]:
    """This process's files under `folder` (`<source>.<start>-<pid>[.n].jsonl`)."""
    mine = re.compile(rf"-{os.getpid()}(?:\.\d+)?\.jsonl$")
    out = []
    try:
        for d in folder.iterdir():
            if d.is_dir():
                out += [p for p in d.iterdir() if mine.search(p.name)]
    except OSError:
        pass
    return out


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config, parser, args):  # noqa: ARG001
    arm()


def pytest_configure(config):  # noqa: ARG001
    arm()  # (when the plugin is registered after the initial conftests: a conftest's own `register`)


@pytest.fixture(autouse=True)
def _liminal_log_guard(monkeypatch):
    for k, v in GUARD_VARS.items():
        if os.environ.get(k) != v:
            monkeypatch.setenv(k, v)
    no_saved_variables(monkeypatch)
    yield
    from . import terminal_end

    terminal_end(2.0)


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    if not REAL_FOLDER:
        return
    real = Path(REAL_FOLDER[0])
    if GUARD_VARS and Path(GUARD_VARS["LIMINAL_LOG_DIR"]) == real:
        return
    found = _ours_under(real)
    if found:
        session.exitstatus = 1
        print(f"\nliminal-log-guard: this test run wrote under the real log folder {real}: "
              + ", ".join(str(p) for p in found[:5]))
