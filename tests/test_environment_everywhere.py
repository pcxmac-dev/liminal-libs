"""Every test runs in a stand-in for this process's environment, asked for or not (conftest's stand_in_environment,
autouse since 1.113.0). This file does not ask for it: no pytestmark, no fixture named. Until 1.113.0 a test that did
not ask, and whose code took this process's environment for an `env` it was not given (`env = os.environ if env is
None else env`), held this user's real one in that frame, and a failure there wrote it whole (pytest -l writes a
frame's locals, and by default its arguments). Whatever is asked here of an environment is asked outside its
assertion, so that were it the real one no assertion would write it; each test fails with the autouse taken out."""
from __future__ import annotations

import os

from conftest import Environment
from liminal_libs import stop
from liminal_libs.apps.authorization import EnvironmentLogin
from liminal_libs.machines import children, launch

REAL = os.environ  # this process's own, taken when this file is imported, before any test: asked one name at a time
MARK = "LIMINAL_AI_STAND_IN_MARK"  # set by a test in what os.environ is then: an AI plugin's pair (LIMINAL_AI_*)


def stood_in() -> bool:
    return isinstance(os.environ, Environment) and os.environ is not REAL


def test_a_test_that_asks_for_nothing_runs_in_the_stand_in():
    assert stood_in()


def test_code_that_takes_this_processs_environment_for_its_env_takes_the_stand_in(monkeypatch):
    # each of these is given no environment, so takes os.environ for it, in the frame a failure would write
    assert stood_in()  # (first: nothing below is set in, or asked of, this process's own)
    monkeypatch.setenv("LIMINAL_LOGIN_PORT", "1234")
    monkeypatch.setenv("MASSIVE_API_KEY", "stand-in")
    port = stop.app_port("login")  # stop.app_port: env = os.environ if env is None else env
    a_childs = children.environment(children.Launch(("tool",)))  # children.environment: base = os.environ ...
    own = (a_childs.get("PATH") == "/usr/bin" and "LIMINAL_LOGIN_PORT" not in a_childs
           and "MASSIVE_API_KEY" not in a_childs)
    names = EnvironmentLogin(saved=lambda: {}).names()  # authorization: env = this process's, read when asked
    assert port == 1234 and own and "massive-api-key" in names


def test_what_the_code_takes_out_of_this_processs_environment_is_taken_out_of_the_stand_in(monkeypatch):
    assert stood_in()  # (first: forget_inherited would take this process's own LIMINAL_AI_* pairs out of it)
    handed_on: list = []  # what is handed to the system's own environment, which os.environ's own pairs are
    monkeypatch.setattr(os, "putenv", lambda name, value: handed_on.append(name))
    monkeypatch.setattr(os, "unsetenv", lambda name: handed_on.append(name))
    monkeypatch.setenv(MARK, "1")
    taken = launch.forget_inherited()  # launch.forget_inherited: env = os.environ if env is None else env; pops
    gone = MARK not in os.environ
    reached = MARK in REAL  # (one name asked of the real one)
    assert taken == {MARK: "1"} and gone and not reached and handed_on == []
