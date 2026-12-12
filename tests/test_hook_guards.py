"""D61. Use the actual app, plugin, job hand-off and protocol gate with stand-ins for everything outside."""
from __future__ import annotations

import contextvars
import threading

import pytest

from liminal_libs import deployment, internal
from liminal_libs.apps import App, Refused, asking
from liminal_libs.machines.admin import Admin
from liminal_libs.machines.containedservice import ContainedService
from liminal_libs.machines.containerhost import ContainerHost
from liminal_libs.machines.firewall import Firewall
from liminal_libs.machines.harness import Harness
from liminal_libs.machines.linuxadmin import LinuxAdmin
from liminal_libs.machines.modelserver import ModelServer
from liminal_libs.machines.plugin import MachinePlugin
from liminal_libs.machines.protocol import ProtocolPlugin
from liminal_libs.machines.segments import NetworkHost
from liminal_libs.machines.worldweb import WorldWideWeb
from liminal_libs.machines.wsl import WslDistribution

pytestmark = pytest.mark.usefixtures("no_outside")


class Protected(MachinePlugin):
    name, title = "machine", "Machine"
    HOOKS = (*MachinePlugin.HOOKS, "act", "inventory", "start", "fetch")
    PAGE_ONLY_HOOKS = ("act", "start")
    READ_HOOKS = ("inventory",)
    SERVICE_HOOKS = ("fetch",)
    JOB_HOOKS = ("start",)
    ROOT_HOOKS = ("act",)
    ENGINE_HOOKS = ("inventory",)
    SPAWNS_USER_PROGRAM_HOOKS = ("start",)
    FETCHES_URL_HOOKS = ("fetch",)

    def act(self, **claims):
        """A stand-in operation that takes no authority from its arguments."""
        self.calls.append(claims)
        return "called"

    inventory = start = fetch = act


class Login:
    def session(self, handler):
        return handler

    def is_admin(self, session):
        return session == "admin"


@pytest.fixture
def frame():
    app, plugin, login = App(log=lambda m: None), Protected(), Login()
    app.login_object = lambda: login
    app.attach(plugin)
    plugin.calls = []
    return app, plugin


@pytest.mark.parametrize("hook, flag", [("act", asking.ROOT), ("inventory", asking.ENGINE),
                                         ("start", asking.SPAWNS_USER_PROGRAM), ("fetch", asking.FETCHES_URL)])
def test_admin_and_named_deployment_gate_in_both_modes(frame, monkeypatch, hook, flag):
    app, plugin = frame
    assert internal.hook_flags(plugin, hook) == {flag}
    assert app.present("remote") is True  # federated session proves presence only
    assert app.present("admin", plugin, hook) is True
    for hosted in (False, True):
        monkeypatch.setattr(deployment, "hosted", lambda: hosted)
        for who in (None, "remote", "member"):
            assert app.present(who, plugin, hook) is False
            with pytest.raises(Refused) as caught, app.authorize_hook(who, plugin, hook):
                pytest.fail("dispatch reached without admin proof")
            assert caught.value.status == 403
        with asking.asking(asking.PAGE):
            # Neither a page name nor a request argument can claim admin rights.
            with pytest.raises(asking.AskRefused):
                app.ask(plugin.name, hook, is_admin=True)
            with pytest.raises(asking.AskRefused):
                plugin.ask(hook, is_admin=True)
            assert asking.refusal(plugin, hook)
            if hosted and flag != asking.FETCHES_URL:
                assert app.present("admin", plugin, hook) is False
                with pytest.raises(Refused), app.authorize_hook("admin", plugin, hook):
                    pytest.fail("hosted hook reached without a named grant")
                monkeypatch.setattr(deployment, "plugin_enabled", lambda name: name == "elsewhere")
                assert app.present("admin", plugin, hook) is False
                monkeypatch.setattr(deployment, "plugin_enabled", lambda name: name == plugin.name)
                assert app.present("remote", plugin, hook) is False
            with app.authorize_hook("admin", plugin, hook):
                assert app.ask(plugin.name, hook) == "called"
            assert asking.refusal(plugin, hook)
    assert plugin.calls == [{}, {}]


def test_admin_scope_carries_only_by_explicit_handoff_and_rechecks_deployment(frame):
    app, plugin = frame

    def read():
        return asking.refusal(plugin, "inventory")

    with app.authorize_hook("admin", plugin, "inventory"):
        copied = contextvars.copy_context()
        approved = asking.handed(read)
        assert read() == ""
        with app.authorize_hook("member", plugin, "settings"):
            assert read()  # no authority from an enclosing scope
        assert read() == ""
    answers = []
    thread = threading.Thread(target=lambda: answers.extend([copied.run(read), approved(), read()]))
    thread.start()
    thread.join(5)
    assert answers == [read(), "", read()] and read()
    deployment.start_serving(address="127.0.0.1")
    deployment.front_seen()
    assert approved()  # approval made before the front mark is insufficient


def test_no_login_or_failed_proof_never_grants_admin(frame):
    app, plugin = frame
    login = app.login_object()
    login.present = lambda handler: False
    assert app.present("admin", plugin, "act") is False
    login.present = lambda handler: True
    for value in (None, False, 1, "admin"):
        login.is_admin = lambda session: value
        assert app.present("admin", plugin, "act") is False
    login.is_admin = lambda session: True
    assert app.present(None, plugin, "act") is False
    login.is_admin = lambda session: 1 / 0
    assert app.present("admin", plugin, "act") is False
    app.login_object = lambda: None
    assert app.present("admin") is None and app.present("admin", plugin, "act") is False
    assert app.present("admin", flags=(asking.SPAWNS_USER_PROGRAM,)) is False


def test_unflagged_and_explicit_route_requirements(frame, monkeypatch):
    app, plugin = frame
    assert app.present("member", plugin, "settings") is True
    flags = (asking.SPAWNS_USER_PROGRAM,)
    assert app.present("member", flags=flags) is False
    assert app.present("admin", flags=flags) is True
    assert app.present("admin", flags=("TYPO",)) is False
    monkeypatch.setattr(deployment, "hosted", lambda: True)
    assert app.present("admin", flags=flags) is False
    with pytest.raises(Refused), app.authorize_hook("admin", plugin, "fetch", flags=flags):
        pytest.fail("the route's extra requirement cannot be dropped")
    app.codebase.fetch = lambda paths: pytest.fail("hosted git fetch")
    with pytest.raises(Refused) as caught:
        app.api("admin", "POST", "/api/codebase/fetch", {}, {})
    assert caught.value.status == 403


def test_flags_accumulate_and_malformed_declarations_close_even_a_read(frame):
    app, plugin = frame
    plugin.ROOT_HOOKS = ("fetch",)
    assert internal.hook_flags(plugin, "act") == {asking.ROOT}
    assert internal.hook_flags(plugin, "fetch") == {asking.FETCHES_URL, asking.ROOT}
    plugin.ROOT_HOOKS = "fetch"
    assert any("ROOT_HOOKS" in issue for issue in internal.problems(plugin))
    assert app.present("admin", plugin, "settings") is False
    with pytest.raises(Refused), app.authorize_hook("admin", plugin, "settings"):
        pytest.fail("malformed requirements")
    with pytest.raises(asking.AskRefused):
        plugin.ask("inventory")


def test_mcp_command_servers_and_rpc_are_gated_before_any_bearer_or_command():
    class Mcp(ProtocolPlugin):
        name = "mcp"
        HOOKS = (*ProtocolPlugin.HOOKS, "add_command", "add_address", "start_server", "look_tools", "install_server")

    for hook in ("rpc", "add_command", "start_server", "look_tools", "install_server"):
        assert asking.SPAWNS_USER_PROGRAM in internal.hook_flags(Mcp, hook)
    assert asking.FETCHES_URL in internal.hook_flags(Mcp, "add_address")
    plugin = Mcp()
    with asking.asking(asking.PAGE), pytest.raises(asking.AskRefused):
        plugin._from_page("add_command")
    plugin._bearer = lambda headers: pytest.fail("an agent bearer is not admin authority")
    assert plugin.rpc("POST", {}, {})[0] == 403


def test_built_in_hook_families():
    for base, flag, hooks in (
        (MachinePlugin, asking.SPAWNS_USER_PROGRAM, ("setup", "run")),
        (WslDistribution, asking.SPAWNS_USER_PROGRAM, ("terminal", "update_packages", "run")),
        (Harness, asking.SPAWNS_USER_PROGRAM, ("use", "open", "install", "uninstall")),
        (ModelServer, asking.SPAWNS_USER_PROGRAM, ("start", "boot", "install", "uninstall")),
        (Admin, asking.ROOT, Admin.PAGE_ONLY_HOOKS),
        (LinuxAdmin, asking.ROOT, (*Admin.PAGE_ONLY_HOOKS, *LinuxAdmin.PAGE_ONLY_HOOKS)),
        (Firewall, asking.ROOT, ("setup", "allow", "remove")),
        (NetworkHost, asking.ROOT, (*NetworkHost.PAGE_ONLY_HOOKS, "apply_network")),
        (WorldWideWeb, asking.FETCHES_URL, WorldWideWeb.JOB_HOOKS),
        (ContainerHost, asking.ENGINE, (*ContainerHost.HOOKS, "new_engine_hook")),
        (ContainedService, asking.ENGINE, (*ContainedService.HOOKS, "service_run")),
    ):
        for hook in hooks:
            assert flag in internal.hook_flags(base, hook), (base, hook)
