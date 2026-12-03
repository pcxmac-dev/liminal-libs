"""The platform's core, the base the apps inherit (apps/platform.py, apps/databases.py; Monday list item 30, step 1;
the user, 2026-11-24: "inheritance bro", "through the rust interface"; 2026-11-25: the instance forms move to the
platform's Databases section, the platform the only writer of instance settings).

A subclass declaring ("database",) attaches the database plugins alone; the Databases section's two routes answer as
the integrator's did; a part that is not the running platform refuses a change with 409 and the platform makes it;
the platform's Databases section as a node lists its methods, and a stand-in Remote's change reaches the platform.
The stand-in engines are test_databases' (a file's and a server's); liminal-net is stood in for (StandInNode, a
Remote over the platform's hillock in this process): nothing is started, nothing listens, nothing is sent."""
from __future__ import annotations

import sys
from http import HTTPStatus
from types import SimpleNamespace

import pytest

from liminal_libs import layout
from liminal_libs.apps import EnvironmentLogin, Refused, attach_registry
from liminal_libs.apps import databases as section
from liminal_libs.apps import platform as core
from liminal_libs.apps.platform import Platform
from liminal_libs.assistants.plugin import AssistantPlugin
from liminal_libs.machines.plugin import MachinePlugin
from liminal_libs.sources import registry
from liminal_libs.sources.plugin import PlatformPlugin
from liminal_libs.storage import databases as contract
from liminal_libs.storage.databases import DatabasePlugin

from test_databases import Flat, Served

pytestmark = pytest.mark.usefixtures("no_outside", "stand_in_environment")


class Part(Platform):
    """An app inheriting the platform for its databases, as the charts and the integrator will (not the platform)."""

    NAME, TITLE, ICON = "part", "A part", "disk"
    PLATFORM_NEEDS = ("database",)


class Running(Part):
    """The running platform: the one writer (liminal-platform's app sets the flag)."""

    NAME = "platform"
    PLATFORM_WRITER = True


class Figures:
    """The integrator's Databases view of the folder, as instances.overview reads it: a listing and its forget."""

    def __init__(self):
        self.forgot = 0

    def overview(self):
        return {"entries": [{"engine": "sqlite", "size": 7, "files": 2, "group": "main"},
                            {"engine": "sqlite", "size": 5, "group": "instances"}]}

    def forget(self):
        self.forgot += 1


@pytest.fixture
def found(tmp_path, monkeypatch):
    """The two stand-in engines found by the registry as packages would be, beside a machine plugin and an AI
    assistant the registry also has; a data folder of the test's own; nothing listens on this machine."""
    monkeypatch.setattr(layout, "plugins_dir", lambda: None)
    eps = [SimpleNamespace(name=f"p{i}", value=f"fake_{i}:DATABASE", load=(lambda p=p: SimpleNamespace(DATABASE=p)))
           for i, p in enumerate((Flat(), Served()))]
    monkeypatch.setattr(registry, "_entry_points", lambda: eps)
    registry.reload()
    box, helper = MachinePlugin(name="box"), AssistantPlugin(name="helper")
    monkeypatch.setattr(registry, "machines", lambda: {"box": box})
    monkeypatch.setattr(registry, "assistants", lambda: {"helper": helper})
    servers = {("127.0.0.1", 5544): {"liminal": {}, "": {"postgres": "admin-secret"}}}
    monkeypatch.setattr(Served, "servers", servers)
    monkeypatch.setattr(contract, "listening", lambda host, port, timeout=0.3: (host, port) in servers)
    monkeypatch.setattr(registry, "errors", lambda: [
        ("plugin-platform-duckdb (plugin_platform_duckdb)", "ModuleNotFoundError: No module named 'duckdb'"),
        ("plugin-integrator-twse (plugin_integrator_twse)", "ImportError: a feed's")])
    data = tmp_path / "data"
    data.mkdir()
    (data / "liminal.db").write_text("flat\n", encoding="utf-8", newline="\n")
    yield SimpleNamespace(data=data, box=box, helper=helper, servers=servers)
    registry._providers = None


def made(cls, found, said=None, **kw):
    app = cls(log=(said.append if said is not None else (lambda m: None)), login=EnvironmentLogin(env={}), **kw)
    app.db_path = found.data / "liminal.db"
    app.databases = Figures()
    return app


def post(app, **form):
    status, body = app.api(None, "POST", "/api/databases/instances", {}, form)[:2]
    assert status == 200
    return body


# -- the plugins: platform plugins, held by section, attached by declared need ----------------------------------------
def test_a_database_plugin_is_a_platform_plugin_found_as_before():
    assert issubclass(DatabasePlugin, PlatformPlugin) and DatabasePlugin.SYSTEM == "platform"
    assert DatabasePlugin.KIND == "database" and DatabasePlugin.SECTION == "databases"
    assert core.section_of(Flat()) == "databases" and core.section_of(MachinePlugin(name="m")) == "machine"
    assert core.section_of(AssistantPlugin(name="a")) == "ai"


def test_a_subclass_needing_databases_attaches_them_alone_and_holds_them_by_section(found):
    app = made(Part, found)
    assert sorted(app.attach_needs()) == ["postgres", "sqlite"]
    assert found.box.app is None and found.helper.app is None  # the platform's own kinds are not this part's
    assert list(app.sections()) == ["databases"] and sorted(app.section("databases")) == ["postgres", "sqlite"]
    assert app.attach_needs() == []  # attached once
    assert all(p.login is app.login for p in app.section("databases").values())
    # one another app holds is left to it; one needing nothing attaches nothing
    other = made(Part, found)
    assert other.attach_needs() == [] and other.database_plugins() == {}
    bare = type("Bare", (Platform,), {"NAME": "bare"})(log=lambda m: None)
    assert bare.attach_needs() == [] and bare.sections() == {}
    with pytest.raises(Refused):  # and answers no Databases route
        bare.api(None, "GET", "/api/databases/plugins", {}, None)
    with pytest.raises(ValueError, match="none of"):
        type("Odd", (Platform,), {"PLATFORM_NEEDS": ("feed",)})()
    # a platform needing everything holds each in its section, databases first
    whole = type("Whole", (Running,), {"NAME": "whole", "PLATFORM_NEEDS": ("machine", "database", "assistant")})
    registry.reload()
    w = made(whole, found)
    assert sorted(w.attach_needs()) == ["box", "helper", "postgres", "sqlite"]
    assert list(w.sections()) == ["databases", "machine", "ai"]


def test_platform_kinds_is_the_name_the_old_ones_kept_for_one_release(found):
    """1.103.0, the user's "Rename it": "needs" is what a plugin needs of the machine (liminal_libs.needs), so the kinds
    a Platform attaches are PLATFORM_KINDS, `takes` and `attach_kinds`; PLATFORM_NEEDS, `needs` and `attach_needs`
    still work for one release (the charts and the integrator set the old attribute, the charts' test asks needs)."""
    assert core.KINDS == core.NEEDS == ("database", "machine", "assistant")
    new = type("New", (Platform,), {"NAME": "new", "PLATFORM_KINDS": ("database",)})
    app = made(new, found)
    assert app.kinds == ("database",) and app.takes("database") and app.needs("database") and not app.takes("machine")
    assert sorted(app.attach_kinds()) == ["postgres", "sqlite"] and app.attach_needs() == []
    old = made(Part, found)
    assert old.kinds == ("database",) and old.takes("database")
    # the nearest class of its line says which name is read
    nearer = type("Nearer", (Part,), {"NAME": "nearer", "PLATFORM_KINDS": ()})
    assert made(nearer, found).kinds == ()
    with pytest.raises(ValueError, match="PLATFORM_KINDS names"):
        type("Odd", (Platform,), {"PLATFORM_KINDS": ("feed",)})()


def test_the_old_name_read_gives_the_kinds_declared_by_either_name(found):
    """PLATFORM_NEEDS read on a class that sets only PLATFORM_KINDS (liminal-platform 0.40.0) is its kinds, never ();
    one that sets the old name (the charts, the integrator) reads as it set it; the nearest class of its line wins."""
    new = type("New", (Platform,), {"NAME": "new", "PLATFORM_KINDS": ("database", "machine")})
    assert new.PLATFORM_NEEDS == ("database", "machine") and made(new, found).PLATFORM_NEEDS == ("database", "machine")
    below = type("Below", (new,), {"NAME": "below"})
    assert below.PLATFORM_NEEDS == ("database", "machine")
    assert Part.PLATFORM_NEEDS == ("database",) and made(Part, found).kinds == ("database",)
    nearer = type("Nearer", (Part,), {"NAME": "nearer", "PLATFORM_KINDS": ("machine",)})
    assert nearer.PLATFORM_NEEDS == ("machine",) and made(nearer, found).kinds == ("machine",)
    back = type("Back", (nearer,), {"NAME": "back", "PLATFORM_NEEDS": ("assistant",)})
    assert back.PLATFORM_NEEDS == ("assistant",) and made(back, found).kinds == ("assistant",)
    assert Platform.PLATFORM_NEEDS == () and Platform.PLATFORM_KINDS == ()


def test_a_plugin_whose_needs_are_unmet_here_is_not_attached(found, monkeypatch):
    """Item 38: a plugin whose required needs this machine does not meet is never started, so never attached."""
    app = made(type("Judging", (Platform,), {"NAME": "judging", "PLATFORM_KINDS": ("database",)}), found)
    asked = []
    monkeypatch.setattr(app, "needs_of", lambda p: (asked.append(p.name), {"met": False if p.name == "postgres"
                                                                            else None})[1], raising=False)
    assert app.attach_kinds() == ["sqlite"] and sorted(asked) == ["postgres", "sqlite"]
    monkeypatch.setattr(app, "needs_of", lambda p: 1 / 0, raising=False)  # a judgement that fails hides nothing
    assert app.attach_kinds() == ["postgres"]


def test_a_plugin_whose_needs_are_unmet_only_for_the_moment_is_attached(found, monkeypatch):
    """1.110.0 (item 14, libs-apps P3-3): a required need unmet now (a Windows feature off: sort "moment") shows the
    plugin red in the needs plan, not gone: it is attached (held, asked nothing until met), so it is there once the
    feature is on; one this machine can never meet (sort "machine") still is not."""
    app = made(type("Judging", (Platform,), {"NAME": "judging", "PLATFORM_KINDS": ("database",)}), found)
    sorts = {"postgres": "moment", "sqlite": "machine"}
    monkeypatch.setattr(app, "needs_of", lambda p: {"met": False, "sort": sorts[p.name],
                                                    "why": "Microsoft-Hyper-V is off"}, raising=False)
    assert app.attach_kinds() == ["postgres"]


def test_the_integrator_still_attaches_the_database_plugins_and_the_platforms_attach_does_not(found):
    # (the old path: the integrator holds them until it inherits the platform, step 4)
    holder = SimpleNamespace(attached=[], attach=lambda p: holder.attached.append(p.name))
    assert attach_registry(holder, only="integrator") == ["sqlite", "postgres"]
    assert "sqlite" not in attach_registry(SimpleNamespace(attach=lambda p: None), only="platform")


# -- the Databases section's routes: as the integrator's -------------------------------------------------------------
def test_the_routes_answer_as_the_integrators_did(found):
    said: list = []
    app = made(Running, found, said)
    body = app.api(None, "GET", "/api/databases/plugins", {}, None)[1]
    assert set(body) == {"plugins", "me", "suites", "dataFolder", "errors", "writer"} and body["writer"] is True
    assert body["dataFolder"] == str(found.data) and body["suites"][0] == body["me"]
    assert body["errors"] == ["plugin-platform-duckdb (plugin_platform_duckdb): ModuleNotFoundError: No module named 'duckdb'"]
    flat = next(p for p in body["plugins"] if p["name"] == "sqlite")
    own = next(r for r in flat["instances"] if r.get("builtin"))
    assert (own["bytes"], own["files"]) == (7, 2) and flat["can"]["new"] is True and flat["apis"][0]["name"] == "Flat files"
    # a form: a change only once confirmed, then made through the plugin, logged, the folder listed again
    with pytest.raises(Refused, match="confirmed on the page first") as e:
        post(app, plugin="sqlite", action="new", name="archive", where="instances/archive.db")
    assert e.value.status == HTTPStatus.BAD_REQUEST
    out = post(app, plugin="sqlite", action="new", name="archive", where="instances/archive.db", confirm=True)
    assert out["ok"] and (found.data / "instances" / "archive.db").read_text(encoding="utf-8") == "flat\n"
    assert app.databases.forgot == 1 and said[-1].startswith("platform: sqlite: new archive: ")
    assert post(app, plugin="sqlite", action="test", name="archive")["ok"]
    for form, status in (({"plugin": "nope", "action": "test"}, 404), ({"plugin": "sqlite", "action": "drop"}, 400)):
        with pytest.raises(Refused) as e:
            post(app, **form)
        assert e.value.status == status


def test_the_librarys_section_gives_what_the_integrators_module_gives(found, monkeypatch):
    """The same app asked through the integrator's instances.py (where it is installed) and through the library's:
    the same answers, so the integrator's module can become the library's names imported (step 4). The integrator's
    modules are let go after, so the library's own check that it imports none of Liminal's programs still holds."""
    before = set(sys.modules)
    try:
        theirs = pytest.importorskip("liminal_integrator.instances")
        # since integrator 1.15.0 (step 4) its module is the library's names imported: the very same functions
        for name in ("overview", "elsewhere", "ask", "ours", "load_errors"):
            assert getattr(theirs, name) is getattr(section, name), name
        app = made(Running, found)
        test = {"plugin": "sqlite", "action": "test", "name": "data"}
        assert theirs.ask(app, test) == section.ask(app, test)
    finally:
        for name in set(sys.modules) - before:
            if name.split(".")[0] in ("liminal_integrator", "liminal_charts"):
                sys.modules.pop(name, None)


# -- one writer --------------------------------------------------------------------------------------------------------
def test_a_part_that_is_not_the_platform_reads_and_refuses_a_change_and_the_platform_makes_it(found):
    part = made(Part, found)
    body = part.api(None, "GET", "/api/databases/plugins", {}, None)[1]
    assert body["writer"] is False
    for row in body["plugins"]:
        assert row["can"]["why"] == core.ELSEWHERE and not any(v for k, v in row["can"].items() if k != "why")
    assert post(part, plugin="sqlite", action="test", name="data")["ok"]  # a read is anyone's
    for action in section.CHANGES:
        with pytest.raises(Refused, match="change this on the platform's Databases section") as e:
            post(part, plugin="sqlite", action=action, name="archive", where="instances/archive.db", confirm=True)
        assert e.value.status == HTTPStatus.CONFLICT
    assert not (found.data / "instances").exists() and part.databases.forgot == 0
    # the flag the platform app sets, or given
    assert made(Part, found, writer=True).is_platform and not made(Running, found, writer=False).is_platform
    with pytest.raises(RuntimeError, match="not the running platform"):
        part.serve_databases(node_factory=StandInNode)
    registry.reload()  # (the part holds the plugins: the platform's process has its own)
    platform = made(Running, found)
    assert post(platform, plugin="sqlite", action="new", name="archive", where="instances/archive.db", confirm=True)["ok"]


# -- through liminal-net (stood in) -------------------------------------------------------------------------------------
class RemoteError(Exception):
    """liminal_net.RemoteError as it comes back: the kind, the words, status and accept."""

    def __init__(self, kind, message, status=None, accept=None):
        super().__init__(f"{kind}: {message}")
        self.kind, self.message, self.status, self.accept = kind, message, status, accept


class StandInRemote:
    """A synapse to a node served in this process: each request given to its hillock as liminal-net gives it (the
    peer as a dict, the args as a list), an exception back as a record (kind, words, status, accept)."""

    def __init__(self, hillock, peer):
        self.hillock, self.peer = hillock, peer
        self.interface = hillock.interface
        self.asked: list = []

    def request(self, method, *args, **kwargs):
        self.asked.append(method)
        if method not in self.interface["methods"]:
            raise RemoteError("Refused", f"no method {method}", 404)
        try:
            return self.hillock.request(self.peer, method, list(args), dict(kwargs))
        except Exception as e:  # noqa: BLE001 - what crosses: a record
            raise RemoteError(type(e).__name__, getattr(e, "reason", str(e)), getattr(e, "status", None),
                              getattr(e, "accept", None)) from None


class StandInNode:
    served: dict = {}  # name -> hillock, the nodes this test's "network" holds

    def __init__(self, name, kind, scope, hillock, interface, ipc_dir=None, timing=None):
        self.name, self.kind, self.scope, self.hillock, self.interface = name, kind, scope, hillock, interface
        self.timing = timing
        self.started = False
        self.reached: list = []
        self.stopped: list = []

    def stop(self, why):
        self.stopped.append(why)

    def start(self):
        self.started = True
        StandInNode.served[self.name] = self.hillock

    def reach(self, node, scope=None, launcher=None):
        self.reached.append((node, launcher))
        hillock = StandInNode.served.get(node)
        if hillock is None:
            raise ConnectionError(f"no node {node} answers")  # liminal_net.NetworkError is a ConnectionError
        return StandInRemote(hillock, {"name": self.name, "kind": self.kind, "scope": self.scope, "pid": 4242})


@pytest.fixture
def network(monkeypatch):
    monkeypatch.setattr(StandInNode, "served", {})
    return StandInNode


def test_the_platforms_databases_node_lists_its_methods_and_a_remotes_change_reaches_it(found, network, tmp_path):
    said: list = []
    platform = made(Running, found, said, node_factory=network)
    platform.PLATFORM_SCOPE = tmp_path
    node = platform.serve_databases()
    assert node.started and node.name == core.DATABASES_NODE and platform.databases_node is node
    # 1.112.7: resident, not liminal-net's on-demand 30 s and 10 s (with them it ended itself half a minute in)
    assert node.timing == core.DATABASES_TIMING and min(node.timing.values()) >= 10 * 365 * 24 * 3600
    face = node.interface
    assert face["trait"] == core.DATABASES_TRAIT and set(face["methods"]) == {"overview", "elsewhere", "test", "change"}
    assert all({"args", "returns", "signature"} <= set(m) for m in face["methods"].values())
    # a part in another process: its own node (never started), the platform's reached without a launcher
    part = made(Part, found, node_factory=network)
    part.PLATFORM_SCOPE = tmp_path
    out = part.change_on_platform({"plugin": "sqlite", "action": "new", "name": "archive",
                                   "where": "instances/archive.db", "confirm": True})
    assert out["ok"] and (found.data / "instances" / "archive.db").exists()
    own = part.own_node()
    assert not own.started and own.reached == [(core.DATABASES_NODE, None)]
    assert any("asked by app-part-platform through its node: sqlite new" in m for m in said)
    # reads cross as well; the platform's refusal comes back as it was said there, with its status and what accepts it
    assert part.ask_platform("overview")["writer"] is True
    with pytest.raises(section.Asked, match="confirmed on the page first") as e:
        part.change_on_platform({"plugin": "sqlite", "action": "forget", "name": "archive"})
    assert e.value.status == HTTPStatus.BAD_REQUEST
    with pytest.raises(LookupError):
        part.ask_platform("change")
    # a hillock whose app stopped being the platform refuses the change
    platform._writer = False
    with pytest.raises(section.Asked, match="change this on the platform's Databases section") as e:
        part.change_on_platform({"plugin": "sqlite", "action": "forget", "name": "archive", "confirm": True})
    assert e.value.status == HTTPStatus.CONFLICT and (found.data / "instances" / "archive.db").exists()
    # the section's node ends with the platform's server (App.terminate's last step)
    platform._end_server()
    assert node.stopped == ["the platform is ending"] and platform.databases_node is None


def test_a_platform_not_running_is_said_and_never_started(found, network):
    part = made(Part, found, node_factory=network)
    with pytest.raises(Refused, match="the platform is not running") as e:
        part.change_on_platform({"plugin": "sqlite", "action": "forget", "name": "x", "confirm": True})
    assert e.value.status == HTTPStatus.SERVICE_UNAVAILABLE and part.own_node().reached[0][1] is None


# -- 1.111.0: a change is a person's at the platform's page alone ------------------------------------------------------
class Signing:
    """The login a platform holds, as it is made for it (log=, superclass=): a session by its cookie."""

    def __init__(self, log=print, superclass=None):
        self.superclass = superclass

    def session(self, handler):
        return "a session" if "liminal_login=tok" in (handler.headers.get("Cookie") or "") else None


class Guarded(Running):
    """The running platform holding a login, as liminal-platform's app does."""

    LOGIN, LOGIN_VAR, LOGIN_CLASS = True, "LIMINAL_PLATFORM_BASE_TEST_LOGIN", Signing


NEW = {"plugin": "sqlite", "action": "new", "name": "archive", "where": "instances/archive.db", "confirm": True}


def test_a_change_through_the_node_is_refused_by_a_platform_that_holds_a_login(found, network, tmp_path, monkeypatch):
    """The review of 1.108.x (libs-apps P2-3): the platform's own route refuses a change unless its login shows a
    person at its page, and its node made the same change for any peer; the integrator's route carries any program's
    form to it. The node asks the platform's login with no browser at all: refused wherever a login is held."""
    monkeypatch.delenv("LIMINAL_PLATFORM_BASE_TEST_LOGIN", raising=False)
    said: list = []
    platform = made(Guarded, found, said, node_factory=network)
    platform.PLATFORM_SCOPE = tmp_path
    platform.serve_databases()
    asked: list = []
    monkeypatch.setattr(Flat, "new_database", lambda self, *a, **k: asked.append(a) or {"ok": True, "said": "made"})
    part = made(Part, found, node_factory=network)
    part.PLATFORM_SCOPE = tmp_path
    with pytest.raises(section.Asked, match="only from the platform's own page, where its login shows") as e:
        part.change_on_platform(dict(NEW))
    assert e.value.status == HTTPStatus.UNAUTHORIZED and "Change it on the platform's Databases section" in e.value.reason
    assert asked == [] and not (found.data / "instances").exists()  # the plugin was asked nothing
    assert any("app-part-platform's change through its node refused (sqlite new)" in m for m in said)
    # the hillock asked as liminal-net asks it, by any peer and in every shape: the same
    hillock = network.served[core.DATABASES_NODE]
    for args, kwargs in (([dict(NEW)], {}), ([], {"form": dict(NEW)}), ([["not", "a", "form"]], {})):
        with pytest.raises(Refused) as e:
            hillock.request({"name": "anyone", "pid": 1}, "change", args, kwargs)
        assert e.value.status == HTTPStatus.UNAUTHORIZED
    assert asked == []
    # its reads stay any peer's
    assert part.ask_platform("overview")["writer"] is True
    assert part.ask_platform("test", {"plugin": "sqlite", "name": "data"})["ok"]
    # a login whose own proof says a person is there is believed
    monkeypatch.setattr(Signing, "present", lambda self, handler: True, raising=False)
    assert part.change_on_platform(dict(NEW))["ok"] and len(asked) == 1
    monkeypatch.delattr(Signing, "present")
    # one you turned off shows no one (the user, 2026-11-27): refused, and the refusal says how it is turned on
    monkeypatch.setenv("LIMINAL_PLATFORM_BASE_TEST_LOGIN", "off")
    with pytest.raises(section.Asked, match="an ask through its node shows no one") as e:
        part.change_on_platform(dict(NEW))
    assert e.value.status == HTTPStatus.UNAUTHORIZED and len(asked) == 1
    assert ("But the platform's login is turned off here (LIMINAL_PLATFORM_BASE_TEST_LOGIN says 'off')" in e.value.reason
            and "start platform again without LIMINAL_PLATFORM_BASE_TEST_LOGIN" in e.value.reason)
    with pytest.raises(Refused, match="its login is turned off here") as e:  # its own route: the same
        platform.api(SimpleNamespace(headers={"Cookie": "liminal_login=tok"}), "POST", "/api/databases/instances", {},
                     dict(NEW))
    assert e.value.status == HTTPStatus.UNAUTHORIZED and len(asked) == 1


def test_a_platform_whose_login_could_not_be_made_changes_nothing_through_its_node(found, network, tmp_path, monkeypatch):
    monkeypatch.delenv("LIMINAL_PLATFORM_BASE_TEST_LOGIN", raising=False)

    class Unmade(Guarded):
        LOGIN_CLASS = "no_such_login_module_here:LoginApp"

    platform = made(Unmade, found, node_factory=network)
    platform.PLATFORM_SCOPE = tmp_path
    platform.serve_databases()
    part = made(Part, found, node_factory=network)
    part.PLATFORM_SCOPE = tmp_path
    with pytest.raises(section.Asked) as e:
        part.change_on_platform(dict(NEW))
    assert e.value.status == HTTPStatus.UNAUTHORIZED and not (found.data / "instances").exists()
    with pytest.raises(Refused, match="its login could not be made here") as e:  # its own route says why
        platform.api(SimpleNamespace(headers={}), "POST", "/api/databases/instances", {}, dict(NEW))
    assert e.value.status == HTTPStatus.UNAUTHORIZED and not (found.data / "instances").exists()


def test_the_bases_change_route_asks_the_login_the_platform_holds(found, monkeypatch):
    """The library's own route answered a change for any program on a Platform that does not override it (the review of
    1.108.x): it asks the login as liminal-platform's own route does."""
    monkeypatch.delenv("LIMINAL_PLATFORM_BASE_TEST_LOGIN", raising=False)
    platform = made(Guarded, found)
    for program in (SimpleNamespace(headers={}), SimpleNamespace(headers={"Cookie": "other=1"}), None):
        with pytest.raises(Refused, match="A database's instance is changed only from this app's page") as e:
            platform.api(program, "POST", "/api/databases/instances", {}, dict(NEW))
        assert e.value.status == HTTPStatus.UNAUTHORIZED and "sign in on the page" in e.value.reason
    assert not (found.data / "instances").exists()
    # a test is a read, anyone's; a person signed in at its page changes it
    test = {"plugin": "sqlite", "action": "test", "name": "data"}
    assert platform.api(SimpleNamespace(headers={}), "POST", "/api/databases/instances", {}, test)[1]["ok"]
    person = SimpleNamespace(headers={"Cookie": "liminal_login=tok"})
    assert platform.api(person, "POST", "/api/databases/instances", {}, dict(NEW))[1]["ok"]
    assert (found.data / "instances" / "archive.db").exists()
    # a part that is not the platform says where a change is made before anything, whoever asks
    registry.reload()
    part = made(Guarded, found, writer=False)
    with pytest.raises(Refused, match="change this on the platform's Databases section") as e:
        part.api(SimpleNamespace(headers={}), "POST", "/api/databases/instances", {}, dict(NEW))
    assert e.value.status == HTTPStatus.CONFLICT
