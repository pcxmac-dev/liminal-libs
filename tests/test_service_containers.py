"""1.93.0: the one "run a service" interface (machines/containers.py, plans.py, containerhost.py, dockerruntime.py,
standins.py; service-containers-design §3 and the user's answers of 2026-11-23 and 2026-11-25).

Every rule of the base is tested here through a real apps.App, so the asker's gates are the real ones, on stand-ins
alone: a FakeDocker answers every docker command from memory; no process is started, no image pulled, no port opened,
WSL never run (no_outside fails a test that reaches any). A race is tested by forcing its order with a barrier inside
a stand-in. Each gate has a test that fails when the gate is taken out: the declared word (the frame's AskRefused) and
the hook's own check (a Refusal, asked past the frame) are tested apart."""
from __future__ import annotations

import io
import itertools
import json
import os
import re
import shutil
import sys
import tarfile
import threading
from pathlib import Path

import pytest

from liminal_libs import internal
from liminal_libs.apps import asking
from liminal_libs.apps.asking import AskRefused
from liminal_libs.instances import Refusal
from liminal_libs.logbook.redact import PLACEHOLDER
from liminal_libs.machines import containers as C
from liminal_libs.machines import plans as P
from liminal_libs.machines import standins
from liminal_libs.machines.containerhost import ContainerHost
from liminal_libs.machines.containers import ServiceSpec

import svcworld as W

pytestmark = pytest.mark.usefixtures("no_outside", "hook_admin", "stand_in_environment")


@pytest.fixture
def world(tmp_path):
    return W.World(folder=tmp_path)


def _sound():
    return ServiceSpec.of(W.spec())


# -- the spec -----------------------------------------------------------------------------------------------------------
def test_a_sound_spec_round_trips_with_a_stable_sha():
    s = _sound()
    assert s.problems() == []
    again = ServiceSpec.of(json.loads(json.dumps(s.as_dict())))
    assert again == s and again.sha() == s.sha() and len(s.sha()) == 64
    assert s.sid == "jenkins/ci" and s.parts[0].image.pinned.endswith("@" + W.DIG)


@pytest.mark.parametrize("change, words", [
    (lambda d: d["parts"][0]["image"].update(digest=""), "a tag alone is refused"),
    (lambda d: d["parts"][0]["image"].update(ref="docker.io/jenkins/jenkins@" + W.DIG), "without its digest"),
    (lambda d: d["parts"][0].update(privileged=True), "no field privileged"),
    (lambda d: d["parts"][0].update(volumes=[{"name": "sock", "path": "/var/run/docker.sock", "holds": "x",
                                              "host": "/var/run/docker.sock"}]), "no field host"),
    (lambda d: d["parts"][0].update(memory=0), "memory limit"),
    (lambda d: d["parts"][0].update(memory=100 << 20), "memory limit"),
    (lambda d: d["parts"][0]["ports"][0].update(host=80), "outside 1024 to 65535"),
    (lambda d: d["parts"][0]["ports"].append(dict(d["parts"][0]["ports"][0], name="again")), "twice"),
    (lambda d: d["parts"][0].update(secrets=[{"variable": "GOCD_ADMIN_PASSWORD", "env": "X"}]), "not under jenkins"),
    (lambda d: d["parts"][0].update(secrets=[{"variable": "LIMINAL_KEY", "env": "X"}]), "not under jenkins"),
    (lambda d: d["parts"][0]["env"].update(LIMINAL_PLATFORM_DIR="x"), "Liminal's own variables"),
    (lambda d: d["parts"][0].update(seeds=[{"volume": "home", "path": "../etc/passwd", "text": "x"}]), "no '..'"),
    (lambda d: d["parts"][0].update(seeds=[{"volume": "home", "path": "a", "text": "x" * (65 << 10)}]), "64 KB"),
    (lambda d: d.update(title="Jen\x07kins"), "control character"),
    (lambda d: d.update(system="windows"), "linux image"),
    (lambda d: d["parts"][0].update(image={"steps": "RUN x"}), "says `build` (a BuildPin)"),  # 1.97.0's words
    (lambda d: d["parts"][0]["health"].update(port="nope"), "does not publish"),
    (lambda d: d.update(parts=d["parts"] * 9), "8 parts at most"),
    (lambda d: d.update(owner="Jenkins"), "lowercase"),
    # 1.111.0: the names a container is kept under at an update are read back by their end: no part's own
    (lambda d: d["parts"][0].update(name="run-before"), "does not end in -previous, -before or -failed"),
    (lambda d: d["parts"][0].update(name="db-previous"), "does not end in -previous, -before or -failed"),
    (lambda d: d["parts"][0].update(name="before"), "does not end in -previous, -before or -failed"),
    (lambda d: d["parts"][0].update(name="previous"), "does not end in -previous, -before or -failed"),
    # 1.116.3: an update's new container its undo named aside (containers.failed_name)
    (lambda d: d["parts"][0].update(name="run-failed"), "does not end in -previous, -before or -failed"),
    (lambda d: d["parts"][0].update(name="failed"), "does not end in -previous, -before or -failed"),
    # 1.111.0 (finding d): a secret is laid over the engine's own client's environment: never a name it or the shell
    # reads (where it would point the next command, or what runs), told apart without regard to case
    *[(lambda d, env=env: d["parts"][0].update(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": env}]),
       f"env {env} is a name the engine's own client")
      for env in ("DOCKER_HOST", "DOCKER_CONTEXT", "docker_config", "PATH", "Path", "WSLENV", "WSL_DISTRO_NAME",
                  "KUBECONFIG", "LD_PRELOAD", "HTTPS_PROXY", "ComSpec", "SystemRoot", "PYTHONPATH", "LIMINAL_DB")],
])
def test_every_refusal_of_a_spec_is_in_words(change, words):
    d = W.spec()
    change(d)
    with pytest.raises(Refusal) as e:
        ServiceSpec.of(d)
    assert words in str(e.value)


def test_the_secrets_the_service_plugins_hand_over_are_taken():
    """1.111.0 (finding d): the names refused are the client's and the shell's alone, never one a service reads."""
    for env in ("ADMIN_PASSWORD", "WORKERPASS", "JENKINS_SECRET", "SVN_ADMIN_PASSWORD", "ENROLL_BROKER_TOKEN",
                "GITLAB_ROOT_PASSWORD", "POSTGRES_PASSWORD", "MARIADB_ROOT_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD",
                "DOCKERHUB_TOKEN_X", "HOMER", "PATHS_SECRET"):
        assert not C.steers_client(env), env
        assert ServiceSpec.of(W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": env}])).secrets()


def test_the_names_made_from_a_sid():
    assert C.container_name("jenkins/ci", "controller") == "liminal-jenkins-ci-controller"
    assert C.previous_name("jenkins/ci", "controller").endswith("-previous")
    # 1.111.0: the name of the one before while its update is not proven: the same container's, and no longer
    assert C.before_name("jenkins/ci", "controller") == C.container_name("jenkins/ci", "controller") + "-before"
    assert len(C.before_name("jenkins/ci", "controller")) <= len(C.previous_name("jenkins/ci", "controller"))
    assert C.volume_name("jenkins/ci", "home") == "liminal-jenkins-ci-home"
    assert C.rule_name("jenkins/ci") == "svc-jenkins-ci"
    with pytest.raises(Refusal):
        C.split_sid("jenkins")


# -- plans --------------------------------------------------------------------------------------------------------------
def _plans():
    now = [0.0]
    return P.Plans(clock=lambda: now[0]), now


def _held(ps, **kw):
    base = dict(owner="jenkins", action="install", subject="jenkins/ci", target="t", title="Install", words="w",
                facts={"a": 1}, accepts=[P.Accept("accept_lan", "Lan?", "its ports")])
    base.update(kw)
    return ps.hold(**base)


def test_an_approval_takes_each_accept_exactly_true_and_is_used_once():
    ps, _ = _plans()
    p = _held(ps)
    for not_true in ("true", 1, "yes", None, False):
        with pytest.raises(Refusal) as e:
            ps.approve(p.plan, {"accept_lan": not_true})
        assert e.value.accept == "accept_lan"
    ps.approve(p.plan, {"accept_lan": True})
    with pytest.raises(Refusal, match="approved already"):
        ps.approve(p.plan, {"accept_lan": True})
    assert ps.take(p.plan, "jenkins", {"a": 1}).used
    with pytest.raises(Refusal, match="no plan"):
        ps.take(p.plan, "jenkins", {"a": 1})


def test_a_plan_is_taken_by_its_owner_alone_once_approved_and_only_on_the_same_facts():
    ps, now = _plans()
    p = _held(ps, accepts=[])
    with pytest.raises(Refusal, match="not approved"):
        ps.take(p.plan, "jenkins", {"a": 1})
    ps.approve(p.plan, {})
    with pytest.raises(Refusal, match="jenkins's"):
        ps.take(p.plan, "gocd", {"a": 1})
    with pytest.raises(Refusal, match="not what is there now"):
        ps.take(p.plan, "jenkins", {"a": 2})
    with pytest.raises(Refusal, match="no plan"):  # dropped once its facts differed
        ps.take(p.plan, "jenkins", {"a": 1})
    q = _held(ps)
    now[0] = P.PLAN_S + 1
    with pytest.raises(Refusal, match="no plan"):
        ps.get(q.plan)


def test_plans_held_are_capped():
    ps, _ = _plans()
    for _ in range(P.MAX_PLANS):
        _held(ps)
    with pytest.raises(Refusal, match="wait for an answer"):
        _held(ps)


# -- who asks: the declared words (the frame's gate) and each hook's own check ----------------------------------------
def test_the_bases_declare_their_gates_and_are_sound():
    h, f = standins.StandInHost(), standins.StandInNetworkHost()
    assert internal.problems(h) == [] and internal.problems(f) == []
    assert set(internal.page_only(h)) == {C.APPROVE, C.GRANT, C.REVOKE, C.FORGET_VOLUME}
    # 1.97.0: the stand-in opts into hosted_run; the base itself declares it nowhere (a plugin opts in)
    assert set(internal.plugin_only(h)) == {C.WORK, C.PLAN, C.APPLY, C.HOSTED_FILE, C.RELEASE, C.HOSTED_RUN}
    assert C.HOSTED_RUN not in standins.ContainerHost.HOOKS + standins.ContainerHost.PLUGIN_ONLY_HOOKS
    assert {"approve_plan", "grant_network", "set_domain"} <= set(internal.page_only(f))
    assert {"network_plan", "apply_network", "network_work"} <= set(internal.plugin_only(f))
    assert set(h.interface()["hooks"]) >= set(C.__dict__[k] for k in ("HOSTING", "PLAN", "APPROVE", "APPLY"))


def test_approve_plan_is_refused_to_a_plugin_by_the_frame(world):
    world.grant()
    plan = world.plan()
    with pytest.raises(AskRefused):
        world.jenkins.call("approve_plan", plan["plan"], True, True, True, False, True, True)


def test_approve_plan_checks_its_asker_itself_past_the_frame(world):
    world.grant()
    plan = world.plan()
    for who in ("jenkins", None):
        with asking.asking(who), pytest.raises(Refusal, match="from its page alone"):
            world.host.approve_plan(plan["plan"], accept_lan=True)


def test_grants_are_the_pages_alone(world):
    with pytest.raises(AskRefused):
        world.jenkins.call("grant_service", "jenkins", "wsl-ubuntu")
    with asking.asking("jenkins"), pytest.raises(Refusal, match="from its page alone"):
        world.host.grant_service("jenkins", "wsl-ubuntu")
    assert world.host.grants() == {}


def test_a_plan_is_asked_by_its_owner_alone(world):
    world.grant()
    with pytest.raises(AskRefused):  # the page: the frame refuses a PLUGIN_ONLY hook
        world.page("standin-host", "service_plan", "install", "jenkins/ci", W.spec(), "wsl-ubuntu", {})
    with pytest.raises(Refusal, match="jenkins alone, not by gocd"):
        world.gocd.call("service_plan", "install", "jenkins/ci", W.spec(), "wsl-ubuntu", {})
    with pytest.raises(Refusal, match="spec is gocd/ci's"):
        world.jenkins.call("service_plan", "install", "jenkins/ci", W.spec(owner="gocd"), "wsl-ubuntu", {})
    with asking.asking(None), pytest.raises(Refusal, match="names no asker"):
        world.host.service_plan("install", "jenkins/ci", W.spec(), "wsl-ubuntu", {})
    with asking.asking(asking.PAGE), pytest.raises(Refusal, match="never from a page"):
        world.host.service_plan("install", "jenkins/ci", W.spec(), "wsl-ubuntu", {})


def test_apply_and_work_are_the_owners_alone(world):
    world.grant()
    plan = world.plan()
    world.approve_all(plan)
    with pytest.raises(AskRefused):
        world.page("standin-host", "apply_plan", plan["plan"])
    with pytest.raises(Refusal, match="jenkins alone"):
        world.gocd.call("apply_plan", plan["plan"])
    work = world.jenkins.call("apply_plan", plan["plan"])["work"]
    world.wait(work)
    with pytest.raises(Refusal, match="jenkins alone"):
        world.gocd.call("service_work", work, 0)


def test_logs_plan_words_decline_and_cancel_are_the_page_or_the_owner(world):
    world.installed()
    world.fake.logs["liminal-jenkins-ci-controller"] = ["2026-11-25T10:00:00Z started"]
    assert world.page("standin-host", "hosted_logs", "jenkins/ci")["lines"]
    assert world.jenkins.call("hosted_logs", "jenkins/ci")["lines"]
    with pytest.raises(Refusal, match="from its page or by jenkins"):
        world.gocd.call("hosted_logs", "jenkins/ci")
    plan = world.plan("stop")
    with pytest.raises(Refusal, match="from its page or by jenkins"):
        world.gocd.call("plan_words", plan["plan"])
    with pytest.raises(Refusal, match="from its page or by jenkins"):
        world.gocd.call("decline_plan", plan["plan"])
    assert world.page("standin-host", "decline_plan", plan["plan"])["ok"]


def test_a_services_log_is_no_read_anyone_here_may_ask(world):
    """1.111.0 (the review's finding a): hosted_logs was declared a read (READ_HOOKS), so over HTTP the platform asked
    it without its login's word, as the page until liminal-platform 0.42.2: a log holds what its software prints
    (Jenkins its unlock password). It is a service other plugins ask, its owner through the app, and over HTTP a
    person's alone (the platform's closed default asks its login for every hook but a declared read)."""
    for plugin in (ContainerHost, world.host):
        assert C.HOSTED_LOGS not in internal.declared(plugin, "READ_HOOKS")
        assert C.HOSTED_LOGS in internal.declared(plugin, "SERVICE_HOOKS")
        assert internal.audience(plugin, C.HOSTED_LOGS) == "plugin"  # never "read": the login is asked over HTTP
    world.installed()
    world.fake.logs[CONTROLLER] = ["2026-11-25T10:00:00Z Jenkins' unlock password: 0123abcd"]
    with asking.asking(None), pytest.raises(Refusal, match="not by no one"):  # a program the login does not show
        world.host.hosted_logs("jenkins/ci")
    assert world.jenkins.call("hosted_logs", "jenkins/ci")["lines"]  # its owner, through the app


# -- grants, targets, the engine off -------------------------------------------------------------------------------------
def test_a_plan_without_the_grant_is_refused_and_stop_letting_it_leaves_its_service(world):
    with pytest.raises(Refusal, match="may not plan on wsl-ubuntu"):
        world.plan()
    world.installed()
    world.page("standin-host", "revoke_service", "jenkins", "wsl-ubuntu")
    assert world.jenkins.call("hosted", "jenkins/ci")["state"] == "running"
    with pytest.raises(Refusal, match="may not plan"):
        world.plan("stop")


def test_an_engine_that_is_off_is_never_started_and_never_asked(tmp_path):
    w = W.World(ready=False, folder=tmp_path)
    w.grant_ok = True
    w.page("standin-host", "grant_service", "jenkins", "wsl-ubuntu")
    w.page("standin-firewall", "grant_network", "standin-host")
    with pytest.raises(Refusal, match="Nothing here starts it"):
        w.plan()
    assert w.fake.calls == []


def test_service_mode_is_provided_for_and_not_offered(world):
    world.installed()
    with pytest.raises(Refusal, match="not offered yet"):
        world.plan("boot")
    assert not C.SERVICE_MODE_OFFERED and "service" in C.LIFECYCLES


def test_no_firewall_refuses_the_plan(tmp_path):
    w = W.World(firewall=False, folder=tmp_path)
    w.page("standin-host", "grant_service", "jenkins", "wsl-ubuntu")
    with pytest.raises(Refusal, match="no firewall plugin routes and names wsl"):
        w.plan()


# -- the install, exactly -------------------------------------------------------------------------------------------------
def test_an_install_makes_exactly_what_its_plan_said(world):
    end = world.installed()
    assert end["answer"]["here"] == {"web": "http://127.0.0.1:8080"}
    create = world.fake.argv_of("create")[0]
    line = " ".join(create)
    assert "--restart no" in line and "on-failure" not in line and "unless-stopped" not in line
    assert "-p 8080:8080/tcp" in line  # every address: no address before the port
    assert f"--memory {2 << 30}" in line and "-v liminal-jenkins-ci-home:/var/jenkins_home" in line
    assert "--label liminal=service" in line and "--label liminal.service=jenkins/ci" in line
    assert "--network liminal-jenkins-ci" in line and "--ip 10.77.1.10" in line
    assert "--network-alias controller.jenkins-ci.home.arpa" in line
    assert create[-1].endswith("@" + W.DIG)
    net = " ".join(world.fake.argv_of("network create")[0])
    assert "--subnet 10.77.1.0/24" in net and "trusted_host_interfaces=eth0" in net and "lim-" in net
    assert len(world.fake.networks["liminal-jenkins-ci"]["options"]["com.docker.network.bridge.name"]) <= 15
    assert world.firewall.elevations == 1 and world.firewall.ran[0][0]["kind"] == "route"
    assert world.wsl.asked == [("hold", "Liminal-Ubuntu")]
    for never in ("--privileged", "--cap-add", "--network host", "docker.sock", "nat-unprotected", "docker0"):
        assert all(never not in " ".join(c["argv"]) for c in world.fake.calls)


def test_a_port_kept_on_this_machine_binds_loopback_alone(world):
    world.grant()
    end = world.carry("install", spec_=W.spec(lan=False))
    assert end["ok"]
    assert "-p 127.0.0.1:8080:8080/tcp" in " ".join(world.fake.argv_of("create")[0])


def test_publishing_to_your_network_asks_accept_lan(world):
    world.grant()
    plan = world.plan()
    words = world.page("standin-host", "plan_words", plan["plan"])
    assert "accept_lan" in [a["name"] for a in words["accepts"]]
    with pytest.raises(Refusal) as e:
        world.page("standin-host", "approve_plan", plan["plan"])
    assert e.value.accept == "accept_lan"


def test_apply_refuses_before_any_change_while_the_firewalls_plan_waits(world):
    world.grant()
    plan = world.plan()
    world.page("standin-host", "approve_plan", plan["plan"], True)  # the container plugin's alone
    before = len(world.fake.changes())
    with pytest.raises(Refusal, match="its network is not approved"):
        world.jenkins.call("apply_plan", plan["plan"])
    assert len(world.fake.changes()) == before == 0


def test_apply_refuses_when_the_facts_changed_since_the_approval(world):
    world.grant()
    plan = world.plan()
    world.approve_all(plan)
    world.fake.volumes["liminal-jenkins-ci-home"] = {"labels": {"liminal": "volume", "liminal.service": "jenkins/ci"},
                                                     "files": {}}
    with pytest.raises(Refusal, match="not what is there now"):
        world.jenkins.call("apply_plan", plan["plan"])
    assert world.fake.changes() == []


# -- secrets, with a canary value -----------------------------------------------------------------------------------------
def test_a_secret_travels_by_environment_alone_and_is_masked_everywhere(world):
    world.grant()
    s = W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": "ADMIN_PASSWORD"}])
    plan = world.plan(spec_=s)
    words = world.page("standin-host", "plan_words", plan["plan"])
    assert "accept_kept_secret" in [a["name"] for a in words["accepts"]]
    world.approve_all(plan)
    work = world.jenkins.call("apply_plan", plan["plan"])["work"]
    end = world.wait(work)
    assert end["ok"], end
    create = next(c for c in world.fake.calls if c["key"] == "create")
    assert "ADMIN_PASSWORD" in create["argv"] and W.SECRET not in " ".join(create["argv"])
    assert create["env"]["ADMIN_PASSWORD"] == W.SECRET and create["env"]["WSLENV"] == "ADMIN_PASSWORD/u"
    container = world.fake.containers["liminal-jenkins-ci-controller"]
    assert W.SECRET not in json.dumps(container["labels"])
    world.fake.logs["liminal-jenkins-ci-controller"] = [f"2026-11-25T10:00:00Z the password is {W.SECRET}"]
    logs = world.jenkins.call("hosted_logs", "jenkins/ci")
    said = json.dumps([plan, words, end, logs, world.jenkins.call("hosted", "jenkins/ci"),
                       world.page("standin-host", "status")])
    assert W.SECRET not in said and "<hidden>" in json.dumps(logs)
    others = [c for c in world.fake.calls if c["key"] != "create"]
    assert all(W.SECRET not in json.dumps({"argv": c["argv"], "env": c["env"]}) for c in others)


def test_a_secret_unset_another_plugins_or_held_in_a_setting_is_refused(world):
    world.grant()
    with pytest.raises(Refusal, match="not set"):
        world.plan(spec_=W.spec(secrets=[{"variable": "JENKINS_TOKEN", "env": "T"}]))
    with pytest.raises(Refusal, match="holds a secret's value"):
        world.plan(spec_=W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": "P"}],
                                env={"OPTS": f"-Dpw={W.SECRET}"}))
    with pytest.raises(Refusal, match="seed a hash"):
        world.plan(spec_=W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": "P"}],
                                seeds=[{"volume": "home", "path": "p.txt", "text": W.SECRET}]))
    from liminal_libs.sources.keys import KeyVar

    world.gocd.keys = (KeyVar("JENKINS_SHARED_KEY"),)
    world.login.env["JENKINS_SHARED_KEY"] = "abcd-value"
    with pytest.raises(Refusal, match="gocd's pair"):
        world.plan(spec_=W.spec(secrets=[{"variable": "JENKINS_SHARED_KEY", "env": "K"}]))


# -- ports ----------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("port, words", [(8775, "Liminal's platform page"), (9775, "Linux suite's pages")])
def test_the_apps_pages_are_never_a_services(world, port, words):
    world.grant()
    with pytest.raises(Refusal, match=words):
        world.plan(spec_=W.spec(host=port))


def test_another_services_a_model_servers_a_programs_and_windows_reserved_ports_are_refused(world, tmp_path):
    world.installed()
    with pytest.raises(Refusal, match="the service jenkins/ci"):
        world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd"), who=world.gocd) if world.host.granted("gocd", "x") else \
            (world.page("standin-host", "grant_service", "gocd", "wsl-ubuntu"),
             world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd"), who=world.gocd))
    world.holders[8090] = ["java.exe (pid 4242), reachable from every address"]
    with pytest.raises(Refusal, match="held here by java.exe"):
        world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd", host=8090), who=world.gocd)
    world.host.excluded_ranges = lambda: [(49900, 50099)]
    with pytest.raises(Refusal, match="Windows keeps for Hyper-V and WSL"):
        world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd", host=50000), who=world.gocd)

    from liminal_libs.machines.plugin import MachinePlugin

    class Models(MachinePlugin):
        name, title, about, api, order = "ollama", "Ollama", "a stand-in model server", "2.2", 995
        HOOKS = (*MachinePlugin.HOOKS, "serving")
        READ_HOOKS = SERVICE_HOOKS = ("serving",)  # as ModelServer declares it (closed by default, 1.107.0)

        def serving(self, name=""):
            return {"plugin": "ollama", "title": "Ollama", "instances": [{"name": "main", "port": 11434, "local": True}]}
    world.app.attach(Models())
    with pytest.raises(Refusal, match="Ollama's model server"):
        world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd", host=11434), who=world.gocd)


# -- the data ---------------------------------------------------------------------------------------------------------------
def test_remove_keeps_the_data_and_install_again_finds_it_unseeded(world):
    world.grant()
    seeded = W.spec(seeds=[{"volume": "home", "path": "config.xml", "text": "<config/>", "mode": 0o640}])
    assert world.carry("install", spec_=seeded)["ok"]
    files = world.fake.volumes["liminal-jenkins-ci-home"]["files"]
    assert files == {"config.xml": b"<config/>"}
    assert world.fake.volumes["liminal-jenkins-ci-home"]["owners"]["config.xml"][0] == 1000
    assert world.carry("remove")["ok"]
    assert "liminal-jenkins-ci-home" in world.fake.volumes
    assert not world.fake.argv_of("volume rm") and all("-v" not in a[2:] for a in world.fake.argv_of("rm"))
    plan = world.plan(spec_=seeded)
    assert "from before" in plan["words"]
    world.approve_all(plan)
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert end["ok"] and len([c for c in world.fake.calls if c["key"] == "cp" and c["stdin"]]) == 1


def test_a_removal_keeps_the_engines_log_of_each_container_first(world, tmp_path):
    """T47 review M4 (the user: "Keep all logs until an agent analyzes them"): `docker rm` deletes what the engine
    logged of a container; before each removal all of it is written to the platform's logs/containers/ (a new file,
    every secret hidden as on the page), and the work says where. Undone, the log is gone with the container."""
    world.grant()
    s = W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD", "env": "ADMIN_PASSWORD"}])
    assert world.carry("install", spec_=s)["ok"]
    world.fake.logs["liminal-jenkins-ci-controller"] = [
        "2026-11-25T10:00:00Z started", f"2026-11-25T10:00:01Z the password is {W.SECRET}", "2026-12-04T09:00:00Z ended"]
    end = world.carry("remove")
    assert end["ok"], end
    kept = list((tmp_path / "logs" / "containers").iterdir())
    assert len(kept) == 1 and kept[0].name.startswith("liminal-jenkins-ci-controller.") and kept[0].suffix == ".log"
    text = kept[0].read_text(encoding="utf-8")
    assert text.splitlines() == ["2026-11-25T10:00:00Z started", "2026-11-25T10:00:01Z the password is <hidden>",
                                 "2026-12-04T09:00:00Z ended"]
    assert W.SECRET not in text and f"log kept in {kept[0]}" in " ".join(end["lines"])
    assert ["logs", "--timestamps", "liminal-jenkins-ci-controller"] in [a[-3:] for a in world.fake.argv_of("logs")]


@pytest.fixture
def log_records(tmp_path, monkeypatch):
    """The records this process writes, read from a folder of the test's own (pinned); its Terminal ended after."""
    from liminal_libs import logbook

    logbook.terminal_end(2.0)
    where = tmp_path / "log-records"
    monkeypatch.setenv("LIMINAL_LOG_DIR", str(where))
    monkeypatch.setenv("LIMINAL_LOG_PINNED", "1")
    logbook.terminal_start(logbook.Identity("app-t37b", "app"))

    def read() -> list[dict]:
        assert logbook.flush(2.0)
        rows = [json.loads(x) for p in sorted(where.rglob("*.jsonl"))
                for x in p.read_text(encoding="utf-8").splitlines()]
        return [r for r in rows if "seq" in r]
    yield read
    logbook.terminal_end(2.0)


NONE_DRIVER = "Error response from daemon: configured logging driver does not support reading"  # Docker's words
NO_SPACE = "Error response from daemon: write /var/lib/docker/tmp: no space left on device"
HELD = ("hold", "Liminal-Ubuntu")
LET_GO = ("let_go", "Liminal-Ubuntu")
WALL = 1796416256.0  # 2026-12-04T20:30:56Z: a work's UTC second, fixed where a test names it
STAMP = "20261204T203056Z"


@pytest.fixture(autouse=True)
def sizing_told(monkeypatch):
    """1.116.4: a log read for its size before a work's first change (DockerRuntime.log_size) and its keeping are the
    same `docker logs --timestamps`; the stand-in docker is told which one runs (`sizing`), so that a test can fail the
    keeping alone (_logs_fail's `full`: a log checked, then not kept)."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    real = DockerRuntime.log_size

    def log_size(self, container, line=None):
        setattr(self._runner, "sizing", True)
        try:
            return real(self, container, line=line)
        finally:
            setattr(self._runner, "sizing", False)
    monkeypatch.setattr(DockerRuntime, "log_size", log_size)


def _logs_fail(world, words, names=None, full=False):
    """`docker logs` fails in `words` for the containers `names` (every one when None); `full`: only the read that
    keeps it, not the one for its size before a work's first change, as a log that is checked and then cannot be read
    (too large, too slow) or kept."""
    def before(args):
        if (names is None or args[-1] in names) and (not full or not getattr(world.fake, "sizing", False)):
            world.fake.fail["logs"] = words
        else:
            world.fake.fail.pop("logs", None)
    world.fake.before["logs"] = before


def _approved(world, action, spec_=None, options=None, no_log=False) -> dict:
    """A plan approved by its plan_words' approve_args (accept_no_log among them where it asks it), not applied."""
    plan = world.plan(action, spec_=spec_, options=options)
    yes = {**standins.ACCEPTS_ALL, C.ACCEPT_NO_LOG: no_log}
    for a in plan["approve"]:
        words = world.page(a["plugin"], "plan_words", a["plan"])
        needed = {x["name"] for x in words["accepts"]}
        order = words.get("approve_args") or standins._ACCEPT_ORDER[a["plugin"] == "standin-host"]
        world.page(a["plugin"], "approve_plan", a["plan"], *[yes.get(k, False) if k in needed else False
                                                             for k in order])
    return plan


def _carry_with(world, action, spec_=None, options=None, no_log=False):
    """A plan carried out, approved by its plan_words' approve_args (accept_no_log among them where it asks it)."""
    plan = _approved(world, action, spec_=spec_, options=options, no_log=no_log)
    return world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])


def _states(world) -> dict:
    return {k: (v["state"], v["image"][-4:]) for k, v in sorted(world.fake.containers.items())}


def _no_log_asked(world, action, **named) -> list[str]:
    return [a["name"] for a in world.plan(action, **named)["accepts"] if a["name"] == C.ACCEPT_NO_LOG]


def _no_log_words(world, action, **named) -> str:
    return next((a["words"] for a in world.plan(action, **named)["accepts"] if a["name"] == C.ACCEPT_NO_LOG), "")


def _kept_logs(world) -> dict[str, str]:
    """The kept logs of containers: {file name: its text}."""
    folder = world.host._log_folder()
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*.log"))} if folder.exists() else {}


@pytest.mark.parametrize("how", ["no log given", "not kept", "no room"])
def test_a_log_that_cannot_be_kept_refuses_remove_before_anything_is_stopped(world, tmp_path, log_records, monkeypatch,
                                                                            how):
    """1.116.3 (the T37 security review's M5, question 2; the T37b review's M2, P6 and P7): where the runtime reads a
    container's log (DockerRuntime), one that cannot be given or kept now (`docker logs` fails, its folder cannot be
    made, its drive is full) refuses Remove… before its first change: the container still runs, its WSL hold is kept,
    said in a `warn` record, the work's lines and its result, which name the way on. Undone (no check before the
    first change), the container is stopped and left so."""
    world.installed()
    if how == "no log given":
        world.fake.fail["logs"] = "Error response from daemon: an engine fault"
    elif how == "not kept":
        (tmp_path / "logs").mkdir(exist_ok=True)
        (tmp_path / "logs" / "containers").write_text("a file where the folder would be", encoding="utf-8")
    else:
        from liminal_libs.machines import containerhost

        monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 4096)
    world.fake.calls.clear()
    end = world.carry("remove")
    assert not end["ok"], end
    assert _states(world) == {CONTROLLER: ("running", "aaaa")} and world.fake.changes() == []
    assert world.wsl.asked == [HELD]  # it runs: still held up
    said = end["answer"]["said"]
    assert said.startswith(f"nothing of jenkins/ci is changed: this work would remove {CONTROLLER}, its log cannot be "
                           "kept now: ")
    assert said.endswith("Plan it again to be asked whether to remove it without its log, or keep its log yourself "
                         f"first (`docker logs {CONTROLLER}`)") and said in end["lines"]
    warned = [r for r in log_records() if r["level"] == "warn" and "this work would remove" in r["msg"]]
    assert len(warned) == 1 and warned[0]["fields"] == {"container": CONTROLLER, "removed": False}
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d", warned[0]["at"])


def test_its_next_plan_asks_accept_no_log_once_and_removes_it_without_its_log(world, log_records):
    """1.116.3 (the T37b review's M1, answered as recommended: (b)): after a removal refused for its log, the next plan
    that would remove the container asks accept_no_log, named in approve_args after accept_build; refused until it is
    given, and with it the container is removed, said in a `warn` record. 1.116.4: its words name the container's id,
    the accept holding for that container alone. Undone (no such accept), it can never be removed inside Liminal."""
    world.installed()
    world.fake.fail["logs"] = "Error response from daemon: an engine fault"
    assert _no_log_asked(world, "remove") == []
    assert not world.carry("remove")["ok"]
    plan = world.plan("remove")
    asked = [a for a in plan["accepts"] if a["name"] == C.ACCEPT_NO_LOG]
    cid = world.fake.containers[CONTROLLER]["id"]
    assert len(asked) == 1 and asked[0]["title"] == "Remove without its log?"
    assert asked[0]["words"] == (
        f"{CONTROLLER}'s log could not be kept (its log cannot be kept now: its engine did not give its log: Error: "
        f"Error response from daemon: an engine fault; its id {cid[:12]}): this plan removes it, and what its engine "
        "logged of it is deleted with it, not kept. The accept holds for that container alone, never for another of "
        "its name")
    words = world.page("standin-host", "plan_words", plan["plan"])
    assert words["approve_args"][-2:] == [C.ACCEPT_BUILD, C.ACCEPT_NO_LOG]
    with pytest.raises(Refusal, match="this plan removes it, and what its engine logged of it is deleted with it"):
        world.page("standin-host", "approve_plan", plan["plan"], *[k != C.ACCEPT_NO_LOG for k in words["approve_args"]])
    end = _carry_with(world, "remove", no_log=True)
    assert end["ok"], end
    assert world.fake.containers == {}
    said = [x for x in end["lines"] if "removed without its log, as you accepted" in x]
    assert said == [f"{CONTROLLER} removed without its log, as you accepted: its engine did not give its log: Error: "
                    "Error response from daemon: an engine fault"]
    warned = [r for r in log_records() if "as you accepted" in r["msg"]]
    assert len(warned) == 1 and warned[0]["level"] == "warn"
    assert warned[0]["fields"] == {"container": CONTROLLER, "removed": True, "log_kept": False, "accepted": True}
    assert world.host._svc.unkept == {}


def test_a_log_driver_that_keeps_nothing_to_read_loses_nothing_and_removes(world, log_records):
    """1.116.3 (the T37b review's M1, answered as recommended: (c); P2 and P6): a log driver that keeps nothing to read
    (Docker's "configured logging driver does not support reading") loses nothing when its container goes: Remove…
    removes it, said in an `info` record; a failed update's undo removes its new container and names the one before
    back. Undone (read as a log not given), Remove… is refused at every try."""
    world.installed()
    world.fake.fail["logs"] = NONE_DRIVER
    _never_answers(world)
    end = world.carry("update", spec_=W.newer())
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert f"undone: the new {CONTROLLER} removed" in end["lines"]
    world.host.out.health = lambda h, p, path: True
    end = world.carry("remove")
    assert end["ok"], end
    assert world.fake.containers == {}
    assert (f"{CONTROLLER} removed: its engine keeps nothing of its output to read (Error: {NONE_DRIVER}), so no log "
            "was lost") in end["lines"]
    told = [r for r in log_records() if "keeps nothing of its output" in r["msg"]]
    assert len(told) == 2 and {r["level"] for r in told} == {"info"}
    assert told[-1]["fields"] == {"container": CONTROLLER, "removed": True, "log_kept": False,
                                  "engine_keeps_none": True}
    assert _kept_logs(world) == {}  # the engine's own words of a log it keeps none of are no kept log


def test_a_remove_refused_after_its_stop_starts_again_what_it_stopped_or_lets_the_hold_go(world):
    """1.116.3 (the T37b review's M2, P7): a log checked before the work, then not read (too large, too slow), stops
    the removal after the stop: what it stopped starts again (as it was: still held up); where that cannot start, the
    WSL hold is let go, nothing of the service running. Undone, it is left stopped and Liminal-Ubuntu held up."""
    world.installed()
    _logs_fail(world, NO_SPACE, full=True)
    end = world.carry("remove")
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert f"{CONTROLLER} started again: nothing of jenkins/ci was changed" in end["lines"]
    assert world.wsl.asked == [HELD]
    world.fake.fail["start"] = "the engine starts nothing now"
    world.host._svc.unkept.clear()  # (as after a restart of the platform: no accept_no_log is asked)
    end = world.carry("remove")
    assert not end["ok"] and _states(world) == {CONTROLLER: ("exited", "aaaa")}
    assert world.wsl.asked == [HELD, LET_GO]


def test_a_container_another_hand_removed_meanwhile_is_said_gone(world):
    """1.116.3 (the T37b review's n4): a container removed by another hand after its check and before its log is read
    is said gone, and Remove… ends; never "not removed". Undone, Remove… is refused for a container that is not
    there."""
    world.installed()

    def gone(args):
        if "--timestamps" in args and not getattr(world.fake, "sizing", False):
            world.fake.containers.pop(CONTROLLER, None)
    world.fake.before["logs"] = gone
    end = world.carry("remove")
    assert end["ok"], end
    assert f"{CONTROLLER} is not there any more: nothing to remove" in end["lines"]
    assert world.host._svc.unkept == {}


def test_a_failed_updates_new_container_whose_log_is_not_kept_is_named_aside(world):
    """1.116.3 (the T37b review's M2, P1; a full disk fails the update and the keeping of its log alike): the undo
    names the new container aside (1.116.4: …-failed-<its UTC second>), stopped, its log with it, and names the one
    before back and starts it: the service runs as before. 1.116.4 (the T37b verify's K23): its log not kept is
    remembered by its id, which the rename keeps, so Remove… asks accept_no_log for it under its new name, and for it
    alone (never for the one before, named back under the name it had). Undone (remembered by its name), Remove… asks
    it for the one before, and the one set aside is removed with no accept."""
    world.installed()
    world.host.out.wall = lambda: WALL
    before_id = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER})
    end = world.carry("update", spec_=W.newer())
    assert not end["ok"]
    failed = C.failed_name("jenkins/ci", "controller", STAMP)
    assert failed == f"{CONTROLLER}-failed-{STAMP}"
    assert _states(world) == {CONTROLLER: ("running", "aaaa"), failed: ("exited", "bbbb")}
    assert world.fake.containers[CONTROLLER]["id"] == before_id
    assert (f"undone: {CONTROLLER} named {failed}, stopped, its log kept with it, so that the one before takes its "
            "name back. Remove… removes it (its plan asks whether to remove it without its log)") in end["lines"]
    assert f"undone: {BEFORE} named back {CONTROLLER} and started as it was" in end["lines"]
    row = world.host.hosted("jenkins/ci")
    assert row["state"] == "running" and [p["container"] for p in row["failed"]] == [failed]
    world.host.out.health = lambda h, p, path: True
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    words = _no_log_words(world, "remove")
    assert words.startswith(f"{failed}'s log could not be kept (") and CONTROLLER + "'s log" not in words
    assert f"its id {world.fake.containers[failed]['id'][:12]})" in words
    assert _carry_with(world, "remove", no_log=True)["ok"] and world.fake.containers == {}


def test_a_second_failed_update_names_its_new_container_aside_under_a_free_name(world):
    """1.116.4 (T37c, the T37b verify's PB): a second update that fails the same way while one is set aside names its
    own new container aside under a name of its own (…-failed-<its UTC second>, -2 where that one is taken) and the one
    before back: the service runs, and every log is kept with its container. Undone (one name for every aside), the
    second undo cannot name its new container aside ("Conflict"), and the service is left down with three
    containers."""
    world.installed()
    world.host.out.wall = lambda: WALL
    _never_answers(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER})
    assert not world.carry("update", spec_=W.newer())["ok"]
    assert _no_log_asked(world, "update", spec_=_third()) == []  # an update removes neither the current nor the aside
    end = world.carry("update", spec_=_third())
    assert not end["ok"]
    first, second = C.failed_name("jenkins/ci", "controller", STAMP), C.failed_name("jenkins/ci", "controller",
                                                                                     f"{STAMP}-2")
    assert _states(world) == {CONTROLLER: ("running", "aaaa"), first: ("exited", "bbbb"), second: ("exited", "cccc")}
    assert f"undone: {CONTROLLER} named {second}, stopped, its log kept with it, so that the one before takes its " \
           "name back. Remove… removes it (its plan asks whether to remove it without its log)" in end["lines"]
    row = world.host.hosted("jenkins/ci")
    assert row["state"] == "running" and sorted(p["container"] for p in row["failed"]) == [first, second]
    assert world.plan("update", spec_=W.newer())["plan"]  # the next update is planned over it
    world.host.out.health = lambda h, p, path: True
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    asked = _no_log_words(world, "remove")
    assert first in asked and second in asked
    assert _carry_with(world, "remove", no_log=True)["ok"] and world.fake.containers == {}


def test_an_accept_for_one_container_never_covers_a_new_one_of_its_name(world, monkeypatch):
    """1.116.4 (T37c, the T37b verify's PC and PD): after a Remove… refused for its log, plans that remove no current
    container (Start…, Restart…, Update…, Stop…) ask no accept_no_log and are approved without it; an Update… whose
    new container fails and cannot keep its log names it aside with its log, never removes it under an accept given
    for the one before. An accept_no_log is bound to the container's id: one approved for it, applied after another
    container took its name, refuses the new one's removal without its log. Undone (the accept by name), the update
    asks it and removes its new container without its log, and the Remove… removes the new container without it."""
    from liminal_libs.machines import containerhost

    world.installed()
    world.host.out.wall = lambda: WALL
    # (1.116.5: refused for its engine's words, which stay remembered: one refused for room alone is let go once the
    # room is there, the T37c review's n5)
    _logs_fail(world, "Error response from daemon: an engine fault", names={CONTROLLER})
    assert not world.carry("remove")["ok"]
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 1 << 40)
    for act, named in (("start", {}), ("restart", {}), ("stop", {}), ("update", {"spec_": W.newer()})):
        assert _no_log_asked(world, act, **named) == [], act
    _never_answers(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER}, full=True)
    end = _carry_with(world, "update", spec_=W.newer(), no_log=True)
    assert not end["ok"]
    failed = C.failed_name("jenkins/ci", "controller", STAMP)
    assert _states(world) == {CONTROLLER: ("running", "aaaa"), failed: ("exited", "bbbb")}
    assert not [x for x in end["lines"] if "as you accepted" in x]
    # an accept approved for the container there, applied after another one took its name
    world.host.out.health = lambda h, p, path: True
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    asked = _no_log_words(world, "remove")  # the one refused first, and the one set aside: by their ids
    assert f"{CONTROLLER}'s log could not be kept (" in asked and f"{failed}'s log could not be kept (" in asked
    plan = _approved(world, "remove", no_log=True)
    world.fake.containers[CONTROLLER]["id"] = "e" * 64  # another container under its name, the same as seen
    _logs_fail(world, NO_SPACE, names={CONTROLLER}, full=True)
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert not end["ok"]
    assert CONTROLLER in world.fake.containers and not [x for x in end["lines"] if
                                                        f"{CONTROLLER} removed without its log" in x]
    assert end["answer"]["said"].startswith(f"{CONTROLLER} is not removed: its engine did not give its log")


def test_a_start_accepted_for_the_older_previous_never_removes_another_of_its_name(world):
    """1.116.4 (T37c, the T37b verify's PD): the accept_no_log a Start… asks for the older …-previous its update could
    not remove is bound to that container's id: applied after another container took its name, whose log cannot be
    kept either, that one is not removed without its log (said; the update stays guarded). Undone (an accept taken
    for any container of its plan), it is removed without its log."""
    _updated(world)
    _logs_fail(world, NO_SPACE, names={PREVIOUS}, full=True)
    assert _carry_with(world, "update", spec_=_third())["ok"]
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE, PREVIOUS]
    plan = _approved(world, "start", no_log=True)
    world.fake.containers[PREVIOUS]["id"] = "e" * 64  # another container under its name, the same as seen
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert PREVIOUS in world.fake.containers and not [x for x in end["lines"] if "as you accepted" in x]
    assert [x for x in end["lines"] if x.startswith(f"{PREVIOUS} is not removed: its engine did not give its log")]


def test_a_two_part_remove_on_a_full_drive_asks_for_both_in_one_refusal(world, monkeypatch, log_records):
    """1.116.4 (T37c, the T37b verify's PA): the check before the first change names every container whose log cannot
    be kept, in one refusal, so the next plan asks accept_no_log for all of them: two plans, not one a container.
    Undone (it stops at the first), the next plan asks for one, and a third is needed."""
    from liminal_libs.machines import containerhost

    world.grant()
    assert world.carry("install", spec_=_with_agent())["ok"]
    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 4096)
    end = world.carry("remove")
    assert not end["ok"] and sorted(world.fake.containers) == [AGENT, CONTROLLER]
    said = end["answer"]["said"]
    assert said.startswith("nothing of jenkins/ci is changed: this work would remove 2 containers whose logs cannot "
                           f"be kept now: {AGENT} (its log cannot be kept now: only 4,096 bytes are free on the drive")
    assert f"; {CONTROLLER} (its log cannot be kept now: only 4,096 bytes" in said
    assert said.endswith(f"(`docker logs {AGENT}`, `docker logs {CONTROLLER}`)")
    warned = [r for r in log_records() if r["level"] == "warn" and "this work would remove 2" in r["msg"]]
    assert sorted(r["fields"]["container"] for r in warned) == [AGENT, CONTROLLER]
    asked = _no_log_words(world, "remove")
    assert asked.startswith(f"{AGENT}'s log could not be kept (")
    assert f"; {CONTROLLER}'s log could not be kept (" in asked
    end = _carry_with(world, "remove", no_log=True)
    assert end["ok"], end
    assert world.fake.containers == {}


def test_the_check_asks_room_for_every_logs_size_not_a_fixed_mib(world, monkeypatch):
    """1.116.4 (T37c, the T37b verify's PE): the check before an Expose…'s first change reads each part's log for its
    size and asks room for all of them together, with 1 MiB to spare: a log larger than the room left refuses the
    Expose… with nothing stopped or made again. Undone (a fixed 1 MiB), it passes the check, and the second part's log
    then cannot be written."""
    from liminal_libs.machines import containerhost

    world.grant()
    s = _with_agent()
    for p in s["parts"]:
        for port in p.get("ports") or []:
            port["lan"] = False
    assert world.carry("install", spec_=s)["ok"]
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.000000000Z " + "c" * 99] * 100  # 13,100 bytes
    world.fake.logs[AGENT] = ["2026-12-04T10:00:00.000000000Z " + "a" * 99] * 20_000  # 2,620,000 bytes
    room = containerhost.LOG_ROOM + 2_000_000
    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: room)
    world.fake.calls.clear()
    end = world.carry("expose", options={"lan": True})
    assert not end["ok"]
    assert world.fake.changes() == []
    assert _states(world) == {AGENT: ("running", "dddd"), CONTROLLER: ("running", "aaaa")}
    said = end["answer"]["said"]
    assert said.startswith("nothing of jenkins/ci is changed: this work would remove 2 containers whose logs cannot "
                           f"be kept now: {CONTROLLER} (its log cannot be kept now: only {room:,} bytes are free on "
                           "the drive")
    spare = containerhost.LOG_ROOM + 2 * containerhost.LOG_SLACK
    assert f"where their 2,633,100 and {spare:,} to spare are needed" in said
    assert _kept_logs(world) == {}


def test_a_two_part_expose_whose_log_cannot_be_kept_after_the_check_is_never_half_made(world):
    """1.116.4 (T37c, the T37b verify's PE): an Expose… keeps every part's log, each stopped, before it makes any part
    again; one checked and then not kept refuses it with both parts as they were (started again, held up), no part
    made again. Undone (each part's log kept as it is made again), the controller is made again but not started and
    the agent is left stopped."""
    world.grant()
    s = _with_agent()
    for p in s["parts"]:
        for port in p.get("ports") or []:
            port["lan"] = False
    assert world.carry("install", spec_=s)["ok"]
    ids = {k: v["id"] for k, v in world.fake.containers.items()}
    made = len(world.fake.argv_of("create"))
    _logs_fail(world, NO_SPACE, names={AGENT}, full=True)
    end = world.carry("expose", options={"lan": True})
    assert not end["ok"]
    assert _states(world) == {AGENT: ("running", "dddd"), CONTROLLER: ("running", "aaaa")}
    assert {k: v["id"] for k, v in world.fake.containers.items()} == ids  # none made again
    assert not world.fake.argv_of("rm") and len(world.fake.argv_of("create")) == made
    assert end["answer"]["said"].startswith(f"{AGENT} is not removed: its engine did not give its log")
    assert world.wsl.asked == [HELD]


def test_a_rollback_refused_for_a_log_starts_again_and_lets_go_where_it_cannot(world):
    """1.116.4 (T37c, the T37b verify's K25 and K26): a Roll back… whose log is checked and then not kept starts again
    what it stopped, nothing changed (still held up); where that cannot start, its WSL hold is let go. An engine that
    refuses the first removal in its swap does the same. Undone (none started again, or the hold kept), it is left
    stopped, or Liminal-Ubuntu held up with nothing running."""
    _updated(world)
    before = _states(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER}, full=True)
    end = world.carry("rollback")
    assert not end["ok"] and _states(world) == before
    assert f"{CONTROLLER} started again: nothing of jenkins/ci was changed" in end["lines"]
    assert world.wsl.asked == [HELD]
    world.fake.fail["start"] = "the engine starts nothing now"
    world.host._svc.unkept.clear()  # (as after a restart of the platform: no accept_no_log is asked)
    end = world.carry("rollback")
    assert not end["ok"] and world.fake.containers[CONTROLLER]["state"] == "exited"
    assert world.wsl.asked == [HELD, LET_GO]
    # the swap's own refusal: the engine refuses the current container's removal
    world.fake.fail.pop("start")
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    world.host._svc.unkept.clear()
    assert world.carry("start")["ok"] and world.wsl.asked == [HELD, LET_GO, HELD]
    world.fake.fail["rm"] = "the engine refuses to remove it"
    end = world.carry("rollback")
    assert not end["ok"] and _states(world) == before
    assert f"{CONTROLLER} started again: nothing of jenkins/ci was changed" in end["lines"]
    world.fake.fail["start"] = "the engine starts nothing now"
    end = world.carry("rollback")
    assert not end["ok"] and world.fake.containers[CONTROLLER]["state"] == "exited"
    assert world.wsl.asked == [HELD, LET_GO, HELD, LET_GO]


def test_a_two_part_rollback_checks_every_log_first_and_ends_when_asked_again(world):
    """1.116.3 (the T37b review's M2, P3): a Roll back… whose second part's log cannot be kept changes nothing (both
    still run the newer version). 1.116.4 (T37c): one checked and then not kept changes nothing either, every log
    being kept before anything is removed (both started again); Roll back… again (asking accept_no_log for the agent
    alone) ends it: both rolled back and running. Undone (each part swapped in turn), the controller is rolled back and
    the agent can never be."""
    _updated(world, _with_agent())
    newer = _states(world)
    _logs_fail(world, NO_SPACE, names={AGENT})
    end = world.carry("rollback")
    assert not end["ok"] and _states(world) == newer and end["answer"]["said"].startswith("nothing of jenkins/ci")
    world.fake.before.pop("logs")
    _logs_fail(world, NO_SPACE, names={AGENT}, full=True)
    world.host._svc.unkept.clear()  # (as after a restart of the platform: no accept_no_log is asked)
    end = world.carry("rollback")
    assert not end["ok"] and _states(world) == newer
    assert not world.fake.argv_of("rm")
    asked = _no_log_words(world, "rollback")
    assert asked.startswith(f"{AGENT}'s log could not be kept (") and f"{CONTROLLER}'s log" not in asked
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    end = _carry_with(world, "rollback", no_log=True)
    assert end["ok"], end
    assert _states(world) == {CONTROLLER: ("running", "aaaa"), AGENT: ("running", "dddd")}


def test_an_expose_checks_its_log_first_and_starts_again_what_it_stopped(world):
    """1.116.3 (the T37b review's M2, P4 and P8): an Expose… whose log cannot be kept changes nothing; one checked and
    then not kept starts again what it stopped, and where that cannot start, lets the WSL hold go. Undone, the
    container is left stopped and Liminal-Ubuntu held up."""
    world.grant()
    assert world.carry("install", spec_=W.spec(lan=False))["ok"]
    _logs_fail(world, NO_SPACE)
    world.fake.calls.clear()
    end = world.carry("expose", options={"lan": True})
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert not [c for c in world.fake.calls if c["key"] in ("stop", "rm")]
    world.fake.before.pop("logs")
    _logs_fail(world, NO_SPACE, full=True)
    world.host._svc.unkept.clear()  # (as after a restart of the platform: no accept_no_log is asked)
    end = world.carry("expose", options={"lan": True})
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert world.wsl.asked == [HELD]
    world.fake.fail["start"] = "the engine starts nothing now"
    world.host._svc.unkept.clear()
    end = world.carry("expose", options={"lan": True})
    assert not end["ok"] and _states(world) == {CONTROLLER: ("exited", "aaaa")}
    assert world.wsl.asked == [HELD, LET_GO]


def test_an_update_asks_for_the_older_previous_log_first_and_start_ends_one_it_could_not_remove(world):
    """1.116.3 (the T37b review's M1 and M2, P5 and P9): an update whose older …-previous log cannot be kept changes
    nothing (no backup made); one whose log is checked and then not kept answers and leaves three containers, and the
    next update is refused in true words naming Start…, whose plan asks accept_no_log and ends it. 1.116.4 (the T37b
    verify's K30): the refusal's words are said once, the line that follows them adding none of its own. Undone, the
    words say the new version was not seen to answer, and Start… never ends it."""
    _updated(world)
    before = _states(world)
    backups = sorted((world.host._backups_of("jenkins/ci")).iterdir())
    _logs_fail(world, NO_SPACE, names={PREVIOUS})
    end = world.carry("update", spec_=_third())
    assert not end["ok"] and _states(world) == before
    assert sorted(world.host._backups_of("jenkins/ci").iterdir()) == backups
    world.fake.before.pop("logs")
    _logs_fail(world, NO_SPACE, names={PREVIOUS}, full=True)
    world.host._svc.unkept.clear()  # (as after a restart of the platform: no accept_no_log is asked)
    end = _carry_with(world, "update", spec_=_third())
    assert end["ok"], end
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE, PREVIOUS]
    refusal = [x for x in end["lines"] if f"{PREVIOUS} is not removed:" in x]
    assert len(refusal) == 1 and refusal[0].startswith(f"{PREVIOUS} is not removed: its engine did not give its log")
    assert (f"the older {PREVIOUS} could not be removed, so {BEFORE} could not take its name. No update is planned "
            "over it until a Start… that ends healthy names it, or a Roll back… goes back to it") in end["lines"]
    with pytest.raises(Refusal) as e:
        world.plan("update", spec_=W.newer())
    assert f"{CONTROLLER} answered, but the older {PREVIOUS} could not be removed (" in str(e.value)
    assert "Start… it again: its plan asks whether to remove the older one without its log" in str(e.value)
    assert "was not seen to answer" not in str(e.value)
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    assert _no_log_asked(world, "start") == [C.ACCEPT_NO_LOG]
    assert _no_log_words(world, "start").startswith(f"{PREVIOUS}'s log could not be kept (")
    assert _carry_with(world, "start", no_log=True)["ok"]
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS]
    assert world.plan("update", spec_=W.newer())["plan"]


def test_an_undo_that_cannot_remove_what_it_made_for_its_log_says_it_once(world):
    """1.116.4 (T37c, the T37b verify's K31): an install whose new container fails and whose log cannot be kept leaves
    it stopped, said once: the refusal's own words, then that it is left as it is, stopped; never "could not be
    removed" wrapped around them. Undone, the refusal's words are said again inside a line of the undo's own."""
    world.grant()
    _never_answers(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER}, full=True)
    end = world.carry("install")
    assert not end["ok"]
    assert world.fake.containers[CONTROLLER]["state"] == "exited"
    assert f"{CONTROLLER} is left as it is, stopped" in end["lines"]
    assert len([x for x in end["lines"] if f"{CONTROLLER} is not removed:" in x]) == 1
    assert not [x for x in end["lines"] if "could not be removed:" in x]


def test_a_removal_streams_its_log_into_the_file_a_line_at_a_time_masked(world, monkeypatch):
    """1.116.4 (T37c; the T37b review's m3): `docker logs --timestamps` is streamed into the kept file through a pipe
    its runner writes to by `out=` (a named pipe or a FIFO: no file of it on a disk), never read whole: each line masked
    on its own, empty lines kept, its standard error after a line saying so, a last line without a line feed given
    one; where the runner takes `err=` its standard error comes through a pipe of its own too, and where its output
    and errors take turns each turn is marked. Undone (read whole into memory: full_logs), the read is refused here."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    def whole(self, container):
        raise AssertionError("read whole into memory")
    monkeypatch.setattr(DockerRuntime, "full_logs", whole)
    world.grant()
    assert world.carry("install", spec_=W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD",
                                                         "env": "ADMIN_PASSWORD"}]))["ok"]
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started", "", f"2026-12-04T10:00:01.2Z pw {W.SECRET}!",
                                   "2026-12-04T10:00:02.3Z ended"]
    world.fake.err_logs[CONTROLLER] = ["2026-12-04T10:00:00.5Z warn: slow", "", f"2026-12-04T10:00:03Z {W.SECRET}"]
    seen: list = []
    real = world.fake.__call__

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None):  # takes no err=: its errors given back
        if out and "logs" in argv:
            seen.append(out)
            # (a stat of a named pipe would open it: its name alone is looked at there)
            assert out.startswith("\\\\.\\pipe\\liminal-log-") if os.name == "nt" else Path(out).is_fifo()
        return real(argv, timeout, stdin=stdin, env=env, binary=binary, out=out)
    runner.sizing = False
    monkeypatch.setattr(world.host, "runtime_of", lambda t, _f=world.host.runtime_of: _swap(_f(t), runner))
    end = world.carry("remove")
    assert end["ok"], end
    assert len(seen) == 2  # its size, then its keeping
    (name, text), = _kept_logs(world).items()
    assert text == ("2026-12-04T10:00:00.1Z started\n\n2026-12-04T10:00:01.2Z pw <hidden>!\n"
                    "2026-12-04T10:00:02.3Z ended\n"
                    f"--- {CONTROLLER}: its standard error ---\n2026-12-04T10:00:00.5Z warn: slow\n\n"
                    "2026-12-04T10:00:03Z <hidden>\n")
    assert W.SECRET not in text and name.startswith(CONTROLLER + ".")


def _swap(rt, runner):
    rt._runner = runner
    return rt


def test_a_runner_that_takes_err_streams_both_and_marks_each_turn(world, tmp_path):
    """1.116.4: a runner that takes `err=` (the stand-in docker does) streams its standard error through a pipe of
    its own; where output and errors take turns, each turn is marked, and every line of both is kept once."""
    from liminal_libs.machines import containerhost
    from liminal_libs.machines.dockerruntime import DockerRuntime

    fake = standins.FakeDocker()
    rt = DockerRuntime(["docker"], fake)
    assert rt._takes("err") and not DockerRuntime(["docker"], lambda argv, timeout, **kw: (0, "", ""))._takes("err")
    fake.containers["c"] = {"id": "f" * 64, "name": "c"}
    fake.logs["c"] = ["o1", "", "o3"]
    fake.err_logs["c"] = ["e1", "e2"]
    got: list = []
    rt.stream_logs("c", lambda n, raw: got.append((n, raw)))
    assert sorted(got) == sorted([(1, b"o1\n"), (1, b"\n"), (1, b"o3\n"), (2, b"e1\n"), (2, b"e2\n")])
    w = containerhost._LogWriter(tmp_path, "c", lambda s: s.replace("2", "<2>"))
    for n, raw in [(2, b"early\n"), (1, b"o1\n"), (2, b"e2\n"), (1, b"last")]:
        w.line(n, raw)
    w.finish()
    assert w.path.read_text(encoding="utf-8") == ("--- c: its standard error ---\nearly\n--- c: its standard output "
                                                  "---\no1\n--- c: its standard error ---\ne<2>\n--- c: its standard "
                                                  "output ---\nlast\n")


def test_a_log_cut_short_for_room_keeps_what_was_written_and_refuses_the_removal(world, monkeypatch):
    """1.116.4 (T37c; m3): the room beside the kept logs is looked at as the log is written (before its first byte and
    every ROOM_EVERY bytes): once it runs short nothing more is written, what was is kept, closed with a line that says
    it is not whole, and the removal is refused (started again: nothing changed). Undone (no look as it is written),
    the log runs on past the room."""
    from liminal_libs.machines import containerhost

    world.installed()
    monkeypatch.setattr(containerhost, "ROOM_EVERY", 1000)
    world.fake.logs[CONTROLLER] = [f"2026-12-04T10:00:{i % 60:02d}.0Z line {i:05d} " + "x" * 60 for i in range(100)]
    looks = []

    def free(folder):  # room for the check (its 9,500 bytes and LOG_SLACK), then less at each look as it is written
        looks.append(1)
        if len(looks) <= 2:
            return containerhost.LOG_ROOM + containerhost.LOG_SLACK + 20_000
        return containerhost.LOG_ROOM + max(0, 3_000 - 1_000 * (len(looks) - 3))
    monkeypatch.setattr(containerhost, "_free_bytes", free)
    end = world.carry("remove")
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    (name, text), = _kept_logs(world).items()
    lines = text.splitlines()
    assert lines[-1].startswith(f"--- {CONTROLLER}: not whole here: its log could not be kept: only ")
    assert lines[-1].endswith("; its engine still holds all of it ---")
    kept = lines[:-1]
    assert 0 < len(kept) < 100 and kept == world.fake.logs[CONTROLLER][:len(kept)]  # its first lines, none skipped
    assert end["answer"]["said"].startswith(f"{CONTROLLER} is not removed: its log could not be kept: only ")
    assert any(x.startswith(f"{CONTROLLER}'s log is kept in part in ") for x in end["lines"])


def test_a_two_part_remove_keeps_every_log_before_it_removes_any(world):
    """1.116.4 (T37c): a Remove… keeps every container's log, each stopped, before it removes any: the second part's
    log checked and then not kept refuses it with both parts there and started again. Undone (each removed as its log
    is kept), the agent is removed and the controller is left stopped, the service half removed."""
    world.grant()
    assert world.carry("install", spec_=_with_agent())["ok"]
    _logs_fail(world, NO_SPACE, names={CONTROLLER}, full=True)
    end = world.carry("remove")
    assert not end["ok"]
    assert _states(world) == {AGENT: ("running", "dddd"), CONTROLLER: ("running", "aaaa")}
    assert not world.fake.argv_of("rm") and world.wsl.asked == [HELD]


def test_a_container_gone_before_its_size_is_read_is_no_refusal(world):
    """1.116.4: a container another hand removed before its log is read for its size is no longer the work's: an
    Expose… makes it again, said. Undone, the Expose… is refused for the log of a container that is not there."""
    world.grant()
    assert world.carry("install", spec_=W.spec(lan=False))["ok"]

    def gone(args):
        if getattr(world.fake, "sizing", False):
            world.fake.containers.pop(CONTROLLER, None)
    world.fake.before["logs"] = gone
    end = world.carry("expose", options={"lan": True})
    assert end["ok"], end
    assert world.fake.containers[CONTROLLER]["state"] == "running"


def test_the_engines_own_words_through_an_err_pipe_are_no_kept_log(world):
    """1.116.4: through a runner that takes `err=`, the engine's own words for a log driver that keeps nothing come on
    the pipe of its standard error: read from there (containers.NoLogToRead), and held until its output begins, so
    they are no kept log of their own. Undone (nothing held, or its words not read from that pipe), a file holding
    them is kept, or the container's removal is refused."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    world.installed()
    fake = world.fake
    fake.containers[CONTROLLER]["state"] = "exited"  # (stopped, as a work stops it before its removal)

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None, err=None):
        if "logs" in argv and out and err:
            open(out, "wb").close()
            with open(err, "wb") as f:
                f.write(f"Error: {NONE_DRIVER}\n".encode("utf-8"))
            return 1, b"", ""
        return fake(argv, timeout, stdin=stdin, env=env, binary=binary, out=out, err=err)
    rt = DockerRuntime(["docker"], runner)

    class Lines:
        def __init__(self):
            self.said = []

        def line(self, text):
            self.said.append(text)
    work = Lines()
    world.host._remove_kept(work, rt, CONTROLLER)
    assert CONTROLLER not in fake.containers
    assert work.said == [f"{CONTROLLER} removed: its engine keeps nothing of its output to read (Error: "
                         f"{NONE_DRIVER}), so no log was lost"]
    assert _kept_logs(world) == {}


def test_the_line_pipe_hands_on_each_line_and_drains_after_a_failure(tmp_path):
    """1.116.4: LinePipe: each line handed on as it comes (empty ones too, a last one without its line feed); after a
    failure of its line, the rest is read to its end and dropped, so a writer is never left waiting; a pipe nothing
    opens is ended by finish()."""
    from liminal_libs.machines.linepipe import LinePipe

    def written(path, data: bytes) -> bool:
        """`data` written into the pipe by a thread of its own, as a runner's command writes: whether it ended."""
        def write():
            with open(path, "wb") as f:
                f.write(data)
        th = threading.Thread(target=write, daemon=True)
        th.start()
        th.join(20)
        return not th.is_alive()

    got: list = []
    p = LinePipe(got.append)
    assert written(p.path, b"one\n\nthree\nlast")
    p.finish()
    assert got == [b"one\n", b"\n", b"three\n", b"last"] and p.size == 15 and p.error is None
    seen: list = []

    def fails(raw):
        seen.append(raw)
        raise OSError("no room")
    p = LinePipe(fails)
    assert written(p.path, b"x" * 100 + b"\n" + (b"y" * 1000 + b"\n") * 300)  # far more than the pipe holds
    p.finish()
    assert len(seen) == 1 and isinstance(p.failed, OSError) and p.size == 101 + 1001 * 300
    p = LinePipe(got.append)
    p.finish(5.0)
    assert p.error is None and not p._thread.is_alive()


def test_a_runtime_that_reads_no_log_removes_and_says_none_was_kept(world, log_records):
    """1.116.3 (the T37b review's m2 and m4): a runtime without `full_logs` (Incus, Kubernetes: their engines keep a
    log, Liminal keeps none of it yet) removes the container as before, and says so in the work's lines and an `info`
    record once it is removed (never before: one the engine refuses to remove is not recorded removed). A runtime
    that is no Runtime is read as one that reads none (never an AttributeError)."""
    from liminal_libs.machines.containerhost import Runtime

    class Incus(Runtime):
        mechanism = "incus"

        def __init__(self, refuses=False):
            self.removed, self.refuses = [], refuses

        def remove(self, container):
            if self.refuses:
                raise Refusal("the engine refuses")
            self.removed.append(container)

    class Bare:
        mechanism = "bare"

        def __init__(self):
            self.removed = []

        def remove(self, container):
            self.removed.append(container)

    class Lines:
        def __init__(self):
            self.said = []

        def line(self, text):
            self.said.append(text)

    rt, work = Incus(), Lines()
    world.host._remove_kept(work, rt, "liminal-gitea-main-app")
    assert rt.removed == ["liminal-gitea-main-app"]
    assert work.said == ["liminal-gitea-main-app removed with no log of it kept: Liminal keeps no log of incus's "
                         "containers yet, so what its engine logged of it went with it"]
    with pytest.raises(Refusal, match="the engine refuses"):
        world.host._remove_kept(Lines(), Incus(refuses=True), "liminal-gitea-main-db")
    bare = Bare()
    world.host._remove_kept(Lines(), bare, "liminal-gitea-main-web")
    assert bare.removed == ["liminal-gitea-main-web"]
    told = [r for r in log_records() if "no log of it kept" in r["msg"]]
    assert [r["fields"]["container"] for r in told] == ["liminal-gitea-main-app", "liminal-gitea-main-web"]
    assert told[0]["level"] == "info"
    assert told[0]["fields"] == {"container": "liminal-gitea-main-app", "removed": True, "log_kept": False}


def test_the_docker_runtime_tells_a_driver_that_keeps_none_from_a_log_not_given():
    """1.116.3: DockerRuntime.full_logs and logs_readable raise containers.NoLogToRead for Docker's words for a log
    driver that keeps nothing to read; any other failure is a log not given (None, or a refusal in the engine's
    words); logs_readable reads none of the log (`--tail 0`)."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    fake = standins.FakeDocker()
    rt = DockerRuntime(["docker"], fake)
    fake.fail["logs"] = NONE_DRIVER
    with pytest.raises(C.NoLogToRead):
        rt.full_logs("liminal-x-y")
    with pytest.raises(C.NoLogToRead):
        rt.logs_readable("liminal-x-y")
    fake.fail["logs"] = NO_SPACE
    assert rt.full_logs("liminal-x-y") is None
    with pytest.raises(RuntimeError, match="its engine does not give its log: Error: Error response from daemon"):
        rt.logs_readable("liminal-x-y")
    assert fake.calls[-1]["argv"][-3:] == ["--tail", "0", "liminal-x-y"]

def test_delete_data_asks_accept_data_always_and_refuses_while_containers_use_it(world):
    world.installed()
    with pytest.raises(Refusal, match="plan its Remove first"):
        world.plan("delete_data")
    world.carry("remove")
    plan = world.plan("delete_data", options={"backups": "keep"})
    assert plan["danger"] and "accept_data" in [a["name"] for a in plan["accepts"]]
    with pytest.raises(Refusal) as e:
        world.page("standin-host", "approve_plan", plan["plan"])
    assert e.value.accept == "accept_data"
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert "liminal-jenkins-ci-home" not in world.fake.volumes


def test_forget_volume_is_asked_twice_and_never_while_used(world):
    world.installed()
    with pytest.raises(Refusal, match="is used by"):
        world.page("standin-host", "forget_volume", "wsl-ubuntu", "liminal-jenkins-ci-home", True)
    world.carry("remove")
    with pytest.raises(Refusal) as e:
        world.page("standin-host", "forget_volume", "wsl-ubuntu", "liminal-jenkins-ci-home")
    assert e.value.accept == "accept_data"
    with asking.asking("jenkins"), pytest.raises(Refusal, match="from its page alone"):
        world.host.forget_volume("wsl-ubuntu", "liminal-jenkins-ci-home", True)
    assert world.page("standin-host", "forget_volume", "wsl-ubuntu", "liminal-jenkins-ci-home", True)["ok"]


def test_an_update_backs_up_before_it_stops_and_keeps_the_previous(world, tmp_path):
    world.installed()
    world.fake.volumes["liminal-jenkins-ci-home"]["files"]["jobs.xml"] = b"<jobs/>"
    end = world.carry("update", spec_=W.newer())
    assert end["ok"], end
    keys = [c["key"] for c in world.fake.calls]
    first_run = keys.index("run")
    assert first_run < keys.index("stop") and keys.index("pull", first_run) > first_run
    backups = list((tmp_path / "containers" / "backups" / "jenkins-ci").rglob("home.tar"))
    assert len(backups) == 1 and backups[0].stat().st_size > 0
    assert "liminal-jenkins-ci-controller-previous" in world.fake.containers
    assert world.fake.containers["liminal-jenkins-ci-controller"]["image"].endswith("b" * 64)


def test_an_unhealthy_update_is_undone_in_order(world):
    world.installed()
    world.fake.exits_on_start["liminal-jenkins-ci-controller"] = 1
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False
    lines = " ".join(end["lines"])
    assert "undone: the new liminal-jenkins-ci-controller removed" in lines
    assert "named back liminal-jenkins-ci-controller and started" in lines and "its backup is" in lines
    c = world.fake.containers["liminal-jenkins-ci-controller"]
    assert c["image"].endswith(W.DIG) and "liminal-jenkins-ci-controller-previous" not in world.fake.containers


def test_an_image_without_tar_asks_accept_no_backup(world):
    world.installed()
    plan = world.plan("update", spec_=W.newer(W.spec(tar=False)))
    assert "accept_no_backup" in [a["name"] for a in plan["accepts"]]


def test_a_failure_mid_install_removes_what_it_made_and_keeps_the_volume(world):
    world.grant()
    world.fake.fail["start"] = "port is already allocated"
    end = world.carry("install")
    assert end["ok"] is False
    assert "liminal-jenkins-ci-controller" not in world.fake.containers
    assert "liminal-jenkins-ci-home" in world.fake.volumes and world.fake.images
    assert any("undone" in line for line in end["lines"])


# -- 1.111.0: an undo of a container that still runs (it started and never answered, or a Cancel landed in its wait) --------
CONTROLLER, PREVIOUS = "liminal-jenkins-ci-controller", "liminal-jenkins-ci-controller-previous"
BEFORE = "liminal-jenkins-ci-controller-before"  # the one before, while the update that replaced it is not proven


def _never_answers(world):
    """Its parts start and run, and never answer: the health check says no, and each look at the clock is 100 s on."""
    ticks = itertools.count(0, 100)
    world.host.out.health = lambda host, port, path: False
    world.host.out.clock = lambda: float(next(ticks))


def _cancelled_in_its_wait(world):
    """A Cancel that lands inside the wait for its health, by its order: the health check itself asks it."""
    def health(host, port, path):
        for w in world.host._svc.works.running():
            w.cancel.set()
        return False
    world.host.out.health = health


FAILS = {"unhealthy": (_never_answers, "did not answer"), "cancelled": (_cancelled_in_its_wait, "cancelled")}


def _third():
    s = W.newer()
    s["parts"][0]["image"]["digest"] = "sha256:" + "c" * 64
    return s


@pytest.mark.parametrize("how", sorted(FAILS))
def test_an_install_that_runs_and_fails_is_stopped_before_it_is_removed(world, how):
    world.grant()
    FAILS[how][0](world)
    end = world.carry("install")
    assert end["ok"] is False and FAILS[how][1] in end["answer"]["said"]
    assert world.fake.containers == {}, end["lines"]  # docker rm refuses one that runs: it was stopped first
    keys = [c["key"] for c in world.fake.calls]
    assert keys.index("stop") < keys.index("rm") < keys.index("network rm")  # the network only once nothing is on it
    assert "liminal-jenkins-ci" not in world.fake.networks and "liminal-jenkins-ci-home" in world.fake.volumes
    assert world.wsl.asked == [("hold", "Liminal-Ubuntu"), ("let_go", "Liminal-Ubuntu")]
    assert any(line.startswith(f"undone: {CONTROLLER} stopped") for line in end["lines"])


def test_an_install_whose_container_cannot_be_stopped_keeps_its_network_and_its_hold(world):
    world.grant()
    _never_answers(world)
    world.fake.fail["stop"] = "cannot stop container: tried to kill container, but did not receive an exit event"
    end = world.carry("install")
    assert end["ok"] is False
    assert world.fake.containers[CONTROLLER]["state"] == "running"  # nothing is forced: it is left, and said
    assert "liminal-jenkins-ci" in world.fake.networks and not world.fake.argv_of("network rm")
    assert world.wsl.asked == [("hold", "Liminal-Ubuntu")]  # never let go while one of its containers runs
    lines = " ".join(end["lines"])
    assert f"{CONTROLLER} could not be removed" in lines and "its network liminal-jenkins-ci is kept" in lines
    assert "Liminal-Ubuntu stays held up" in lines


@pytest.mark.parametrize("how", sorted(FAILS))
def test_an_update_that_runs_and_fails_names_the_one_before_back(world, how):
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    FAILS[how][0](world)
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False and FAILS[how][1] in end["answer"]["said"]
    c = world.fake.containers[CONTROLLER]
    assert c["id"] == old and c["image"].endswith(W.DIG) and c["state"] == "running", end["lines"]
    assert PREVIOUS not in world.fake.containers
    lines = " ".join(end["lines"])
    assert f"undone: the new {CONTROLLER} removed" in lines and f"named back {CONTROLLER} and started" in lines
    assert world.wsl.asked == [("hold", "Liminal-Ubuntu")]  # it runs again: still held up


def test_an_update_of_a_stopped_service_is_undone_to_stopped_and_holds_while_it_runs(world):
    world.installed()
    assert world.carry("stop")["ok"]
    assert world.wsl.asked == [("hold", "Liminal-Ubuntu"), ("let_go", "Liminal-Ubuntu")]
    _never_answers(world)
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False
    c = world.fake.containers[CONTROLLER]
    assert c["image"].endswith(W.DIG) and c["state"] == "exited" and PREVIOUS not in world.fake.containers
    assert "left stopped, as it was" in " ".join(end["lines"])
    # the new one ran for a while: held up for that while, and let go once nothing of it ran
    assert world.wsl.asked[2:] == [("hold", "Liminal-Ubuntu"), ("let_go", "Liminal-Ubuntu")]


def test_an_update_whose_new_container_cannot_be_removed_keeps_the_one_before_from_the_next_update(world):
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)
    world.fake.fail["rm"] = 'driver "overlay2" failed to remove root filesystem: device or resource busy'
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False
    assert world.fake.containers[BEFORE]["id"] == old  # left named as it is: the one good container
    assert world.fake.containers[CONTROLLER]["state"] == "exited"  # stopped, where it could not be removed
    assert PREVIOUS not in world.fake.containers  # never named so: its update is not proven
    lines = " ".join(end["lines"])
    assert f"{CONTROLLER} could not be removed" in lines and f"{BEFORE} is left as it is" in lines
    del world.fake.fail["rm"]
    world.host.out.health = lambda host, port, path: True
    with pytest.raises(Refusal, match="Roll back… first"):  # the next update would remove the one before: refused
        world.plan("update", spec_=W.newer())
    plan = world.plan("rollback")
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.containers[CONTROLLER]["id"] == old
    assert PREVIOUS not in world.fake.containers and BEFORE not in world.fake.containers
    assert world.plan("update", spec_=W.newer())["plan"]  # nothing is left to guard: planned again


def test_a_start_that_ends_healthy_lets_the_next_update_replace_the_one_before(world):
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)
    world.fake.fail["rm"] = "device or resource busy"
    assert world.carry("update", spec_=W.newer())["ok"] is False
    del world.fake.fail["rm"]
    with pytest.raises(Refusal, match="Start… it"):
        world.plan("update", spec_=W.newer())
    world.host.out.health = lambda host, port, path: True
    end = world.carry("start")
    assert end["ok"]  # the new one answers after all: the one to keep, by your Start…
    # the one before is named on: kept for a Roll back…, and the next update's to replace
    assert world.fake.containers[PREVIOUS]["id"] == old and BEFORE not in world.fake.containers
    assert f"{BEFORE} named {PREVIOUS}: its new container answered" in " ".join(end["lines"])
    assert world.plan("update", spec_=_third())["plan"]


def test_an_update_whose_rename_back_fails_is_kept_from_the_next_update_and_rolled_back(world):
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)

    def back_fails(args):  # the rename back alone (…-before to its name) fails
        if args[1] == BEFORE:
            world.fake.fail["rename"] = "the daemon answered no rename"
        else:
            world.fake.fail.pop("rename", None)
    world.fake.before["rename"] = back_fails
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False and CONTROLLER not in world.fake.containers  # the new one removed, no name given back
    assert world.fake.containers[BEFORE]["id"] == old
    assert f"{BEFORE} could not be named back" in " ".join(end["lines"])
    with pytest.raises(Refusal, match="could not be named back, and an update would remove it"):
        world.plan("update", spec_=W.newer())
    del world.fake.before["rename"]
    world.fake.fail.pop("rename", None)
    world.host.out.health = lambda host, port, path: True
    plan = world.plan("rollback")
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]  # with no current one to remove
    assert world.fake.containers[CONTROLLER]["id"] == old
    assert PREVIOUS not in world.fake.containers and BEFORE not in world.fake.containers
    assert world.plan("update", spec_=W.newer())["plan"]


def test_an_update_never_removes_the_one_before_while_its_current_container_is_gone(world):
    world.installed()
    assert world.carry("update", spec_=W.newer())["ok"]
    kept = world.fake.containers[PREVIOUS]["id"]
    # gone by another hand after the plan's facts were read again: forced by its order, inside the update's backup
    world.fake.before["run"] = lambda args: world.fake.containers.pop(CONTROLLER, None)
    end = world.carry("update", spec_=_third())
    assert end["ok"] is False and f"{CONTROLLER} is not there" in end["answer"]["said"]
    # (the first update renamed twice: its container set aside, then named …-previous once the new one answered)
    assert world.fake.containers[PREVIOUS]["id"] == kept and not world.fake.argv_of("rename")[2:]
    with pytest.raises(Refusal, match=f"{CONTROLLER} is not there, while {PREVIOUS}.* is still kept"):
        world.plan("update", spec_=_third())  # read from the engine: its container is gone, the one before is kept


# -- 1.111.0 (the user, 2026-11-27: "On the container itself"): the guard is read from the engine, after any restart ------
def _restarted(world):
    """The platform restarted: everything its container plugin held in memory is gone (its plans, its works, what it
    remembered of an undo); the engine is as it was, and its grants are the login's."""
    world.host._svc = type(world.host._svc)(world.host._svc.plans.clock)


def test_an_update_keeps_the_one_before_under_a_name_of_its_own_until_the_new_one_has_answered(world):
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    seen: list = []

    def health(host, port, path):  # asked while the new container is waited for
        seen.append(sorted(world.fake.containers))
        return True
    world.host.out.health = health
    end = world.carry("update", spec_=W.newer())
    assert end["ok"], end
    assert seen and all(names == [CONTROLLER, BEFORE] for names in seen)  # not proven yet: set aside as …-before
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS] and world.fake.containers[PREVIOUS]["id"] == old
    renames = [argv[-2:] for argv in world.fake.argv_of("rename")]
    assert renames == [[CONTROLLER, BEFORE], [BEFORE, PREVIOUS]]
    keys = [c["key"] for c in world.fake.calls]
    first, second = [i for i, k in enumerate(keys) if k == "rename"]
    made = max(i for i, k in enumerate(keys) if k == "create")
    assert first < made < second  # the mark is there before the new container is, and gone only once it answered
    lines = " ".join(end["lines"])
    assert f"{CONTROLLER} kept as {BEFORE}: named …-previous once its new container has answered" in lines
    assert f"{BEFORE} named {PREVIOUS}: its new container answered, and it is kept for a Roll back…" in lines
    assert world.host.hosted("jenkins/ci")["unproven"] is False
    assert world.plan("update", spec_=_third())["plan"]  # proven: the next update is planned


def test_the_guard_is_read_from_the_engine_after_the_platform_is_restarted(world):
    """An update whose new container could not be removed left the one before to go back to. That was remembered in
    memory: a restart of the platform forgot it, and the next update would have removed the one good container."""
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)
    world.fake.fail["rm"] = "device or resource busy"
    assert world.carry("update", spec_=W.newer())["ok"] is False
    del world.fake.fail["rm"]
    world.host.out.health = lambda host, port, path: True
    _restarted(world)
    assert world.host._svc.unfinished == {}  # nothing is remembered: it is read
    with pytest.raises(Refusal, match="last update is not proven.*Roll back… first"):
        world.plan("update", spec_=_third())
    row = world.host.hosted("jenkins/ci")
    assert row["unproven"] is True and [p["container"] for p in row["previous"]["parts"]] == [BEFORE]
    plan = world.plan("rollback")  # the one set aside is the one to go back to
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.containers[CONTROLLER]["id"] == old and sorted(world.fake.containers) == [CONTROLLER]
    assert world.host.hosted("jenkins/ci")["unproven"] is False and world.plan("update", spec_=_third())["plan"]


def test_an_engine_that_stops_answering_under_an_update_leaves_the_mark_all_the_same(world):
    """The usual way an undo cannot finish: the engine itself stops answering. Nothing can be written then, so the
    mark is there from before the new container was made."""
    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]

    def gone(args):  # from the new container's start on, the engine answers nothing
        for key in ("start", "stop", "rm", "rename", "inspect", "ps"):
            world.fake.fail[key] = "Cannot connect to the Docker daemon. Is the docker daemon running?"
    world.fake.before["start"] = gone
    end = world.carry("update", spec_=W.newer())
    # nothing of its undo could be done, and no word could be written to the engine either
    assert end["ok"] is False and f"{BEFORE} could not be named back" in " ".join(end["lines"])
    world.fake.fail.clear()  # the engine answers again, the platform started again
    del world.fake.before["start"]
    _restarted(world)
    assert world.fake.containers[BEFORE]["id"] == old and world.fake.containers[CONTROLLER]["id"] != old
    with pytest.raises(Refusal, match="last update is not proven"):
        world.plan("update", spec_=_third())
    plan = world.plan("rollback")
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.containers[CONTROLLER]["id"] == old and sorted(world.fake.containers) == [CONTROLLER]


def test_an_update_the_platform_did_not_live_to_finish_is_read_back_from_the_engine(world):
    """The platform ended between an update's steps (a power cut, a crash): no undo ran and nothing was written. The
    engine holds the new container and the one before under its …-before name, as the update had left them."""
    import copy

    world.installed()
    old = world.fake.containers[CONTROLLER]["id"]
    engine: dict = {}

    def health(host, port, path):  # the engine as it is while the new container is waited for
        engine.update(copy.deepcopy(world.fake.containers))
        return True
    world.host.out.health = health
    assert world.carry("update", spec_=W.newer())["ok"]
    world.fake.containers.clear()  # the platform ended there: no step after it ran
    world.fake.containers.update(engine)
    _restarted(world)
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE] and world.fake.containers[BEFORE]["id"] == old
    with pytest.raises(Refusal, match="not proven.*or the platform ended meanwhile"):
        world.plan("update", spec_=_third())
    end = world.carry("start")  # the new one is the one to keep: it answers, and the one before is named on
    assert end["ok"] and world.fake.containers[PREVIOUS]["id"] == old and BEFORE not in world.fake.containers
    assert world.plan("update", spec_=_third())["plan"]


def test_a_proven_update_whose_one_before_cannot_be_named_on_stays_guarded_until_a_start_names_it(world):
    world.installed()

    def on_fails(args):  # the rename on alone (…-before to …-previous) fails
        if args[1] == BEFORE:
            world.fake.fail["rename"] = "the daemon answered no rename"
        else:
            world.fake.fail.pop("rename", None)
    world.fake.before["rename"] = on_fails
    end = world.carry("update", spec_=W.newer())
    assert end["ok"], end  # the new version runs and answered: the update is not undone for a name
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE]
    assert world.fake.containers[CONTROLLER]["image"].endswith("b" * 64)
    assert f"{BEFORE} could not be named {PREVIOUS}" in " ".join(end["lines"])
    with pytest.raises(Refusal, match="Start… it"):  # closed, not open, where it could not be said
        world.plan("update", spec_=_third())
    del world.fake.before["rename"]
    world.fake.fail.pop("rename", None)
    assert world.carry("start")["ok"] and sorted(world.fake.containers) == [CONTROLLER, PREVIOUS]
    assert world.plan("update", spec_=_third())["plan"]


def test_an_update_looks_at_the_engine_again_before_it_removes_anything(world):
    """A plan rests on the facts read when it was approved, and they are compared again when it is applied. What
    changes after that (another hand, between the comparison and the work) is seen by the work's own look: forced
    here by its order, at the engine's first answer about the …-before name."""
    import copy

    world.installed()
    world.carry("update", spec_=W.newer())
    kept, old = world.fake.containers[PREVIOUS]["id"], world.fake.containers[CONTROLLER]["id"]
    plan = world.plan("update", spec_=_third())
    world.approve_all(plan)

    def another_hand(args):  # an update by another hand, left unproven, just as the work first asks for that name
        if BEFORE in args and BEFORE not in world.fake.containers:
            c = world.fake.containers.pop(CONTROLLER)
            c["name"] = BEFORE
            world.fake.containers[BEFORE] = c
            world.fake.containers[CONTROLLER] = dict(copy.deepcopy(c), name=CONTROLLER, id="d" * 64, state="created")
    world.fake.before["inspect"] = another_hand
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert end["ok"] is False and "last update is not proven" in end["answer"]["said"]
    assert world.fake.containers[BEFORE]["id"] == old and world.fake.containers[PREVIOUS]["id"] == kept
    assert not world.fake.argv_of("rm") and not world.fake.argv_of("rename")[2:]  # nothing removed, nothing renamed


def test_an_expose_that_ends_healthy_proves_it_too(world):
    world.installed()
    _never_answers(world)
    world.fake.fail["rm"] = "device or resource busy"
    assert world.carry("update", spec_=W.newer())["ok"] is False
    del world.fake.fail["rm"]
    world.host.out.health = lambda host, port, path: True
    end = world.carry("expose", options={"lan": False})
    assert end["ok"], end  # the new version made again, and it answered
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS]
    assert world.fake.containers[CONTROLLER]["image"].endswith("b" * 64)


def test_a_runtime_that_keeps_no_such_name_says_so_in_its_fit_and_is_remembered_until_a_restart(world, monkeypatch):
    """A runtime that renames a part to its …-previous and back alone (Kubernetes' and Incus' until liminal-libs
    1.111.1; none of Liminal's own since). The base asks it nothing new: the one before is kept as …-previous from the
    start, as until 1.111.0; an undo that could not finish is remembered for this run of the platform; and the
    target's fit says that it is done otherwise."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    monkeypatch.setattr(DockerRuntime, "keeps_before", lambda self: False)
    world.grant()
    plan = world.plan()
    undo = plan["fit"]["parts"]["undo"]
    assert undo == {"fit": "differs", "words": C.NO_BEFORE_WORDS} and "only until it is restarted" in undo["words"]
    assert "accept_differs" in [a["name"] for a in plan["accepts"]]
    target = world.jenkins.call("hosting", "jenkins", {"linux": W.spec()})["targets"][0]
    assert target["fit"]["parts"]["undo"]["fit"] == "differs" and target["fit"]["takes"] == ""  # offered all the same
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    old = world.fake.containers[CONTROLLER]["id"]
    _never_answers(world)
    world.fake.fail["rm"] = "device or resource busy"
    end = world.carry("update", spec_=W.newer())
    assert end["ok"] is False and world.fake.containers[PREVIOUS]["id"] == old  # kept as …-previous from the start
    assert not any(BEFORE in argv for argv in world.fake.argv_of("rename"))  # asked for no name it does not keep
    del world.fake.fail["rm"]
    world.host.out.health = lambda host, port, path: True
    with pytest.raises(Refusal, match="Roll back… first"):
        world.plan("update", spec_=_third())  # remembered
    _restarted(world)
    assert world.plan("update", spec_=_third())["plan"]  # and forgotten with the platform, as its fit says


def test_dockers_own_fit_says_nothing_of_it(world):
    world.grant()
    plan = world.plan()
    assert "undo" not in plan["fit"]["parts"] and "accept_differs" not in [a["name"] for a in plan["accepts"]]


# -- 1.111.1 (the user, 2026-11-30: "Keep it until answered"): the older …-previous stays until the new one answered ---
def _updated_once(world):
    """Installed, then updated once and proven: the version it ran first is kept as …-previous. (its id, the id of
    the one that runs now)"""
    world.installed()
    first = world.fake.containers[CONTROLLER]["id"]
    end = world.carry("update", spec_=W.newer())
    assert end["ok"], end
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS] and world.fake.containers[PREVIOUS]["id"] == first
    return first, world.fake.containers[CONTROLLER]["id"]


def _unproven_with_three(world):
    """Updated once, then a second update whose new container never answered and could not be removed by its undo:
    the engine holds the new one, the one before as …-before and the older one as …-previous."""
    first, second = _updated_once(world)
    _never_answers(world)
    world.fake.fail["rm"] = "device or resource busy"
    assert world.carry("update", spec_=_third())["ok"] is False
    del world.fake.fail["rm"]
    assert world.fake.containers[BEFORE]["id"] == second and world.fake.containers[PREVIOUS]["id"] == first
    assert world.fake.containers[CONTROLLER]["image"].endswith("c" * 64)
    world.host.out.health = lambda host, port, path: True
    return first, second


@pytest.mark.parametrize("how", sorted(FAILS))
def test_an_update_that_fails_after_its_swap_keeps_the_older_previous_to_go_back_to(world, how):
    """The order the user answered (2026-11-30: "Keep it until answered"): an update set the current container aside
    and made its new one, which never answered (or a Cancel landed in its wait). Its undo named the one before back;
    but the older …-previous had been removed before the swap, so a Roll back… had nothing to go back to ("has no
    previous container to go back to"). It is kept until the new container has answered now: a Roll back… goes back
    to it."""
    first, second = _updated_once(world)
    FAILS[how][0](world)
    end = world.carry("update", spec_=_third())
    assert end["ok"] is False and FAILS[how][1] in end["answer"]["said"]
    c = world.fake.containers[CONTROLLER]
    assert c["id"] == second and c["state"] == "running", end["lines"]  # the undo named the one before back
    assert world.fake.containers[PREVIOUS]["id"] == first and BEFORE not in world.fake.containers  # and kept the older
    assert not [argv for argv in world.fake.argv_of("rm") if argv[-1] == PREVIOUS]
    assert "the older" not in " ".join(end["lines"])
    world.host.out.health = lambda host, port, path: True
    end = world.carry("rollback")
    assert end["ok"], end
    assert world.fake.containers[CONTROLLER]["id"] == first and sorted(world.fake.containers) == [CONTROLLER]


def test_an_update_removes_the_older_previous_only_once_its_new_container_has_answered(world):
    first, second = _updated_once(world)
    seen: list = []

    def health(host, port, path):  # asked while the new container is waited for
        seen.append((sorted(world.fake.containers), len(world.fake.calls)))
        return True
    world.host.out.health = health
    plan = world.plan("update", spec_=_third())
    assert ("keep the current container as …-before until its new one has answered: only then is the older "
            "…-previous removed and this one named …-previous") in plan["words"]
    assert "until the next update's new container has answered, or a Remove…" in plan["words"]
    world.approve_all(plan)
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert end["ok"], end
    assert seen and all(names == [CONTROLLER, BEFORE, PREVIOUS] for names, _ in seen)  # all three while waited for
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS] and world.fake.containers[PREVIOUS]["id"] == second
    calls = world.fake.calls
    removed = [i for i, c in enumerate(calls) if c["key"] == "rm" and c["argv"][-1] == PREVIOUS]
    named = [i for i, c in enumerate(calls) if c["key"] == "rename" and c["argv"][-2:] == [BEFORE, PREVIOUS]]
    assert len(removed) == 1 and len(named) == 2  # nothing older at the first update: removed at this one alone
    assert removed[-1] >= seen[-1][1] and removed[-1] < named[-1]  # after it answered, just before the name is taken
    lines = " ".join(end["lines"])
    assert (f"{CONTROLLER} kept as {BEFORE}: named …-previous once its new container has answered ({PREVIOUS}, the one "
            "before it, is kept until then)") in lines
    assert f"the older {PREVIOUS} removed: the new {CONTROLLER} has answered" in lines


@pytest.mark.parametrize("act", ["start", "expose"])
def test_a_start_or_an_expose_that_proves_an_update_removes_the_older_previous_first(world, act):
    first, second = _unproven_with_three(world)
    row = world.host.hosted("jenkins/ci")
    assert row["unproven"] is True and sorted(p["container"] for p in row["previous"]["parts"]) == [BEFORE, PREVIOUS]
    end = world.carry(act, options={"lan": False} if act == "expose" else None)
    assert end["ok"], end  # the new one is the one to keep: it answered
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS] and world.fake.containers[PREVIOUS]["id"] == second
    assert f"the older {PREVIOUS} removed" in " ".join(end["lines"])
    assert world.plan("update", spec_=W.newer())["plan"]


def test_a_rollback_of_an_unproven_update_goes_back_to_the_one_before_and_keeps_the_older(world):
    first, second = _unproven_with_three(world)
    end = world.carry("rollback")
    assert end["ok"], end
    assert sorted(world.fake.containers) == [CONTROLLER, PREVIOUS]
    assert world.fake.containers[CONTROLLER]["id"] == second and world.fake.containers[PREVIOUS]["id"] == first
    end = world.carry("rollback")  # and once more, to the older one
    assert end["ok"] and world.fake.containers[CONTROLLER]["id"] == first
    assert sorted(world.fake.containers) == [CONTROLLER]


def test_an_older_previous_that_cannot_be_removed_leaves_the_update_running_and_guarded(world):
    first, second = _updated_once(world)

    def rm_fails(args):  # the removal of the older …-previous alone fails
        if args[-1] == PREVIOUS:
            world.fake.fail["rm"] = "device or resource busy"
        else:
            world.fake.fail.pop("rm", None)
    world.fake.before["rm"] = rm_fails
    end = world.carry("update", spec_=_third())
    assert end["ok"], end  # the new version runs and answered: it is not undone for an older container
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE, PREVIOUS]
    assert world.fake.containers[PREVIOUS]["id"] == first and world.fake.containers[BEFORE]["id"] == second
    lines = " ".join(end["lines"])
    assert f"the older {PREVIOUS} could not be removed, so {BEFORE} could not take its name" in lines
    assert "device or resource busy" in lines
    with pytest.raises(Refusal, match="Start… it"):
        world.plan("update", spec_=W.newer())
    del world.fake.before["rm"]
    world.fake.fail.pop("rm", None)
    assert world.carry("start")["ok"] and sorted(world.fake.containers) == [CONTROLLER, PREVIOUS]
    assert world.fake.containers[PREVIOUS]["id"] == second


def test_a_runtime_that_keeps_no_such_name_removes_the_older_previous_first_and_says_so(world, monkeypatch):
    """Where the engine keeps no …-before name, the one set aside takes the …-previous name at once: the older one
    goes first, as before, and the target's fit and the plan's words say so."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    monkeypatch.setattr(DockerRuntime, "keeps_before", lambda self: False)
    first, second = _updated_once(world)
    assert ("an update removes the older …-previous before it sets the current one aside, so one that fails after "
            "that leaves none to go back to") in C.NO_BEFORE_WORDS
    _never_answers(world)
    plan = world.plan("update", spec_=_third())
    assert "remove the older …-previous, and keep the current container as …-previous" in plan["words"]
    assert "its image, until the next update or Remove" in plan["words"]
    target = world.jenkins.call("hosting", "jenkins", {"linux": W.spec()})["targets"][0]
    assert target["fit"]["parts"]["undo"]["words"] == C.NO_BEFORE_WORDS
    world.approve_all(plan)
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert end["ok"] is False and world.fake.containers[CONTROLLER]["id"] == second
    assert PREVIOUS not in world.fake.containers and f"the older {PREVIOUS} removed" in " ".join(end["lines"])


def test_a_start_that_runs_and_fails_keeps_its_hold_while_its_container_runs(world):
    world.installed()
    assert world.carry("stop")["ok"]
    _never_answers(world)
    end = world.carry("start")
    assert end["ok"] is False and world.fake.containers[CONTROLLER]["state"] == "running"
    assert world.wsl.asked[2:] == [("hold", "Liminal-Ubuntu")]  # it runs: Stop… lets it go
    assert "Liminal-Ubuntu stays held up" in " ".join(end["lines"])


# -- 1.111.0: the firewall's part of a failed work is taken back ----------------------------------------------------------
def _kinds(world):
    return [[s["kind"] for s in ran] for ran in world.firewall.ran]


def test_a_failed_install_takes_back_the_firewalls_route_and_what_it_opened(world):
    world.grant()
    world.fake.fail["start"] = "port is already allocated"
    end = world.carry("install")
    assert end["ok"] is False
    assert _kinds(world) == [["route", "proxy"], ["unproxy", "unroute"]]  # the firewall's own plan that only takes away
    a = world.firewall._book.of_sid("jenkins/ci")
    assert a.state == "removed" and a.route is None and a.exposed == []
    assert "undone: standin-firewall took back jenkins/ci's route and what it opened" in " ".join(end["lines"])
    assert world.plan()["plan"]  # planned again at once: the prefix it had is kept for it


def test_an_install_that_fails_before_its_network_leaves_the_firewalls_plan(world):
    world.grant()
    world.fake.fail["create"] = "no space left on device"
    end = world.carry("install")
    assert end["ok"] is False and world.firewall.ran == []
    assert world.firewall._book.of_sid("jenkins/ci") is None  # the prefix its plan held is freed
    assert "undone: standin-firewall's plan for jenkins/ci's network left" in " ".join(end["lines"])
    assert world.plan()["plan"]  # 1.108.1 refused this: "a plan for jenkins/ci's network waits already"


def test_a_cancelled_install_takes_its_network_back_and_that_is_never_cancelled(world):
    world.grant()
    _cancelled_in_its_wait(world)
    looked, cancels = threading.Event(), []
    cancel = world.firewall.network_cancel
    world.firewall.network_cancel = lambda work: cancels.append(work) or cancel(work)

    def held(steps):  # what takes it away waits until the install's undo has looked at it once and gone on
        if steps[0].kind == "unproxy":
            looked.clear()
            assert looked.wait(10)
    world.firewall.before_steps = held
    world.host.out.sleep = lambda s: looked.set()
    end = world.carry("install")
    assert end["ok"] is False and end["answer"]["said"] == "cancelled"
    assert _kinds(world) == [["route", "proxy"], ["unproxy", "unroute"]] and cancels == []
    a = world.firewall._book.of_sid("jenkins/ci")
    assert a.state == "removed" and a.route is None and a.exposed == []


def test_an_expose_that_fails_closes_what_the_firewall_opened_for_it(world):
    world.grant()
    assert world.carry("install", spec_=W.spec(lan=False))["ok"]
    assert world.firewall._book.of_sid("jenkins/ci").exposed == []
    _never_answers(world)
    end = world.carry("expose", options={"lan": True})
    assert end["ok"] is False
    assert _kinds(world)[-2:] == [["proxy"], ["unproxy"]]
    assert world.firewall._book.of_sid("jenkins/ci").exposed == []
    assert "undone: standin-firewall took back jenkins/ci's opening to your network" in " ".join(end["lines"])


def test_what_the_firewall_cannot_take_back_is_said_with_where_you_take_it_away(world):
    world.grant()
    world.fake.fail["start"] = "port is already allocated"

    def refused(steps):
        if steps[0].kind == "unproxy":
            raise Refusal("the elevation was declined")
    world.firewall.before_steps = refused
    end = world.carry("install")
    assert end["ok"] is False and "port is already allocated" in end["answer"]["said"]  # the failure it had, not this
    lines = " ".join(end["lines"])
    assert "standin-firewall could not take back jenkins/ci's route and what it opened to your network" in lines
    assert "the elevation was declined" in lines and "Networks tab (Withdraw…)" in lines
    assert world.fake.containers == {}  # the rest of the undo went on


def test_a_digest_that_differs_after_the_pull_fails_the_install(world):
    world.grant()
    pinned = W.spec()["parts"][0]["image"]
    world.fake.pulled_as[f"{pinned['ref']}@{pinned['digest']}"] = "sha256:" + "c" * 64
    end = world.carry("install")
    assert end["ok"] is False and "not its pinned" in end["answer"]["said"]


def test_rollback_with_the_backup_asks_accept_data(world):
    world.installed()
    world.carry("update", spec_=W.newer())
    plan = world.plan("rollback", options={"choice": "backup"})
    assert "accept_data" in [a["name"] for a in plan["accepts"]] and plan["danger"]
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.containers["liminal-jenkins-ci-controller"]["image"].endswith(W.DIG)


def test_a_rollback_whose_backup_cannot_be_read_back_keeps_what_the_volume_holds(world):
    world.installed()
    files = world.fake.volumes["liminal-jenkins-ci-home"]["files"]
    files["jobs.xml"] = b"<jobs/>"
    assert world.carry("update", spec_=W.newer())["ok"]
    files["jobs.xml"] = b"<converted/>"  # what the newer version made of it

    def read_back_fails(args):  # its tar's -xf alone, by its order
        if "-xf" in args:
            world.fake.fail["run"] = "tar: Unexpected EOF in archive"
        else:
            world.fake.fail.pop("run", None)
    world.fake.before["run"] = read_back_fails
    new = world.fake.containers[CONTROLLER]["id"]
    plan = world.plan("rollback", options={"choice": "backup"})
    world.approve_all(plan)
    end = world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])
    assert end["ok"] is False and "the volume is as it was" in end["answer"]["said"]
    assert world.fake.volumes["liminal-jenkins-ci-home"]["files"] == {"jobs.xml": b"<converted/>"}  # 1.93.0: emptied
    # 1.111.0 (answer 6): put back before the swap, so the names are as they were, and what ran runs again
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "running"
    assert PREVIOUS in world.fake.containers and not world.fake.argv_of("rm")[-1:] == [["docker", "rm", CONTROLLER]]
    assert f"{CONTROLLER} started again: nothing of jenkins/ci was changed" in " ".join(end["lines"])
    del world.fake.before["run"]
    world.fake.fail.pop("run", None)
    assert world.carry("rollback", options={"choice": "backup"})["ok"]  # asked again, it ends
    assert world.fake.volumes["liminal-jenkins-ci-home"]["files"] == {"jobs.xml": b"<jobs/>"}
    assert world.fake.containers[CONTROLLER]["image"].endswith(W.DIG)


# -- 1.111.0 (the user, 2026-11-27: "Restore first, swap after"): a Roll back… puts its backup back before it swaps ---------
HOME_VOLUME, CACHE = "liminal-jenkins-ci-home", "liminal-jenkins-ci-cache"


def _two_volumes():
    s = W.spec()
    s["parts"][0]["volumes"].append({"name": "cache", "path": "/var/cache/jenkins", "holds": "its cache"})
    return s


def _updated(world, spec_=None):
    """Installed, its volumes written, updated (a backup of them made), then written again by the newer version."""
    world.grant()
    assert world.carry("install", spec_=spec_ or W.spec())["ok"]
    for name in world.fake.volumes:
        world.fake.volumes[name]["files"]["data.xml"] = b"<older/>"
    newer = W.newer(spec_ or W.spec())
    assert world.carry("update", spec_=newer)["ok"]
    for name in world.fake.volumes:
        world.fake.volumes[name]["files"]["data.xml"] = b"<newer/>"
    return world.fake.containers[CONTROLLER]["id"], world.fake.containers[PREVIOUS]["id"]


def _run_of(call) -> str:
    return call["argv"][call["argv"].index("--entrypoint") + 1] if call["key"] == "run" else ""


def test_a_rollback_puts_its_backup_back_before_it_swaps_the_containers(world):
    new, old = _updated(world)
    world.fake.calls.clear()
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"], end
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}
    assert world.fake.containers[CONTROLLER]["id"] == old and PREVIOUS not in world.fake.containers
    calls = world.fake.calls
    at = {k: [i for i, c in enumerate(calls) if c["key"] == k] for k in ("stop", "rm", "rename", "start")}
    read_back = next(i for i, c in enumerate(calls) if _run_of(c) == "tar" and "-xf" in c["argv"])
    replaced = next(i for i, c in enumerate(calls) if _run_of(c) == "find" and "!" in c["argv"])
    # the current one stopped, the backup read back beside the data, only then the data replaced, and only then the
    # swap: the new one removed, the one before named back and started
    assert at["stop"][0] < read_back < replaced < at["rm"][0] < at["rename"][0] < at["start"][0]
    assert calls[at["rm"][0]]["argv"][-1] == CONTROLLER and calls[at["rename"][0]]["argv"][-2:] == [PREVIOUS, CONTROLLER]
    # read back through the image the one gone back to runs (the one that made the backup)
    assert calls[read_back]["argv"][calls[read_back]["argv"].index("-v") + 2] == W.spec()["parts"][0]["image"][
        "ref"] + "@" + W.DIG


def test_a_rollback_with_two_volumes_takes_both_back_when_the_second_cannot_be_read_back(world):
    new, old = _updated(world, _two_volumes())

    def second_fails(args):  # the cache's read-back alone, by its order
        if "-xf" in args and any(a.startswith(CACHE + ":") for a in args):
            world.fake.fail["run"] = "tar: Unexpected EOF in archive"
        else:
            world.fake.fail.pop("run", None)
    world.fake.before["run"] = second_fails
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"] is False and "the volume is as it was" in end["answer"]["said"]
    for name in (HOME_VOLUME, CACHE):  # nothing replaced: the first one's read-back taken away again
        assert world.fake.volumes[name]["files"] == {"data.xml": b"<newer/>"}, name
        assert world.fake.volumes[name].get("folders", set()) == set(), name
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "running"
    assert world.fake.containers[PREVIOUS]["id"] == old
    assert f"the volume {HOME_VOLUME}: what was read back of its backup is taken away" in " ".join(end["lines"])


def test_a_rollback_whose_replace_fails_leaves_its_containers_stopped_and_asked_again_ends(world):
    new, old = _updated(world)

    def move_fails(args):  # the move of the backup's data into place alone
        if "-exec" in args:
            world.fake.fail["run"] = "mv: cannot move '/v/.liminal-restore/data.xml': Permission denied"
        else:
            world.fake.fail.pop("run", None)
    world.fake.before["run"] = move_fails
    end = world.carry("rollback", options={"choice": "backup"})
    said = end["answer"]["said"]
    assert end["ok"] is False and "was being replaced by its backup when a step failed" in said
    assert "containers are left stopped, and a Roll back… asked again ends it" in said
    # never started again on half-replaced data, and never swapped
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "exited"
    assert world.fake.containers[PREVIOUS]["id"] == old and not world.fake.argv_of("rename")[2:]
    del world.fake.before["run"]
    world.fake.fail.pop("run", None)
    assert world.carry("rollback", options={"choice": "backup"})["ok"]  # asked again: what was left is taken away first
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}
    assert world.fake.containers[CONTROLLER]["id"] == old and world.fake.containers[CONTROLLER]["state"] == "running"


def test_a_rollback_without_room_for_its_backup_changes_nothing(world):
    new, old = _updated(world)
    world.fake.room[HOME_VOLUME] = 10
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"] is False and "no room for" in end["answer"]["said"]
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<newer/>"}
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "running"


def _one_step(world, monkeypatch, fails: dict | None = None) -> list:
    """The stand-in host's runtimes as one that restores in one step, its own way (as Windows containers' and
    Kubernetes' do): a DockerRuntime whose class defines a restore of its own. `fails`: a volume -> what its restore
    raises. Answers the volumes its restore was asked for, in order."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    asked: list = []

    class OneStep(DockerRuntime):
        def restore(self, volume, pinned, source, line, cancelled):
            asked.append(volume)
            if volume in (fails or {}):
                raise (fails or {})[volume]
            return super().restore(volume, pinned, source, line, cancelled)
    made = world.host.runtime_of

    def one_step(t):
        again = OneStep.__new__(OneStep)
        again.__dict__.update(made(t).__dict__)
        return again
    monkeypatch.setattr(world.host, "runtime_of", one_step)
    target = world.host.targets()[0]
    assert world.host._stages(made(target)) and not world.host._stages(one_step(target))
    return asked


def test_a_rollback_on_a_runtime_that_restores_in_one_step_restores_before_the_swap(world, monkeypatch):
    asked = _one_step(world, monkeypatch)
    new, old = _updated(world, _two_volumes())
    world.fake.calls.clear()
    assert world.carry("rollback", options={"choice": "backup"})["ok"]
    assert asked == [HOME_VOLUME, CACHE] and world.fake.containers[CONTROLLER]["id"] == old
    for name in (HOME_VOLUME, CACHE):
        assert world.fake.volumes[name]["files"] == {"data.xml": b"<older/>"}, name
    keys = [c["key"] for c in world.fake.calls]
    assert keys.index("stop") < max(i for i, c in enumerate(world.fake.calls) if _run_of(c) == "rmdir") < keys.index(
        "rm") < keys.index("rename")


def test_a_one_step_restore_that_fails_after_another_put_its_backup_back_leaves_the_containers_stopped(world,
                                                                                                       monkeypatch):
    from liminal_libs.machines.dockerruntime import DockerFailed

    _one_step(world, monkeypatch, {CACHE: DockerFailed("tar.exe: the stream was cut")})
    new, old = _updated(world, _two_volumes())
    end = world.carry("rollback", options={"choice": "backup"})
    said = end["answer"]["said"]
    assert end["ok"] is False and f"{CACHE}: tar.exe: the stream was cut" in said
    assert f"{HOME_VOLUME} already holds the backup of" in said and "containers are left stopped" in said
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}  # put back: never run on by the newer
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "exited"
    assert world.fake.containers[PREVIOUS]["id"] == old


# -- 1.111.0 (the review's finding b): a backup is kept, chosen and counted only whole ------------------------------------
def _backups(world) -> list[str]:
    folder = world.host.out.folder / "containers" / "backups" / "jenkins-ci"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def _kept_as(world, name: str, cut: bool = False) -> str:
    """A backup's folder of that name made beside the others, a copy of the newest whole one (cut short: `cut`)."""
    base = world.host.out.folder / "containers" / "backups" / "jenkins-ci"
    whole = base / _backups(world)[-1] / "home.tar"
    (base / name).mkdir()
    data = whole.read_bytes()
    (base / name / "home.tar").write_bytes(data[:1536] if cut else data)
    return name


@pytest.mark.parametrize("how", ["failed", "cancelled"])
def test_an_update_whose_backup_did_not_end_takes_its_folder_away_and_changes_nothing(world, how):
    world.grant()
    assert world.carry("install", spec_=_two_volumes())["ok"]
    if how == "failed":
        world.fake.fail["run"] = "tar: /v/data.xml: file changed as we read it"
    else:  # a Cancel that lands while the first volume is backed up, by its order
        world.fake.before["run"] = lambda args: [w.cancel.set() for w in world.host._svc.works.running()]
    end = world.carry("update", spec_=W.newer(_two_volumes()))
    assert end["ok"] is False and (how == "failed" or end["answer"]["said"] == "cancelled")
    assert _backups(world) == []  # no folder of a backup that did not end: none for a Roll back… to take
    assert world.fake.containers[CONTROLLER]["image"].endswith(W.DIG) and PREVIOUS not in world.fake.containers
    assert "its backup did not end" in " ".join(end["lines"])


def test_a_rollback_takes_the_backup_its_update_made_never_a_newer_one(world):
    """Newer folders by their names, one whole and one cut short: neither is the one the update being undone made
    (the user, 2026-11-30: "Label with its backup"; it took the newest whole one until then)."""
    new, old = _updated(world)
    good = _backups(world)[-1]
    _kept_as(world, "29991231T235958Z")  # newer by its name, and whole
    _kept_as(world, "29991231T235959Z", cut=True)  # newer still, and cut short
    plan = world.plan("rollback", options={"choice": "backup"})
    assert good in plan["words"] and "29991231" not in plan["words"]
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}


def test_a_rollback_whose_backup_is_not_whole_is_refused(world):
    new, old = _updated(world)
    name = _backups(world)[-1]
    base = world.host.out.folder / "containers" / "backups" / "jenkins-ci" / name / "home.tar"
    base.write_bytes(base.read_bytes()[:1536])  # the one backup, cut short
    with pytest.raises(Refusal, match=f"the backup {name} that jenkins/ci's last update made is not whole for every "
                                      "one of its volumes: nothing is changed"):
        world.plan("rollback", options={"choice": "backup"})


def test_only_whole_backups_are_counted_and_kept(world):
    """Two are kept. A cut backup's folder took a whole one's place: with a whole one before it, the next update's
    pruning deleted that whole one and kept the cut one."""
    new, old = _updated(world)
    first = _backups(world)[-1]
    older = _kept_as(world, "20000101T000000Z")  # whole, the oldest
    _kept_as(world, "29000101T000000Z", cut=True)  # cut short, newer than both by its name
    assert world.carry("update", spec_=_third())["ok"]
    kept = _backups(world)
    assert len(kept) == 2 and "29000101T000000Z" not in kept and older not in kept and first in kept
    assert all(C.looks_whole(world.host.out.folder / "containers" / "backups" / "jenkins-ci" / k / "home.tar")
               for k in kept)


@pytest.mark.parametrize("raised, started", [("unchanged", True), ("failed", False)])
def test_a_one_step_restore_that_fails_first_starts_again_only_what_it_says_it_left_as_it_was(world, monkeypatch,
                                                                                              raised, started):
    from liminal_libs.machines.dockerruntime import DockerFailed

    error = C.Unchanged("no room for both: the volume was left as it was") if raised == "unchanged" else DockerFailed(
        "the swap could not finish: the backup is whole in .liminal-restore")
    _one_step(world, monkeypatch, {HOME_VOLUME: error})
    new, old = _updated(world)
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"] is False and str(error) in end["answer"]["said"]
    assert world.fake.containers[CONTROLLER]["id"] == new and PREVIOUS in world.fake.containers
    assert world.fake.containers[CONTROLLER]["state"] == ("running" if started else "exited")
    if not started:  # it cannot be known what its volume holds: never started on it, and said
        assert f"whether {HOME_VOLUME} holds what it held is as said" in end["answer"]["said"]


def test_a_cancel_once_every_backup_is_read_back_takes_it_all_back(world, monkeypatch):
    """The last look for a Cancel comes once every volume's backup is read back, before any is replaced: as it was,
    what ran running again."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    new, old = _updated(world)
    real = DockerRuntime.stage_restore

    def then_cancelled(self, *args, **kwargs):  # the Cancel lands just after the read-back, by its order
        staged = real(self, *args, **kwargs)
        for w in world.host._svc.works.running():
            w.cancel.set()
        return staged
    monkeypatch.setattr(DockerRuntime, "stage_restore", then_cancelled)
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"] is False and end["answer"]["said"] == "cancelled"
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<newer/>"}
    assert world.fake.volumes[HOME_VOLUME].get("folders", set()) == set()
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "running"
    assert world.fake.containers[PREVIOUS]["id"] == old
    assert f"the volume {HOME_VOLUME}: what was read back of its backup is taken away" in " ".join(end["lines"])


def test_once_a_backup_is_put_back_a_cancel_never_ends_the_rollback_half_way(world):
    """Its data replaced, nothing can be taken back: the ones before are named back, started and waited for all the
    same (a Cancel there left a service of several parts half started, on the backup's data)."""
    new, old = _updated(world)
    world.fake.before["start"] = lambda args: [w.cancel.set() for w in world.host._svc.works.running()]
    end = world.carry("rollback", options={"choice": "backup"})
    assert end["ok"], end
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}
    assert world.fake.containers[CONTROLLER]["id"] == old and world.fake.containers[CONTROLLER]["state"] == "running"


def test_a_rollback_whose_backup_fools_the_cheap_look_is_refused_before_anything_is_stopped(world):
    """Each tar's headers are walked before anything is changed: one cut inside an entry of zeros ends in empty blocks
    as a whole one does (the cheap look a plan makes is fooled by it), and is refused before a container is stopped."""
    new, old = _updated(world)
    tar = world.host.out.folder / "containers" / "backups" / "jenkins-ci" / _backups(world)[-1] / "home.tar"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as made:
        info = tarfile.TarInfo("./empty.img")
        info.size = 64 << 10
        made.addfile(info, io.BytesIO(bytes(64 << 10)))
    tar.write_bytes(buf.getvalue()[:512 + (32 << 10)])  # cut inside its zeros
    assert C.looks_whole(tar)
    world.fake.calls.clear()
    end = world.carry("rollback", options={"choice": "backup"})
    said = end["answer"]["said"]
    assert end["ok"] is False and "is not a whole tar" in said and "nothing is changed" in said
    assert [c["key"] for c in world.fake.calls if c["key"] in ("stop", "start", "rm", "rename", "run")] == []
    assert world.fake.containers[CONTROLLER]["id"] == new and world.fake.containers[CONTROLLER]["state"] == "running"
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<newer/>"}


def test_a_backup_in_the_same_second_as_a_kept_one_never_touches_that_one(world, monkeypatch):
    """A backup's folder is its own: one made within the same second as a kept one is named apart (-1), so a failure of
    its own takes away nothing but what it made (it wrote into the kept one's folder, and took that away)."""
    monkeypatch.setattr(world.host.out, "wall", lambda: 1_800_000_000.0)
    new, old = _updated(world)
    kept = _backups(world)
    home = world.host.out.folder / "containers" / "backups" / "jenkins-ci" / kept[0] / "home.tar"
    held = home.read_bytes()
    world.fake.fail["run"] = "tar: /v/data.xml: file changed as we read it"
    end = world.carry("update", spec_=_third())
    assert end["ok"] is False and "its backup did not end" in " ".join(end["lines"])
    assert _backups(world) == kept and home.read_bytes() == held
    world.fake.fail.pop("run", None)
    assert world.carry("update", spec_=_third())["ok"]
    assert _backups(world) == [kept[0], kept[0] + "-1"]


# -- 1.111.0 (the user, 2026-11-30: "Label with its backup"): a Roll back… puts back the backup its own update made ----
AGENT = "liminal-jenkins-ci-agent"


def _named(world, name=CONTROLLER) -> str:
    """The backup a container names (containers.BACKUP_LABEL), as its engine keeps it."""
    return world.fake.containers[name]["labels"].get(C.BACKUP_LABEL, "")


def test_an_update_names_its_backup_on_the_container_it_makes_and_an_expose_keeps_it(world):
    new, old = _updated(world)
    made = _backups(world)[-1]
    assert C.BACKUP_NAME.fullmatch(made) and _named(world) == made and _named(world, PREVIOUS) == ""  # an install: none
    rt = world.host.runtime_of(world.host.target("wsl-ubuntu"))
    assert rt.state(CONTROLLER)["backup"] == made and rt.state(PREVIOUS)["backup"] == ""
    assert {p["container"]: p["backup"] for r in rt.hosted() for p in r["parts"]} == {CONTROLLER: made, PREVIOUS: ""}
    assert world.carry("expose", options={"lan": False})["ok"]  # made again with its ports: the same update's
    assert world.fake.containers[CONTROLLER]["id"] != new and _named(world) == made


@pytest.mark.parametrize("how", ["its pull failed", "a Cancel in its pull"])
def test_a_rollback_after_a_failed_update_puts_back_the_backup_of_the_update_it_undoes(world, how):
    """The order the user asked about: the update a Roll back… undoes made a backup (<older/>), and the version it
    put in wrote <newer/>. A later update made another backup, whole (<newer/>), and then replaced nothing: its pull
    failed, or a Cancel landed in it. The Roll back… goes back to the version before the first update: it puts back
    that update's backup, never the newer whole one, which holds the data as the version it leaves wrote it."""
    new, old = _updated(world)
    first = _backups(world)[-1]
    if how == "its pull failed":
        world.fake.fail["pull"] = "manifest unknown"
    else:
        world.fake.before["pull"] = lambda args: [w.cancel.set() for w in world.host._svc.works.running()]
    end = world.carry("update", spec_=_third())
    assert end["ok"] is False and (how == "its pull failed" or end["answer"]["said"] == "cancelled")
    later = [b for b in _backups(world) if b != first]
    folder = world.host.out.folder / "containers" / "backups" / "jenkins-ci"
    assert len(later) == 1 and later[0] > first and C.looks_whole(folder / later[0] / "home.tar")
    assert world.fake.containers[CONTROLLER]["id"] == new and _named(world) == first  # as it was before it
    world.fake.fail.pop("pull", None)
    world.fake.before.pop("pull", None)
    plan = world.plan("rollback", options={"choice": "backup"})
    assert first in plan["words"] and later[0] not in plan["words"]
    world.approve_all(plan)
    assert world.wait(world.jenkins.call("apply_plan", plan["plan"])["work"])["ok"]
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}  # not <newer/>
    assert world.fake.containers[CONTROLLER]["id"] == old


def test_two_updates_that_fail_after_their_backups_never_prune_the_one_a_rollback_puts_back(world):
    """Two backups are kept. Two later updates that each made a whole backup and then failed pruned the one the
    current containers name, and a Roll back… could not put it back. It is kept besides the two newest."""
    new, old = _updated(world)
    first = _backups(world)[-1]
    world.fake.fail["pull"] = "manifest unknown"
    for _ in range(2):
        assert world.carry("update", spec_=_third())["ok"] is False
    kept = _backups(world)
    assert len(kept) == 3 and kept[0] == first and _named(world) == first
    world.fake.fail.pop("pull", None)
    assert world.carry("rollback", options={"choice": "backup"})["ok"]
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<older/>"}
    assert world.fake.containers[CONTROLLER]["id"] == old


@pytest.mark.parametrize("how, said", [
    ("names none", f"{CONTROLLER} names no backup of its update (it was made by an install, an addition, an update "
                   "that made none, or before liminal-libs 1.111.0): none is put back, and nothing is changed"),
    ("taken away", "that jenkins/ci's last update made is not kept any more"),
    ("no backup's name", f"{CONTROLLER} names '../../elsewhere' as its update's backup, which is no backup's name: "
                         "nothing is changed"),
])
def test_a_rollback_with_its_backup_puts_back_that_one_or_none(world, how, said):
    """Never another: a current container that names none (made by an install, or by a release before 1.111.0),
    its backup taken away since, a name that is no backup's: refused in words as it is planned, nothing changed. A
    Roll back… on the data as it is still goes back."""
    new, old = _updated(world)
    _kept_as(world, "29991231T235959Z")  # a whole backup, newer than its own: never taken instead
    labels = world.fake.containers[CONTROLLER]["labels"]
    if how == "names none":
        labels.pop(C.BACKUP_LABEL)
    elif how == "taken away":
        shutil.rmtree(world.host.out.folder / "containers" / "backups" / "jenkins-ci" / labels[C.BACKUP_LABEL])
    else:
        labels[C.BACKUP_LABEL] = "../../elsewhere"
    with pytest.raises(Refusal, match=re.escape(said)):
        world.plan("rollback", options={"choice": "backup"})
    assert world.fake.containers[CONTROLLER]["id"] == new
    assert world.fake.volumes[HOME_VOLUME]["files"] == {"data.xml": b"<newer/>"}
    assert world.carry("rollback", options={"choice": "as-is"})["ok"]
    assert world.fake.containers[CONTROLLER]["id"] == old and world.fake.volumes[HOME_VOLUME]["files"] == {
        "data.xml": b"<newer/>"}


def test_an_update_whose_containers_cannot_be_read_deletes_no_older_backup(world, monkeypatch):
    """Which backup the current containers name is read before older backups are pruned. Where they cannot be read,
    none is deleted this time (the one a Roll back… puts back may be any of them), and it is said."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    _updated(world)
    _kept_as(world, "20000101T000000Z")  # whole, and the oldest: pruned where the containers are read
    real = DockerRuntime.hosted

    def hosted(self):  # the engine does not answer this one read, by who asks it
        if sys._getframe(1).f_code.co_name == "_named_backups":
            raise RuntimeError("the engine did not answer")
        return real(self)
    monkeypatch.setattr(DockerRuntime, "hosted", hosted)
    end = world.carry("update", spec_=_third())
    assert end["ok"], end
    assert len(_backups(world)) == 3 and _backups(world)[0] == "20000101T000000Z"
    assert "jenkins/ci's containers could not be read: no older backup is deleted this time" in end["lines"]


def _with_agent():
    """The controller and an agent, each with a volume of its own (test_service_gaps' agent, with no secret)."""
    s = W.spec()
    s["parts"].append({"name": "agent", "image": {"ref": "docker.io/jenkins/inbound-agent:latest-jdk21",
                                                  "digest": "sha256:" + "d" * 64, "system": "linux",
                                                  "platforms": ["linux/amd64"], "tar": True},
                       "env": {"JENKINS_URL": "http://liminal-jenkins-ci-controller:8080/"},
                       "volumes": [{"name": "work", "path": "/home/jenkins/agent", "holds": "its workspaces",
                                    "owner": 1000}],
                       "memory": 512 << 20})
    return s


def test_containers_that_name_different_backups_put_none_back(world):
    """An update makes every part's new container and names one backup on each. Containers that name different ones
    were not made by one update: none is put back, nothing changed."""
    _updated(world, _with_agent())
    first = _backups(world)[-1]
    assert _named(world) == first and _named(world, AGENT) == first
    world.fake.containers[AGENT]["labels"][C.BACKUP_LABEL] = "29991231T235959Z"
    with pytest.raises(Refusal, match=re.escape(f"jenkins/ci's containers name different backups ({AGENT}: "
                                                f"29991231T235959Z, {CONTROLLER}: {first}): they were not made by one "
                                                "update, and nothing is changed")):
        world.plan("rollback", options={"choice": "backup"})


# -- works: cancel, races, the plugin's end ------------------------------------------------------------------------------
def test_a_cancel_lands_inside_a_pull_and_undoes_nothing_it_did_not_make(world):
    world.grant()
    plan = world.plan()
    world.approve_all(plan)
    inside, go = threading.Event(), threading.Event()

    def held(args):
        inside.set()
        go.wait(10)
    world.fake.before["pull"] = held
    work = world.jenkins.call("apply_plan", plan["plan"])["work"]
    assert inside.wait(10)
    world.jenkins.call("service_cancel", work)
    go.set()
    end = world.wait(work)
    assert end["ok"] is False and end["answer"]["said"] == "cancelled"
    assert world.fake.containers == {} and world.fake.changes() == ["pull"]


def test_two_applies_on_one_target_are_one_at_a_time_by_their_order(world):
    world.installed()
    world.carry("stop")
    first, second = world.plan("start"), world.plan("restart")
    world.approve_all(first)
    world.approve_all(second)
    inside, go = threading.Event(), threading.Event()

    def held(args):
        inside.set()
        go.wait(10)
    world.fake.before["start"] = held
    work = world.jenkins.call("apply_plan", first["plan"])["work"]
    assert inside.wait(10)
    with pytest.raises(Refusal, match="one change at a time"):
        world.jenkins.call("apply_plan", second["plan"])
    go.set()
    assert world.wait(work)["ok"]


def test_one_plan_applied_twice_at_once_is_carried_out_once(world):
    world.grant()
    plan = world.plan()
    world.approve_all(plan)
    barrier = threading.Barrier(2, timeout=10)
    answers: list = []
    original = world.firewall.plan_words

    def words(plan_id):
        barrier.wait()  # both asks are inside apply, past its first checks, before either holds the target
        return original(plan_id)
    world.firewall.plan_words = words

    def ask():
        try:
            answers.append(world.jenkins.call("apply_plan", plan["plan"]))
        except Refusal as e:
            answers.append(e)
    ts = [threading.Thread(target=asking.handed(ask)) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(15)
    works = [a for a in answers if isinstance(a, dict)]
    refused = [str(a) for a in answers if isinstance(a, Refusal)]
    assert len(works) == 1 and len(refused) == 1, answers
    assert "one change at a time" in refused[0] or "no plan" in refused[0]
    world.wait(works[0]["work"])
    assert len(world.fake.argv_of("create")) == 1


def test_turning_it_off_cancels_and_joins_works_and_stops_page_services(world):
    world.installed()
    world.app.off.add("standin-host")
    world.app.detach("standin-host")
    assert world.fake.containers["liminal-jenkins-ci-controller"]["state"] == "exited"
    assert world.host._svc.plans.waiting() == [] and not world.host._svc.works.running()


def test_a_detach_for_invalidity_stops_nothing(world):
    world.installed()
    world.app.detach("standin-host")  # not turned off: the platform detached it for being invalid
    assert world.fake.containers["liminal-jenkins-ci-controller"]["state"] == "running"


def test_the_platforms_stop_stops_page_services(world):
    world.installed()
    world.host.app_stopping()
    assert world.fake.containers["liminal-jenkins-ci-controller"]["state"] == "exited"


def test_release_owned_stops_the_askers_services_alone(world):
    world.installed()
    world.page("standin-host", "grant_service", "gocd", "wsl-ubuntu")
    plan = world.plan(sid="gocd/ci", spec_=W.spec(owner="gocd", host=8153), who=world.gocd)
    world.approve_all(plan)
    world.wait(world.gocd.call("apply_plan", plan["plan"])["work"], who=world.gocd)
    world.gocd.call("release_owned")
    assert world.fake.containers["liminal-gocd-ci-controller"]["state"] == "exited"
    assert world.fake.containers["liminal-jenkins-ci-controller"]["state"] == "running"
    with pytest.raises(AskRefused):
        world.page("standin-host", "release_owned")


def test_hosted_file_gives_a_readable_alone(world):
    world.installed()
    world.fake.volumes["liminal-jenkins-ci-home"]["files"]["secrets/initialAdminPassword"] = b"unlock-1234"
    got = world.jenkins.call("hosted_file", "jenkins/ci", "controller", "unlock")
    assert got["text"] == "unlock-1234"
    with pytest.raises(Refusal, match="names no readable"):
        world.jenkins.call("hosted_file", "jenkins/ci", "controller", "../../etc/shadow")
    with pytest.raises(Refusal, match="jenkins alone"):
        world.gocd.call("hosted_file", "jenkins/ci", "controller", "unlock")


def test_no_thread_is_left_and_every_answer_is_json(world):
    before = set(threading.enumerate())
    done = standins.conformance(world.jenkins, world.page, W.spec(), "wsl-ubuntu", world.wait) if world.grant() is None \
        else None
    assert done and done[-1] == "conformance"
    left = [t for t in threading.enumerate() if t not in before and t.is_alive()]
    assert left == []
    for answer in (world.jenkins.call("hosting", "jenkins", {"linux": W.spec()}), world.page("standin-host", "status"),
                   world.jenkins.call("exposures"), world.jenkins.call("segments")):
        assert json.loads(json.dumps(answer)) == answer


def test_hosting_says_each_targets_fit_and_notes_who_asked(world):
    got = world.jenkins.call("hosting", "jenkins", {"linux": W.spec()})
    t = got["targets"][0]
    assert t["id"] == "wsl-ubuntu" and t["fit"]["takes"] == "" and t["granted"] == []
    assert "jenkins" in world.host._svc.askers


def test_a_wsl_plugin_without_hold_is_said_as_differs(tmp_path):
    w = W.World(wsl_holds=False, folder=tmp_path)
    got = w.jenkins.call("hosting", "jenkins", {"linux": W.spec()})
    assert got["targets"][0]["fit"]["parts"]["lifecycle"]["fit"] == "differs"
    w.grant()
    plan = w.plan()
    assert "accept_differs" in [a["name"] for a in plan["accepts"]]


def test_an_old_docker_cannot_host_a_service(world):
    world.fake.version = "27.5.1"
    got = world.jenkins.call("hosting", "jenkins", {"linux": W.spec()})
    assert "older than 28.2.0" in got["targets"][0]["fit"]["takes"]


def test_the_conformance_sequence_runs_on_the_stand_in(world):
    world.grant()
    assert standins.conformance(world.jenkins, world.page, W.spec(), "wsl-ubuntu", world.wait)[-1] == "conformance"
    assert world.fake.containers == {} and world.fake.volumes == {} and world.fake.networks == {}


# -- 1.116.4: the T37c review's B1, M1 and its cheap minors (m1, m2, m3, m4, m6, n1, n3) -------------------------------
GRAB = "error from daemon in stream: Error grabbing logs: invalid character '\\x00' looking for beginning of value"
ROW = "2026-12-04T10:00:00.000000000Z " + "x" * 68  # 100 bytes with its line feed


def _plugin_like(world, errs, fail_from=1, last=GRAB):
    """A runner as the plugins' are (it takes no err=): `docker logs --timestamps <c>` writes the container's output
    into `out=`, then (from its `fail_from`th call on; 0 before) ends 1 with the container's standard error given back
    whole and docker's own words (`last`) after it."""
    real = world.fake.__call__
    calls = {"n": 0}

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None):
        args = [str(a) for a in argv]
        if "logs" in args and "--timestamps" in args and out:
            calls["n"] += 1
            failing = calls["n"] >= fail_from
            with open(out, "wb") as sink:
                sink.write("".join(f"{x}\n" for x in world.fake.logs.get(args[-1], [])).encode("utf-8"))
            return (1 if failing else 0), b"", "".join(f"{x}\n" for x in errs) + (f"{last}\n" if failing else "")
        return real(argv, timeout, stdin=stdin, env=env, binary=binary, out=out)
    return runner


def _use_runner(world, monkeypatch, runner):
    monkeypatch.setattr(world.host, "runtime_of", lambda t, _f=world.host.runtime_of: _swap(_f(t), runner))


def _kept_bytes(world) -> dict[str, bytes]:
    folder = world.host._log_folder()
    return {p.name: p.read_bytes() for p in sorted(folder.glob("*.log"))} if folder.exists() else {}


def _drive(world, monkeypatch, cap: int):
    """_free_bytes as a drive of `cap` bytes that the kept logs fill as they are written (unbuffered: each byte counted
    as it is written)."""
    from liminal_libs.machines import containerhost

    folder = world.host._log_folder()
    real = containerhost._open_new_log

    def opened(where, name):
        path, f = real(where, name)
        f.close()
        return path, open(path, "ab", buffering=0)
    monkeypatch.setattr(containerhost, "_open_new_log", opened)
    monkeypatch.setattr(containerhost, "_free_bytes", lambda _f: cap - (
        sum(p.stat().st_size for p in folder.glob("*.log")) if folder.exists() else 0))


def test_a_docker_logs_that_fails_after_its_output_says_dockers_words_alone_masked_and_keeps_the_rest(world,
                                                                                                    monkeypatch):
    """1.116.4 (the T37c review's B1, its probes PR2 and PR2b): `docker logs` fails after it gave its output, through a
    runner that takes no err= (every plugin's): its standard error, given back whole, is the container's own and then
    docker's last line. The refusal, the next plan's accept words and the memory of it say docker's words alone, masked
    and bounded; the container's standard error before them is kept as its lines in the part kept. Undone (the whole
    standard error in the words, the reason not masked, the lines not handed on, or docker's line among them), the
    secret or the container's lines are in the words, or the lines are not kept as lines. (1.116.5: a kept line goes
    through the logbook's redaction too, so its password= is masked by that shape.)"""
    world.grant()
    assert world.carry("install", spec_=W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD",
                                                         "env": "ADMIN_PASSWORD"}]))["ok"]
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started", "2026-12-04T10:00:01.1Z working"]
    big = "2026-12-04T10:00:02.0Z " + "stack frame at x.y.z(Foo.java:42) " * 200  # ~7 kB, one line
    errs = [f"2026-12-04T10:00:01.5Z config: admin password={W.SECRET}", "", big, "2026-12-04T10:00:03.0Z bye"]
    _use_runner(world, monkeypatch, _plugin_like(world, errs, fail_from=2, last=f"{GRAB} near {W.SECRET}"))
    end = world.carry("remove")  # its size read passes; its keeping fails
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    said = end["answer"]["said"]
    asked = _no_log_words(world, "remove")
    remembered = [why for _sid, _name, why in world.host._svc.unkept.values()]
    assert remembered == [f"its engine did not give its log: {GRAB} near <hidden>"]
    for words in (said, asked, *remembered):
        assert W.SECRET not in words and "stack frame" not in words and "bye" not in words, words
        assert len(words) < 1200, len(words)
    assert f"{CONTROLLER}'s log could not be kept (its engine did not give its log: {GRAB} near <hidden>; its id " \
        in asked
    (data,) = _kept_bytes(world).values()
    text = data.decode("utf-8")
    assert text.startswith("2026-12-04T10:00:00.1Z started\n2026-12-04T10:00:01.1Z working\n"
                           f"--- {CONTROLLER}: its standard error ---\n2026-12-04T10:00:01.5Z config: admin "
                           f"password={PLACEHOLDER}\n\n{big}\n2026-12-04T10:00:03.0Z bye\n"
                           f"--- {CONTROLLER}: not whole here: ")
    assert text.count("Error grabbing logs") == 1 and W.SECRET not in text  # docker's words in the last line alone


def test_the_engines_words_and_a_reason_are_bounded(world, monkeypatch):
    """1.116.4 (the T37c review's B1): docker's own words for a log it did not give are said in ENGINE_WORDS
    characters at most, and a reason a log was not kept is remembered and said in WHY_WORDS at most, whatever gave it.
    Undone, they run on with what they were given."""
    from liminal_libs.machines import containerhost
    from liminal_libs.machines.dockerruntime import ENGINE_WORDS, DockerRuntime

    rt = DockerRuntime(["docker"], lambda argv, timeout, stdin=None, env=None, binary=False, out=None: (
        1, b"", "a line of the container\nError response from daemon: " + "z" * 6000 + "\n"))
    with pytest.raises(RuntimeError) as got:
        rt.stream_logs("c", lambda n, raw: None)
    assert str(got.value).startswith("its engine did not give its log: Error response from daemon: zzz")
    assert len(str(got.value)) == len("its engine did not give its log: ") + ENGINE_WORDS
    world.installed()

    def counted(self, container):
        raise RuntimeError("its log could not be counted: " + "y" * 3000)
    monkeypatch.setattr(DockerRuntime, "log_size", counted)
    assert not world.carry("remove")["ok"]
    (why,) = [w for _s, _n, w in world.host._svc.unkept.values()]
    assert why.startswith("its log cannot be kept now: its log could not be counted: yyy")
    assert len(why) == containerhost.WHY_WORDS and why.endswith("…")


def test_a_containers_own_words_are_never_taken_for_a_driver_that_keeps_none(world, monkeypatch):
    """1.116.4 (the T37c review's m1, its probe PR3): the container's own standard error saying "does not support
    reading" before `docker logs` fails is no log driver that keeps nothing: the removal is refused (its words are
    docker's last line alone) and nothing is lost. Undone (the whole standard error read for those words), it is
    removed "with no log lost", its standard error gone."""
    world.installed()
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started"]
    errs = ["2026-12-04T10:00:01.5Z sensor: the device does not support reading"]
    _use_runner(world, monkeypatch, _plugin_like(world, errs))
    end = world.carry("remove")
    assert not end["ok"] and CONTROLLER in world.fake.containers
    assert f"its engine did not give its log: {GRAB}" in end["answer"]["said"]
    assert not [x for x in end["lines"] if "no log was lost" in x]


def test_a_bare_carriage_return_stays_inside_its_line(tmp_path):
    """1.116.4 (the T37c review's m2, its probe PR5): lines are split at line feeds alone, so a progress line's bare
    carriage returns are kept as given, in standard output and standard error given back whole and in a runtime's
    full_logs alike. Undone (bytes.splitlines, which splits there too), a line feed is added after each."""
    from liminal_libs.machines.containerhost import Runtime
    from liminal_libs.machines.dockerruntime import DockerRuntime

    rt = DockerRuntime(["docker"], lambda argv, timeout, stdin=None, env=None, binary=False, out=None: (
        0, b"o 10%\ro 50%\nlast", "e 10%\re 100%\r\n"))
    got: list = []
    rt.stream_logs("c", lambda n, raw: got.append((n, raw)))
    assert got == [(1, b"o 10%\ro 50%\n"), (1, b"last"), (2, b"e 10%\re 100%\r\n")]

    class Whole(Runtime):
        def full_logs(self, container):
            return "a 1%\ra 2%\nb\r\n"
    got = []
    Whole().stream_logs("c", lambda n, raw: got.append(raw))
    assert got == [b"a 1%\ra 2%\n", b"b\r\n"]


@pytest.mark.parametrize("how", ["finished", "closed"])
def test_a_line_after_the_writer_ended_is_refused_not_a_second_file(tmp_path, how):
    """1.116.4 (the T37c review's m3, its probe PR4): a line that comes after the log's writer was finished or closed
    (a writer that outlived its runner) raises, and no second file is made. Undone, it opens one, never closed."""
    from liminal_libs.machines import containerhost

    w = containerhost._LogWriter(tmp_path, "c", lambda s: s)
    w.line(1, b"one\n")
    if how == "finished":
        w.finish()
    else:
        w.close("cut short")
    with pytest.raises(OSError):
        w.line(1, b"late\n")
    assert len(list(tmp_path.glob("*.log"))) == 1


@pytest.mark.parametrize("size", [2_000, 1_500_000])
def test_a_log_the_check_passed_is_kept_whole_by_its_writer(world, monkeypatch, size):
    """1.116.4 (the T37c review's M1, its probe PR1): the writer asks LOG_ROOM beside each write, as the check before
    the first change counted it, so a log the check passed is kept whole on a drive with its size, LOG_ROOM and
    LOG_SLACK free. Undone (the writer asked ROOM_EVERY more), it was refused after the stop, then lost under the
    accept its refusal asked for."""
    from liminal_libs.machines import containerhost

    world.installed()
    world.fake.logs[CONTROLLER] = [ROW] * (size // 100)
    _drive(world, monkeypatch, size + containerhost.LOG_ROOM + containerhost.LOG_SLACK + 4_000)
    end = world.carry("remove")
    assert end["ok"], end
    assert CONTROLLER not in world.fake.containers
    assert [len(v) for v in _kept_bytes(world).values()] == [size]


def test_near_the_floor_every_write_looks_at_the_room(world, monkeypatch):
    """1.116.4 (the T37c review's M1): once the room last seen is within ROOM_EVERY of LOG_ROOM, the writer looks at it
    before every write, so a drive filling meanwhile (another writer) never takes the log into LOG_ROOM: it is kept in
    part and its removal refused. Undone (a look every ROOM_EVERY alone), the log runs on into the room kept free."""
    from liminal_libs.machines import containerhost

    world.installed()
    world.fake.logs[CONTROLLER] = [ROW] * 300  # 30,000 bytes
    looks: list = []

    def free(folder):  # the check sees room for all of it; then the drive fills by 1,000 bytes a look
        looks.append(1)
        return containerhost.LOG_ROOM + (10 ** 6 if len(looks) == 1 else 20_000 - 1_000 * (len(looks) - 2))
    monkeypatch.setattr(containerhost, "_free_bytes", free)
    end = world.carry("remove")
    assert not end["ok"] and CONTROLLER in world.fake.containers
    (text,) = _kept_logs(world).values()
    assert text.splitlines()[-1].startswith(f"--- {CONTROLLER}: not whole here: its log could not be kept: only ")
    assert 0 < text.count(ROW) < 30


def test_a_log_accepted_without_it_is_counted_and_kept_after_the_others(world, monkeypatch):
    """1.116.4 (the T37c review's M1, its probe PR8): in a two-part Expose… whose controller is accepted to be removed
    without its log, that log is read for its size and counted (said where the room would not hold it), and kept after
    the agent's, so it never takes the room the check counted for the agent: the agent's log is kept whole and the
    Expose… ends. Undone (it kept first), the agent's log is refused and the Expose… with it; undone (not counted),
    nothing is said of it."""
    from liminal_libs.machines import containerhost

    world.grant()
    s = _with_agent()
    for p in s["parts"]:
        for port in p.get("ports") or []:
            port["lan"] = False
    assert world.carry("install", spec_=s)["ok"]
    _logs_fail(world, "Error response from daemon: an engine fault", names={CONTROLLER})
    assert not world.carry("expose", options={"lan": True})["ok"]
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    monkeypatch.setattr(containerhost, "LOG_ROOM", 10_000)
    monkeypatch.setattr(containerhost, "ROOM_EVERY", 10_000)
    monkeypatch.setattr(containerhost, "LOG_SLACK", 1_000)
    world.fake.logs[CONTROLLER] = [ROW] * 200  # 20,000 bytes each
    world.fake.logs[AGENT] = [ROW] * 200
    _drive(world, monkeypatch, 20_000 + 10_000 + 1_000 + 5_000)
    end = _carry_with(world, "expose", options={"lan": True}, no_log=True)
    assert end["ok"], end
    kept = _kept_logs(world)
    assert [t for n, t in kept.items() if n.startswith(AGENT + ".")] == ["".join(f"{ROW}\n" for _ in range(200))]
    assert any(x.startswith(f"{CONTROLLER}: to be removed without its log, as you accepted: 20,000 bytes, kept after "
                            "every other log") for x in end["lines"])
    assert any(x.startswith(f"{CONTROLLER} removed without its log, as you accepted") for x in end["lines"])


def test_a_cancel_between_the_size_reads_reads_no_more_and_changes_nothing(world):
    """1.116.4 (the T37c review's m6): each log's size read before the first change may take up to BACKUP_S; a Cancel
    is looked for before each, so the next is never read and nothing is changed. Undone, every log is read first."""
    world.grant()
    assert world.carry("install", spec_=_with_agent())["ok"]
    plan = _approved(world, "remove")
    inside, go = threading.Event(), threading.Event()
    read: list = []

    def held(args):
        read.append(args[-1])
        if len(read) == 1:
            inside.set()
            go.wait(10)
    world.fake.before["logs"] = held
    world.fake.calls.clear()
    work = world.jenkins.call("apply_plan", plan["plan"])["work"]
    assert inside.wait(10)
    world.jenkins.call("service_cancel", work)
    go.set()
    end = world.wait(work)
    assert end["ok"] is False and end["answer"]["said"] == "cancelled"
    assert read == [AGENT] and world.fake.changes() == []
    assert _states(world) == {AGENT: ("running", "dddd"), CONTROLLER: ("running", "aaaa")}


def test_a_second_pipe_that_cannot_be_made_ends_the_first(monkeypatch):
    """1.116.4 (the T37c review's n3): where the pipe of a runner's standard error cannot be made, the pipe of its
    output, made already, is ended too (its reader not left waiting). Undone, its thread waits on."""
    from liminal_libs.machines import dockerruntime

    made: list = []
    real = dockerruntime.LinePipe

    def pipe(line, name="out"):
        if name == "err":
            raise OSError("no second pipe")
        made.append(real(line, name))
        return made[-1]
    monkeypatch.setattr(dockerruntime, "LinePipe", pipe)
    rt = dockerruntime.DockerRuntime(["docker"], standins.FakeDocker())
    with pytest.raises(OSError):
        rt.stream_logs("c", lambda n, raw: None)
    (first,) = made
    first._thread.join(10)
    assert not first._thread.is_alive()


@pytest.mark.skipif(os.name == "nt", reason="a FIFO's folder: Windows makes a named pipe")
def test_a_fifo_that_cannot_be_made_leaves_no_folder(tmp_path, monkeypatch):
    """1.116.4 (the T37c review's n3): a FIFO that cannot be made takes its folder away. Undone, it is left."""
    import tempfile

    from liminal_libs.machines import linepipe

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def refused(path, mode=0o666):
        raise OSError("no FIFO here")
    monkeypatch.setattr(linepipe.os, "mkfifo", refused)
    with pytest.raises(OSError):
        linepipe.LinePipe(lambda raw: None)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.name != "nt", reason="a Windows named pipe")
def test_the_named_pipe_refuses_remote_clients(monkeypatch):
    """1.116.4 (the T37c review's n1): the named pipe is made with PIPE_REJECT_REMOTE_CLIENTS. Undone, without."""
    import _winapi

    from liminal_libs.machines import linepipe

    modes: list = []
    real = _winapi.CreateNamedPipe

    def made(name, open_mode, pipe_mode, *rest):
        modes.append(pipe_mode)
        return real(name, open_mode, pipe_mode, *rest)
    monkeypatch.setattr(_winapi, "CreateNamedPipe", made)
    p = linepipe.LinePipe(lambda raw: None)
    p.finish(5.0)
    assert modes and modes[0] & 0x8


@pytest.mark.skipif(os.name != "nt", reason="a Windows named pipe")
@pytest.mark.parametrize("closed", [False, True])
def test_a_writer_that_connected_before_the_reader_is_read(monkeypatch, closed):
    """1.116.4 (the T37c review's m4, U2 and U3): a writer that connects to the named pipe before its reader waits for
    one (ERROR_PIPE_CONNECTED), and one that has also written and closed already (ERROR_NO_DATA), is read all the same.
    Undone, either is a failure to open the pipe (its removal refused)."""
    from liminal_libs.machines import linepipe

    real = linepipe.LinePipe._read
    monkeypatch.setattr(linepipe.LinePipe, "_read", lambda self: None)  # (its reader made to wait: opened below)
    p = linepipe.LinePipe(lambda raw: None)
    p._thread.join(5)
    monkeypatch.setattr(linepipe.LinePipe, "_read", real)
    w = open(p.path, "wb", buffering=0)
    w.write(b"one\ntwo")
    if closed:
        w.close()
    f = p._open()
    if not closed:
        w.close()
    with f:
        assert f.read() == b"one\ntwo"
    p.finish(1.0)


# -- 1.116.5 (T37d): the T37c verify's §4 (Desktop/planning/logs/2026-12-04/t37c/verify.md) ---------------------
def _secret_service(world):
    world.grant()
    assert world.carry("install", spec_=W.spec(secrets=[{"variable": "JENKINS_ADMIN_PASSWORD",
                                                         "env": "ADMIN_PASSWORD"}]))["ok"]
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started"]


def _everywhere(world, end, log_records) -> dict[str, str]:
    """Every place the words of a log not kept go: the work's answer and lines, the next plan's accept, the memory of
    it, the warn records and the part kept."""
    asked = _no_log_words(world, "remove")
    return {"said": end["answer"].get("said", ""), "asked": asked,
            "remembered": " ".join(why for _sid, _name, why in world.host._svc.unkept.values()),
            "lines": " ".join(end["lines"]), "records": " ".join(r["msg"] for r in log_records()),
            "kept": " ".join(v.decode("utf-8", "replace") for v in _kept_bytes(world).values())}


@pytest.mark.parametrize("left", [5, 9])
@pytest.mark.parametrize("where", ["at the check", "at the keeping"])
def test_a_secret_cut_by_the_engines_bound_leaves_none_of_it_anywhere(world, monkeypatch, log_records, where, left):
    """1.116.5 (T37d, the T37c verify's §4.1, its probe V7): docker's own last line is cut by the runtime (ENGINE_WORDS)
    through a secret, `left` of its first characters before the cut. The host masks before any cut and drops the word
    cut there, so none of it is in the refusal, the work's answer and lines, the next plan's accept, the memory (and so
    an Update…'s refusal), the warn records or the kept part's "not whole here" line. Undone (the kept part's line not
    said through _why), its first characters are there (5 of them: fewer than the logbook's redaction looks for)."""
    from liminal_libs.machines.dockerruntime import ENGINE_WORDS

    _secret_service(world)
    head = "error from daemon in stream: Error grabbing logs: "
    start = ENGINE_WORDS - 1 - left
    last = head + "q" * (start - len(head)) + W.SECRET + " end"
    _use_runner(world, monkeypatch, _plugin_like(world, [], fail_from=1 if where == "at the check" else 2, last=last))
    end = world.carry("remove")
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    seen = _everywhere(world, end, log_records)
    assert seen["asked"] and seen["remembered"].startswith("its ")
    assert ("not whole here" in seen["kept"]) == (where == "at the keeping")
    assert {k: W.SECRET[:left] in v for k, v in seen.items()} == {k: False for k in seen}


def test_a_secret_cut_before_it_came_is_masked_by_its_first_characters(world, monkeypatch, log_records):
    """1.116.5 (T37d, the T37c verify's §4.1): words that end in a run of a long secret's first characters (cut by
    whatever gave them) are masked as the logbook's redaction masks them, in every place they are said. Undone (the
    services' secrets alone), that run is in the refusal, the accept and the memory."""
    _secret_service(world)
    _use_runner(world, monkeypatch, _plugin_like(world, [], last=f"{GRAB} near {W.SECRET[:10]}"))
    end = world.carry("remove")
    assert not end["ok"]
    seen = _everywhere(world, end, log_records)
    assert seen["asked"] and PLACEHOLDER in seen["asked"]
    assert {k: W.SECRET[:10] in v for k, v in seen.items()} == {k: False for k in seen}


def test_a_works_line_is_masked_whole_before_it_is_cut():
    """1.116.5 (T37d, the T37c verify's §4.1): a work's line is masked whole, then cut to 2,000 characters. Undone (cut,
    then masked), a secret across the cut keeps its first characters."""
    from types import SimpleNamespace

    plan = SimpleNamespace(owner="jenkins", action="remove", subject="jenkins/ci", plan="p-1")
    work = P.Work("w-1", plan, "k", lambda text: text.replace(W.SECRET, "<hidden>"))
    work.line("x" * 1995 + W.SECRET)
    (said,) = work.page(0)["lines"]
    assert said == "x" * 1995 + "<hidd" and W.SECRET[:5] not in said


def _raw_runner(world, out_bytes: bytes):
    """A runner as the plugins' are (no err=): `docker logs --timestamps <c>` writes `out_bytes` into `out=`."""
    real = world.fake.__call__

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None):
        args = [str(a) for a in argv]
        if "logs" in args and "--timestamps" in args and out:
            with open(out, "wb") as sink:
                sink.write(out_bytes)
            return 0, b"", ""
        return real(argv, timeout, stdin=stdin, env=env, binary=binary, out=out)
    return runner


@pytest.mark.parametrize("drive", ["the promise", "a byte less", "P8's"])
def test_the_check_counts_what_the_kept_file_will_take(world, monkeypatch, drive):
    """1.116.5 (T37d, the T37c verify's §4.2, its probe P8): a log of bytes that are no UTF-8 takes three bytes in its
    kept file for each (U+FFFD). The check before the first change counts what the file will take (each line decoded
    and masked as the writer writes it), so on a drive with exactly that, LOG_ROOM and LOG_SLACK free the log is kept
    whole; a byte less, and on P8's drive (the raw bytes' promise and 100 kB), the work is refused before anything is
    stopped. Undone (the raw bytes counted), the check passes there, and the log was refused after the stop."""
    from liminal_libs.machines import containerhost

    world.installed()
    line = b"2026-12-04T10:00:00.000000000Z " + b"\xff" * 68 + b"\n"  # 100 bytes raw, 236 kept
    n = 15_000
    _use_runner(world, monkeypatch, _raw_runner(world, line * n))
    written = len(line.decode("utf-8", "replace").encode("utf-8")) * n
    spare = containerhost.LOG_ROOM + containerhost.LOG_SLACK
    _drive(world, monkeypatch, {"the promise": written + spare, "a byte less": written + spare - 1,
                                "P8's": len(line) * n + spare + 100_000}[drive])
    world.fake.calls.clear()
    end = world.carry("remove")
    if drive == "the promise":
        assert end["ok"], end
        assert [len(v) for v in _kept_bytes(world).values()] == [written]
        return
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert not [c for c in world.fake.calls if c["key"] in ("stop", "rm")] and _kept_bytes(world) == {}
    assert f"where its {written:,} and {spare:,} to spare are needed" in end["answer"]["said"]


def _turns_bound(name: str, out: list[str], err: list[str]) -> int:
    """What a log of `out` and `err` lines (each with a line feed) takes at most, every turn marked."""
    text = sum(len(x) + 1 for x in out + err)
    to_err = len(f"--- {name}: its standard error ---\n") * min(len(err), len(out) + 1)
    back = len(f"--- {name}: its standard output ---\n") * min(len(err), len(out))
    return text + to_err + back


@pytest.mark.parametrize("short", [0, 1])
def test_the_check_counts_every_turn_its_output_and_errors_can_take(world, monkeypatch, short):
    """1.116.5 (T37d, the T37c verify's §4.5, M2's note): through a runner that takes err= (two pipes, read on two
    threads), the order its output and errors are written in is not known before; the check counts a marker line for
    every turn they could take. On a drive with that, LOG_ROOM and nothing more free (LOG_SLACK 0 here), the log is kept
    whole; a byte less, and the work is refused before anything is stopped. Undone (its lines alone counted), the
    check passes a byte less too."""
    from liminal_libs.machines import containerhost

    world.installed()
    out = [f"2026-12-04T10:00:00.{i:03d}Z out {i}" for i in range(40)]
    err = [f"2026-12-04T10:00:00.{i:03d}Z err {i}" for i in range(30)]
    world.fake.logs[CONTROLLER], world.fake.err_logs[CONTROLLER] = out, err
    monkeypatch.setattr(containerhost, "LOG_SLACK", 0)
    bound = _turns_bound(CONTROLLER, out, err)
    _drive(world, monkeypatch, bound + containerhost.LOG_ROOM - short)
    world.fake.calls.clear()
    end = world.carry("remove")
    if short:
        assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
        assert not [c for c in world.fake.calls if c["key"] in ("stop", "rm")]
        assert f"where its {bound:,} and" in end["answer"]["said"]
        return
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    assert sorted(x for x in text.splitlines() if not x.startswith("---")) == sorted(out + err)


def test_the_count_holds_every_order_its_output_and_errors_can_take(tmp_path, monkeypatch):
    """1.116.5 (T37d): whatever order a log's output and errors come in (each stream's own order kept), the writer
    writes no more than _LogCounter counted; taking turns line by line, from its errors, writes exactly that. Undone
    (the marker lines not counted), the writer writes more than the count."""
    import random

    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: 1 << 40)
    out = [f"o{i}\n".encode() for i in range(7)]
    err = [f"e{i}\n".encode() for i in range(5)]
    counter = CH._LogCounter("c", lambda s: s)
    for raw in out:
        counter.line(1, raw)
    for raw in err:
        counter.line(2, raw)
    rng = random.Random(37)
    orders = [[(2, err[i // 2]) if i % 2 == 0 else (1, out[i // 2]) for i in range(10)] + [(1, x) for x in out[5:]]]
    for _ in range(300):
        streams = [2] * len(err) + [1] * len(out)
        rng.shuffle(streams)
        left = {1: list(out), 2: list(err)}
        orders.append([(s, left[s].pop(0)) for s in streams])
    sizes = []
    for k, order in enumerate(orders):
        w = CH._LogWriter(tmp_path / str(k), "c", lambda s: s)
        for stream, raw in order:
            w.line(stream, raw)
        w.finish()
        sizes.append(w.written)
    assert sizes[0] == counter.size and max(sizes) <= counter.size


def test_an_update_refused_for_its_older_previous_asks_the_accept_for_it_next(world):
    """1.116.5 (T37d, the T37c verify's V04, its probe V1): an Update… refused before its first change because the older
    …-previous's log cannot be kept asks accept_no_log for that container (by its id) in its next plan, and, approved
    with it, ends: that container removed without its log, as accepted. Undone (an Update… asks it for none), the next
    plan asks nothing and the update is refused again, with no way through."""
    _updated(world)
    _logs_fail(world, NO_SPACE, names={PREVIOUS})
    assert not world.carry("update", spec_=_third())["ok"]
    prev_id = world.fake.containers[PREVIOUS]["id"]
    asked = _no_log_words(world, "update", spec_=_third())
    assert asked.startswith(f"{PREVIOUS}'s log could not be kept (") and f"its id {prev_id[:12]})" in asked
    end = _carry_with(world, "update", spec_=_third(), no_log=True)
    assert end["ok"], end
    assert any(x.startswith(f"{PREVIOUS} removed without its log, as you accepted") for x in end["lines"])
    assert prev_id not in {c["id"] for c in world.fake.containers.values()}


def test_an_updates_refusal_finds_what_was_not_kept_by_the_containers_id(world):
    """1.116.5 (T37d, the T37c verify's V10): an Update… refused while its last update is not proven says the older
    …-previous could not be removed for its log only for the container whose log that was (its id): another container
    under that name gets the plain refusal. Undone (found by the name it had), the other one is said not removed for a
    log that was never its own."""
    _updated(world)
    _logs_fail(world, NO_SPACE, names={PREVIOUS}, full=True)
    assert _carry_with(world, "update", spec_=_third())["ok"]
    assert sorted(world.fake.containers) == [CONTROLLER, BEFORE, PREVIOUS]
    with pytest.raises(Refusal) as e:
        world.plan("update", spec_=W.newer())
    assert f"the older {PREVIOUS} could not be removed (" in str(e.value)
    world.fake.containers[PREVIOUS]["id"] = "e" * 64  # another container under its name
    with pytest.raises(Refusal) as e:
        world.plan("update", spec_=W.newer())
    assert "could not be removed (" not in str(e.value) and "was not seen to answer" in str(e.value)


def test_two_logs_not_kept_after_the_check_are_one_refusal_naming_both(world):
    """1.116.5 (T37d, the T37c verify's V29, its probe V6): both parts' logs pass the check, then cannot be kept: one
    refusal names both, nothing is removed, and the next plan asks accept_no_log for both. Undone (the first alone
    refused), the second is in neither."""
    world.grant()
    assert world.carry("install", spec_=_with_agent())["ok"]
    _logs_fail(world, NO_SPACE, names={CONTROLLER, AGENT}, full=True)
    end = world.carry("remove")
    assert not end["ok"] and not world.fake.argv_of("rm")
    assert end["answer"]["said"].startswith("2 containers are not removed, their logs not kept: ")
    asked = _no_log_words(world, "remove")
    assert f"{CONTROLLER}'s log could not be kept (" in asked and f"{AGENT}'s log could not be kept (" in asked


def test_a_log_still_coming_after_its_command_ended_is_not_taken_whole(monkeypatch):
    """1.116.5 (T37d, the T37c verify's V48, a log loss): a pipe still being written to when its reader's wait after the
    command's end runs out is an error (its log is not whole: the removal is refused). Undone, what came by then is
    taken as the whole log, and its container removed with its end lost."""
    from liminal_libs.machines import dockerruntime, linepipe

    monkeypatch.setattr(linepipe.LinePipe.finish, "__defaults__", (0.5,))
    held: list = []

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None):
        f = open(out, "wb", buffering=0)
        f.write(b"one\n")
        held.append(f)  # its writer not ended when the command is
        return 0, b"", ""
    rt = dockerruntime.DockerRuntime(["docker"], runner)
    try:
        with pytest.raises(RuntimeError, match="could not be read through its pipe"):
            rt.stream_logs("c", lambda n, raw: None)
    finally:
        for f in held:
            f.close()


def test_a_runtime_that_streams_its_log_alone_keeps_it(world, monkeypatch):
    """1.116.5 (T37d, the T37c verify's V50): a runtime whose stream_logs is its own and whose full_logs is the base's
    (none yet does) reads its engine's log: kept before its container is removed. Undone (full_logs alone looked at),
    it is removed with no log kept."""
    from liminal_libs.machines import containerhost
    from liminal_libs.machines.dockerruntime import DockerRuntime

    world.installed()
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z one"]
    monkeypatch.setattr(DockerRuntime, "full_logs", containerhost.Runtime.full_logs)
    end = world.carry("remove")
    assert end["ok"], end
    assert list(_kept_logs(world).values()) == ["2026-12-04T10:00:00.1Z one\n"]


def test_a_kept_log_goes_through_the_logbooks_redaction_line_by_line(world):
    """1.116.5 (T37d, the T37c verify's §4.4): a kept container log is masked a line at a time by the services' own
    secrets and the logbook's redaction: its shapes (an Authorization header, a URL's password), a key a Login handed
    out, a long key's first characters cut at a line's end. Undone (the services' secrets alone), they are kept in
    clear."""
    from liminal_libs.logbook import redact

    key = "LoginKey-7f3a9c21d4e5b6a7"
    redact.register_pair("massive-account-api-key", key)
    world.installed()
    world.fake.logs[CONTROLLER] = [
        "2026-12-04T10:00:00.1Z GET /x Authorization: Bearer abc.def-ghi",
        f"2026-12-04T10:00:00.2Z using {key} for the feed",
        f"2026-12-04T10:00:00.3Z cut short: {key[:10]}",
        "2026-12-04T10:00:00.4Z db at postgres://admin:hunter2-pass@db:5432/x",
        "2026-12-04T10:00:00.5Z a plain line"]
    assert world.carry("remove")["ok"]
    (text,) = _kept_logs(world).values()
    assert "abc.def-ghi" not in text and key[:10] not in text and "hunter2-pass" not in text
    assert text.count(PLACEHOLDER) == 4 and text.splitlines()[-1] == "2026-12-04T10:00:00.5Z a plain line"


def _two_asides(world) -> tuple[str, str]:
    """Two failed updates in one UTC second, each new container set aside with its log not kept; then its engine
    gives logs again and the service answers."""
    world.installed()
    world.host.out.wall = lambda: WALL
    _never_answers(world)
    _logs_fail(world, NO_SPACE, names={CONTROLLER})
    for spec in (W.newer(), _third()):
        assert not world.carry("update", spec_=spec)["ok"]
    first = C.failed_name("jenkins/ci", "controller", STAMP)
    second = C.failed_name("jenkins/ci", "controller", f"{STAMP}-2")
    assert {first, second} <= set(world.fake.containers)
    world.host.out.health = lambda h, p, path: True
    world.fake.before.pop("logs")
    world.fake.fail.pop("logs", None)
    return first, second


def test_one_container_set_aside_is_removed_alone_its_log_kept_first(world):
    """1.116.5 (T37d, the T37c review's m5): Remove… of one container a failed update set aside is a plan of its own
    (remove_aside), asking accept_no_log for that container alone (by its id) where its log was not kept: its work
    keeps its log, then removes it, and leaves the service and the other one set aside as they are. Undone (no such
    plan), it is refused; undone (its work removes another), the other one is gone."""
    first, second = _two_asides(world)
    words = _no_log_words(world, "remove_aside", options={"container": first})
    assert words.startswith(f"{first}'s log could not be kept (") and second not in words
    world.fake.calls.clear()
    end = _carry_with(world, "remove_aside", options={"container": first}, no_log=True)
    assert end["ok"], end
    assert first not in world.fake.containers and second in world.fake.containers
    assert world.fake.containers[CONTROLLER]["state"] == "running"
    assert [n for n in _kept_logs(world) if n.startswith(first + ".")]
    assert not [x for x in end["lines"] if "as you accepted" in x]  # (its log kept: the accept was not needed)
    assert [a[-1] for a in world.fake.argv_of("rm")] == [first]


def test_remove_aside_names_one_of_the_service_set_aside_or_is_refused(world):
    """1.116.5 (T37d): remove_aside is refused for a container that is not one of the service's set aside (its current
    one, a name of another service's), before any plan is held. Undone, its current container would be removed
    alone."""
    first, _second = _two_asides(world)
    for name in (CONTROLLER, "liminal-gocd-ci-server-failed-20261204T203056Z", ""):
        with pytest.raises(Refusal, match="set aside"):
            world.plan("remove_aside", options={"container": name})
    assert world.plan("remove_aside", options={"container": first})["plan"]


def test_the_container_plugins_page_says_what_is_set_aside_with_its_service(world):
    """1.116.5 (T37d, the T37c review's m5): its Liminal's services table says, with a service's state, the containers
    its failed updates set aside, and where one is removed alone. Undone, they are unseen."""
    first, second = _two_asides(world)
    table = next(t for t in world.host.service_status()["tables"] if t["title"] == "Liminal's services")
    (row,) = table["rows"]
    assert row[2]["sub"].startswith(f"2 set aside by a failed update, each with its log ({first}, {second})"), row


@pytest.mark.parametrize("where", ["at the check", "at the keeping"])
def test_a_log_not_kept_for_room_asks_no_accept_once_the_room_is_there(world, monkeypatch, where):
    """1.116.5 (T37d, the T37c review's n5): a log not kept for room alone is remembered with the room that keeps it;
    once that room is free, the next plan asks no accept_no_log for it and its work keeps the log. One not kept for
    another cause is asked for until it is kept (test_an_accept_for_one_container_never_covers_a_new_one_of_its_name).
    Undone, every plan asks it until the platform restarts."""
    from liminal_libs.machines import containerhost

    world.installed()
    world.fake.logs[CONTROLLER] = [ROW] * 10
    free: list = [4096 if where == "at the check" else None]
    looks: list = []

    def room(folder):
        looks.append(1)
        return free[0] if free[0] is not None else (1 << 40 if len(looks) == 1 else 4096)
    monkeypatch.setattr(containerhost, "_free_bytes", room)
    end = world.carry("remove")
    assert not end["ok"] and CONTROLLER in world.fake.containers
    assert _no_log_asked(world, "remove") == [C.ACCEPT_NO_LOG]  # no room still
    free[0] = 1 << 40
    assert _no_log_asked(world, "remove") == []
    assert world.host._svc.unkept == {}
    end = world.carry("remove")
    assert end["ok"], end
    assert [t for n, t in _kept_logs(world).items() if ROW in t and "not whole" not in t]


@pytest.mark.skipif(os.name != "nt", reason="a Windows named pipe")
def test_the_named_pipe_lets_its_own_user_alone_in(monkeypatch):
    """1.116.5 (T37d, the T37c review's n1): the named pipe's access list is protected and names this process's user
    alone. Undone (the default descriptor), it lets Everyone and the anonymous account read it as well."""
    import ctypes

    from liminal_libs.logbook import winacl
    from liminal_libs.machines import linepipe

    _k32, adv = winacl._dlls()
    adv.GetSecurityInfo.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p,
                                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetSecurityInfo.restype = ctypes.c_uint32
    real = linepipe.LinePipe._read
    monkeypatch.setattr(linepipe.LinePipe, "_read", lambda self: None)  # (no ConnectNamedPipe waiting on its handle:
    p = linepipe.LinePipe(lambda raw: None)                             # a synchronous handle is read one at a time)
    p._thread.join(5)
    monkeypatch.setattr(linepipe.LinePipe, "_read", real)
    try:
        sd = ctypes.c_void_p()
        assert adv.GetSecurityInfo(p._handle, 6, 4, None, None, None, None, ctypes.byref(sd)) == 0
        text = ctypes.c_wchar_p()
        assert adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(text), None)
        _k32.LocalFree(sd)
    finally:
        p.finish(5.0)
    assert text.value in {f"D:P(A;;FA;;;{name})" for name in winacl.user_names()}  # (LA: the built-in Administrator)


def test_a_log_whose_last_bytes_cannot_be_written_is_closed_with_its_line(tmp_path, monkeypatch):
    """1.116.5 (T37d, the T37c review's n4): a kept log whose buffered bytes cannot be written as it is closed (its
    drive full meanwhile) still ends with its "not whole here" line, written on its own, and its writer then counts
    what the file holds. Undone, the file holds no such line, and `written` counts bytes it never held."""
    from liminal_libs.machines import containerhost

    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 1 << 40)
    real = containerhost._open_new_log

    class Full:
        """A file whose buffered bytes can never be written."""

        def __init__(self, f):
            self.f = f

        def write(self, data):
            return len(data)

        def flush(self):
            raise OSError(28, "No space left on device")

        def close(self):
            self.f.close()
            raise OSError(28, "No space left on device")
    monkeypatch.setattr(containerhost, "_open_new_log", lambda where, name: (lambda p, f: (p, Full(f)))(
        *real(where, name)))
    w = containerhost._LogWriter(tmp_path, "c", lambda s: s)
    w.line(1, b"one\n")
    with pytest.raises(OSError):
        w.finish()
    with pytest.raises(OSError, match="No space left"):  # (finish's failure holds: nothing more is written)
        w.line(1, b"two\n")
    w.close("its log could not be kept: no room")
    (path,) = tmp_path.glob("*.log")
    assert path.read_text(encoding="utf-8") == ("--- c: not whole here: its log could not be kept: no room; its engine "
                                                "still holds all of it ---\n")
    assert w.written == path.stat().st_size


def test_the_engines_words_are_said_as_far_as_the_hosts_bound(world, monkeypatch):
    """1.116.5 (T37d, the T37c verify's §4.1): docker's own words are cut far wider in the runtime (ENGINE_WORDS) than
    the host says them (WHY_WORDS), so the host masks all it says before it cuts, and says as many as WHY_WORDS. Undone
    (the runtime cutting at 300 again), a reason holds what the runtime left of them, cut before any mask."""
    from liminal_libs.machines import containerhost

    _secret_service(world)
    words = " ".join(f"w{i:03d}" for i in range(300))  # 1,499 characters of docker's own words
    _use_runner(world, monkeypatch, _plugin_like(world, [], last=f"{GRAB} {words}"))
    assert not world.carry("remove")["ok"]
    (why,) = [w for _s, _n, w in world.host._svc.unkept.values()]
    assert why.startswith(f"its log cannot be kept now: its engine did not give its log: {GRAB} w000 w001")
    assert len(why) == containerhost.WHY_WORDS and why.endswith("…")


def test_the_sizes_remembered_for_room_are_bounded(world):
    """1.116.5 (T37d): the sizes the check before a work's first change counted (kept for n5's room) are at most 256,
    the oldest let go first. Undone (no bound), they grow with every container ever checked."""
    world.installed()
    world.host._svc.sized.update({f"f{i:03d}": 1 for i in range(256)})
    assert world.carry("remove")["ok"]
    sized = world.host._svc.sized
    assert len(sized) == 255 and "f000" not in sized and "f255" in sized


def test_a_reason_is_masked_before_it_is_cut_to_the_hosts_bound(world, monkeypatch, log_records):
    """1.116.5 (T37d, the T37c verify's §4.1): a secret across the host's own cut (WHY_WORDS), 5 of its first characters
    before it (fewer than the logbook's redaction looks for): masked whole first, none of it is said. Undone (cut, then
    masked), those 5 characters are in the memory and the next plan's accept."""
    from liminal_libs.machines import containerhost

    _secret_service(world)
    said = "its log cannot be kept now: its engine did not give its log: "
    k = containerhost.WHY_WORDS - 1 - 5 - len(said) - len(GRAB) - 2
    _use_runner(world, monkeypatch, _plugin_like(world, [], last=f"{GRAB} {'q' * k} {W.SECRET} end"))
    end = world.carry("remove")
    assert not end["ok"]
    (why,) = [w for _s, _n, w in world.host._svc.unkept.values()]
    assert why.startswith(f"{said}{GRAB} qqq") and len(why) == containerhost.WHY_WORDS
    seen = _everywhere(world, end, log_records)
    assert seen["asked"] and {k: W.SECRET[:5] in v for k, v in seen.items()} == {k: False for k in seen}


@pytest.mark.parametrize("where", ["at the check", "at the keeping"])
def test_a_word_its_runtime_cut_is_dropped_where_the_mask_shortens_the_rest(world, monkeypatch, log_records, where):
    """1.116.5 (T37d, the T37c verify's §4.1): docker's words cut by the runtime (ENGINE_WORDS) through a long secret,
    5 of its first characters before the cut, after twenty of it in whole: masked, the rest is short enough to be said
    to its end, so the host drops the word its runtime cut (in the reason, and in the work's line about the part kept).
    Undone (the word cut kept), those 5 characters are said."""
    from liminal_libs.machines import containerhost
    from liminal_libs.machines.dockerruntime import ENGINE_WORDS

    _secret_service(world)
    head = "error from daemon in stream: Error grabbing logs: "
    room = ENGINE_WORDS - 1 - 5 - len(head) - 1  # where the last of it begins, after head, its copies and a pad
    size = room // 20 - 2  # (a pad of 20 to 39 characters)
    secret = ("Qx7-long-key-" * 40)[:size]
    world.host._keep_secret(secret)
    pad = "q" * (room - 20 * (size + 1))
    last = head + (secret + " ") * 20 + pad + " " + secret + " end"
    assert last.index(secret, len(last) - len(secret) - 5) == ENGINE_WORDS - 1 - 5
    _use_runner(world, monkeypatch, _plugin_like(world, [], fail_from=1 if where == "at the check" else 2, last=last))
    end = world.carry("remove")
    assert not end["ok"]
    assert any(" kept in part in " in x for x in end["lines"]) == (where == "at the keeping")
    (why,) = [w for _s, _n, w in world.host._svc.unkept.values()]
    assert why.count("<hidden>") == 20 and why.endswith(" …") and len(why) < containerhost.WHY_WORDS
    seen = _everywhere(world, end, log_records)
    assert seen["asked"] and {k: secret[:5] in v for k, v in seen.items()} == {k: False for k in seen}


def test_an_updates_refusal_lets_go_a_log_not_kept_for_room_once_the_room_is_there(world, monkeypatch):
    """1.116.5 (T37d, the T37c review's n5): an Update… refused while its last update is not proven names the older
    …-previous not removed for its log only while that log has no room: once the room is free, the refusal is the
    plain one. Undone (_unkept_why remembering it until the platform restarts), it is said not removed still."""
    from liminal_libs.machines import containerhost

    _updated(world)
    world.fake.logs[PREVIOUS] = [ROW] * 10
    free: list = [None]
    looks: list = []

    def room(folder):
        looks.append(1)
        return free[0] if free[0] is not None else (1 << 40 if len(looks) == 1 else 4096)
    monkeypatch.setattr(containerhost, "_free_bytes", room)
    assert _carry_with(world, "update", spec_=_third())["ok"]
    assert PREVIOUS in world.fake.containers
    with pytest.raises(Refusal) as e:
        world.plan("update", spec_=W.newer())
    assert f"the older {PREVIOUS} could not be removed (" in str(e.value)
    free[0] = 1 << 40
    with pytest.raises(Refusal) as e:
        world.plan("update", spec_=W.newer())
    assert "could not be removed (" not in str(e.value) and "was not seen to answer" in str(e.value)


# -- 1.116.5: the T37d review's fixes (Desktop/planning/logs/2026-12-04/t37d/review.md) -------------------------------
@pytest.mark.parametrize("left", [5, 9])
def test_a_removal_accepted_without_its_log_says_its_reason_masked_before_any_cut(world, monkeypatch, log_records,
                                                                                   left):
    """1.116.5 (the T37d review's M2, its probe RV1): V7's case at the keeping (docker's last line cut by ENGINE_WORDS
    through the service's secret, `left` of its first characters before the cut), then the Remove… its refusal asks for,
    approved without its log: the work's lines, its answer and the warn record say the reason through _why, so none of
    the secret is there. Undone (the reason said raw), its first 5 characters are in the warn record."""
    from liminal_libs.machines.dockerruntime import ENGINE_WORDS

    _secret_service(world)
    head = "error from daemon in stream: Error grabbing logs: "
    start = ENGINE_WORDS - 1 - left
    last = head + "q" * (start - len(head)) + W.SECRET + " end"
    _use_runner(world, monkeypatch, _plugin_like(world, [], fail_from=2, last=last))
    assert not world.carry("remove")["ok"]
    before = len(log_records())
    end = _carry_with(world, "remove", no_log=True)
    assert end["ok"] and CONTROLLER not in world.fake.containers, end
    records = log_records()[before:]
    accepted = [r for r in records if "as you accepted" in r.get("msg", "")]
    assert accepted and accepted[0]["level"] == "warn"
    assert "Error grabbing logs" in accepted[0]["msg"]
    seen = json.dumps([end["lines"], end["answer"], [r.get("msg") for r in records]])
    assert W.SECRET[:left] not in seen


def _long_log(world, n: int) -> list[str]:
    lines = [f"2026-12-04T10:00:{i % 60:02d}.{i:09d}Z INFO [main] handled request {i} in {i % 97} ms" for i in range(n)]
    world.fake.logs[CONTROLLER] = lines
    return lines


def _counting_masks(monkeypatch, at):
    """The kept lines' masks counted, each in the phase `at` names then ("check" before the stop, "keep" after it)."""
    from liminal_libs.machines import containerhost

    counted = {"check": 0, "keep": 0}
    real = containerhost._KeptMask.line

    def line(self, stream, text):
        counted[at["now"]] += 1
        return real(self, stream, text)
    monkeypatch.setattr(containerhost._KeptMask, "line", line)
    return counted


def test_a_log_is_masked_once_its_keeping_after_the_stop_takes_what_the_check_found_unmasked(world, monkeypatch):
    """1.116.5 (the T37d review's M1, its probe RV3): the check before a work's first change masks each line of a log
    as it counts it (the slow part: the logbook's redaction); the keeping after the stop writes each block of lines the
    same as the check read, whose every line the mask left as it was, as it is, so the service is stopped only while its
    log is read again. The kept file is the same, and its size is what the check counted. Undone (every line masked
    again after the stop), each line is masked twice, once with the service stopped."""
    world.installed()
    lines = _long_log(world, 2 * 1024 + 500)  # (two whole blocks, and one in part)
    at = {"now": "check"}
    world.fake.before["stop"] = lambda args: at.update(now="keep")
    counted = _counting_masks(monkeypatch, at)
    end = world.carry("remove")
    assert end["ok"], end
    assert counted == {"check": len(lines), "keep": 0}, counted
    (text,) = _kept_logs(world).values()
    assert text == "".join(f"{x}\n" for x in lines)


@pytest.mark.parametrize("case", ["a line changed", "a secret of the services", "a value registered",
                                  "a PEM block begun before"])
def test_a_block_is_masked_again_where_it_or_the_masks_changed_since_the_check(world, monkeypatch, case):
    """1.116.5 (the T37d review's M1): a block is taken as the check read it only where it is the same (its digest),
    the masks are those of the check (the services' secrets and the logbook's register: ContainerHost._mask_gen) and
    the stream is not inside a PEM block where it begins. Here each of those differs at the stop: a line holding a
    password= replaces one of the first block; the services (a secret too short for the logbook's register) or the
    logbook come to know a value the second block holds; the first block ends in a PEM block's first line, the second
    holding its key. Each is masked in the kept file. Undone (any of these looked at no more), the value or the key is
    kept in clear."""
    from liminal_libs.logbook import redact

    world.installed()
    lines = _long_log(world, 3 * 1024)
    value = "late-known-value-0123456789abcdef"
    body = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
    lines[1500] = f"2026-12-04T10:00:00.5Z connected with {value} as its key"
    short = "Zq9x7w"  # (a service's secret too short for the logbook's register: the services' own list alone)
    lines[1600] = f"2026-12-04T10:00:00.6Z given {short} at its start"
    if case == "a PEM block begun before":
        for i in range(1024, 1030):
            lines[i] = f"2026-12-04T10:00:01.{i}Z {body}"
        lines[1030] = "2026-12-04T10:00:01.9Z -----END RSA PRIVATE KEY-----"
    world.fake.logs[CONTROLLER] = lines
    if case == "a value registered":
        for name in ("_values", "_sorted", "_long", "_heads", "_bytes"):
            monkeypatch.setattr(redact, name, set(redact._values) if name == "_values" else getattr(redact, name))
        monkeypatch.setattr(redact, "_generation", [redact._generation[0]])

    def at_stop(args):
        if case == "a line changed":
            lines[3] = "2026-12-04T10:00:00.1Z login with password=hunter2-changed-value"
        elif case == "a secret of the services":
            world.host._keep_secret(short)
        elif case == "a value registered":
            assert redact.register(value)
        else:
            lines[1023] = "2026-12-04T10:00:00.9Z -----BEGIN RSA PRIVATE KEY-----"
    world.fake.before["stop"] = at_stop
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    assert "hunter2-changed-value" not in text and body not in text
    if case == "a secret of the services":
        assert short not in text
    if case == "a value registered":
        assert value not in text
    assert text.count("\n") == len(lines)


def test_a_kept_log_is_masked_behind_dockers_stamp_and_through_a_pem_block(world):
    """1.116.5 (the T37d review's m1, its probe RV2): each kept line begins with docker's stamp, which its mask leaves
    out of what the logbook's redaction looks at, so a header line (`password: ...`, `X-Auth-Token: ...`) is masked as
    it is without the stamp; and from a PEM block's first line to its last, every line of its stream is masked. The
    check counts it the same (the file is the size counted). Undone (the stamp looked at, or a line at a time alone),
    the header lines or the key's body are kept in clear."""
    world.installed()
    body = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
    world.fake.logs[CONTROLLER] = [
        "2026-12-04T10:00:00.1Z password: hunter2-db-secret-value",
        "2026-12-04T10:00:00.2Z X-Auth-Token: tok-0123456789abcdef0123",
        "2026-12-04T10:00:00.3Z -----BEGIN RSA PRIVATE KEY-----",
        f"2026-12-04T10:00:00.4Z {body}",
        "2026-12-04T10:00:00.45Z ",
        f"2026-12-04T10:00:00.46Z {body[::-1]}",
        "2026-12-04T10:00:00.5Z -----END RSA PRIVATE KEY----- then db_password=hunter3-form-value",
        "2026-12-04T10:00:00.6Z served",
    ]
    sizes = []
    real = world.host._log_size

    def sized(rt, cname, blocks=None):
        sizes.append(real(rt, cname, blocks))
        return sizes[-1]
    world.host._log_size = sized
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    for clear in ("hunter2-db-secret-value", "tok-0123456789abcdef0123", body, body[::-1], "hunter3-form-value"):
        assert clear not in text, clear
    assert text.splitlines() == [
        f"2026-12-04T10:00:00.1Z password: {PLACEHOLDER}", f"2026-12-04T10:00:00.2Z X-Auth-Token: {PLACEHOLDER}",
        f"2026-12-04T10:00:00.3Z {PLACEHOLDER}", f"2026-12-04T10:00:00.4Z {PLACEHOLDER}",
        f"2026-12-04T10:00:00.45Z {PLACEHOLDER}", f"2026-12-04T10:00:00.46Z {PLACEHOLDER}",
        f"2026-12-04T10:00:00.5Z {PLACEHOLDER} then db_password={PLACEHOLDER}", "2026-12-04T10:00:00.6Z served"]
    assert sizes == [len(text.encode("utf-8"))]


def _err_runner(world, fail_from: int, words: str, errs=()):
    """A runner as the plugins' 0.5.6 are (it takes err=): `docker logs --timestamps <c>` writes the container's output
    into `out=` and its standard error (`errs`) into `err=`, then, from its `fail_from`th call on, docker's own `words`
    after them, and ends 1."""
    real = world.fake.__call__
    calls = {"n": 0}

    def runner(argv, timeout, stdin=None, env=None, binary=False, out=None, err=None):
        args = [str(a) for a in argv]
        if "logs" in args and "--timestamps" in args and out and err:
            calls["n"] += 1
            failing = calls["n"] >= fail_from
            with open(out, "wb") as sink:
                sink.write("".join(f"{x}\n" for x in world.fake.logs.get(args[-1], [])).encode("utf-8"))
            with open(err, "wb") as sink:
                sink.write(("".join(f"{x}\n" for x in errs) + (f"{words}\n\n" if failing else "")).encode("utf-8"))
            return (1 if failing else 0), b"", ""
        return real(argv, timeout, stdin=stdin, env=env, binary=binary, out=out, err=err)
    return runner


def test_a_docker_logs_that_fails_before_any_output_through_err_leaves_no_file_of_its_words(world, monkeypatch):
    """1.116.5 (the T37d review's m2, its probe RV6): through a runner that takes err= (the plugins' 0.5.6), docker's
    own words when `docker logs` fails come last on the pipe of its standard error; that last line is handed on only
    once the command ended well, so a failure before any output leaves no file of docker's words, and one after it
    keeps the container's lines alone, docker's words said once (in the "not whole here" line). Undone (every line
    handed on as it comes), a part file of docker's words is kept and the work says the log is kept in part."""
    world.installed()
    world.fake.logs[CONTROLLER] = []
    _use_runner(world, monkeypatch, _err_runner(world, 2, "Error response from daemon: an engine fault"))
    end = world.carry("remove")
    assert not end["ok"] and _states(world) == {CONTROLLER: ("running", "aaaa")}
    assert _kept_bytes(world) == {}
    assert not [x for x in end["lines"] if "kept in part" in x]
    assert "an engine fault" in _no_log_words(world, "remove")
    world.host._svc.unkept.clear()  # (the second case afresh: no accept asked)
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started"]
    _use_runner(world, monkeypatch, _err_runner(world, 2, "Error response from daemon: an engine fault",
                                                errs=["2026-12-04T10:00:00.2Z its own error", ""]))
    assert not world.carry("remove")["ok"]
    (text,) = _kept_logs(world).values()
    assert text.startswith("2026-12-04T10:00:00.1Z started\n")
    assert "2026-12-04T10:00:00.2Z its own error\n\n" in text and text.count("an engine fault") == 1


def test_a_docker_logs_that_ends_well_hands_on_its_last_error_line(world):
    """1.116.5 (the T37d review's m2): the last line of its standard error, held back until the command has ended,
    is the container's own where it ended well: handed on, with the empty lines after it. Undone (dropped), it is
    lost."""
    from liminal_libs.machines.dockerruntime import DockerRuntime

    fake = standins.FakeDocker()
    fake.containers["c"] = {"id": "f" * 64, "name": "c"}
    fake.logs["c"] = ["o1"]
    fake.err_logs["c"] = ["e1", "e2", ""]
    got: list = []
    DockerRuntime(["docker"], fake).stream_logs("c", lambda n, raw: got.append((n, raw)))
    assert [raw for n, raw in got if n == 2] == [b"e1\n", b"e2\n", b"\n"]


def test_remove_aside_says_nothing_was_removed_when_it_was_gone(world, monkeypatch):
    """1.116.5 (the T37d review's n1, its probe RV4): a container set aside that another hand removed between the
    check and the keeping: the answer says it was not there and nothing was removed. Undone, it says it removed it."""
    first, _second = _two_asides(world)
    real = world.host._keep_all

    def keep_all(work, rt, names):
        for n in names:
            world.fake.containers.pop(n, None)
        return real(work, rt, names)
    monkeypatch.setattr(world.host, "_keep_all", keep_all)
    end = _carry_with(world, "remove_aside", options={"container": first}, no_log=True)
    assert end["ok"], end
    assert end["answer"]["said"].startswith(f"{first} was not there any more on ")
    assert "nothing was removed" in end["answer"]["said"]
    assert not [x for x in end["lines"] if x == f"{first} removed (never a volume)"]


def test_the_services_row_says_its_containers_set_aside_within_a_bound(world):
    """1.116.5 (the T37d review's n3): the names of a service's containers set aside are said in its row as far as
    ASIDES_SAID characters. Undone, the row runs on with every one."""
    from liminal_libs.machines import containerhost

    first, second = _two_asides(world)
    host = world.host
    real = host._rows

    def rows():
        out = real()
        for r in out:
            r["failed"] = [{"container": f"{first}-{i:03d}"} for i in range(40)]
        return out
    host._rows = rows
    table = next(t for t in host.service_status()["tables"] if t["title"] == "Liminal's services")
    sub = table["rows"][0][2]["sub"]
    assert sub.startswith("40 set aside by a failed update, each with its log (") and "…): Remove…" in sub
    assert len(sub) < containerhost.ASIDES_SAID + 120, len(sub)


def test_a_drive_full_at_a_write_is_no_room(tmp_path, monkeypatch):
    """1.116.5 (the T37d review's n4): a write (or the flush as it is finished) that the operating system refuses for
    a full drive (ENOSPC) is _NoRoom, as the room looked at before it would have said, so the memory of a log not kept
    for it is let go once the room is there. Undone, it is any OSError, remembered until a restart."""
    import errno

    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: 1 << 40)

    class Full:
        def __init__(self, when):
            self.when = when

        def write(self, data):
            if self.when == "write":
                raise OSError(errno.ENOSPC, "No space left on device")

        def flush(self):
            if self.when == "flush":
                raise OSError(errno.ENOSPC, "No space left on device")

        def close(self):
            pass
    for when in ("write", "flush"):
        monkeypatch.setattr(CH, "_open_new_log", lambda folder, name, _w=when: (tmp_path / f"{_w}.log", Full(_w)))
        w = CH._LogWriter(tmp_path, "c", lambda s: s)
        with pytest.raises(CH._NoRoom):
            w.line(1, b"a line\n")
            w.finish()


def test_a_size_checked_again_is_the_newest_remembered(world):
    """1.116.5 (the T37d review's n5): a container's size checked again is remembered as the newest, so the bound lets
    go the ones checked longest ago first. Undone, it keeps its first place and goes first."""
    world.installed()
    cid = world.fake.containers[CONTROLLER]["id"]
    world.host._svc.sized.update({cid: 1, **{f"f{i:03d}": 1 for i in range(255)}})
    world.fake.fail["stop"] = "Error response from daemon: cannot stop"
    assert not world.carry("remove")["ok"]
    assert list(world.host._svc.sized)[-1] == cid and len(world.host._svc.sized) == 256


# -- 1.116.5: the T37d verify's fixes (Desktop/planning/logs/2026-12-04/t37d/verify.md) --------------------------------
def _sized_as_kept(world) -> list:
    """The sizes the check before a work's first change counted (ContainerHost._log_size), in order."""
    sizes: list = []
    real = world.host._log_size

    def sized(rt, cname, blocks=None):
        sizes.append(real(rt, cname, blocks))
        return sizes[-1]
    world.host._log_size = sized
    return sizes


@pytest.mark.parametrize("stray", ["a PEM header quoted in an error line", "a PEM block whose end never comes"])
def test_a_pem_header_with_no_end_masks_no_ordinary_line_after_it(world, stray):
    """1.116.5 (the T37d verify's B1, its probe VP8): a line that begins a PEM block with no END line after it (an
    error line quoting a header; a header and one line of its body) masks the lines of its stream only while each can
    be one of a PEM block's body: the first that cannot ends it and is masked as any line, and the ordinary lines after
    it are kept as they came. The check counts them the same (the file is the size counted). Undone (the state held to
    an END line), every later line of the stream is kept as the placeholder alone. The T37d verify 2's B2: decided at
    the END line, so the one body line after a stray header is given as it came too, once an ordinary line comes."""
    world.installed()
    lines = ["2026-12-04T10:00:00.1Z started"]
    if stray.startswith("a PEM header quoted"):
        lines.append('2026-12-04T10:00:00.2Z ERROR tls: expected "-----BEGIN CERTIFICATE-----" in /etc/ssl/site.pem, '
                     "found none; serving plain")
    else:
        lines += ["2026-12-04T10:00:00.2Z -----BEGIN CERTIFICATE-----", "2026-12-04T10:00:00.3Z MIIBszCCAVmgAwIBAgIU"]
    served = [f"2026-12-04T10:00:01.{i:09d}Z INFO request {i} served in {i % 97} ms" for i in range(300)]
    world.fake.logs[CONTROLLER] = lines + served + ["2026-12-04T10:00:02.0Z password: hunter2-db-secret-value"]
    sizes = _sized_as_kept(world)
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    kept = text.splitlines()
    assert kept[0] == lines[0] and kept[len(lines):len(lines) + len(served)] == served
    assert kept[-1] == f"2026-12-04T10:00:02.0Z password: {PLACEHOLDER}"
    if stray.startswith("a PEM header quoted"):
        assert kept[1] == f'2026-12-04T10:00:00.2Z ERROR tls: expected "{PLACEHOLDER}'
    else:
        assert kept[1:3] == [f"2026-12-04T10:00:00.2Z {PLACEHOLDER}", "2026-12-04T10:00:00.3Z MIIBszCCAVmgAwIBAgIU"]
    assert sizes == [len(text.encode("utf-8"))]


def test_a_pem_key_with_its_headers_stays_masked_to_its_end(world):
    """1.116.5 (the T37d verify's B1): a key written to a log with docker's stamps, its RFC 1421 headers (Proc-Type,
    DEK-Info), the empty line after them, lines of 64 characters and a last one with its padding, stays masked whole to
    its END line, and a line that is no line of a body yet begins a block of its own masks the body after it. Undone
    (headers or empty lines taken for no body, or a line that ends the state never beginning a block), the key's body is
    kept in clear."""
    world.installed()
    body = ["MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
            "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK",
            "LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo",
            "0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg",
            "4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw=="]
    stamp = "2026-12-04T10:00:0{}.{:03d}Z ".format
    key = ([stamp(0, 1) + "-----BEGIN RSA PRIVATE KEY-----", stamp(0, 2) + "Proc-Type: 4,ENCRYPTED",
            stamp(0, 3) + "DEK-Info: AES-128-CBC,3F17F5316E2BAC89", stamp(0, 4)]
           + [stamp(0, 5 + i) + b for i, b in enumerate(body)] + [stamp(0, 50) + "-----END RSA PRIVATE KEY-----"])
    second = [stamp(1, 1) + "loaded; the next follows: -----BEGIN EC PRIVATE KEY-----",
              stamp(1, 2) + "MHcCAQEEIBkg4LVWM9nuwNSk3yByxZpYRTBnVJk5oWbHoz0BzAJsoAoGCCqGSM49",
              stamp(1, 3) + "-----END EC PRIVATE KEY-----"]
    world.fake.logs[CONTROLLER] = (key + [stamp(0, 60) + "INFO reading the next one",
                                          stamp(0, 61) + 'WARN stray: "-----BEGIN CERTIFICATE-----"'] + second
                                   + [stamp(2, 0) + "served"])
    sizes = _sized_as_kept(world)
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    for clear in body + ["4,ENCRYPTED", "3F17F5316E2BAC89", "MHcCAQEEIBkg4LVWM9nu"]:
        assert clear not in text, clear
    kept = text.splitlines()
    assert kept[:len(key)] == [x[:x.index("Z ") + 2] + PLACEHOLDER for x in key]
    assert kept[len(key):len(key) + 2] == [stamp(0, 60) + "INFO reading the next one",
                                           stamp(0, 61) + f'WARN stray: "{PLACEHOLDER}']
    assert kept[len(key) + 2:] == [stamp(1, 1) + f"loaded; the next follows: {PLACEHOLDER}",
                                   stamp(1, 2) + PLACEHOLDER, stamp(1, 3) + PLACEHOLDER, stamp(2, 0) + "served"]
    assert sizes == [len(text.encode("utf-8"))]


def test_the_pem_state_holds_at_most_pem_lines():
    """1.116.5 (the T37d verify's B1): a PEM block's state holds for PEM_LINES lines of its body at most (a 16,384-bit
    RSA key is about 200): the lines after them are masked as any line, each stream on its own. Undone (no cap), a
    stream of lines that look like base64 after a stray header is kept as the placeholder to its end. (The T37d verify
    2's B2: the lines are held, and masked whole at the cap.)"""
    from liminal_libs.machines import containerhost

    assert containerhost.PEM_LINES == 1024
    m = containerhost._KeptMask(lambda s: s)  # (its own mask none: the state alone)
    begin = "2026-12-04T10:00:00.1Z -----BEGIN CERTIFICATE-----"
    assert m.line(1, begin) == [begin] and m.holds(1) and not m.holds(2)
    words = [f"2026-12-04T10:00:00.2Z Abc{i:05d}" for i in range(containerhost.PEM_LINES + 6)]
    got = [x for w in words for x in m.line(1, w)]
    assert m.line(2, "2026-12-04T10:00:00.3Z Abc") == ["2026-12-04T10:00:00.3Z Abc"]  # (its errors: no state of theirs)
    assert got[:containerhost.PEM_LINES] == ["2026-12-04T10:00:00.2Z " + PLACEHOLDER] * containerhost.PEM_LINES
    assert got[containerhost.PEM_LINES:] == words[containerhost.PEM_LINES:] and not m.holds(1)


@pytest.mark.parametrize("runner_kind", ["no err=", "err="])
@pytest.mark.parametrize("says", ["the device does not support reading",
                                  "configured logging driver does not support reading"])
def test_a_containers_unended_line_saying_it_cannot_read_is_no_driver_that_keeps_none(world, monkeypatch, runner_kind,
                                                                                      says):
    """1.116.5 (the T37d verify's VP7, older than T37d): a container's last standard-error line with no line feed that
    says "does not support reading" (or quotes docker's own words for it), docker's failure words after it on the same
    line, is a log not given: the removal is refused and the container kept with its log. Only docker's own words for a
    driver that keeps none, the whole of the line, are one
    (test_a_log_driver_that_keeps_nothing_to_read_loses_nothing_and_removes). Through a runner that takes no err= and
    through one that does. Undone (any line holding those words, or docker's found anywhere in it), the container is
    removed without being asked, its log lost."""
    world.installed()
    world.fake.logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z started"]
    joined = f"2026-12-04T10:00:01.5Z probe: {says}; retrying " + GRAB
    base = _plugin_like(world, ["2026-12-04T10:00:01.0Z an error line of the container's own"], fail_from=2,
                        last=joined)

    def with_err(argv, timeout, stdin=None, env=None, binary=False, out=None, err=None):
        code, got, said = base(argv, timeout, stdin=stdin, env=env, binary=binary, out=out)
        if err is None:
            return code, got, said
        with open(err, "wb") as sink:  # (as the plugins' 0.5.6 runners: its standard error written into err=)
            sink.write(said if isinstance(said, bytes) else str(said or "").encode("utf-8"))
        return code, got, ""
    _use_runner(world, monkeypatch, base if runner_kind == "no err=" else with_err)
    end = world.carry("remove")
    assert not end["ok"] and CONTROLLER in world.fake.containers, end
    assert not [x for x in end["lines"] if "keeps nothing of its output" in x]
    assert "does not support reading" in _no_log_words(world, "remove")


def test_expose_and_roll_back_say_the_service_is_stopped_while_its_logs_are_kept(world):
    """1.116.5 (the T37d verify's not-blocking 2, the review's M1): Expose… and Roll back… stop the service while the
    logs of the containers they remove are kept, which takes longer the larger a log is and the more of it is masked:
    their plans say so, with the size the last check counted where one is remembered, never "(a short restart)".
    Undone, Expose… promises a short restart, or Roll back… says nothing of it, or no size is said."""
    _updated(world)
    plan = world.plan("expose", options={"lan": False})
    assert "(a short restart)" not in plan["words"] and "keep its log" in plan["words"]
    assert "the service is stopped while its log is kept (longer for a larger log" in plan["words"]
    cid = world.fake.containers[CONTROLLER]["id"]
    world.host._svc.sized[cid] = 123_456_789
    plan = world.plan("expose", options={"lan": True})
    assert "the service is stopped while its log is kept (123,456,789 bytes when last counted" in plan["words"]
    for choice in ("as-is", "backup"):
        plan = world.plan("rollback", options={"choice": choice})
        assert "The service is stopped while its log is kept (123,456,789 bytes when last counted" in plan["words"]


def test_a_log_of_errors_alone_is_counted_with_its_one_turn(world):
    """1.116.5 (the T37d verify's Y04): a log of standard error alone through two pipes takes one turn to its errors
    (min(errors, output + 1)), its marker line written before them: the check counts it, so the size counted is the
    file's. Undone (min(errors, output)), the check counts a marker fewer than is written."""
    world.installed()
    world.fake.logs[CONTROLLER] = []
    world.fake.err_logs[CONTROLLER] = ["2026-12-04T10:00:00.1Z an error", "2026-12-04T10:00:00.2Z another"]
    sizes = _sized_as_kept(world)
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    assert text.startswith(f"--- {CONTROLLER}: its standard error ---\n")
    assert sizes == [len(text.encode("utf-8"))]


def test_a_container_named_like_one_set_aside_is_none_without_its_role():
    """1.116.5 (the T37d verify's S06): _is_aside reads the role its runtime gives a container, not its name alone: a
    container named like one set aside that its runtime says is the service's current one is not removed alone.
    Undone (its name alone), it is."""
    name = C.failed_name("jenkins/ci", "controller", STAMP)
    for role, aside in (("current", False), ("previous", False), ("failed", True)):
        facts = {"containers": {name: {"state": "exited", "role": role}}}
        assert ContainerHost._is_aside("jenkins/ci", name, facts) is aside, role


def _running_aside(world) -> str:
    import copy
    import secrets

    world.installed()
    aside = C.failed_name("jenkins/ci", "controller", STAMP)
    world.fake.containers[aside] = {**copy.deepcopy(world.fake.containers[CONTROLLER]), "name": aside,
                                    "id": secrets.token_hex(32), "state": "running"}
    world.fake.logs[aside] = [ROW] * 10
    return aside


def test_remove_aside_looks_at_the_room_before_it_stops_anything(world, monkeypatch):
    """1.116.5 (the T37d verify's S09): remove_aside asks whether its container's log can be kept before its first
    change: with no room for it, the work is refused and the container set aside (running: a restart policy brought it
    back) is never stopped. Undone (no look before), it is stopped, then refused, then started again."""
    from liminal_libs.machines import containerhost

    aside = _running_aside(world)
    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 4096)
    world.fake.calls.clear()
    end = world.carry("remove_aside", options={"container": aside})
    assert not end["ok"]
    assert end["answer"]["said"].startswith("nothing of jenkins/ci is changed: this work would remove")
    assert world.fake.argv_of("stop") == [] and world.fake.containers[aside]["state"] == "running"


def test_remove_aside_refused_at_the_keeping_starts_again_what_it_stopped(world, monkeypatch):
    """1.116.5 (the T37d verify's S11, the review's RV5): a container set aside found running, whose log is checked and
    then cannot be kept: refused, and started again as it was; the service's own container untouched. Undone, it is
    left stopped."""
    aside = _running_aside(world)
    _use_runner(world, monkeypatch, _plugin_like(world, [], fail_from=2))
    end = world.carry("remove_aside", options={"container": aside})
    assert not end["ok"] and aside in world.fake.containers
    assert world.fake.containers[aside]["state"] == "running"
    assert f"{aside} started again: nothing of jenkins/ci was changed" in end["lines"]
    assert world.fake.containers[CONTROLLER]["state"] == "running"


def test_remove_aside_of_one_gone_before_its_work_says_nothing_was_removed(world, monkeypatch):
    """1.116.5 (the T37d verify's S15): a container set aside that another hand removed after its plan was taken and
    before its work read it: the work ends well, saying it was not there and nothing was removed. Undone, it is refused
    as no container set aside."""
    aside = _running_aside(world)
    world.fake.containers[aside]["state"] = "exited"
    real = world.host._do_remove_aside

    def gone_first(*args):
        world.fake.containers.pop(aside)  # (another hand: docker rm meanwhile)
        return real(*args)
    monkeypatch.setattr(world.host, "_do_remove_aside", gone_first)
    end = world.carry("remove_aside", options={"container": aside})
    assert end["ok"], end
    assert end["answer"]["said"] == f"{aside} is not there any more: nothing was removed"
    assert f"{aside} is not there any more: nothing to remove" in end["lines"]


def test_a_close_whose_line_reached_the_file_after_all_writes_it_once(tmp_path, monkeypatch):
    """1.116.5 (the T37d verify's N06, the review's n4): a kept log whose flush failed as it was closed, yet whose close
    then wrote what was held after all: its "not whole here" line is in the file once, never written again after it.
    Undone (the file's tail not looked at), the line is there twice."""
    from liminal_libs.machines import containerhost

    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 1 << 40)
    real = containerhost._open_new_log

    class Late:
        """A file whose flush fails, and whose close writes what was held after all."""

        def __init__(self, f):
            self.f, self.held = f, b""

        def write(self, data):
            self.held += data
            return len(data)

        def flush(self):
            raise OSError(5, "Input/output error")

        def close(self):
            self.f.write(self.held)
            self.f.close()
    monkeypatch.setattr(containerhost, "_open_new_log", lambda where, name: (lambda p, f: (p, Late(f)))(
        *real(where, name)))
    w = containerhost._LogWriter(tmp_path, "c", lambda s: s)
    w.line(1, b"one\n")
    w.close("its log could not be kept: an I/O error")
    (path,) = tmp_path.glob("*.log")
    line = "--- c: not whole here: its log could not be kept: an I/O error; its engine still holds all of it ---\n"
    assert path.read_text(encoding="utf-8") == "one\n" + line
    assert w.written == path.stat().st_size


def test_a_later_refusal_for_another_cause_lets_go_the_room_remembered(world, monkeypatch):
    """1.116.5 (the T37d verify's N12, the review's n5): a log refused for room, then refused for another cause (its
    engine would not give it): the room remembered with the first is let go, so its memory holds until the log is kept,
    even once that room is free. Undone (the room kept), the memory is let go once that room is free, and the next plan
    asks no accept for a log its engine would not give."""
    import types

    from liminal_libs.machines import containerhost

    class Work:
        sid = "jenkins/ci"

        def line(self, text):
            pass
    world.installed()
    host, rt = world.host, types.SimpleNamespace(mechanism="docker")
    monkeypatch.setattr(containerhost, "_free_bytes", lambda folder: 1 << 40)
    host._log_refused(Work(), rt, [(CONTROLLER, "c1", "its log cannot be kept now: no room")], rooms={"c1": 5000})
    assert host._svc.unkept_room == {"c1": 5000}
    host._log_refused(Work(), rt, [(CONTROLLER, "c1", "its log cannot be kept now: its engine did not give its log")])
    assert host._svc.unkept_room == {}
    assert host._room_now("c1") is False and "c1" in host._svc.unkept


def test_a_block_is_ended_by_its_bytes_too():
    """1.116.5 (the T37d verify's M30, the review's M1): a block of a stream ends at REUSE_LINES lines or at
    REUSE_BYTES bytes, whichever comes first, so a block the keeping holds before it writes it is at most about 1 MiB.
    Undone (its lines alone), 1,024 lines of 16 MiB each are held."""
    from liminal_libs.machines import containerhost as CH

    b = CH._Blocks()
    half = b"x" * (CH.REUSE_BYTES // 2)
    assert b.add(half) is None
    assert b.add(half) is not None and len(b.done) == 16


def test_the_checks_blocks_remembered_are_bounded(world):
    """1.116.5 (the T37d verify's M31, the review's M1): the blocks of the checks before works' first changes are kept
    for their keepings at most REUSE_KEPT, the oldest let go first. Undone, they grow with every check whose work never
    kept its log."""
    from liminal_libs.machines import containerhost as CH

    class Work:
        work = "w1"
    for i in range(CH.REUSE_KEPT + 3):
        world.host._keep_blocks(Work(), f"c{i:03d}", ((), 0), {1: b"", 2: b""})
    checked = world.host._svc.checked
    assert len(checked) == CH.REUSE_KEPT and ("w1", "c000") not in checked
    assert ("w1", f"c{CH.REUSE_KEPT + 2:03d}") in checked


def test_a_checks_blocks_are_let_go_once_its_keeping_took_them(world):
    """1.116.5 (the T37d verify's M32, the review's M1): the blocks a work's check read of a log are let go when its
    keeping takes them, so nothing of a removal is remembered after it. Undone, they stay until REUSE_KEPT more come."""
    world.installed()
    _long_log(world, 1500)
    assert world.carry("remove")["ok"]
    assert world.host._svc.checked == {}


# -- 1.116.5: the T37d verify 2's fixes (Desktop/planning/logs/2026-12-04/t37d/verify2.md) -----------------------------
_THROWAWAY: dict = {}


def _throwaway_keys() -> dict[str, list[str]]:
    """Keys made here for these tests alone, once a run (never a real secret, used for nothing else), each printed as a
    program or a container prints one, line by line (the T37d verify 2's W1): RSA-4096, EC P-384 and Ed25519, in PEM,
    OpenSSH and an OpenPGP armor's shape (a random body: its shape alone is what is masked)."""
    if _THROWAWAY:
        return _THROWAWAY
    pytest.importorskip("cryptography")
    import base64
    import secrets

    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def wrap(b64: str, width: int) -> list[str]:
        return [b64[i:i + width] for i in range(0, len(b64), width)]

    def pem(data: bytes) -> list[str]:
        return data.decode("ascii").strip("\n").split("\n")
    big = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    small, edwards = ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate()
    none, locked, E = S.NoEncryption(), S.BestAvailableEncryption(b"throwaway-test-words"), S.Encoding.PEM
    trad = pem(big.private_bytes(E, S.PrivateFormat.TraditionalOpenSSL, none))
    b64 = base64.b64encode(big.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, none)).decode("ascii")
    head, tail = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    keys = {
        "PKCS#1 at 64": trad,
        "PKCS#8 at 64": pem(big.private_bytes(E, S.PrivateFormat.PKCS8, none)),
        "PKCS#8 unwrapped (one line)": [head, b64, tail],
        "PKCS#8 wrapped at 80": [head, *wrap(b64, 80), tail],
        "PKCS#8 MIME at 76": [head, *wrap(b64, 76), tail],
        "PKCS#8 encrypted": pem(big.private_bytes(E, S.PrivateFormat.PKCS8, locked)),
        "OpenSSL's encrypted (Proc-Type, DEK-Info, an empty line)": pem(big.private_bytes(
            E, S.PrivateFormat.TraditionalOpenSSL, locked)),
        "EC SEC1": pem(small.private_bytes(E, S.PrivateFormat.TraditionalOpenSSL, none)),
        "Ed25519 PKCS#8": pem(edwards.private_bytes(E, S.PrivateFormat.PKCS8, none)),
        "PKCS#1 with CRLF (a Windows container)": [x + "\r" for x in trad],
        "PKCS#1 indented (YAML)": [f"    {x}" for x in trad],
    }
    for name, key in (("OpenSSH RSA at 70", big), ("OpenSSH Ed25519 at 70", edwards)):  # (ssh-keygen wraps at 70)
        lines = pem(key.private_bytes(E, S.PrivateFormat.OpenSSH, none))
        keys[name] = [lines[0], *wrap("".join(lines[1:-1]), 70), lines[-1]]
    armor = wrap(base64.b64encode(secrets.token_bytes(3000)).decode("ascii"), 64)
    crc = "=" + base64.b64encode(secrets.token_bytes(3)).decode("ascii")
    ph, pt = "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"
    keys["PGP armor, Version and Comment headers"] = [ph, "Version: BCPG v1.70", "Comment: a test key", "", *armor,
                                                      crc, pt]
    keys["PGP armor, no headers"] = [ph, "", *armor, crc, pt]
    # 1.118.2 (the T37d verify 3's C03): RFC 4880's other armor headers
    keys["PGP armor, MessageID, Hash and Charset headers"] = [ph, "MessageID: lTpXaAmE6xCrZpaZRXPjnwZWNajGhwgZ",
                                                              "Hash: SHA256", "Charset: UTF-8", "", *armor, crc,
                                                              pt]
    _THROWAWAY.update(keys)
    return _THROWAWAY


_KEY_FORMATS = ["PKCS#1 at 64", "PKCS#8 at 64", "PKCS#8 unwrapped (one line)", "PKCS#8 wrapped at 80",
                "PKCS#8 MIME at 76",
                "PKCS#8 encrypted", "OpenSSL's encrypted (Proc-Type, DEK-Info, an empty line)", "EC SEC1",
                "Ed25519 PKCS#8", "PKCS#1 with CRLF (a Windows container)", "PKCS#1 indented (YAML)",
                "OpenSSH RSA at 70", "OpenSSH Ed25519 at 70", "PGP armor, Version and Comment headers",
                "PGP armor, no headers", "PGP armor, MessageID, Hash and Charset headers"]


def _st(i: int) -> str:
    """docker's stamp as `logs --timestamps` gives it."""
    return f"2026-12-04T10:{(i // 60) % 60:02d}:{i % 60:02d}.{i:09d}Z "


def _check_and_keep(tmp_path, monkeypatch, events, mask=None, keeping=None) -> tuple[list[str], int, int]:
    """`events` ((stream, line)) counted as the check before a work's first change counts them (_LogCounter), then
    kept as the keeping after the stop keeps them (_LogWriter through _Reuse with the check's blocks; `keeping`: the
    events it reads, where they differ): the kept lines, the size counted and the bytes written."""
    from liminal_libs.logbook import redact
    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: 1 << 40)
    mask = mask or (lambda t: redact.text(t))
    c = CH._LogCounter("c", mask)
    for s, x in events:
        c.line(s, f"{x}\n".encode("utf-8"))
    w = CH._LogWriter(tmp_path, "c", mask)
    r = CH._Reuse(w, c.blocks())
    for s, x in keeping if keeping is not None else events:
        r.line(s, f"{x}\n".encode("utf-8"))
    r.flush()
    w.finish()
    data = w.path.read_bytes()
    return data.decode("utf-8").split("\n")[:-1], c.size, len(data)


@pytest.mark.parametrize("fmt", _KEY_FORMATS)
def test_a_key_in_each_format_is_masked_whole_and_counted(tmp_path, monkeypatch, fmt):
    """1.116.5 (the T37d verify 2's B2, its W1; B07, B08 and B10): a key a container prints line by line, docker's
    stamp on each, then 40 ordinary lines: decided at its END line, every line of the key is masked whole (no line of
    its body, header, empty line or checksum in clear), whatever its width (unwrapped on one line, 64, 70, 76, 80), its
    line ends (CRLF), its indent, its RFC 1421 or RFC 4880 headers; every ordinary line is kept as it came; the check
    counts the file byte for byte. Undone (a body line bounded at 76 or 64 characters, not stripped, its armor headers,
    checksum, RFC 1421 headers or empty lines taken for no line of a body, or the lines held given as they came at its
    END), lines of its body are kept in clear."""
    key = _throwaway_keys()[fmt]
    lines = [_st(0) + "started"] + [_st(1 + i) + x for i, x in enumerate(key)]
    ordinary = [_st(900 + i) + f"INFO request {i} served in {i % 97} ms" for i in range(40)]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines + ordinary])
    assert len(kept) == len(lines) + len(ordinary)
    assert kept[0] == lines[0] and kept[len(lines):] == ordinary
    for i, x in enumerate(kept[1:len(lines)]):
        assert x.startswith(_st(1 + i)) and x[len(_st(1 + i)):].strip() == PLACEHOLDER, (i, x[:60])
    assert counted == written


@pytest.mark.parametrize("fmt", ["PKCS#8 unwrapped (one line)", "PGP armor, Version and Comment headers"])
def test_a_key_is_masked_whole_through_a_removal(world, fmt):
    """1.116.5 (the T37d verify 2's B2, W1 through a Remove… on the stand-in engine): an unwrapped key and an armored
    one are masked whole in the kept file, the ordinary lines after them kept as they came, and the check before the
    work's first change counted the file's size. Undone (the 76-character bound, or an armor header ending the hold),
    the key's body is kept in clear."""
    key = _throwaway_keys()[fmt]
    world.installed()
    lines = [_st(1 + i) + x for i, x in enumerate(key)]
    ordinary = [_st(900 + i) + f"INFO request {i} served" for i in range(40)]
    world.fake.logs[CONTROLLER] = lines + ordinary
    sizes = _sized_as_kept(world)
    end = world.carry("remove")
    assert end["ok"], end
    (text,) = _kept_logs(world).values()
    assert text.splitlines() == [x[:len(_st(0))] + PLACEHOLDER for x in lines] + ordinary
    assert sizes == [len(text.encode("utf-8"))]


_STRAYS = {
    "an error line quoting a header": ['ERROR tls: expected "-----BEGIN CERTIFICATE-----" in /etc/ssl/site.pem, '
                                       "found none; serving plain"],
    "a BEGIN line and one body line": ["-----BEGIN CERTIFICATE-----", "MIIBszCCAVmgAwIBAgIU"],
    "a BEGIN line alone": ["-----BEGIN RSA PRIVATE KEY-----"],
    "an END of nothing and a BEGIN on one line": ["-----END CERTIFICATE----------BEGIN CERTIFICATE-----"],
    "a whole block on one line, then a BEGIN line": [
        "-----BEGIN CERTIFICATE-----MIIBszCCAVmgAwIBAgIU-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----"],
}


def _after_stray(kind: str) -> list[str]:
    import base64
    import random

    info = [f"INFO request {i} served in {i % 97} ms" for i in range(5000 if kind == "5,000 INFO lines" else 100)]
    if kind == "bare words, numbers and a hex digest, then INFO":
        words = ["OK", "Retrying", "200", "Connected", "3f786850e387550fdab836ed7e6dc881de23001b"]
        return [words[i % 5] for i in range(200)] + info
    if kind == "empty lines, then INFO":
        return [""] * 100 + info
    if kind == "base64 lines of 100 characters, then INFO":
        rng = random.Random(7)
        return [base64.b64encode(bytes(rng.randrange(256) for _ in range(75))).decode() for _ in range(100)] + info
    if kind == "1,030 short base64-looking words (past the cap), then INFO":
        return [f"Abc{i:05d}" for i in range(1030)] + info
    return info


@pytest.mark.parametrize("following", ["5,000 INFO lines", "bare words, numbers and a hex digest, then INFO",
                                       "empty lines, then INFO", "base64 lines of 100 characters, then INFO",
                                       "1,030 short base64-looking words (past the cap), then INFO"])
@pytest.mark.parametrize("stray", list(_STRAYS))
def test_lines_after_a_stray_header_are_kept_as_they_came(tmp_path, monkeypatch, stray, following):
    """1.116.5 (the T37d verify 2's B2, its W2; B07): after a stray PEM header (no END line after it), the lines held
    while each can be one of a body (bare words, numbers, a hex digest, empty lines, base64 of any length) are given as
    they came once a line that cannot be one comes, and so is every line after; only at the cap (PEM_LINES lines held)
    are they masked whole, and the lines after the cap are kept as they came. The check counts the file byte for byte.
    A body line held after the stray header is given as it came too (the cost of deciding at the END line). Undone
    (the lines held masked where the hold ends, or no cap), lines that 1.116.4 kept are lost."""
    from liminal_libs.machines import containerhost as CH

    lines = [_st(0) + "started"] + [_st(1 + i) + x for i, x in enumerate(_STRAYS[stray])]
    after = [_st(10 + i) + x for i, x in enumerate(_after_stray(following))]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines + after])
    assert len(kept) == len(lines) + len(after) and counted == written
    held_before = 1 if stray == "a BEGIN line and one body line" else 0
    lost = CH.PEM_LINES - held_before if following.startswith("1,030") else 0
    assert kept[len(lines):len(lines) + lost] == [x[:len(_st(0))] + PLACEHOLDER for x in after[:lost]]
    assert kept[len(lines) + lost:] == after[lost:]
    if held_before and not lost:
        assert kept[2] == lines[2]  # (the stray header's one body line: given as it came)


@pytest.mark.parametrize("join", ["END, then BEGIN on the next line", "END and BEGIN on one line (a bundle)",
                                  "END and BEGIN on one line, words between"])
def test_two_keys_back_to_back_are_masked_whole(tmp_path, monkeypatch, join):
    """1.116.5 (the T37d verify 2's B2, its W4; B09): two keys one after the other, the second's BEGIN on the line of
    the first's END (a bundle missing its line feed) or on the next: both are masked whole. Undone (a BEGIN after an END
    on the same line beginning no block), the second key's body is kept in clear."""
    keys = _throwaway_keys()
    a, b = keys["PKCS#1 at 64"], keys["EC SEC1"]
    if join.startswith("END, then"):
        block = a + b
    elif "words between" in join:
        block = a[:-1] + [a[-1] + " and then " + b[0]] + b[1:]
    else:
        block = a[:-1] + [a[-1] + b[0]] + b[1:]
    lines = [_st(1 + i) + x for i, x in enumerate(block)]
    ordinary = [_st(500 + i) + f"INFO request {i}" for i in range(20)]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines + ordinary])
    assert len(kept) == len(lines) + len(ordinary) and kept[len(lines):] == ordinary
    for x, got in zip(lines, kept):
        assert got.startswith(x[:len(_st(0))] + PLACEHOLDER), got[:60]
        assert got[len(_st(0)):].replace(PLACEHOLDER, "").replace("and then", "").strip() == "", got[:60]
    assert counted == written


def test_lines_held_are_bounded_by_their_bytes(tmp_path, monkeypatch):
    """1.116.5 (the T37d verify 2's B2): the lines held after a PEM header are bounded by PEM_BYTES (64 KiB) as well as
    PEM_LINES: an RSA-16,384 key's body unwrapped (about 12 KB on one line) is held and masked whole; after a stray
    header, lines of 1,000 base64 characters are masked whole once 64 KiB of them are held, and every line after that
    is kept as it came. Undone (no byte bound), the hold runs on to PEM_LINES lines, and those lines are given as they
    came at the INFO line."""
    import base64
    import random

    from liminal_libs.machines import containerhost as CH

    assert CH.PEM_BYTES == 1 << 16
    rng = random.Random(16384)
    body = base64.b64encode(rng.randbytes(9_400)).decode()  # (an RSA-16,384 key's PKCS#8, about 12,500 characters)
    key = [_st(1) + "-----BEGIN PRIVATE KEY-----", _st(2) + body, _st(3) + "-----END PRIVATE KEY-----"]
    long = [_st(10 + i) + base64.b64encode(rng.randbytes(750)).decode() for i in range(100)]
    info = [_st(200 + i) + f"INFO request {i}" for i in range(10)]
    lines = key + [_st(5) + "-----BEGIN CERTIFICATE-----"] + long + info
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines])
    first = -(-CH.PEM_BYTES // 1000)  # (66 lines of 1,000 reach 64 KiB)
    assert kept[:3] == [x[:len(_st(0))] + PLACEHOLDER for x in key]
    assert kept[4:4 + first] == [x[:len(_st(0))] + PLACEHOLDER for x in long[:first]]
    assert kept[4 + first:] == long[first:] + info
    assert counted == written


def test_lines_held_where_the_read_ends_are_masked(tmp_path, monkeypatch):
    """1.116.5 (the T37d verify 2's B2): a key cut short where the read ends (no END line after it): the lines held are
    masked whole as the file is finished, and as it is closed not whole. Undone (the lines held left unwritten, or
    given as they came), the file lacks them or holds the key's body in clear."""
    from liminal_libs.logbook import redact
    from liminal_libs.machines import containerhost as CH

    key = _throwaway_keys()["PKCS#1 at 64"][:-6]
    lines = [_st(0) + "started"] + [_st(1 + i) + x for i, x in enumerate(key)]
    want = [lines[0]] + [x[:len(_st(0))] + PLACEHOLDER for x in lines[1:]]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines])
    assert kept == want and counted >= written  # (the check counts them at their larger size: below)
    w = CH._LogWriter(tmp_path / "closed", "c", lambda t: redact.text(t))
    for x in lines:
        w.line(1, f"{x}\n".encode("utf-8"))
    w.close("its engine stopped giving it")
    got = w.path.read_text(encoding="utf-8").split("\n")
    assert got[:len(want)] == want and got[len(want)].startswith("--- c: not whole here")


@pytest.mark.parametrize("next_line", ["an ordinary line (the lines held given as they came)",
                                       "its END line (the lines held masked whole)"])
def test_lines_held_where_the_checks_read_ends_are_counted_at_their_larger_size(tmp_path, monkeypatch, next_line):
    """1.116.5 (the T37d verify 2's B2): where the check's read ends with lines held, it counts them at the larger of
    their two sizes (masked whole, as they came), since the keeping after the stop may read on past them and decide
    them either way: long base64 lines given as they came (longer than the placeholder), or empty lines masked whole
    (shorter than it). The keeping writes exactly the count and the line it read on. Undone (counted masked whole
    alone, or as they came alone), the keeping writes more than the check counted."""
    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: 1 << 40)
    ordinary = next_line.startswith("an ordinary")
    body = ["MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"] * 5 if ordinary else [""] * 5
    check = [_st(0) + "started", _st(1) + "-----BEGIN RSA PRIVATE KEY-----"] + [_st(2 + i) + b for i, b in
                                                                               enumerate(body)]
    more = _st(9) + ("INFO request 1" if ordinary else "-----END RSA PRIVATE KEY-----")
    c = CH._LogCounter("c", lambda t: t)
    for x in check:
        c.line(1, f"{x}\n".encode("utf-8"))
    w = CH._LogWriter(tmp_path, "c", lambda t: t)
    for x in check + [more]:
        w.line(1, f"{x}\n".encode("utf-8"))
    w.finish()
    added = len(f"{more}\n".encode("utf-8")) if ordinary else len(f"{_st(9)}{PLACEHOLDER}\n".encode("utf-8"))
    assert w.written == c.size + added


def test_a_line_held_at_the_check_is_masked_again_at_the_keeping(tmp_path, monkeypatch):
    """1.116.5 (the T37d verify 2's B2): a line the check held (after a PEM header) is no clean line: its block is
    masked again at the keeping, line by line, even where the keeping decides it otherwise. Here the check's first
    block ends in a stray header that holds a services' secret on its own line at the second block's start; by the
    stop that header line has changed, so the keeping takes the secret's line as any line: it is masked. Undone (a line
    held counted clean), the second block is written as the check read it, the secret in clear."""
    from liminal_libs.logbook import redact
    from liminal_libs.machines import containerhost as CH

    secret = "Zq9x7wQ2"  # (a services' secret on its own line: it looks like base64)

    def mask(t: str) -> str:
        return redact.text(t.replace(secret, "<hidden>"))
    n = CH.REUSE_LINES
    check = ([_st(i) + f"INFO request {i}" for i in range(n - 1)] + [_st(n) + "-----BEGIN CERTIFICATE-----"]
             + [_st(n + 1) + secret] + [_st(n + 2 + i) + f"INFO request {i}" for i in range(n - 1)])
    keeping = list(check)
    keeping[n - 1] = _st(n) + "INFO the header gone"
    kept, _counted, _written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in check], mask=mask,
                                               keeping=[(1, x) for x in keeping])
    assert secret not in "\n".join(kept) and kept[n] == _st(n + 1) + "<hidden>"


def test_lines_held_and_given_as_they_came_are_masked_as_any_line(tmp_path, monkeypatch):
    """1.116.5 (the T37d verify 2's B2): the lines held after a stray header and given as they came are masked as any
    line (the services' secrets, the logbook's redaction). Undone (given raw), a secret on its own line is kept in
    clear."""
    from liminal_libs.logbook import redact

    secret = "Zq9x7wQ2"

    def mask(t: str) -> str:
        return redact.text(t.replace(secret, "<hidden>"))
    lines = [_st(0) + 'WARN stray: "-----BEGIN CERTIFICATE-----"', _st(1) + secret, _st(2) + "INFO served"]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines], mask=mask)
    assert kept == [_st(0) + f'WARN stray: "{PLACEHOLDER}', _st(1) + "<hidden>", _st(2) + "INFO served"]
    assert counted == written


@pytest.mark.parametrize("seed", range(3))
def test_the_check_and_the_keeping_agree_on_two_streams_with_pem_bursts(tmp_path, monkeypatch, seed):
    """1.116.5 (the T37d verify 2's B2, its U1): two streams of about 6,300 lines each, long clean runs (so the keeping
    writes whole blocks as read) with bursts of PEM-ish lines (BEGIN lines, quoted headers, bodies, long base64, END,
    END and BEGIN on one line, headers, empty lines, words, a masked value, CRLF) about the block edges, taken in a
    random order: the check's count of each line as kept equals what the keeping writes (its turn markers aside), and
    its size bounds the file. Undone (any part of the hold apart in the check and the keeping), they differ."""
    import base64
    import random

    from liminal_libs.logbook import redact
    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: 1 << 40)
    rng = random.Random(seed)
    kinds = {"ordinary": lambda i: f"INFO request {i}", "word": lambda i: rng.choice(["OK", "200", "Retrying"]),
             "empty": lambda i: "", "begin": lambda i: "-----BEGIN RSA PRIVATE KEY-----",
             "quoted": lambda i: 'ERROR expected "-----BEGIN CERTIFICATE-----"',
             "body": lambda i: base64.b64encode(rng.randbytes(48)).decode(),
             "long": lambda i: base64.b64encode(rng.randbytes(900)).decode(),
             "end": lambda i: "-----END RSA PRIVATE KEY-----",
             "endbegin": lambda i: "-----END CERTIFICATE----------BEGIN CERTIFICATE-----",
             "header": lambda i: "Proc-Type: 4,ENCRYPTED", "secret": lambda i: f"GET /x?token=abc{i}def&a=1",
             "crlf": lambda i: base64.b64encode(rng.randbytes(48)).decode() + "\r"}
    streams = {}
    for s in (1, 2):
        lines: list[str] = []
        for _ in range(3):  # (runs of over 2,048 lines: the second block of each stream is clean)
            run = 2050 + rng.randint(0, 60)
            lines += [_st(len(lines) + j) + f"INFO {s} request {len(lines) + j}" for j in range(run)]
            for _ in range(rng.randint(1, 14)):
                lines.append(_st(len(lines)) + kinds[rng.choice(list(kinds))](len(lines)))
        streams[s] = lines + [_st(len(lines)) + "INFO the end"]
    order = [1] * len(streams[1]) + [2] * len(streams[2])
    rng.shuffle(order)
    at, events = {1: 0, 2: 0}, []
    for s in order:
        events.append((s, streams[s][at[s]]))
        at[s] += 1
    c = CH._LogCounter("c", redact.text)
    for s, x in events:
        c.line(s, f"{x}\n".encode("utf-8"))
    w = CH._LogWriter(tmp_path, "c", redact.text)
    r = CH._Reuse(w, c.blocks())
    for s, x in events:
        r.line(s, f"{x}\n".encode("utf-8"))
    r.flush()
    w.finish()
    data = w.path.read_bytes()
    marks = sum(len(x) + 1 for x in data.decode("utf-8").split("\n") if x.startswith("--- c: its standard"))
    assert c.text == len(data) - marks and c.size >= len(data)
    assert r.reused > 0


def test_a_runtime_that_reads_no_log_promises_a_short_restart(world, monkeypatch):
    """1.116.5 (the T37d verify 2's E04): where its runtime reads no log (nothing is kept), Expose…'s plan says "(a
    short restart)", and neither it nor Roll back…'s says the service is stopped while a log is kept. Undone (a
    runtime that reads none said to keep it), the plans say a log is kept that never is."""
    from liminal_libs.machines import containerhost

    _updated(world)
    monkeypatch.setattr(containerhost.ContainerHost, "_reads_logs", staticmethod(lambda rt: False))
    plan = world.plan("expose", options={"lan": False})
    assert "(a short restart)" in plan["words"] and "stopped while" not in plan["words"]
    plan = world.plan("rollback", options={"choice": "as-is"})
    assert "stopped while" not in plan["words"]


# -- 1.118.2: the T37d verify 3's question 3 (Desktop/planning/logs/2026-12-04/t37d/verify3.md): C17, C23, C24, X08;
# C03 is a key format above ("PGP armor, MessageID, Hash and Charset headers") ----------------------------------------
def test_a_begin_line_a_mask_leaves_as_it_is_holds_its_block_masked_again(tmp_path, monkeypatch):
    """C17: a key whose BEGIN line is the last of a block (REUSE_LINES 7 here), kept through the check and _Reuse with
    a mask that leaves every line as it is (a host whose mask lacked the logbook's redaction): the BEGIN line leaves
    its stream holding, so its block is no clean block, and the keeping masks it line by line: the key's body is
    masked whole at its END. Undone (a line counted clean though its stream holds), the block is written as read, the
    writer never sees the BEGIN, and the key's body is kept in clear."""
    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "REUSE_LINES", 7)
    key = _throwaway_keys()["PKCS#1 at 64"]
    lines = ([_st(i) + f"INFO tick {i}" for i in range(6)] + [_st(100 + i) + x for i, x in enumerate(key)]
             + [_st(900 + i) + f"INFO request {i}" for i in range(20)])
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, [(1, x) for x in lines], mask=lambda t: t)
    assert len(kept) == len(lines) and kept[:7] == lines[:7]  # (the BEGIN line as it is: the mask leaves it)
    assert kept[7:6 + len(key)] == [x[:len(_st(0))] + PLACEHOLDER for x in lines[7:6 + len(key)]]
    assert kept[6 + len(key):] == lines[6 + len(key):] and counted == written


def test_an_errors_only_log_ending_mid_hold_keeps_its_held_lines_as_the_placeholder(tmp_path, monkeypatch):
    """C23: a log of standard error alone (held until its output begins, which never comes) whose read ends while a
    stray header holds lines: finish() masks the lines held whole first, then writes the errors held, so each line is
    in the file, the held ones as the placeholder. Undone (the errors held written first), the placeholder lines are
    held again after that write and never written: the file lacks them."""
    tail = ["-----BEGIN CERTIFICATE-----", "OK", "200", "Retrying", "OK", "1"]
    events = [(2, _st(10 + i) + f"WARN err {i}") for i in range(5)] + [(2, _st(50 + i) + x) for i, x in
                                                                        enumerate(tail)]
    kept, counted, written = _check_and_keep(tmp_path, monkeypatch, events)
    assert kept[0] == "--- c: its standard error ---"
    assert kept[1:6] == [x for _, x in events[:5]]
    assert kept[6].startswith(_st(50)) and kept[7:] == [_st(51 + i) + PLACEHOLDER for i in range(5)], kept
    assert written <= counted


def test_a_write_failing_while_the_other_stream_holds_lines_is_the_files_last_line(tmp_path, monkeypatch):
    """C24: output, then errors whose stray header holds lines, then a line of output too long for the room left
    fails (no room): the keeping closes the file not whole, and after what was written comes its closing line alone,
    never the lines the other stream held (nothing may follow a line that failed). Undone (close() ending the lines
    held after a failure too), the placeholder lines are written after the failure."""
    from liminal_libs.logbook import redact
    from liminal_libs.machines import containerhost as CH

    monkeypatch.setattr(CH, "_free_bytes", lambda folder: CH.LOG_ROOM + 50_000)  # (room for short lines alone)
    w = CH._LogWriter(tmp_path, "c", redact.text)
    for i in range(3):
        w.line(1, f"{_st(i)}INFO out {i}\n".encode())
    for i, x in enumerate(["WARN tls: no -----BEGIN CERTIFICATE----- here", "OK", "200", "Retrying", "OK", "1"]):
        w.line(2, f"{_st(10 + i)}{x}\n".encode())
    with pytest.raises(OSError):
        w.line(1, f"{_st(20)}INFO {'x' * 100_000}\n".encode())
    w.close("no room")
    got = w.path.read_text(encoding="utf-8").splitlines()
    assert got[:3] == [f"{_st(i)}INFO out {i}" for i in range(3)] and got[3] == "--- c: its standard error ---"
    assert got[4].startswith(_st(10) + "WARN tls: no ")
    assert not [x for x in got[5:] if x.endswith(PLACEHOLDER)], got[5:]  # (no line the other stream held)
    assert got[-1] == "--- c: not whole here: no room; its engine still holds all of it ---", got[5:]


def test_a_log_its_engine_keeps_none_of_says_its_reason_masked_and_cut(world):
    """X08: a log its engine keeps none of (containers.NoLogToRead): the removal's line says the engine's reason
    through _why, masked (a secret its words hold hidden) and cut to WHY_WORDS, before any line of the work's masks it
    again. Undone (the reason raw), a work that does not mask its lines (here: a list) holds the secret and the whole
    reason."""
    from liminal_libs.machines import containerhost as CH
    from liminal_libs.machines.dockerruntime import DockerRuntime

    world.installed()
    fake = world.fake
    fake.containers[CONTROLLER]["state"] = "exited"
    words = "its engine keeps no log to read (password=Hunter2Secret) " + "and so on " * 60

    class NoneKept(DockerRuntime):
        def stream_logs(self, container, line):
            raise C.NoLogToRead(words)

    class Lines:
        def __init__(self):
            self.said = []

        def line(self, text):
            self.said.append(text)
    work = Lines()
    world.host._remove_kept(work, NoneKept(["docker"], fake), CONTROLLER)
    assert CONTROLLER not in fake.containers
    (said,) = work.said
    head = f"{CONTROLLER} removed: its engine keeps nothing of its output to read ("
    assert said.startswith(head) and said.endswith("), so no log was lost"), said
    why = said[len(head):-len("), so no log was lost")]
    assert "Hunter2Secret" not in said and len(why) <= CH.WHY_WORDS and why.endswith("…"), why
