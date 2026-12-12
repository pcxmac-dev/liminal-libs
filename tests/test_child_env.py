"""D61 I1 and I8. No real commands, sockets or credentials."""
from __future__ import annotations

import ast
import subprocess
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from liminal_libs import child_env, console, deployment, dkim, dns, lifecycle, linuxsys, proctree
from liminal_libs.apps import codebase
from liminal_libs.ebpf import watch
from liminal_libs.machines import ai, children, download, gpu, harness, keep, terminal, wsl
from liminal_libs.storage.link import Link


@pytest.mark.parametrize("hosted", [False, True])
def test_only_the_named_variables_reach_a_child(monkeypatch, hosted):
    monkeypatch.setattr(deployment, "hosted", lambda: hosted)
    basic = {"Path": "bin", "SystemRoot": "Windows", "LANG": "C", "TERM": "xterm"}
    desktop = {"HOME": "home", "USER": "person", "DISPLAY": ":0", "DBUS_SESSION_BUS_ADDRESS": "socket"}
    excluded = dict.fromkeys(("FOO_KEY", "DIGITALOCEAN_TOKEN", "NAMECHEAP_API_KEY", "LIMINAL_SMTP_PASSWORD",
                              "SSH_AUTH_SOCK", "DOCKER_CONTEXT", "KUBECONFIG", "LD_PRELOAD", "PYTHONPATH",
                              "HTTPS_PROXY", "LANG_SECRET", "PATH_EXTRA", "UNRECOGNISED"), "excluded")
    source = {**basic, **desktop, **excluded}
    wanted = basic if hosted else {**basic, **desktop}
    monkeypatch.setattr(child_env.os, "environ", source)
    for base in (None, dict(source)):
        assert terminal.inherited(base) == wanted
        assert children.environment(children.Launch("tool"), base) == wanted


def test_commands_filter_explicit_bases_and_add_only_their_own_values(monkeypatch):
    base = {"PATH": "bin", "OTHER_PROVIDER": "unrelated"}
    calls = []

    def start(argv, **kw):
        calls.append(kw["env"])
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", start)
    monkeypatch.setattr(child_env.os, "environ", base)
    lifecycle.spawn(["tool"], "owner", "task", env=dict(base), popen=start, tied=False)
    lifecycle.spawn(["host"], "owner", "host", env={**base, "LIMINAL_DB": "data"}, popen=start, tied=False)
    codebase.run(["git"], ".", 1)
    assert calls[0] == {"PATH": "bin"}
    assert calls[1] == {"PATH": "bin", "LIMINAL_DB": "data"}
    assert calls[2]["GIT_TERMINAL_PROMPT"] == "0" and "OTHER_PROVIDER" not in calls[2]


def test_console_filters_again_after_a_desktop_terminal_adds_variables(monkeypatch):
    monkeypatch.setenv("TOOL_CONFIG", "chosen")
    monkeypatch.setenv("UNRELATED", "excluded")
    seen = []

    def start(argv, **kw):
        seen.append(kw["env"])
        return SimpleNamespace(wait=lambda: 0)

    monkeypatch.setattr(console, "_kernel32", lambda: None)
    monkeypatch.setattr(subprocess, "Popen", start)
    monkeypatch.setattr("builtins.input", lambda: "")
    command = console.hold_command(["tool"], keep=("TOOL_CONFIG",))
    assert "chosen" not in str(command)
    assert console.main(command[4:]) == 0
    assert seen[0]["TOOL_CONFIG"] == "chosen" and "UNRELATED" not in seen[0]


def test_no_hosted_program_or_installer_reaches_a_starter(monkeypatch, tmp_path):
    monkeypatch.setattr(deployment, "hosted", lambda: True)

    def never(*args, **kwargs):
        pytest.fail("a hosted command reached the starter")

    monkeypatch.setattr(subprocess, "Popen", never)
    monkeypatch.setattr(subprocess, "run", never)
    launch = children.Launch("tool")
    machine = wsl.Wsl(runner=never, spawn=never)
    tool = SimpleNamespace(starting=nullcontext, title="tool", out=SimpleNamespace(runner=never))
    for start in (
        lambda: lifecycle.spawn(["tool"], "name", "task", popen=never),
        lambda: proctree.run(["tool"], 1, popen=never),
        lambda: console.hold(["tool"], popen=never),
        lambda: keep.run_once(["tool"], tmp_path / "log"),
        lambda: children.Child("ai", launch, tmp_path / "log", tmp_path / "pid", popen=never).start(),
        lambda: children.Piped("mcp", launch, tmp_path / "log", tmp_path / "pid", popen=never).start(),
        lambda: children.stream(["installer"], never, env={}, popen=never),
        lambda: harness.Harness.open(tool),
        lambda: harness.Harness._window(tool, launch, "."),
        lambda: ai.AiPlugin.short(tool, ["tool"]),
        lambda: ai.AiPlugin.stream(tool, ["tool"]),
        lambda: gpu._run(["tool"], 1),
        lambda: download._through_zstd(tmp_path / "archive", None, lambda _: "zstd", never),
        lambda: machine._run(["wsl"]),
        lambda: machine._stream(["wsl"], 1, None, never),
        lambda: machine.keep_running("distro"),
        lambda: wsl.WslDistribution.terminal(None),
        lambda: linuxsys._run(["tool"]),
        lambda: linuxsys._spawn(["tool"]),
        lambda: watch._spawn(["tool"], popen=never),
        lambda: codebase.run(["git"], ".", 1),
        lambda: Link.start("tool"),
    ):
        with pytest.raises(PermissionError, match="hosted"):
            start()
    # These existing read APIs translate a missing or forbidden command to no answer.
    assert dns.query("example.test", "a") is None
    assert dkim.published("example.test") is None


def test_every_raw_start_supplies_an_environment_and_new_sites_need_review():
    root = Path(child_env.__file__).parent
    sites = Counter()
    for path in root.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if "subprocess" not in source and "os." not in source:
            continue
        name = path.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", name
            if not isinstance(node, ast.Call):
                continue
            fn = ast.unparse(node.func)
            assert not fn.startswith(("os.system", "os.exec", "os.popen", "os.spawn", "os.posix_spawn")), name
            assert fn not in ("subprocess.call", "subprocess.check_call", "subprocess.check_output"), name
            if (fn.endswith(("subprocess.Popen", "subprocess.run")) or fn == "popen"
                    or (name == "machines/children.py" and fn == "starter")):
                sites[name] += 1
                if name == "lifecycle.py" and fn == "popen":
                    # spawn's kwargs are checked by the stand-in above.
                    continue
                assert any(k.arg == "env" and ast.unparse(k.value) not in ("None", "os.environ")
                           for k in node.keywords), (name, node.lineno)
    assert sites == {
        "apps/codebase.py": 1, "console.py": 1, "dkim.py": 1, "dns.py": 1, "docker.py": 1, "ebpf/watch.py": 1,
        "lifecycle.py": 5, "linuxsys/__init__.py": 2, "machines/ai.py": 1, "machines/autostart.py": 1,
        "machines/children.py": 4, "machines/download.py": 1, "machines/gpu.py": 1, "machines/harness.py": 3,
        "machines/keep.py": 1, "machines/linux.py": 1, "machines/terminal.py": 1, "machines/wsl.py": 2,
        "netpath.py": 2, "proc.py": 1, "proctree.py": 3, "provenance.py": 2, "storage/link.py": 1,
    }
