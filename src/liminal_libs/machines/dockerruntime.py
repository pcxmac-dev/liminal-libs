"""`DockerRuntime`: the docker command's mapping of the one service interface (1.93.0; service-containers-design §4.1
and the networking design's §5.1). Docker's Linux engines (Docker inside Liminal-Ubuntu, on this PC; a Linux machine's
own dockerd), and later the Windows containers plugin at its pipes and LXD's Docker inside liminal-oci, share it.

Every command goes through the runner its plugin hands it (windowless, its output as text), a test's stand-in
otherwise: `runner(argv, timeout, stdin=None, env=None, binary=False, out=None) -> (code, out, err)`, `stdin` bytes
given to the command, `env` laid over its environment (a secret's value travels there alone), `binary` its output as
bytes, `out` a path its output is written to (a backup). A pull is streamed: `streamer(argv, timeout, line, stop) ->
(code, errors)`. `prefix` is the docker command as its engine is reached (["docker"], or ["wsl", "-d",
"Liminal-Ubuntu", "--exec", "docker"]); through WSL a secret is named in WSLENV (NAME/u) so that it crosses into the
distribution by environment, never on a command line.

What it runs, and nothing else (the plugin's API card names the same):
- read: `info --format {{json .DockerRootDir}}` (where its data lives, 1.95.0, when read_root), `ps -a --filter label=liminal=service -q`, `inspect --type container`, `volume ls --filter label=liminal=volume`,
  `volume inspect`, `network ls --filter label=liminal=segment -q`, `network inspect`, `image inspect`, `logs --tail
  --timestamps`, `logs --timestamps <c>` (all of it, kept in a file before a container is removed: T47 review M4;
  1.116.4: streamed to that file through a pipe its runner writes to by `out=`, a line at a time, and read once more
  before a work's first change for its size, counted and dropped),
  `exec <c> cat <path>` (a running container's readable file) and `cp <c>:<path> -` (a stopped one's);
- 1.97.0, opted into (`builds=True`): `build --pull=false --network=default --tag liminal/<owner>-<part>:<version>
  --label liminal=build --label liminal.build-sha=<its context's digest> -f Dockerfile -`, its context a tar on
  standard input holding the pinned files alone and the Dockerfile (nothing of this PC's), inside an approved work;
  `exec <c> <words>` for a command its service's recipe declares (hosted_run);
- change, inside an approved plan's work alone: `pull <ref>@<digest>`, `volume create --label ...`, `network create
  --driver bridge --subnet --gateway --ip-range -o com.docker.network.bridge.name=lim-... -o
  com.docker.network.bridge.trusted_host_interfaces=eth0 --label ...`, `create --name --label ... --restart no --memory
  ...`, `cp - <c>:/` (the seeds, a tar on standard input), `start`, `stop -t`, `rename`, `rm` (never -v), `volume rm`,
  `network rm`, and an update's backup and a rollback's restore through the service's own image (`run --rm --network
  none --entrypoint tar` / `find`; 1.111.0: a restore's `mkdir` and `rmdir` of its folder inside the volume too,
  `find ... -exec mv`, and `df -Pk /v`, the room on the volume's disk read before its backup is read back beside it).
Never `--privileged`, `--cap-add`, a host path, the Docker socket, `--network host`, `--pid`, `--ipc`, `--restart
on-failure` or `unless-stopped` (service mode is not offered yet), `nat-unprotected`, or `docker0`."""
from __future__ import annotations

import hashlib
import inspect
import io
import json
import mmap
import re
import tarfile
import threading
from pathlib import Path
from typing import Callable, Mapping

from .. import logs as _logs
from ..instances import Refusal
from . import containers as C
from .containerhost import Create, Runtime, Staged, lines_of
from .containers import Aspect, Fit, ImagePin, ServiceSpec
from .linepipe import LinePipe
from .plans import Cancelled

READ_S = 60.0
CHANGE_S = 300.0
PULL_S = 1800.0
BACKUP_S = 3600.0
BUILD_S = 3600.0
BUILD_LINES = 400  # a build's last lines given to its work
ARGV_MOST = 30000  # characters of one command line at most (Windows holds one to 32,767)
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) ?(.*)$")
LEAST = (28, 2, 0)  # trusted_host_interfaces: the route from this machine reaches a published port
STAGING = ".liminal-restore"  # 1.111.0: the folder inside a volume its backup is read back into, before it replaces it


class DockerFailed(RuntimeError):
    """A docker command that failed, in docker's own last words."""


def _err_words(err) -> str:
    text = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err or "")
    return " ".join(text.split())


def _no_log_to_read(err) -> None:
    """1.116.3: containers.NoLogToRead when the engine's words say its log driver keeps nothing to read. 1.116.5 (the
    T37d verify's VP7): only docker's own words for it, the whole of them (containers.NO_LOG_TO_READ_WORDS); words that
    merely hold "does not support reading" (a container's unended line, docker's failure words after it) are a log not
    given, refused, never a log its engine keeps none of (which is removed without asking)."""
    words = _err_words(err)
    if C.NO_LOG_TO_READ_WORDS.fullmatch(words):
        raise C.NoLogToRead(words)


# 1.116.4 (the T37c review's B1): the most of the engine's own words a failed `docker logs` is said in. 1.116.5 (T37d,
# the T37c verify's §4.1): far wider than the 400 characters the base says (WHY_WORDS), which masks them before it cuts
# them and drops a last word cut here: a secret cut by this bound kept its first characters unmasked
ENGINE_WORDS = 4096


def _engine_words(words: str) -> str:
    """The engine's own words, cut to ENGINE_WORDS characters (… where cut: ContainerHost then drops the word cut)."""
    words = _err_words(words)
    return words if len(words) <= ENGINE_WORDS else words[:ENGINE_WORDS - 1] + "…"


def _split_last(data: bytes) -> tuple[bytes, bytes]:
    """1.116.4 (the T37c review's B1): a failed `docker logs`' standard error, given back whole by a runner that
    takes no `err=`: (the container's own standard error before it, docker's own words: its last line that is not
    empty)."""
    body = data.rstrip()
    cut = body.rfind(b"\n") + 1
    return data[:cut], body[cut:]


def version_of(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(text or ""))[:3]) or (0,)


def bridge_name(network: str) -> str:
    """The bridge's name: lim- and 11 hex characters of the network's sha256 (Linux holds one to 15)."""
    return "lim-" + hashlib.sha256(network.encode("utf-8")).hexdigest()[:11]


def _top_entry(source: Path) -> bytes | None:
    """A backup's own first entry when it is the volume's top folder ("./"), as a tar of that one entry: its owner,
    mode and time are put back on the volume's top folder (its data is read back into a folder beside). Only the
    backup's first header is read."""
    try:
        with tarfile.open(source, mode="r:") as tar:
            first = tar.next()
    except (OSError, tarfile.TarError):
        return None
    if first is None or not first.isdir() or first.name.strip("/") not in (".", ""):
        return None
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as out:
        out.addfile(first)
    return buf.getvalue()


def _label_args(labels: Mapping) -> list[str]:
    out = []
    for k, v in labels.items():
        out += ["--label", f"{k}={v}"]
    return out


def _labelled_spec(spec: ServiceSpec) -> str:
    """The spec as a container's label holds it: seeds' texts left out (they are written once, at install; the label
    keeps the spec's own sha beside it)."""
    d = spec.as_dict()
    for p in d["parts"]:
        for s in p.get("seeds") or []:
            s["text"] = ""
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


class DockerRuntime(Runtime):
    """One Docker engine's mechanism. `target` its Target; `version` the engine's ("28.5.1"); `trusted`: the interfaces
    routed traffic comes in on (eth0 inside WSL); `lan` (path, words): how a published port meets your network there."""

    mechanism = "docker"

    def __init__(self, prefix, runner: Callable, streamer: Callable | None = None, *, version: str = "",
                 arch: str = "amd64", wsl: bool = False, trusted=("eth0",), lan=("direct", ""),
                 where_data: str = "in the engine's own disk", read_root: bool = False, builds: bool = False):
        self.prefix = [str(a) for a in prefix]
        self._runner, self._streamer = runner, streamer
        self.version, self.arch, self.wsl = str(version or ""), str(arch or "amd64"), bool(wsl)
        self.trusted = tuple(trusted)
        self.lan_path, self.lan_words = lan
        self.where_data = where_data
        self.read_root = bool(read_root)  # 1.95.0: data_root asks docker info (opted into: a 1.93.0 plugin's card names no info)
        self.builds = bool(builds)  # 1.97.0: an image built here (opted into: a plugin's card names docker build)

    # -- the runner ----------------------------------------------------------------------------------------------------
    def _argv(self, *args) -> list[str]:
        argv = [*self.prefix, *[str(a) for a in args]]
        if sum(len(a) + 1 for a in argv) > ARGV_MOST:
            raise Refusal(f"docker {args[0] if args else ''}: its command line would be longer than {ARGV_MOST:,} "
                          "characters (its settings or labels are too long)")
        return argv

    def _env(self, secret_env: Mapping[str, str]) -> dict | None:
        if not secret_env:
            return None
        env = dict(secret_env)
        if self.wsl:
            env["WSLENV"] = ":".join(f"{k}/u" for k in secret_env)
        return env

    def run(self, *args, timeout: float = READ_S, check: bool = True, stdin: bytes | None = None,
            env: Mapping | None = None, binary: bool = False, out: str | None = None):
        argv = self._argv(*args)
        code, stdout, stderr = self._runner(argv, timeout, stdin=stdin, env=env, binary=binary, out=out)
        if check and code != 0:
            words = (stderr if isinstance(stderr, str) else (stderr or b"").decode("utf-8", "replace")).strip()
            raise DockerFailed(words.splitlines()[-1] if words else f"docker {args[0]} failed ({code})")
        return code, stdout, stderr

    def _json_lines(self, *args) -> list[dict]:
        _, out, _ = self.run(*args, "--format", "{{json .}}")
        rows = []
        for line in str(out or "").splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
        return rows

    def _inspect(self, kind: str, *names) -> list[dict]:
        if not names:
            return []
        code, out, _ = self.run(*(("inspect", "--type", kind) if kind == "container" else (kind, "inspect")), *names,
                                check=False)
        if code != 0 and not str(out or "").strip().startswith("["):
            return []
        try:
            data = json.loads(out or "[]")
        except ValueError:
            return []
        return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []

    # -- what it reads ------------------------------------------------------------------------------------------------
    def fit(self, spec: ServiceSpec | None) -> Fit:
        aspects: dict[str, Aspect] = {}
        if self.version and version_of(self.version) < LEAST:
            aspects["network"] = Aspect("cannot", f"Docker {self.version} is older than 28.2.0, which a service's own "
                                                  "routed network needs (trusted_host_interfaces)")
        if spec is not None:
            for p in spec.parts:
                if p.image.system != "linux":
                    aspects["image"] = Aspect("cannot", "a Linux engine runs Linux images alone")
                elif not any(x.split("/")[1] == self.arch for x in p.image.platforms):
                    aspects["image"] = Aspect("cannot", f"{p.image.ref} is not published for {self.arch}")
            aspects.setdefault("image", Aspect("exact"))
            aspects.setdefault("ports", Aspect("exact"))
            aspects["volumes"] = Aspect("exact", f"named volumes, {self.where_data}")
            aspects["lifecycle"] = Aspect("exact", "--restart no: it stays stopped through an engine restart")
        return Fit.judged(aspects)

    def _containers(self) -> list[dict]:
        _, out, _ = self.run("ps", "-a", "--no-trunc", "--filter", "label=liminal=service", "-q")
        ids = [x.strip() for x in str(out or "").split() if x.strip()]
        return self._inspect("container", *ids)

    @staticmethod
    def _part_row(c: dict) -> dict:
        name = str(c.get("Name") or "").lstrip("/")
        labels = (c.get("Config") or {}).get("Labels") or {}
        state = c.get("State") or {}
        image = str((c.get("Config") or {}).get("Image") or "")
        return {"name": labels.get("liminal.part", ""), "container": name,
                # 1.111.0: …-before too (the one before while its update is not proven: keeps_before)
                "role": "previous" if name.endswith((C.PREVIOUS, C.BEFORE)) else (
                    "failed" if C.is_failed_name(name) else "current"),  # 1.116.3: containers.failed_name
                # 1.116.4 (T37c): the engine's own id of it, which a rename keeps (an accept_no_log is bound to it)
                "id": str(c.get("Id") or ""),
                "state": str(state.get("Status") or ""), "exit": state.get("ExitCode"),
                "health": str((state.get("Health") or {}).get("Status") or ""),
                "image": image.split("@", 1)[0], "digest": image.split("@", 1)[1] if "@" in image else "",
                "since": str(state.get("StartedAt") or ""),
                # 1.97.0: the image ID it runs, and (a part built here) the ID it was made with
                "image_id": str(c.get("Image") or ""), "built": str(labels.get("liminal.built") or ""),
                # 1.111.0 (the user, 2026-11-30: "Label with its backup"): the backup its update made
                "backup": str(labels.get(C.BACKUP_LABEL) or "")}

    def hosted(self) -> list[dict]:
        """Liminal's services here by their labels. The service's spec is its current containers' newest whole one
        (containers.labelled_spec_of: a part added by an update carries the whole spec, the parts before keep theirs);
        a previous container's only while no current one is there."""
        by: dict[str, dict] = {}
        labelled: dict[str, list[dict]] = {}
        for c in self._containers():
            labels = (c.get("Config") or {}).get("Labels") or {}
            sid = labels.get("liminal.service", "")
            if not sid:
                continue
            row = by.setdefault(sid, {"sid": sid, "parts": [], "spec": None, "spec_sha": "", "platform": "",
                                      "lifecycle": "page", "made": ""})
            part = self._part_row(c)
            row["parts"].append(part)
            try:
                spec = json.loads(labels.get("liminal.spec") or "null")
            except ValueError:
                spec = None
            labelled.setdefault(sid, []).append({
                "current": part["role"] == "current", "spec": spec, "spec_sha": labels.get("liminal.spec-sha", ""),
                "platform": labels.get("liminal.platform", ""), "lifecycle": labels.get("liminal.lifecycle", "page"),
                "made": labels.get("liminal.made", "")})
        for sid, row in by.items():
            rows = labelled.get(sid) or []
            pick = C.labelled_spec_of([r for r in rows if r["current"]]) or C.labelled_spec_of(rows) or (
                rows[0] if rows else None)
            if pick is not None:
                row.update({k: pick[k] for k in ("spec", "spec_sha", "platform", "lifecycle", "made")})
        return list(by.values())

    def data_root(self) -> str:
        """Where this engine keeps its data (docker info's DockerRootDir), read once when `read_root`: "" when it is not
        asked or does not say."""
        if not self.read_root:
            return ""
        if getattr(self, "_root", None) is None:
            code, out, _ = self.run("info", "--format", "{{json .DockerRootDir}}", check=False)
            try:
                got = json.loads(str(out or "").strip() or '""') if code == 0 else ""
            except ValueError:
                got = ""
            self._root = got if isinstance(got, str) else ""
        return self._root

    def volumes(self) -> list[dict]:
        rows = self._json_lines("volume", "ls", "--filter", "label=liminal=volume")
        names = [str(r.get("Name") or "") for r in rows if r.get("Name")]
        details = {str(v.get("Name")): v for v in self._inspect("volume", *names)}
        users: dict[str, list[str]] = {}
        for c in self._containers():
            for m in c.get("Mounts") or []:
                if m.get("Type") == "volume":
                    users.setdefault(str(m.get("Name")), []).append(str(c.get("Name") or "").lstrip("/"))
        out = []
        for n in names:
            labels = (details.get(n) or {}).get("Labels") or {}
            out.append({"name": n, "sid": labels.get("liminal.service", ""), "volume": labels.get("liminal.volume", ""),
                        "made": labels.get("liminal.made", ""), "platform": labels.get("liminal.platform", ""),
                        "used_by": users.get(n, []), "size": ""})
        return out

    def facts(self, spec: ServiceSpec | None, sid: str) -> dict:
        images = {}
        for p in (spec.parts if spec else ()):
            images[p.image.digest] = self.has_image(p.image)
        containers = {}
        for r in self.hosted():
            if r["sid"] == sid:
                for part in r["parts"]:
                    containers[part["container"]] = {"state": part["state"], "role": part["role"],
                                                     "digest": part["digest"]}
        volumes = {v["name"]: {"sid": v["sid"], "used": bool(v["used_by"])} for v in self.volumes()
                   if v["sid"] == sid}
        nets = [s["network"] for s in self.segments() if s.get("sid") == sid]
        return {"images": images, "containers": containers, "volumes": volumes, "networks": sorted(nets)}

    def has_image(self, pin: ImagePin) -> bool:
        code, out, _ = self.run("image", "inspect", "--format", "{{json .RepoDigests}}", pin.pinned, check=False)
        return code == 0

    def state(self, container: str) -> dict | None:
        found = self._inspect("container", container)
        if not found:
            return None
        return self._part_row(found[0])

    def segments(self) -> list[dict]:
        _, out, _ = self.run("network", "ls", "--no-trunc", "--filter", "label=liminal=segment", "-q")
        ids = [x.strip() for x in str(out or "").split() if x.strip()]
        rows = []
        for n in self._inspect("network", *ids):
            labels = n.get("Labels") or {}
            name = str(n.get("Name") or "")
            ipam = [c for c in ((n.get("IPAM") or {}).get("Config") or []) if isinstance(c, dict)]
            members = []
            for _cid, m in dict(n.get("Containers") or {}).items():
                cname = str(m.get("Name") or "")
                part = cname[len(name) + 1:] if cname.startswith(name + "-") else ""
                members.append({"sid": labels.get("liminal.service", ""), "part": part, "container": cname,
                                "mac": str(m.get("MacAddress") or ""),
                                "ipv4": str(m.get("IPv4Address") or "").split("/")[0], "assigned": "reserved"})
            rows.append({"segment": name, "network": name, "kind": "docker-bridge",
                         "bridge": (n.get("Options") or {}).get("com.docker.network.bridge.name", ""),
                         "sid": labels.get("liminal.service", ""), "platform": labels.get("liminal.platform", ""),
                         "subnets": [c.get("Subnet", "") for c in ipam], "gateways": [c.get("Gateway", "") for c in ipam],
                         "trusted": list(self.trusted), "members": members})
        return rows

    def logs(self, container: str, lines: int) -> list[str]:
        _, out, err = self.run("logs", "--tail", str(int(lines)), "--timestamps", container)
        rows = []
        for n, stream in enumerate((str(out or ""), str(err or ""))):
            for i, line in enumerate(stream.splitlines()):
                m = STAMP.match(line)
                rows.append(((m.group(1) if m else ""), n, i, m.group(2) if m else line))
        rows.sort(key=lambda r: (r[0], r[1], r[2]))
        return [(f"{_logs.shown(r[0])} " if r[0] else "") + r[3] for r in rows if r[3].strip()]

    def read(self, container: str, path: str, most: int) -> bytes:
        st = self.state(container) or {}
        if st.get("state") == "running":
            _, out, _ = self.run("exec", container, "cat", path, binary=True)
            return bytes(out or b"")[:most]
        _, out, _ = self.run("cp", f"{container}:{path}", "-", binary=True)
        with tarfile.open(fileobj=io.BytesIO(bytes(out or b"")), mode="r:") as tar:
            member = next((m for m in tar.getmembers() if m.isfile()), None)
            f = tar.extractfile(member) if member is not None else None
            return f.read(most) if f is not None else b""

    def here(self, port: int) -> str:
        return f"127.0.0.1:{port}"

    def lan(self, port: int, protocol: str = "tcp") -> tuple[str, str]:
        return self.lan_path, self.lan_words or "published on every address"

    # -- what it changes, inside an approved plan's work alone ------------------------------------------------------------
    def pull(self, pin: ImagePin, line, cancelled) -> str:
        if self._streamer is None:
            raise Refusal("this engine's pulls are not streamed: no pull is made")
        try:
            code, errors = self._streamer(self._argv("pull", pin.pinned), PULL_S, line, cancelled)
        except Exception:
            if cancelled():
                from .plans import Cancelled

                raise Cancelled(f"the pull of {pin.ref} was cancelled: its child ended") from None
            raise
        if code != 0:
            raise DockerFailed((errors or f"docker pull {pin.ref} failed ({code})").strip().splitlines()[-1])
        _, out, _ = self.run("image", "inspect", "--format", "{{json .RepoDigests}}", pin.pinned)
        try:
            digests = json.loads(str(out or "[]").strip() or "[]")
        except ValueError:
            digests = []
        found = [d.split("@", 1)[1] for d in digests or [] if isinstance(d, str) and "@" in d]
        return pin.digest if pin.digest in found else (found[0] if found else "")

    # -- 1.97.0: an image built here, and a recipe's command in a running part ------------------------------------------
    def can_build(self) -> bool:
        return self.builds

    def built_image(self, build) -> str:
        """The ID of the image tagged as `build` says, when it is labelled with the same context's digest ("" else)."""
        code, out, _ = self.run("image", "inspect", "--format", "{{json .}}", build.tag, check=False)
        if code != 0:
            return ""
        try:
            got = json.loads(str(out or "").strip() or "{}")
        except ValueError:
            return ""
        got = got[0] if isinstance(got, list) and got else got
        if not isinstance(got, dict):
            return ""
        labels = (got.get("Config") or {}).get("Labels") or {}
        ident = str(got.get("Id") or "")
        return ident if labels.get("liminal.build-sha") == build.context() and C.DIGEST.match(ident) else ""

    def build(self, build, context: Path, line, cancelled) -> str:
        """`docker build` of its context (the pinned files alone, each checked already, and the Dockerfile) as a tar on
        standard input; its base pulled by digest first (--pull=false: never another); BuildKit's cache the engine's.
        Its last lines given to `line` once it ends; a Cancel is taken before it begins and after it ends (a build
        ended early tags no image)."""
        if not self.builds:
            raise Refusal(C.BUILD_NOT_YET)
        if cancelled():
            from .plans import Cancelled

            raise Cancelled(f"the build of {build.tag} was cancelled before it began")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, raw in [("Dockerfile", build.dockerfile.encode("utf-8")),
                              *((f.name, (Path(context) / f.name).read_bytes()) for f in build.files)]:
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(raw), 0o644, 0
                tar.addfile(info, io.BytesIO(raw))
        code, out, err = self.run("build", "--pull=false", "--network=default", "--tag", build.tag, "--label",
                                  "liminal=build", "--label", f"liminal.build-sha={build.context()}", "-f",
                                  "Dockerfile", "-", timeout=BUILD_S, check=False, stdin=buf.getvalue())
        said = [x for x in (str(out or "") + "\n" + str(err or "")).splitlines() if x.strip()]
        for x in said[-BUILD_LINES:]:
            line(x)
        if code != 0:
            raise DockerFailed(said[-1] if said else f"docker build of {build.tag} failed ({code})")
        _, ident, _ = self.run("image", "inspect", "--format", "{{.Id}}", build.tag)
        ident = str(ident or "").strip()
        if cancelled():
            from .plans import Cancelled

            raise Cancelled(f"the build of {build.tag} was cancelled: {ident[:19]} is kept, used by nothing")
        return ident

    def exec(self, container: str, argv, timeout: float) -> tuple[int, str]:
        """`docker exec <container> <its words>`: no shell added, no -u, no -e, no -t."""
        code, out, err = self.run("exec", container, *[str(w) for w in argv], timeout=float(timeout), check=False)
        return code, "\n".join(x for x in (str(out or ""), str(err or "")) if x.strip())

    def make_volume(self, name: str, labels: Mapping) -> bool:
        found = self._inspect("volume", name)
        if found:
            had = (found[0].get("Labels") or {}).get("liminal.service", "")
            if had != labels.get("liminal.service"):
                raise Refusal(f"a volume named {name} is there and is not {labels.get('liminal.service')}'s: "
                              "nothing is made over it")
            return False
        self.run("volume", "create", *_label_args(labels), name, timeout=CHANGE_S)
        return True

    def make_network(self, name: str, grant: Mapping, labels: Mapping) -> bool:
        if self._inspect("network", name):
            return False
        subnet, gateway = str(grant.get("subnet") or ""), str(grant.get("gateway") or "")
        if not subnet or not gateway:
            raise Refusal(f"{name}: no subnet was handed out for it")
        base = subnet.split("/")[0].rsplit(".", 1)[0]
        args = ["network", "create", "--driver", "bridge", "--subnet", subnet, "--gateway", gateway,
                "--ip-range", f"{base}.128/25", "-o", f"com.docker.network.bridge.name={bridge_name(name)}"]
        for iface in self.trusted:
            args += ["-o", f"com.docker.network.bridge.trusted_host_interfaces={iface}"]
        self.run(*args, *_label_args(labels), name, timeout=CHANGE_S)
        return True

    def create(self, c: Create) -> None:
        part = c.part
        labels = dict(c.labels)
        if "liminal.spec" in labels:
            labels["liminal.spec"] = _labelled_spec(ServiceSpec.of(json.loads(labels["liminal.spec"])))
        args = ["create", "--name", c.name, *_label_args(labels), "--restart", "no", "--memory", str(part.memory)]
        if part.cpus:
            args += ["--cpus", f"{part.cpus:g}"]
        if part.shm:
            args += ["--shm-size", str(part.shm)]
        args += ["--hostname", c.hostname or part.name]
        if c.network:
            args += ["--network", c.network]
            if c.address:
                args += ["--ip", c.address]
            for a in c.aliases:
                args += ["--network-alias", a]
        for h in c.add_hosts:
            args += ["--add-host", h]
        for p in c.ports:
            bind = "" if p.lan else "127.0.0.1:"
            args += ["-p", f"{bind}{p.host}:{p.container}/{p.protocol}"]
        for vol, path in c.volumes:
            args += ["-v", f"{vol}:{path}"]
        for k, v in c.env.items():
            args += ["-e", f"{k}={v}"]
        for k in c.secret_env:
            args += ["-e", k]
        args += [c.pinned, *part.command]
        self.run(*args, timeout=CHANGE_S, env=self._env(c.secret_env))

    def seed(self, container: str, seeds, line) -> None:
        """Each (path inside the container, seed, the volume's owner uid or None) in one tar on standard input; owned by
        that uid (docker cp -a keeps a tar's owners) where the volume names one."""
        buf = io.BytesIO()
        keep_owner = False
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for path, seed, owner in seeds:
                raw = seed.text.encode("utf-8")
                info = tarfile.TarInfo(path.lstrip("/"))
                info.size, info.mode, info.mtime = len(raw), seed.mode, 0
                if owner is not None:
                    info.uid = info.gid = int(owner)
                    keep_owner = True
                tar.addfile(info, io.BytesIO(raw))
        self.run("cp", *(("-a",) if keep_owner else ()), "-", f"{container}:/", stdin=buf.getvalue(), timeout=CHANGE_S)

    def start(self, container: str) -> None:
        self.run("start", container, timeout=CHANGE_S)

    def stop(self, container: str, seconds: int) -> None:
        self.run("stop", "-t", str(int(seconds)), container, timeout=float(seconds) + CHANGE_S)

    def rename(self, container: str, new: str) -> None:
        self.run("rename", container, new, timeout=CHANGE_S)

    def keeps_before(self) -> bool:
        """1.111.0: Docker renames a container whatever its state, and its name is the engine's own, kept through any
        restart. (It gives an existing container no new label: the name is the one thing of it that can be changed.)
        The Windows engine's runtime, built on this one, keeps it the same way."""
        return True

    def remove(self, container: str) -> None:
        self.run("rm", container, timeout=CHANGE_S)

    def full_logs(self, container: str) -> str | None:
        """`docker logs --timestamps`: all of it (Docker's own UTC stamps kept as they are), its standard output, then
        its standard error under a line that says so; None when the engine could not give it. 1.116.3 (the T37b
        review's M1): containers.NoLogToRead where its log driver keeps nothing to read (Docker's "configured logging
        driver does not support reading": `none`, a remote driver with its cache disabled, `etwlogs`). 1.116.4: read
        through stream_logs, whole into memory here (ContainerHost keeps a container's log through stream_logs
        itself, never this)."""
        lines: dict[int, list[str]] = {1: [], 2: []}
        try:
            self.stream_logs(container, lambda n, raw: lines[n].append(raw.decode("utf-8", "replace")))
        except C.NoLogToRead:
            raise
        except Exception:  # noqa: BLE001 - not given
            return None
        text = "".join(x if x.endswith("\n") else x + "\n" for x in lines[1])
        if lines[2]:
            text += f"--- {container}: its standard error ---\n" + "".join(
                x if x.endswith("\n") else x + "\n" for x in lines[2])
        return text

    def _takes(self, word: str) -> bool:
        """1.116.4: whether this runtime's runner names `word` among its own arguments (`err=`: a path its command's
        standard error is written to, as `out=` is its output's). A runner that takes any keyword (**kw) is not read as
        one that takes it: it may hand it on to one that does not."""
        try:
            got = inspect.signature(self._runner).parameters.get(word)
        except (TypeError, ValueError):
            return False
        return got is not None and got.kind in (got.POSITIONAL_OR_KEYWORD, got.KEYWORD_ONLY)

    def stream_logs(self, container: str, line: Callable[[int, bytes], None]) -> None:
        """1.116.4 (T37c; the T37b review's m3): `docker logs --timestamps <container>`, each line of it handed to
        `line(stream, raw)` as it comes (1 its standard output, 2 its standard error; `raw` its bytes, with the line
        feed where it had one), never all of it in memory: its output through a pipe its runner writes to (`out=`, a
        LinePipe: nothing of it is written to a disk), its standard error through a second one where the runner takes
        `err=`, else as the runner gives it back once the command has ended (the runners do not stream it yet), a
        line at a time. A runner that gives its output back rather than through the pipe (a test's stand-in) is read
        the same way. Lines are split at line feeds alone (a bare carriage return stays inside its line, as given).
        Raises containers.NoLogToRead where its log driver keeps nothing to read (read from docker's own last line
        alone, never the container's), a RuntimeError in the engine's words (that last line alone, at most
        ENGINE_WORDS characters) where it did not give its log: what came before, the container's standard error too,
        is handed on as its lines all the same; and the first failure of `line` (the rest read to its end and
        dropped, so the command is never left waiting). 1.116.5 (the T37d review's m2 and n6): through a second pipe,
        its standard error's last line that is not empty (and the empty ones after it) is handed on only once the
        command has ended well: where it fails, that line is docker's own words, said and never kept as the
        container's (a `docker logs` that failed before any output left a file of them)."""
        took = self._takes("err")
        last: list[bytes] = []  # its standard error's last line that is not empty, and the empty ones after it

        def err_line(raw: bytes) -> None:
            if raw.strip():
                held = last[:]
                last[:] = [raw]
                for x in held:
                    line(2, x)
            elif last:
                last.append(raw)
            else:
                line(2, raw)
        pipes = {1: LinePipe(lambda raw: line(1, raw), "out")}
        try:
            if took:
                pipes[2] = LinePipe(err_line, "err")
            kw = {"out": pipes[1].path, **({"err": pipes[2].path} if took else {})}
            code, out, err = self._runner(self._argv("logs", "--timestamps", container), BACKUP_S, stdin=None,
                                          env=None, binary=True, **kw)
        finally:  # (the T37c review's n3: the first pipe ended too where the second could not be made)
            for pipe in pipes.values():
                pipe.finish()
        failed = next((pipe.failed for pipe in pipes.values() if pipe.failed is not None), None)
        given = out if isinstance(out, bytes) else str(out or "").encode("utf-8")
        errs = err if isinstance(err, bytes) else str(err or "").encode("utf-8")
        engine = b""  # docker's own words, where it failed
        if not took and code != 0:
            # the T37c review's B1: through a runner that takes no `err=`, its standard error is the container's own
            # (kept as its lines, below) and docker's last line after it: the words alone are said, never the rest
            errs, engine = _split_last(errs)
        if failed is None:
            try:
                for raw in lines_of(given):  # a runner that gave it back, not through the pipe
                    line(1, raw)
                if not took:
                    for raw in lines_of(errs):  # (split at line feeds alone: the T37c review's m2)
                        line(2, raw)
                elif code == 0:
                    for raw in last:  # (its last line: the container's own, the command having ended well)
                        line(2, raw)
            except BaseException as e:  # noqa: BLE001 - raised below
                failed = e
        if code != 0:
            said = last[0].decode("utf-8", "replace").strip() if took and last else ""
            if not said:  # (a runner that takes `err=` and gave its words back, its command not begun)
                said = (engine or _split_last(errs)[1]).decode("utf-8", "replace")
            _no_log_to_read(said)  # (docker's words alone, never the container's: the T37c review's m1)
            said = _engine_words(said) or f"docker logs ended with {code}"
            raise RuntimeError(f"its engine did not give its log: {said}")
        if failed is not None:
            raise failed
        broken = next((pipe.error for pipe in pipes.values() if pipe.error is not None), None)
        if broken is not None:
            raise RuntimeError(f"its log could not be read through its pipe: {broken}")

    def log_size(self, container: str, line: Callable[[int, bytes], None] | None = None) -> int:
        """1.116.4 (T37c): the bytes `docker logs --timestamps <container>` gives now, both streams, read through
        stream_logs and dropped as they come (nothing kept, nothing held whole): what keeping it needs, asked before a
        work's first change. Raises as stream_logs does. 1.116.5 (T37d): each line also handed to `line` as
        stream_logs hands it, so that ContainerHost counts what its kept file will take (decoded and masked), not
        these raw bytes."""
        size = [0]
        lock = threading.Lock()  # (its two streams come on threads of their own)

        def count(n: int, raw: bytes) -> None:
            with lock:
                size[0] += len(raw)
            if line is not None:
                line(n, raw)
        self.stream_logs(container, count)
        return size[0]

    def logs_readable(self, container: str) -> None:
        """1.116.3 (the T37b review's M2): `docker logs --tail 0`, which reads none of the log: raises in the engine's
        words where it would not give it, containers.NoLogToRead where its log driver keeps none."""
        code, _, err = self.run("logs", "--tail", "0", container, check=False)
        if code != 0:
            _no_log_to_read(err)
            said = _err_words(err) or f"docker logs ended with {code}"
            raise RuntimeError(f"its engine does not give its log: {said}")

    def drop_volumes(self, names) -> None:
        if names:
            self.run("volume", "rm", *names, timeout=CHANGE_S)

    def drop_network(self, name: str) -> None:
        self.run("network", "rm", name, timeout=CHANGE_S)

    def backup(self, volume: str, pinned: str, into: Path, line, cancelled) -> int:
        """The volume's files as one tar, through the service's own image's tar in a throwaway container, written to
        `into` by the docker command itself: its bytes. 1.111.0 (the review's finding b): kept only once it is whole
        (containers.whole_tar: its headers walked here, never its bytes read): one that is not (a stream cut short, a
        tar that ended badly while docker said nothing) is deleted and the backup fails in words, before anything of
        the service is touched. It answered 0 for one that was not there, and kept one cut short."""
        try:
            self.run("run", "--rm", "--network", "none", "--entrypoint", "tar", "-v", f"{volume}:/v:ro", pinned,
                     "-C", "/v", "-cf", "-", ".", timeout=BACKUP_S, binary=True, out=str(into))
            return C.whole_tar(into).size
        except BaseException:
            try:
                Path(into).unlink()
            except OSError:
                pass
            raise

    def _tool(self, volume: str, pinned: str, entry: str, *words, stdin=None) -> None:
        """One step of a restore: `entry` of the service's own image in a throwaway container, the volume at /v, no
        network."""
        self.run("run", "--rm", *(("-i",) if stdin is not None else ()), "--network", "none", "--entrypoint", entry,
                 "-v", f"{volume}:/v", pinned, *words, timeout=BACKUP_S, stdin=stdin)

    def restore(self, volume: str, pinned: str, source: Path, line, cancelled) -> int:
        """A volume put back from its backup, in one call: `stage_restore`, then its `replace()`. 1.111.0: the backup
        is read back into a folder of its own inside the volume first (STAGING), and only once all of it is there is
        what the volume held deleted and the backup's data moved into its place (1.93.0 emptied the volume first: a
        failed read left it empty). While it is put back the volume holds both: its disk needs the room."""
        return self.stage_restore(volume, pinned, source, line, cancelled).replace()

    def _room(self, volume: str, pinned: str) -> int | None:
        """1.111.0: the bytes free on the disk that holds the volume, as the service's own image's df says it (`df
        -Pk /v` in a throwaway container, the volume read-only, no network); None when it cannot be read (an image
        without df, an answer that is not one)."""
        try:
            _, out, _ = self.run("run", "--rm", "--network", "none", "--entrypoint", "df", "-v", f"{volume}:/v:ro",
                                 pinned, "-Pk", "/v", timeout=CHANGE_S)
        except Exception:  # noqa: BLE001 - not read: not known
            return None
        rows = [r.split() for r in str(out or "").splitlines() if r.strip()]
        try:
            return int(rows[-1][-3]) * 1024 if len(rows) >= 2 and len(rows[-1]) >= 6 else None
        except (ValueError, IndexError):
            return None

    def stage_restore(self, volume: str, pinned: str, source: Path, line, cancelled) -> Staged:
        """The first half of `restore` (1.111.0; the user, 2026-11-27, of a Roll back…: "Restore first, swap after"),
        so that a rollback replaces every volume only once all are read back. In order: the backup checked whole on
        this machine before the engine is asked anything (containers.whole_tar: its headers walked, never its bytes
        read); what a restore that did not end left in its folder taken away; the room beside what the volume holds
        read (the user, of a restore with no room for both copies: "refused, nothing changed"); then the backup read
        back into that folder (STAGING), fed from its file as it is read (mapped: never loaded whole into this
        process). Nothing the volume holds is replaced: `replace()` does that, and from its first step on nothing
        stops it; `drop()` takes what was read back away. A backup that is not whole, no room for it, a read-back that
        fails or a Cancel leave the volume as it was and say so (containers.Unchanged, or Cancelled)."""
        source, stage = Path(source), f"/v/{STAGING}"
        staged = ("(", "-path", stage, "-o", "-path", f"{stage}/*", ")")
        try:
            seen = C.whole_tar(source)
        except Refusal as e:
            raise C.Unchanged(f"{e}: nothing of {volume} is changed") from None
        if cancelled():
            raise Cancelled()
        top = _top_entry(source)

        def clean() -> None:
            self._tool(volume, pinned, "find", "/v", "-mindepth", "1", *staged, "-delete")

        clean()  # what a restore that did not end left there
        room = self._room(volume, pinned)
        if room is None:
            line(f"{volume}: the room on the disk that holds it could not be read (its image's df did not say): its "
                 f"backup ({seen.holds:,} bytes of data) is read back all the same, and the volume is left as it was "
                 "if there is no room for both")
        elif room < seen.holds:
            raise C.Unchanged(f"there is no room for {volume}'s backup beside what it holds: its data needs "
                              f"{seen.holds:,} bytes and {room:,} are free on the disk that holds it ("
                              f"{seen.holds - room:,} more are needed): nothing of {volume} is changed. Make room "
                              "there, then ask again")
        self._tool(volume, pinned, "mkdir", stage)
        try:
            with open(source, "rb") as f:
                fed = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    self._tool(volume, pinned, "tar", "-C", stage, "-xf", "-", stdin=fed)
                finally:
                    try:
                        fed.close()
                    except BufferError:  # a child that was ended may hold it still: freed with it
                        pass
            if cancelled():
                raise Cancelled()
        except BaseException as e:
            try:
                clean()
                left = ""
            except Exception as again:  # noqa: BLE001 - said
                left = f" (what was read back is left in its folder {STAGING}: {again})"
            if isinstance(e, Cancelled):
                line(f"{volume}: its backup was not put back: the volume is as it was{left}")
                raise
            if not isinstance(e, Exception):
                raise
            raise C.Unchanged(f"the backup {source.name} could not be read back into {volume} ({e}): the volume is as "
                              f"it was{left}, and the backup is still {source}") from None

        def replace() -> int:
            try:  # all of it is there: from here on nothing stops it
                self._tool(volume, pinned, "find", "/v", "-mindepth", "1", "!", "-path", stage, "!", "-path",
                           f"{stage}/*", "-delete")
                self._tool(volume, pinned, "find", stage, "-mindepth", "1", "-maxdepth", "1", "-exec", "mv", "{}",
                           "/v/", ";")
                self._tool(volume, pinned, "rmdir", stage)
            except Exception as e:  # noqa: BLE001 - in words: where its data is
                raise Refusal(f"{volume}: what it held was being replaced by its backup when a step failed ({e}): the "
                              f"backup's data is whole inside the volume (what is not in its place yet is in its "
                              f"folder {STAGING}), and the backup is still {source}") from None
            if top is not None:
                try:
                    self._tool(volume, pinned, "tar", "-C", "/v", "-xf", "-", stdin=top)
                except Exception as e:  # noqa: BLE001 - said: its data is back
                    line(f"{volume}: its top folder's owner and mode were not put back ({e}); its data is")
            return seen.size

        def drop() -> None:
            clean()

        return Staged(volume, replace, drop)
