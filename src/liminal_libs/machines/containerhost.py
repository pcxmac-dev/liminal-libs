"""`ContainerHost`: the base every container plugin is built on (1.93.0; service-containers-design §3.5 to §3.7, and
the networking design's §8.4). Docker, Windows containers, Kubernetes and LXD each give their targets and, for each
target, a `Runtime` (containers.py); this base answers the hooks and holds every rule:

- **Who asks.** service_plan, apply_plan, service_work, hosted_file and release_owned: a plugin alone, and only the
  service's owner. approve_plan, grant_service, revoke_service and forget_volume: the page alone (PAGE_ONLY_HOOKS, which
  the platform refuses to every plugin, and checked again here). hosted_logs, plan_words, decline_plan and
  service_cancel: the page or the owner. An ask that names no asker is refused, in words. hosted_logs is no read
  (1.111.0): over HTTP the platform asks its login for it, as for every hook but a declared read; and it is a LOG_HOOK
  (1.118.0, the T43 review's M2, Q2 (a)): at the page the admin's alone, its owner still reading it through the app.
- **Grants.** A plan for a (plugin, target) is refused until you let that plugin use that target on this plugin's page,
  kept through the login (<NAME>_SERVICE_GRANTS). Stop letting it… leaves its services as they are.
- **Plans** (machines/plans.py): in memory alone, MAX_PLANS at most, PLAN_S each, used once, forgotten at a detach; the
  facts read again at apply, under the target's one work at a time.
- **Works**: one per target at a time; reads never wait on them; turning the plugin off and the platform's stop cancel
  and join them; a detach for invalidity cancels nothing.
- **An undo** (1.111.0): a work that fails or is cancelled takes back what it made, in order: a container it made that
  runs is stopped first, given its part's time to end on its own, and only then removed (an engine refuses to remove
  one that runs, and nothing is forced); its network is dropped only once none of its containers is left on it; its
  WSL hold is let go only once none of its containers runs. An update's undo names the container that ran before
  back; where the new one cannot be removed, the one before is left named, said, and no update is planned over it
  until a Roll back…, a Remove… or a Start… that sees the new one answer. The firewall's part is taken back too: after
  an install its route and what it opened to your network (the firewall's own plan that only takes away, as a
  Remove…'s), after an Expose… or an addition what that work opened; a plan of the firewall's that never began is
  declined. What cannot be taken back is said, with where you take it away.
- **Secrets**: named by their variable under the owner's stem, read through this plugin's login only when the work
  begins, handed to the runtime by environment alone, masked out of every word, never in a label, a plan or an answer.
- **Ports**: 1024 to 65535; never the four apps' pages or the Linux suite's; never another Liminal service's, a model
  server's, another program's (the socket table) or one Windows reserves; one opened to your network asks accept_lan.
- **Data**: named, labelled volumes; only an install makes one (or finds it from before); only a delete_data plan with
  accept_data, or Forget… asked twice, deletes one, never while a container uses it; an update backs up first or asks
  accept_no_backup; a failed or cancelled work never removes a volume. A backup is kept, chosen and put back only
  whole (1.111.0): one that did not end is taken away, a Roll back… takes the newest whole for every volume, and
  each tar is checked at its headers before anything is changed.
- **A Roll back…** with its backup (1.111.0; the user, 2026-11-27: "Restore first, swap after"): every volume's backup
  is put back, the current containers stopped, before the ones before are named back; until a volume is replaced a
  failure leaves everything as it was and starts again what ran.
- **The container's shape**: by digest alone, with a memory limit and the labels; `--restart no` always (never
  on-failure: a restart after a crash is never made, the user's "Never"); service mode (start at boot) is provided for
  in the words and refused until it is offered.
- **Targets**: only this machine's; a target that is not ready refuses every plan before any runtime command, and
  nothing here starts an engine (the user's "No").
- **Lifecycle**: a service runs from your Start to your Stop: stopped at the platform's stop (app_stopping, attached or
  not), when you turn this plugin off, and when you turn its owner off (release_owned); never at a detach for
  invalidity. A service inside WSL holds its distribution up through its WSL plugin while it runs.
- **Networks**: each service gets its own network, its prefix and addresses handed out by the firewall plugin that
  routes its target's stack (machines/segments.py), in that firewall's own plan, approved on the page beside this one's.
  No firewall answering refuses the plan, naming the firewall's page (N12). Since 1.95.0 a runtime may say what its
  engine has already (`Runtime.network_want`: Windows' one NAT network, a cluster's pods), which the firewall reserves
  and records as it is; a network that is not the service's own is never dropped.
- **Yours to define** (1.95.0; the user, 2026-11-25: "user has to define these things before creating instances"): a
  container plugin declares the places and sizes of yours it needs per target (`TARGET_SETTINGS`, or
  `target_settings(target)`: containers.Setting); Liminal picks none of them; until each is set on its page
  (set_target_setting, page-only, kept through the login as <NAME>_TARGET_SETTINGS) every plan on that target is
  refused in words.
- **Its own accepts** (1.95.0): a container plugin may add a second confirmation of its own to a plan
  (`MORE_ACCEPTS`, `more_accepts`), asked and approved as the base's are.
- **Parts added** (1.95.0): an update whose spec adds a part and changes no other is planned as that part's addition
  alone (its own steps and accepts: nothing stopped, nothing backed up); one that also changes another part is refused
  (two plans: the update, then the addition); one that drops a part is refused.
- **An image built here** (1.97.0, SERVICE-INTERFACE.md §10): a part with `build` (containers.BuildPin) is built on
  its engine inside the approved work alone, from its base pulled by digest and its pinned files fetched and checked by
  sha256 (machines/builds.py), asked `accept_build` each time; its built image's ID labelled and checked as drift; a
  release's new pins rebuild it as an Update…. A target whose runtime builds nothing is not offered it.
- **A recipe's command** (1.97.0, opted into: RUN_HOOKS): hosted_run runs a command the service's labelled spec
  declares, its arguments parsed by their kinds, in a running part, asked by its owner alone.

The honest limit: these gates keep an honest plugin, or one with a bug, from doing what you did not approve. They are
not a wall against hostile code in the same process."""
from __future__ import annotations

import datetime as _dt
import errno
import hashlib
import json
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Mapping

from .. import egress
from ..apps import asking
from ..instances import Refusal, Store
from . import containers as C
from .containers import (ACCEPT_DATA, ACCEPT_DIFFERS, ACCEPT_KEPT_SECRET, ACCEPT_LAN, ACCEPT_NO_BACKUP, Aspect, Fit,
                         ImagePin, Part, Port, Seed, ServiceSpec, Target, Volume)
from .plans import Accept, Cancelled, Plan, Plans, Work, Works, digest
from .plugin import MachinePlugin

NET_PLAN, APPLY_NET, NET_WORK, NET_CANCEL, NETWORK_HOST = ("network_plan", "apply_network", "network_work",
                                                           "network_cancel", "network_host")
NET_ACTIONS = {"install": "install", "start": "start", "restart": "start", "expose": "expose", "remove": "remove",
               "delete_data": "delete_data"}
FOLLOW_S = 0.5  # how often a work follows a firewall's work
HEALTH_EVERY_S = 2.0
RUNNING = ("running", "restarting", "paused")  # the states an engine refuses to remove a container in
# 1.116.3 (the T37b review's M1): the plans whose work may remove a container (Start… names an update's one before
# …-previous, removing the older one), each asking accept_no_log for a container whose log could not be kept.
# 1.116.4 (T37c, the T37b verify's PC and PD): asked only for the containers the plan itself removes (_plan_removes)
NO_LOG_ACTS = ("start", "restart", "update", "rollback", "expose", "remove", "remove_aside")
# 1.116.3: the bytes kept free beside the kept logs. 1.116.4 (T37c, PE): on top of what the logs themselves need, read
# before a work's first change (Runtime.log_size), and looked at again every ROOM_EVERY bytes as a log is written
LOG_ROOM = 1 << 20
ROOM_EVERY = 1 << 20
# 1.116.4: a log's standard error held until its output begins (the engine's own words, where it gives none)
HOLD_BYTES = 1 << 16
# 1.116.4 (the T37c review's M1): what the check before a work's first change asks beside each log's size for the lines
# the kept file adds to it (where its output and errors take turns, the line feed given to a last line, masks).
# 1.116.5 (T37d, the T37c verify's §4.2 and §4.5): the size is now what will be written (each line decoded and masked as
# the writer writes it, and every turn its output and errors could take marked: _LogCounter), so this is what a running
# container may still add between the check and its stop
LOG_SLACK = 1 << 16
# 1.116.4 (the T37c review's B1): the most of a reason a log was not kept that is remembered and said
WHY_WORDS = 400
REUSE_KEPT = 64  # 1.116.5 (the T37d review's M1): the checks' blocks remembered at most (ContainerHost._keep_blocks)
SIZED_MOST = 256  # 1.116.5: the sizes remembered for room at most (_SvcState.sized)
ASIDES_SAID = 200  # 1.116.5 (the T37d review's n3): the most of the names of a service's containers set aside said


def lines_of(data: bytes):
    """1.116.4 (the T37c review's m2): `data`'s lines, each with its line feed where it had one, split at line feeds
    alone: a bare carriage return (a progress line) stays inside its line, as given (bytes.splitlines splits there)."""
    start = 0
    while start < len(data):
        end = data.find(b"\n", start)
        if end < 0:
            yield data[start:]
            return
        yield data[start:end + 1]
        start = end + 1


def _free_bytes(folder: Path) -> int:
    return shutil.disk_usage(folder).free


def _one_line(e: BaseException) -> str:
    return " ".join(str(e).split()) or type(e).__name__


def _iso(wall: float) -> str:
    return _dt.datetime.fromtimestamp(wall, _dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _health_check(host: str, port: int, path: str, timeout: float = 3.0) -> bool:
    """The base's own health check, from this machine: a TCP connect; with a path, an http GET answering below 500."""
    try:
        with egress.connect((host, port), timeout=timeout) as s:
            if not path:
                return True
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii"))
            head = s.recv(64).decode("latin-1", "replace")
    except OSError:
        return False
    m = re.match(r"HTTP/\d\.\d (\d{3})", head)
    return bool(m) and int(m.group(1)) < 500


@dataclass
class Outside:
    """What the base reaches outside itself, each a test's stand-in where given: clocks, the health check, who holds a
    port of this machine (words, [] when none), the platform's instance name, the platform's folder for backups, and
    the sleep a work waits with."""

    clock: Callable[[], float] = time.monotonic
    wall: Callable[[], float] = time.time
    health: Callable[[str, int, str], bool] | None = None
    holders: Callable[[int], list] | None = None
    platform: str = ""
    folder: Path | None = None
    sleep: Callable[[float], None] = time.sleep
    env: Mapping | None = None
    # 1.97.0: a build's pinned file fetched, inside an approved work alone: fetch(url, most) -> its bytes in chunks
    # (machines/builds.py's https_fetch by default: https, no redirect to another host, `most` bytes at most)
    fetch: Callable | None = None


@dataclass(frozen=True)
class Create:
    """One container made: what a runtime is handed. `secret_env` is never put on a command line."""

    name: str
    part: Part
    labels: Mapping
    volumes: tuple  # (volume name, path inside)
    ports: tuple  # Port
    env: Mapping
    secret_env: Mapping = field(default_factory=dict, repr=False)
    network: str = ""
    address: str = ""
    hostname: str = ""
    aliases: tuple = ()
    add_hosts: tuple = ()
    restart: str = "no"
    image: str = ""  # 1.97.0: a part built here runs its built image's ID (sha256:...), never a tag

    @property
    def pinned(self) -> str:
        return self.image or self.part.image.pinned


@dataclass
class Staged:
    """1.111.0: a volume's backup read back beside what it holds, nothing of it replaced yet (Runtime.stage_restore).
    `replace()` puts it in place of what the volume holds (its bytes, or the runtime's words); from its first step on
    nothing stops it. `drop()` takes what was read back away: the volume as it was."""

    volume: str
    replace: Callable[[], "int | str"]
    drop: Callable[[], None]


def _open_new_log(folder: Path, name: str):
    """A new file `<name>.<UTC stamp>[-n].log` in `folder`, opened to write (made: "x", never one that is there):
    (its path, the file)."""
    from .. import logs

    folder.mkdir(parents=True, exist_ok=True)
    for n in range(100):
        path = logs.moved_name(folder / f"{name}.log", n=n)
        try:
            return path, open(path, "xb")
        except FileExistsError:
            continue
    raise OSError(f"no free name for {name}'s log in {folder}")


def _new_log_file(folder: Path, name: str, data: bytes) -> Path:
    """`data` in a new file `<name>.<UTC stamp>[-n].log` in `folder` (made: "x", never one that is there)."""
    path, f = _open_new_log(folder, name)
    with f:
        f.write(data)
    return path


def _takes(fn, word: str) -> bool:
    """1.116.5: whether `fn` names `word` among its own arguments (never read so from a **kw)."""
    import inspect

    try:
        got = inspect.signature(fn).parameters.get(word)
    except (TypeError, ValueError):
        return False
    return got is not None and got.kind in (got.POSITIONAL_OR_KEYWORD, got.KEYWORD_ONLY)


def _flushed(sink: "_Reuse | None") -> None:
    """What a sink holds written after its read failed (a writer that cannot take it left as it is)."""
    if sink is not None:
        try:
            sink.flush()
        except Exception:  # noqa: BLE001 - its writer failed: said by its own failure
            pass


def _cid(cname: str, st: Mapping | None) -> str:
    """1.116.4 (T37c, the T37b verify's PD): what a container whose log could not be kept is remembered by, and an
    accept_no_log bound to: its engine's own id (a rename keeps it; a new container of the same name has another), or
    its name where its runtime gives none (the T37c review's n2: there, and where its state cannot be read, the accept
    is bound to its name again; every runtime that reads logs today, DockerRuntime and those built on it, gives the
    id)."""
    return str((st or {}).get("id") or "") or f"name:{cname}"


def _short(cid: str) -> str:
    return "no id" if cid.startswith("name:") else f"id {cid[:12]}"


@dataclass
class _Kept:
    """1.116.4: what became of a container's log before its removal: "kept" (in `path`), "none" (its engine keeps
    nothing of it to read: nothing is lost), "unread" (its runtime reads none: Liminal keeps no log of it yet) or
    "failed" (`why`; what was written before is in `path`, when anything was)."""

    name: str
    cid: str
    how: str
    why: str = ""
    path: Path | None = None
    room: bool = False  # 1.116.5 (the T37c review's n5): "failed" for no room beside the kept logs


class _NoRoom(OSError):
    """1.116.5 (T37d, the T37c review's n5): no room for a log beside the kept logs (`need`: the bytes free it needs,
    where known), so that the memory of it clears once that room is free."""

    def __init__(self, words: str, need: int | None = None):
        super().__init__(words)
        self.need = need


def _no_room(e: OSError) -> OSError:
    """1.116.5 (the T37d review's n4): a write's failure, _NoRoom where its drive is full (ENOSPC, EDQUOT; Windows'
    ERROR_DISK_FULL and ERROR_HANDLE_DISK_FULL), as the room looked at before it would have said."""
    full = (e.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))
            or getattr(e, "winerror", None) in (39, 112))
    return e if isinstance(e, _NoRoom) or not full else _NoRoom(f"its drive is full: {e}")


def _as_kept(raw: bytes, mask: Callable[[str], str]) -> bytes:
    """1.116.5: a line of a log as the kept file holds it: decoded (a byte that is no UTF-8 as U+FFFD), masked, its line
    feed kept or one given. The writer writes it, and the check before a work's first change counts it (_LogCounter)."""
    return _kept_line(raw, mask)[0]


def _kept_line(raw: bytes, mask: Callable[[str], str]) -> tuple[bytes, bool]:
    """_as_kept, and whether the mask left it as it was."""
    body = _text_of(raw)
    masked = mask(body)
    return (masked + "\n").encode("utf-8"), masked == body


def _text_of(raw: bytes) -> str:
    """A line of a log decoded (a byte that is no UTF-8 as U+FFFD), its line feed left out."""
    text = raw.decode("utf-8", "replace")
    return text[:-1] if text.endswith("\n") else text


def _plain(text: str) -> str:
    return text


# 1.116.5 (the T37d review's m1): the stamp docker begins each line of `logs --timestamps` with, which a kept line's
# mask leaves out of what it looks at, so that a shape anchored at a line's start (a header line, `password: ...`) meets
# the container's own text; and a PEM block's first and last lines, between which a stream's lines are held, then
# masked whole where its END line comes (the T37d verify 2's B2: _KeptMask)
_STAMP_HEAD = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")
PEM_LINES = 1024  # the most lines of one PEM block's body held (a 16,384-bit RSA key's is about 200)
PEM_BYTES = 1 << 16  # 1.116.5 (B2): the most bytes of them held (an RSA-16,384 key's body on one line: about 12 KB)
_PEM_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_PEM_HEADER = re.compile(r"(?:Proc-Type|Content-Domain|DEK-Info|Originator-ID-Asymmetric|Originator-ID-Symmetric|"
                         r"Originator-Certificate|MIC-Info|Recipient-ID-Asymmetric|Recipient-ID-Symmetric|Key-Info|"
                         r"Issuer-Certificate|CRL):")
_PEM_ARMOR = re.compile(r"(?:Version|Comment|MessageID|Hash|Charset):")  # (B2: RFC 4880's armor headers)
_PEM_CRC = re.compile(r"=[A-Za-z0-9+/]{4}")  # (B2: an armor's checksum line)


def _pem_opens(text: str) -> bool:
    """Whether `text` begins a PEM block that it does not end."""
    last = None
    for last in _PEM_BEGIN.finditer(text):
        pass
    return last is not None and _PEM_END.search(text, last.end()) is None


def _pem_body(text: str) -> bool:
    """1.116.5 (the T37d verify's B1, verify 2's B2): whether `text` (a line after docker's stamp) can be a line of a
    PEM block's body, its spaces at either end left out (a CR, an indent): base64 of any length (a body unwrapped is
    one line), an RFC 1421 header (`Proc-Type: ...`, `DEK-Info: ...`), an RFC 4880 armor header (`Version: ...`,
    `Comment: ...`, MessageID, Hash, Charset), an armor's checksum line (`=` and four base64 characters), or an empty
    line."""
    line = text.strip()
    return (_PEM_BASE64.fullmatch(line) is not None or _PEM_CRC.fullmatch(line) is not None
            or _PEM_HEADER.match(line) is not None or _PEM_ARMOR.match(line) is not None)


class _KeptMask:
    """1.116.5 (the T37d review's m1): the lines of a kept container log masked a stream at a time, as the writer
    writes them and the check counts them: docker's stamp at a line's start left as it is and the rest masked (`mask`:
    the services' secrets, then the logbook's redaction). The T37d verify 2's B2, decided at the END line: after a line
    that begins a PEM block (masked from there by the redaction's shape), each next line of that stream that can be one
    of a block's body (_pem_body) is held. Its END line masks every line held whole (PLACEHOLDER after its stamp), and
    its own rest as any line's (where a BEGIN follows on it, the next block begins). The first line that cannot be one
    of a body shows the header stray: the lines held are given as they came (masked as any line), then that line,
    masked as any line (it may begin a block of its own). At PEM_LINES lines or PEM_BYTES bytes held, and where the
    read ends (end()), the lines held are masked whole. Each stream holds its own. line() gives the lines it decided,
    in order (none while it holds)."""

    def __init__(self, mask: Callable[[str], str]):
        self.mask = mask
        self._held: dict[int, list[tuple[str, str]] | None] = {1: None, 2: None}  # (stamp, rest); None: no block
        self._bytes = {1: 0, 2: 0}

    def holds(self, stream: int) -> bool:
        """Whether the stream is after a line that began a PEM block (its lines after it held, not decided yet)."""
        return self._held[2 if stream == 2 else 1] is not None

    def line(self, stream: int, text: str) -> list[str]:
        from ..logbook.redact import PLACEHOLDER

        s = 2 if stream == 2 else 1
        got = _STAMP_HEAD.match(text)
        head, body = (got.group(0), text[got.end():]) if got else ("", text)
        held = self._held[s]
        out: list[str] = []
        if held is not None:
            end = _PEM_END.search(body)
            if end is not None:
                rest = body[end.end():]
                out = self.end(s)
                out.append(head + PLACEHOLDER + (self.mask(rest) if rest else ""))
                self._open(s, _pem_opens(rest))
                return out
            if _pem_body(body):
                held.append((head, body))
                self._bytes[s] += len(body.encode("utf-8"))
                if len(held) >= PEM_LINES or self._bytes[s] >= PEM_BYTES:
                    return self.end(s)
                return out
            # (no line of a body: the header was stray, and the lines held are given as they came)
            out = [h + self.mask(b) for h, b in held]
        self._open(s, _pem_opens(body))
        out.append(head + self.mask(body))
        return out

    def _open(self, s: int, opens: bool) -> None:
        self._held[s] = [] if opens else None
        self._bytes[s] = 0

    def end(self, stream: int) -> list[str]:
        """The stream's lines held, masked whole, and its state ended (its END line, a bound, the read's end)."""
        from ..logbook.redact import PLACEHOLDER

        s = 2 if stream == 2 else 1
        held = self._held[s] or []
        self._open(s, False)
        return [h + PLACEHOLDER for h, _ in held]

    def pending(self, stream: int) -> int:
        """1.116.5 (B2): the bytes the stream's lines held take as kept, each with its line feed, the larger of masked
        whole and as they came: a keeping that reads on past them may decide them either way."""
        from ..logbook.redact import PLACEHOLDER

        held = self._held[2 if stream == 2 else 1] or []
        whole = sum(len(f"{h}{PLACEHOLDER}\n".encode("utf-8")) for h, _ in held)
        came = sum(len(f"{h}{self.mask(b)}\n".encode("utf-8")) for h, b in held)
        return max(whole, came)


# 1.116.5 (the T37d review's M1): the lines of a stream are taken in blocks of REUSE_LINES lines (or fewer, of
# REUSE_BYTES), each known by its digest; a block whose every line the check's mask left as it was is kept after the
# stop as it was read then, never masked again, where it is the same and nothing masks more now
REUSE_LINES = 1024
REUSE_BYTES = 1 << 20
_MASKED = bytes(16)  # (a block the mask changed)


class _Blocks:
    """1.116.5 (the T37d review's M1): one stream's lines in blocks; `done` holds 16 bytes for each block ended: its
    digest (blake2b of each line's length and bytes), or _MASKED where the mask changed a line of it."""

    def __init__(self):
        self.done = bytearray()
        self._start()

    def _start(self) -> None:
        self._hash = hashlib.blake2b(digest_size=16)
        self._lines = self._size = 0
        self._clean = True

    def add(self, raw: bytes, clean: bool = True) -> bytes | None:
        """A line added; the block's digest where this line ended it."""
        self._hash.update(len(raw).to_bytes(8, "little"))
        self._hash.update(raw)
        self._lines += 1
        self._size += len(raw)
        self._clean = self._clean and clean
        if self._lines >= REUSE_LINES or self._size >= REUSE_BYTES:
            return self.end()
        return None

    def end(self) -> bytes | None:
        """The block begun ended (its digest; None where it holds no line)."""
        if not self._lines:
            return None
        digest = self._hash.digest()
        self.done += digest if self._clean else _MASKED
        self._start()
        return digest


def _turn_line(name: str, stream: int) -> bytes:
    """The line a kept log marks a turn of its output and errors with."""
    return f"--- {name}: its standard {'error' if stream == 2 else 'output'} ---\n".encode("utf-8")


class _LogCounter:
    """1.116.5 (T37d, the T37c verify's §4.2 and its §4.5 note on M2): the bytes a container's log will take in its kept
    file, counted from a read of it as the writer writes it (each line _as_kept: decoded, masked), never its raw bytes:
    a byte that is no UTF-8 takes three, a short secret's mask more than it. Where its output and errors come through
    two pipes the order they are read in is not the one they will be written in, so every turn they could take is
    counted: each run of its errors needs one line of errors and, between two runs, one of output, so there are at most
    min(errors, output + 1) turns to its errors and min(errors, output) back (each its marker line). Nothing written."""

    def __init__(self, name: str, mask: Callable[[str], str]):
        self.name, self.mask = name, mask
        self.text = 0
        self.lines = {1: 0, 2: 0}
        self._lock = threading.Lock()  # (its two streams come on threads of their own)
        self._kept = _KeptMask(mask)  # 1.116.5 (the T37d review's m1): as the writer masks it
        self._blocks = {1: _Blocks(), 2: _Blocks()}  # (the review's M1: what the keeping after the stop takes as read)

    def line(self, stream: int, raw: bytes) -> None:
        s = 2 if stream == 2 else 1
        text = _text_of(raw)
        kept = self._kept.line(s, text)  # (the T37d verify 2's B2: the lines it decided, none while it holds)
        size = sum(len(x.encode("utf-8")) + 1 for x in kept)
        # (B2: a line held, or one its stream holds lines after, is no clean line: its block is masked again)
        clean = bool(kept) and kept[-1] == text and not self._kept.holds(s)
        self._blocks[s].add(raw, clean)
        with self._lock:
            self.text += size
            self.lines[s] += 1

    def blocks(self) -> dict[int, bytes]:
        """1.116.5 (the T37d review's M1): once the read has ended, each stream's blocks (_Blocks.done)."""
        for b in self._blocks.values():
            b.end()
        return {s: bytes(b.done) for s, b in self._blocks.items()}

    @property
    def size(self) -> int:
        """What the kept file will take: `text`, the lines still held where the read ended (the T37d verify 2's B2: at
        the larger of their two sizes, _KeptMask.pending) and the turns' markers."""
        out, err = self.lines[1], self.lines[2]
        held = self._kept.pending(1) + self._kept.pending(2)
        return (self.text + held + min(err, out + 1) * len(_turn_line(self.name, 2))
                + min(err, out) * len(_turn_line(self.name, 1)))


class _LogWriter:
    """1.116.4 (T37c; the T37b review's m3): a container's log written into a new file of the kept logs as it comes,
    a line at a time (Runtime.stream_logs): each line masked on its own (every secret the base knows hidden as on its
    page), its line feed kept (one is added to a last line without), empty lines kept, nothing cut or dropped; its
    standard output as it comes, and where its standard error comes between, a line `--- <name>: its standard error
    ---` before it (and `--- <name>: its standard output ---` where its output comes again): read alone, as 1.116.3
    wrote it, its output, then that line and its errors. Its standard error is held until its output begins (at most
    HOLD_BYTES), so that the engine's own words of a log it cannot give are no file of their own. The room beside it
    is looked at before its first byte and again every ROOM_EVERY bytes, and before every write once the room last seen
    is within ROOM_EVERY of the floor: LOG_ROOM kept free beside each write (the T37c review's M1: as the check before
    a work's first change counts it; it asked LOG_ROOM and ROOM_EVERY more). Once a write fails (no room, a disk error)
    nothing more is written (no line is skipped over): what was written stays, closed with a line that says it is not
    whole and why, and the failure is raised. Once it is finished or closed, a line that comes later raises (the T37c
    review's m3: it opened a second file, never closed). 1.116.5 (T37d, the T37c review's n4): a file whose last bytes
    cannot be written as it is closed (no room left for them) is still closed with that line, written on its own
    where there is room for it, and `written` is then what the file holds."""

    def __init__(self, folder: Path, name: str, mask: Callable[[str], str]):
        self.folder, self.name, self.mask = folder, name, mask
        self.path: Path | None = None
        self.written = 0
        self._f = None
        self._checked: int | None = None
        self._room = 0  # the room seen at the last look
        self._section = 1
        self._held: list[str] = []
        self._held_bytes = 0
        self._out = False
        self._broken: BaseException | None = None
        self._lock = threading.Lock()
        self._kept = _KeptMask(mask)  # 1.116.5 (the T37d review's m1): its lines masked a stream at a time

    def inside(self, stream: int) -> bool:
        """1.116.5: whether the stream is after a line that began a PEM block, its lines held (_KeptMask.holds)."""
        return self._kept.holds(stream)

    def line(self, stream: int, raw: bytes, plain: bool = False) -> None:
        """A line written, masked (1.116.5, the T37d review's M1: `plain`, as it came: one the check found the mask
        left as it was, _Reuse). The T37d verify 2's B2: the lines its mask decided with it (none while a PEM block's
        lines are held, those held with it once decided)."""
        s = 2 if stream == 2 else 1
        texts = ([_as_kept(raw, _plain)] if plain
                 else [(x + "\n").encode("utf-8") for x in self._kept.line(s, _text_of(raw))])
        with self._lock:
            if self._broken is not None:
                raise self._broken
            try:
                for text in texts:
                    self._take(s, text)
            except BaseException as e:
                self._broken = e
                raise

    def _take(self, stream: int, text: bytes) -> None:
        if stream == 2 and not self._out and self._held_bytes < HOLD_BYTES:
            self._held.append(text)
            self._held_bytes += len(text)
            return
        self._out = self._out or stream == 1
        self._flush_held()
        self._put(stream, text)

    def _end_held(self) -> None:
        """The T37d verify 2's B2: the read has ended, so the lines a PEM block's header holds are masked whole."""
        for s in (1, 2):
            for x in self._kept.end(s):
                self._take(s, (x + "\n").encode("utf-8"))

    def _flush_held(self) -> None:
        held, self._held, self._held_bytes = self._held, [], 0
        for text in held:
            self._put(2, text)

    def _put(self, stream: int, text: bytes) -> None:
        if stream != self._section:
            self._write(_turn_line(self.name, stream))
            self._section = stream
        self._write(text)

    def _write(self, data: bytes) -> None:
        since = 0 if self._checked is None else self.written - self._checked
        if (self._checked is None or since + len(data) > ROOM_EVERY
                or self._room - since - len(data) < LOG_ROOM + ROOM_EVERY):
            self.folder.mkdir(parents=True, exist_ok=True)
            free = _free_bytes(self.folder)
            if free < LOG_ROOM + len(data):
                raise _NoRoom(f"only {free:,} bytes are free on the drive of {self.folder}, {self.written:,} bytes "
                              "into its log")
            self._checked, self._room = self.written, free
        if self._f is None:
            self.path, self._f = _open_new_log(self.folder, self.name)
        try:
            self._f.write(data)
        except OSError as e:
            raise _no_room(e) from e
        self.written += len(data)

    def _held_on_disk(self) -> None:
        """1.116.5 (the T37c review's n4): `written` made what the file holds (after a close that could not write its
        last bytes)."""
        try:
            if self.path is not None:
                self.written = self.path.stat().st_size
        except OSError:
            pass

    def finish(self) -> None:
        """Its log given whole: its standard error held so far written, and the file made where nothing came (an
        empty log is kept as one). Raises as a line does, and where its last bytes cannot be written as it is closed
        (1.116.5: then the file is left open for close() to end with its line)."""
        with self._lock:
            if self._broken is not None:
                raise self._broken
            try:
                self._end_held()
                self._flush_held()
                if self._f is None:
                    self.path, self._f = _open_new_log(self.folder, self.name)
                try:  # (the T37c review's n4: a failure to write them is raised here, the file still open)
                    self._f.flush()
                except OSError as e:
                    raise _no_room(e) from e
            except BaseException as e:
                self._broken = e
                raise
            self._f.close()
            self._f = None
            self._broken = OSError(f"{self.name}'s log is closed")  # (a line later: the T37c review's m3)

    def close(self, why: str = "", keep_held: bool = True) -> None:
        """Its log not given whole: what was written stays, closed with a line saying so (`why`) where anything was;
        what was held is written first (`keep_held`: not the engine's own words for a log it keeps none of). Never
        raises: a write that fails here is left. 1.116.5 (the T37c review's n4): where the file's last bytes cannot be
        written (no room left for them), it is closed without them and the line is written on its own after what it
        holds, where there is room for it; `written` is then what the file holds."""
        with self._lock:
            try:
                if self._broken is None:
                    self._end_held()  # (the T37d verify 2's B2: a PEM block's lines held, masked whole)
                if keep_held and self._held and self._broken is None:
                    self._flush_held()
            except Exception:  # noqa: BLE001 - left as it is
                pass
            words = f"--- {self.name}: not whole here: {self.mask(why)}; its engine still holds all of it ---\n"
            lost = False
            try:
                if self._f is not None and why:
                    self._f.write(words.encode("utf-8"))
                if self._f is not None:
                    self._f.flush()
            except Exception:  # noqa: BLE001 - its last bytes not written: the line is written on its own below
                lost = True
            finally:
                if self._f is not None:
                    try:
                        self._f.close()
                    except Exception:  # noqa: BLE001 - left
                        lost = True
                    self._f = None
                if self._broken is None:
                    self._broken = OSError(f"{self.name}'s log is closed")  # (a line later: the T37c review's m3)
            if lost and why and self.path is not None:
                said = words.encode("utf-8")
                try:
                    with open(self.path, "rb") as f:  # (its close may have written them after all: never twice)
                        f.seek(max(0, f.seek(0, os.SEEK_END) - len(said)))
                        there = f.read() == said
                    if not there:
                        with open(self.path, "ab", buffering=0) as f:
                            f.write(said)
                except Exception:  # noqa: BLE001 - no room even for it: left
                    pass
            if lost:
                self._held_on_disk()


class _Reuse:
    """1.116.5 (the T37d review's M1): a container's log handed to its writer a block of each stream at a time
    (_Blocks); a block the same as the check's before the work's first change (its digest), whose every line that
    check's mask left as it was, is written as it is (no mask again: the redaction a line takes is the slow part of
    keeping a log, so that for such a clean block a service is stopped only while it is read again, as 1.116.4 read
    it). Only where the masks are those of the check (ContainerHost._mask_gen) and the stream is not inside a PEM block
    there; any other block is masked line by line as ever, the service stopped meanwhile (the T37d verify: about 25 s
    per GB where every block holds something masked). `flush()` once the read has ended (or failed): what is held
    written."""

    def __init__(self, writer: _LogWriter, checked: Mapping[int, bytes]):
        self.writer, self.checked = writer, checked
        self.reused = 0  # (the lines written as read)
        self._blocks = {1: _Blocks(), 2: _Blocks()}
        self._held: dict[int, list[bytes]] = {1: [], 2: []}

    def line(self, stream: int, raw: bytes) -> None:
        s = 2 if stream == 2 else 1
        self._held[s].append(raw)
        digest = self._blocks[s].add(raw)
        if digest is not None:
            self._hand(s, digest)

    def _hand(self, s: int, digest: bytes) -> None:
        k = len(self._blocks[s].done) // 16 - 1
        same = self.checked.get(s, b"")[16 * k:16 * k + 16] == digest != _MASKED
        plain = same and not self.writer.inside(s)
        lines, self._held[s] = self._held[s], []
        for raw in lines:
            self.writer.line(s, raw, plain=plain)
        if plain:
            self.reused += len(lines)

    def flush(self) -> None:
        for s in (1, 2):
            digest = self._blocks[s].end()
            if digest is not None:
                self._hand(s, digest)


class Runtime:
    """One target's mechanism, as the base asks it. Every method may raise in words (its engine's own); none starts an
    engine. A container plugin gives one per target (`runtime_of`): DockerRuntime, or a mechanism of its own."""

    mechanism = ""

    def fit(self, spec: ServiceSpec | None) -> Fit:
        return Fit()

    def hosted(self) -> list[dict]:
        """Liminal's services on this target, read back from their labels: [{"sid", "parts": [{"name", "container",
        "role", "state", "exit", "health", "image", "digest", "since", "backup"}], "spec" (as labelled), "spec_sha",
        "platform", "lifecycle", "made"}]. 1.111.0: a part's "backup" is the name of the backup the update that made
        its container made (its containers.BACKUP_LABEL; "" where it names none): the one a Roll back… from it puts
        back."""
        return []

    def volumes(self) -> list[dict]:
        """Liminal's volumes here, by their labels: [{"name", "sid", "volume", "used_by": [...], "size", "made"}]."""
        return []

    def facts(self, spec: ServiceSpec | None, sid: str) -> dict:
        """What a plan rests on: each image present by digest, each volume's presence and labels, the service's
        containers and their states, its network."""
        return {}

    def has_image(self, pin: ImagePin) -> bool:
        return False

    def pull(self, pin: ImagePin, line, cancelled) -> str:
        """The image pulled by digest, its lines to `line`; the digest found after."""
        raise NotImplementedError

    def make_volume(self, name: str, labels: Mapping) -> bool:
        """The volume made (True), or found from before (False)."""
        raise NotImplementedError

    def make_volume_for(self, name: str, labels: Mapping, volume: Volume) -> bool:
        """1.95.0: the volume made for the spec's `volume` (its owner uid, the least it needs), or found: what the base
        asks. By default make_volume(name, labels); a runtime that gives a volume its owner (LXD's initial.uid) or a
        size (a claim) answers this one."""
        return self.make_volume(name, labels)

    def network_want(self, spec: ServiceSpec | None, sid: str) -> dict:
        """1.95.0: what this engine has already for the service's network, laid over the base's Want
        (segments.Want): {} by default (a network of the service's own, its prefix and addresses the firewall's).
        Keys: "network" (the network its containers join, when it is not containers.network_name(sid): Windows'
        "nat"), "found" (that network's prefix, to be reserved), "assigns" (who gives the addresses: "hns",
        "kubernetes", "incus"), "shared" (several services on it: never dropped), "route" (False: no route wanted),
        "behind" (the address a nested segment sits behind)."""
        return {}

    def data_root(self) -> str:
        """1.95.0: where the engine keeps its data, as it says (docker info's DockerRootDir): "" when not read; said
        beside the Target's where_data on every plan."""
        return ""

    def kept_secret_words(self, spec: ServiceSpec) -> str:
        """1.95.0: who can read a secret this engine is handed, for accept_kept_secret's words ("": the base's own,
        or the plugin's _kept_secret_words)."""
        return ""

    def backup_kind(self, part: Part) -> str:
        """1.95.0: how this engine backs up the part's volumes before an update (containers.BACKUP_KINDS): "tar"
        through the image's own tar into a file here (the default; an image without tar asks accept_no_backup),
        "snapshot" by the engine's own snapshot (backup() answers its words, kept beside the tars in
        <volume>.snapshot.json, which restore() is handed), "none" (asks accept_no_backup)."""
        return "tar"

    def make_network(self, name: str, grant: Mapping, labels: Mapping) -> bool:
        raise NotImplementedError

    # -- 1.97.0: an image built here, and a fixed command run in a running part (each refused here by default) --------
    def can_build(self) -> bool:
        """Whether this engine builds an image here (a recipe with `build` is not offered where it does not)."""
        return False

    def built_image(self, build) -> str:
        """The ID of an image this engine built before from the same pins (its tag, labelled with the same context's
        digest), "" when there is none: the same context is never built again."""
        return ""

    def build(self, build, context: Path, line, cancelled) -> str:
        """The image built from `build` (containers.BuildPin) with `context` (a folder holding its pinned files alone,
        each checked by its sha256), its base pulled by digest already; its lines to `line`: the built image's ID."""
        raise Refusal(C.BUILD_NOT_YET)

    def exec(self, container: str, argv: list[str], timeout: float) -> tuple[int, str]:
        """A fixed command (its words as given, no shell added) run in a running container: (its exit code, what it
        printed)."""
        raise Refusal(C.RUN_NOT_YET)

    def create(self, c: Create) -> None:
        raise NotImplementedError

    def seed(self, container: str, seeds: list[tuple[str, Seed, int | None]], line) -> None:
        """Each (its path inside the container, the seed, its volume's owner uid or None) written into a new volume
        before the first start, never over a file already there."""
        raise NotImplementedError

    def start(self, container: str) -> None:
        raise NotImplementedError

    def stop(self, container: str, seconds: int) -> None:
        raise NotImplementedError

    def rename(self, container: str, new: str) -> None:
        raise NotImplementedError

    def keeps_before(self) -> bool:
        """1.111.0: whether this engine keeps a container under its …-before name (containers.before_name) while the
        update that replaced it is not proven: rename() takes that name, and names it on (…-previous) or back, and
        hosted(), facts() and state() read it back as a previous container. False by default: the base then keeps the
        one before as …-previous from the start, as until 1.111.0, remembers an update whose undo could not finish
        only until the platform is restarted, and says so in this target's fit (containers.NO_BEFORE_WORDS, done
        otherwise). 1.111.1 (the user, 2026-11-30: "Keep it until answered"): where it keeps that name, the older
        …-previous is kept through the update too, removed only once the new container has answered (_proven), so a
        part can have three containers meanwhile (its new one, …-before, …-previous); where it keeps none, the older
        one is removed before the swap, as its fit says."""
        return False

    def remove(self, container: str) -> None:
        """The container alone: never a volume."""
        raise NotImplementedError

    def full_logs(self, container: str) -> str | None:
        """Everything the engine kept of a container's output (its standard output and error, stamped), read before
        the container is removed: removing it deletes them (T47 review M4; the user: "Keep all logs until an agent
        analyzes them"). None: this runtime could not give it.

        1.116.3 (the T37b review's m4): where a runtime gives a full_logs of its own (DockerRuntime and the runtimes
        built on it), a None, or a failure of any kind other than containers.NoLogToRead, stops the container's removal
        (ContainerHost._remove_kept: containers.LogNotKept) until its log is kept or you accept its removal without it
        (accept_no_log, asked by the next plan that would remove it). containers.NoLogToRead: its engine keeps nothing
        of it to read, and it is removed (nothing is lost). This one, the base's, reads none: Liminal keeps no log of
        that runtime's containers yet, and the container is removed, said so. 1.116.4 (T37c): ContainerHost keeps a
        log through stream_logs, which the base gives from this text; DockerRuntime streams it."""
        return None

    def stream_logs(self, container: str, line: Callable[[int, bytes], None]) -> None:
        """1.116.4 (T37c; the T37b review's m3): what the engine kept of a container's output, each line handed to
        `line(stream, raw)` as it comes (1 its standard output, 2 its standard error; `raw` its bytes, with the line
        feed where it had one), never all of it held at once where the runtime can stream it (DockerRuntime: docker
        logs through a pipe its runner writes to). Raises containers.NoLogToRead where the engine keeps nothing of it
        to read, a RuntimeError (its words beginning "its ") where its log is not given, and what `line` raises. This
        one, the base's, hands on full_logs's text a line at a time as standard output; a None is a log not given."""
        text = self.full_logs(container)
        if text is None:
            raise RuntimeError("its engine did not give its log")
        for raw in lines_of(text.encode("utf-8")):
            line(1, raw)

    def log_size(self, container: str) -> int | None:
        """1.116.4 (T37c, the T37b verify's PE): the bytes keeping a container's log needs now, asked before a work's
        first change for each container it will remove, so that the room for all of them is known first (not a fixed
        LOG_ROOM). Raises as stream_logs does. None: not known (no room is asked for it beyond LOG_ROOM)."""
        return None

    def logs_readable(self, container: str) -> None:
        """1.116.3 (the T37b review's M2): asked before a work's first change, for each container that work will
        remove: raises, in words, where full_logs would not give its log now, and containers.NoLogToRead where its
        engine keeps none; reads none of the log itself. Nothing to check by default."""
        return None

    def state(self, container: str) -> dict | None:
        """{"state", "exit", "health", "digest", "backup"} (1.111.0: "backup" as hosted() reads it); None when it is not
        there."""
        return None

    def drop_volumes(self, names: list[str]) -> None:
        raise NotImplementedError

    def drop_network(self, name: str) -> None:
        raise NotImplementedError

    def backup(self, volume: str, pinned: str, into: Path, line, cancelled) -> int | str:
        """The volume backed up into `into` (a tar here): its bytes. A "snapshot" runtime answers its own words (the
        snapshot's name), which the base keeps in <volume>.snapshot.json."""
        raise NotImplementedError

    def restore(self, volume: str, pinned: str, source: Path, line, cancelled) -> int:
        """The volume put back from its backup `source`, in one step. 1.111.0: a Roll back… asks it before it swaps
        the containers, the current ones stopped. A restore that changed nothing of the volume (refused before it,
        or failed and took back what it read) says so by raising containers.Unchanged, so the rollback starts again
        what it stopped; any other failure leaves the containers stopped."""
        raise NotImplementedError

    def stage_restore(self, volume: str, pinned: str, source: Path, line, cancelled) -> Staged | None:
        """1.111.0 (the user, 2026-11-27, of a Roll back…: "Restore first, swap after"): the first half of this
        runtime's own restore: the backup read back beside what the volume holds, nothing replaced (a Staged), so that
        a rollback replaces every volume only once all are read back, and takes them all back while none is. None by
        default: this runtime restores in one step (restore()). The base asks it only where it is the first half of
        the runtime's own restore (defined by the class that defines `restore`, or below it)."""
        return None

    def logs(self, container: str, lines: int) -> list[str]:
        return []

    def read(self, container: str, path: str, most: int) -> bytes:
        raise NotImplementedError

    def segments(self) -> list[dict]:
        return []

    def boot(self, container: str, on: bool) -> None:
        """Service mode on or off (start at boot): provided for, never asked in this release."""
        raise Refusal(C.SERVICE_MODE_WORDS)

    def here(self, port: int) -> str:
        return f"127.0.0.1:{port}"

    def lan(self, port: int, protocol: str = "tcp") -> tuple[str, str]:
        return "direct", "published on every address of this machine"


class _SvcState:
    def __init__(self, clock):
        self.lock = threading.Lock()
        self.plans = Plans("p-", clock)
        self.works = Works("w-", clock, "liminal-service-work")
        self.targets: tuple[float, list[Target]] | None = None
        self.askers: set[str] = set()
        self.secrets: list[str] = []  # values read, to mask
        self.held: dict[str, set[str]] = {}  # a WSL distribution -> the sids holding it up
        # 1.111.0: a sid -> [(its new container, the one before)] of an update whose undo could not finish, for a
        # runtime that keeps no …-before name alone (Runtime.keeps_before): every other reads it from its engine
        self.unfinished: dict[str, list[tuple[str, str]]] = {}
        # 1.116.3 (the T37b review's M1): a container whose log could not be kept, for this run of the platform: the
        # next plan that would remove it asks accept_no_log. 1.116.4 (T37c, the T37b verify's PD): by its engine's id
        # (_cid) -> (its sid, its name then, why), so that it follows the container through a rename and never covers
        # a new one of the same name
        self.unkept: dict[str, tuple[str, str, str]] = {}
        # 1.116.5 (T37d, the T37c review's n5): of those, the ones not kept for room alone -> the bytes free beside the
        # kept logs that would have kept them; once that much is free the memory is let go (no accept asked for it)
        self.unkept_room: dict[str, int] = {}
        # 1.116.5: each container's log as the last check before a work's first change counted it (its id -> bytes)
        self.sized: dict[str, int] = {}
        # 1.116.5 (the T37d review's M1): (a work, a container's id) -> (the masks then, each stream's blocks) as the
        # check before that work's first change read them, taken by its keeping (at most REUSE_KEPT)
        self.checked: dict[tuple[str, str], tuple[object, dict[int, bytes]]] = {}
        self.reads: dict[str, tuple[float, list, list | None]] = {}  # a target -> (when, its services, its volumes)


class ContainerHost(MachinePlugin):
    """The base of a container plugin. A subclass sets RUNTIME, spreads these words into its own
    (`HOOKS = (*ContainerHost.HOOKS, ...)`), calls `ContainerHost.__init__(self, outside)` and gives `runtime_targets`
    and `runtime_of`. Its own status merges `service_status()`."""

    SECTION = "virtualization"
    ENGINE_HOOKS = ("*",)  # even an engine read or a service call can reach the host
    RUNTIME = ""
    HOOKS = (*MachinePlugin.HOOKS, C.HOSTING, C.HOSTED, C.HOSTED_LOGS, C.EXPOSURES, C.PLAN_WORDS, C.WORK, C.PLAN,
             C.APPROVE, C.DECLINE, C.APPLY, C.CANCEL, C.HOSTED_FILE, C.RELEASE, C.GRANT, C.REVOKE, C.FORGET_VOLUME,
             C.SEGMENTS)
    # 1.111.0 (the review's finding a): hosted_logs is no read anyone here may ask. A service's log holds what its
    # software prints (Jenkins its unlock password); declared a read, the platform asked it over HTTP without the
    # login's word, as the page until liminal-platform 0.42.2. It is a service other plugins ask (SERVICE_HOOKS): its
    # owner through the app, and over HTTP a person's alone (the page signed in); the hook itself takes the page or
    # the owner (_page_or)
    READ_HOOKS = (C.HOSTING, C.HOSTED, C.EXPOSURES, C.PLAN_WORDS, C.WORK, C.SEGMENTS)
    # 1.118.0 (the T43 review's M2, Q2 (a)): a service's log is a log's lines (MachinePlugin.LOG_HOOKS): over HTTP the
    # platform asks it for its login's admin only; a plugin asks it as a service (SERVICE_HOOKS), and _page_or lets
    # the service's owner alone have it
    LOG_HOOKS = (C.HOSTED_LOGS,)
    SERVICE_HOOKS = (C.HOSTING, C.HOSTED, C.HOSTED_LOGS, C.EXPOSURES, C.PLAN_WORDS, C.WORK, C.PLAN, C.DECLINE,
                     C.APPLY, C.CANCEL, C.HOSTED_FILE, C.RELEASE, C.SEGMENTS)
    PLUGIN_ONLY_HOOKS = (C.WORK, C.PLAN, C.APPLY, C.HOSTED_FILE, C.RELEASE)
    PAGE_ONLY_HOOKS = (C.APPROVE, C.GRANT, C.REVOKE, C.FORGET_VOLUME)
    # 1.95.0: the places and sizes of yours its targets need (containers.Setting), none picked for you; a subclass
    # whose targets differ answers target_settings(target) instead. A plugin that declares any spreads SETTING_HOOKS
    # into its HOOKS and its PAGE_ONLY_HOOKS (opted into, so that a plugin built on 1.93.0 declares exactly what it did)
    TARGET_SETTINGS: tuple = ()
    SETTING_HOOKS = (C.SET_SETTING,)
    # 1.95.0: its own second confirmations (accept_<word>), added to a plan by more_accepts and taken by approve_plan
    # after the base's, in this order
    MORE_ACCEPTS: tuple = ()
    # 1.97.0: hosted_run (a fixed command of the service's recipe run in a running part, asked by its owner alone):
    # opted into by a plugin whose runtime runs one (spread into its HOOKS and its PLUGIN_ONLY_HOOKS)
    RUN_HOOKS = (C.HOSTED_RUN,)
    ASKS = (("", C.LAN_OPEN, "whether this machine's firewall lets a service's ports in from your network now"),
            ("", NETWORK_HOST, "which firewall routes and names a target's stack"),
            ("", NET_PLAN, "a service's network: its prefix, addresses, route and names, in the firewall's plan"),
            ("", C.PLAN_WORDS, "whether you approved the firewall's plan"),
            ("", APPLY_NET, "the firewall's approved plan carried out inside this plugin's work"),
            ("", NET_WORK, "its lines"), ("", NET_CANCEL, "your Cancel"), ("", C.DECLINE, "a plan you left"),
            ("", C.HOLD, "a WSL distribution held up while a service runs in it"),
            ("", C.LET_GO, "that distribution let go once its last service stops"),
            ("", C.SERVING, "the model servers' ports, so that no service takes one"),
            ("", C.HOSTING, "the other container plugins' services, so that no two take one port"),
            ("", C.EXCLUDED, "the port ranges Windows keeps for Hyper-V and WSL"))

    def __init__(self, outside: Outside | None = None):
        self.out = outside or Outside()
        self._svc = _SvcState(self.out.clock)

    # -- what a subclass gives ------------------------------------------------------------------------------------------
    def runtime_targets(self) -> list[Target]:
        """Its targets, from its own reading (kept READ_S by the base): starts nothing."""
        return []

    def runtime_of(self, target: Target) -> Runtime:
        raise Refusal(f"{self.title or self.name} hosts no service on {target.id}")

    def excluded_ranges(self) -> list[tuple[int, int]]:
        """The port ranges this system keeps for itself (Windows' excluded port ranges for Hyper-V and WSL), as the
        plugins that read them answer EXCLUDED (the Windows firewall plugin, which reads this machine's networking);
        none known when none answers."""
        out: list[tuple[int, int]] = []
        for _name, answer, _e in self.ask_others(C.EXCLUDED):
            for r in (answer or {}).get("ranges") or [] if isinstance(answer, Mapping) else []:
                try:
                    lo, hi = int(r[0]), int(r[1])
                except (TypeError, ValueError, IndexError):
                    continue
                out.append((lo, hi))
        return out

    # -- small parts -------------------------------------------------------------------------------------------------
    @property
    def KEEPS(self):  # noqa: N802 - read as a declared word
        out = [(self._grants_var(), "which service plugins may plan on which of its targets")]
        if self.TARGET_SETTINGS:
            out.append((self._settings_var(), "the places and sizes you defined for its targets"))
        return tuple(out)

    def _grants_var(self) -> str:
        return f"{self.name.upper().replace('-', '_')}_SERVICE_GRANTS"

    def _settings_var(self) -> str:
        return f"{self.name.upper().replace('-', '_')}_TARGET_SETTINGS"

    def _platform(self) -> str:
        if self.out.platform:
            return self.out.platform
        from .. import claims

        return claims.instance(self.out.env)

    def _now(self) -> str:
        return _iso(self.out.wall())

    def _mask(self, text: str) -> str:
        """Every secret the base knows hidden (`<hidden>`), then the logbook's redaction (1.116.5, T37d: the T37c
        verify's §4.1 and §4.4): its shapes (a password=, an Authorization header, a Bearer token, a PEM line), the
        keys a Login handed out, and a run of a long secret's first characters that ends its word (a value cut
        before it came here)."""
        return self._masker()(text)

    def _keep_secret(self, value: str) -> None:
        if isinstance(value, str) and len(value) >= 4:
            from ..logbook import redact

            redact.register(value)  # (and masked in every record of the process: the T37 review's security M1)
            with self._svc.lock:
                if value not in self._svc.secrets:
                    self._svc.secrets.append(value)
                    del self._svc.secrets[:-64]

    def _asker(self) -> str | None:
        return asking.asker()

    def _need_owner(self, hook: str, owner: str) -> str:
        """The asker, who must be the plugin `owner`: refused in words otherwise (the page, no one, another plugin)."""
        who = asking.asker()
        if who is None:
            raise Refusal(f"{self.name}'s {hook} names no asker: only the service's own plugin asks it")
        if who == asking.PAGE:
            raise Refusal(f"{self.name}'s {hook} is asked by the service's own plugin alone, never from a page")
        if who != owner:
            raise Refusal(f"{self.name}'s {hook}: {owner}'s service is asked of by {owner} alone, not by {who}")
        return who

    def _need_page(self, hook: str) -> None:
        who = asking.asker()
        if who != asking.PAGE:
            raise Refusal(f"{self.name}'s {hook} is yours, from its page alone: {who or 'no one'} asked it")

    def _page_or(self, hook: str, owner: str) -> str:
        who = asking.asker()
        if who == asking.PAGE or (who is not None and who == owner):
            return who
        raise Refusal(f"{self.name}'s {hook} is asked from its page or by {owner}, not by {who or 'no one'}")

    # -- targets and grants -------------------------------------------------------------------------------------------
    def targets(self, fresh: bool = False) -> list[Target]:
        with self._svc.lock:
            kept = self._svc.targets
        now = self.out.clock()
        if kept is not None and not fresh and now - kept[0] < C.READ_S:
            return list(kept[1])
        got = list(self.runtime_targets())
        with self._svc.lock:
            self._svc.targets = (now, got)
        return got

    def forget_targets(self) -> None:
        with self._svc.lock:
            self._svc.targets = None
            self._svc.reads.clear()

    def keep_targets(self, targets: list[Target]) -> None:
        """1.95.0: targets its plugin read already (for its own status), kept READ_S as if runtime_targets had
        answered them: the base's reads then ask the engine nothing more. service_status(targets=...) does it."""
        with self._svc.lock:
            self._svc.targets = (self.out.clock(), list(targets))

    def no_spec_fit(self, target: Target, owner: str) -> Fit | None:
        """1.95.0: what a target says to a service plugin whose recipe has no spec of its system (hosting): None by
        default (its page says "its recipe has no ... image"); a plugin answers a Fit whose `takes` says why in its own
        words (Windows containers: "not yet", decision 14)."""
        return None

    # -- what you define before any instance (1.95.0) ------------------------------------------------------------------
    def target_settings(self, target: Target) -> tuple:
        """The settings of yours a target needs (containers.Setting): TARGET_SETTINGS by default."""
        return tuple(C.Setting.of(s) for s in self.TARGET_SETTINGS)

    def setting_values(self, tid: str) -> dict:
        """What you set for a target: {name: value}, and {name: {sid: value}} for a per-service one."""
        try:
            data = json.loads(Store(self._settings_var(), lambda: self.login).text() or "{}")
        except Exception:  # noqa: BLE001 - nothing kept, or not readable: nothing set
            return {}
        got = dict((data.get("targets") or {}).get(str(tid)) or {}) if isinstance(data, Mapping) else {}
        return {str(k): v for k, v in got.items() if isinstance(v, (str, dict))}

    def setting_value(self, tid: str, name: str, sid: str = "") -> str:
        """One setting's value for a target ("" when not set); a per-service one's for that service."""
        v = self.setting_values(tid).get(name, "")
        if isinstance(v, dict):
            return str(v.get(sid, "")) if sid else ""
        return str(v or "")

    def unset_settings(self, target: Target, sid: str = "", spec: ServiceSpec | None = None) -> list:
        """The required settings of a target not set yet (per-service ones only when `sid` is named). A plugin that
        keeps its settings its own way (Kubernetes' set_cluster) answers this one from them. 1.97.0: `spec`, the
        service's spec when a plan names one: a per-service size is not asked of a spec that has no volume."""
        out = []
        for s in self.target_settings(target):
            if not s.required or (s.per_service and not sid):
                continue
            if s.per_service and s.kind == "size" and spec is not None and not spec.volumes():
                continue
            if not self.setting_value(target.id, s.name, sid if s.per_service else ""):
                out.append(s)
        return out

    def check_target_setting(self, target: Target, setting, value: str, sid: str, confirm: bool) -> list[str]:
        """1.95.0: a value you set, checked by its plugin before it is kept: its lines, or a Refusal in words (with
        `accept="confirm"` when a second confirmation lets it, as "the namespace will be made"). The base checks the
        kind and the choices alone."""
        return []

    def set_target_setting(self, target, setting, value, service="", confirm=False) -> dict:
        """One place or size of yours for a target (a namespace, a storage class, a service's claim size), from its page
        alone, kept through the login; "" clears it. Its plugin checks it first (check_target_setting)."""
        self._need_page(C.SET_SETTING)
        t = self.target(str(target or ""))
        s = next((x for x in self.target_settings(t) if x.name == str(setting or "")), None)
        if s is None:
            raise Refusal(f"{t.id} has no setting {str(setting)[:32]!r}: "
                          + (", ".join(x.name for x in self.target_settings(t)) or "none"))
        sid = ""
        if s.per_service:
            sid = str(service or "").strip()
            C.split_sid(sid)
        v = str(value if value is not None else "").strip()
        if len(v) > 253 or C._controls(v):
            raise Refusal(f"{s.label} is plain text of 253 characters at most")
        lines: list[str] = []
        if v:
            if s.kind == "number" and not re.fullmatch(r"[0-9]{1,12}", v):
                raise Refusal(f"{s.label} is a whole number, not {v[:20]!r}")
            if s.kind == "size":
                C.size_bytes(v)
            choices = s.choice_list()  # 1.97.0: a callable's read now, at the check alone
            if choices and v not in choices:
                raise Refusal(f"{s.label} is one of {', '.join(map(str, choices[:12]))}, not {v[:40]!r}")
            lines += list(self.check_target_setting(t, s, v, sid, confirm is True) or [])
        try:
            data = json.loads(Store(self._settings_var(), lambda: self.login).text() or "{}")
        except Exception:  # noqa: BLE001 - nothing kept yet
            data = {}
        targets = dict(data.get("targets") or {}) if isinstance(data, Mapping) else {}
        mine = dict(targets.get(t.id) or {})
        if s.per_service:
            per = dict(mine.get(s.name) or {}) if isinstance(mine.get(s.name), dict) else {}
            per.pop(sid, None) if not v else per.__setitem__(sid, v)
            mine[s.name] = per
        elif v:
            mine[s.name] = v
        else:
            mine.pop(s.name, None)
        targets[t.id] = mine
        lines.append(Store(self._settings_var(), lambda: self.login).put(json.dumps({"v": 1, "targets": targets},
                                                                                     sort_keys=True)))
        whose = f" for {sid}" if sid else ""
        said = f"{s.label}{whose} on {t.id} is {v}" if v else f"{s.label}{whose} on {t.id} is not set any more"
        return {"said": said, "ok": True, "lines": [x for x in lines if x]}

    def _unset(self, t: Target, sid: str = "", spec: ServiceSpec | None = None) -> list:
        """unset_settings asked with the spec when it takes one (a 1.95.0 plugin's override takes target and sid)."""
        import inspect

        try:
            params = inspect.signature(self.unset_settings).parameters
        except (TypeError, ValueError):
            params = {}
        if "spec" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return list(self.unset_settings(t, sid, spec=spec))
        return list(self.unset_settings(t, sid))

    def _settings_refusal(self, t: Target, sid: str = "", spec: ServiceSpec | None = None) -> None:
        missing = self._unset(t, sid, spec)
        if missing:
            raise Refusal(f"set {', '.join(s.label for s in missing)} for {t.id}"
                          + (f" ({sid})" if any(s.per_service for s in missing) else "")
                          + f" on {self.title or self.name}'s page first: Liminal picks none of them for you")

    def service_reads_wanted(self) -> bool:
        """Whether its page's tables read its targets' services now: always by default. A subclass that can tell from
        what it read already that no service of Liminal's is there says False, and its page asks nothing more."""
        return True

    def _read_target(self, t: Target, rt: Runtime, volumes: bool = False) -> tuple[list, list]:
        """A target's services (and its volumes, when asked), as its runtime read them, kept READ_S."""
        now = self.out.clock()
        with self._svc.lock:
            kept = self._svc.reads.get(t.id)
        if kept is not None and now - kept[0] < C.READ_S and (not volumes or kept[2] is not None):
            return kept[1], kept[2] or []
        rows = rt.hosted()
        vols = rt.volumes() if volumes else None
        with self._svc.lock:
            self._svc.reads[t.id] = (now, rows, vols)
        return rows, vols or []

    def target(self, tid: str) -> Target:
        t = next((x for x in self.targets() if x.id == tid), None)
        if t is None:
            raise Refusal(f"{self.title or self.name} has no target {str(tid)[:40]!r}: "
                          + (", ".join(x.id for x in self.targets()) or "none here"))
        return t

    def grants(self) -> dict[str, list[str]]:
        try:
            data = json.loads(Store(self._grants_var(), lambda: self.login).text() or "{}")
        except (ValueError, Exception):  # noqa: BLE001 - nothing kept, or not readable: no grant
            return {}
        out = {}
        for plugin, targets in dict(data.get("grants") or {}).items():
            if isinstance(plugin, str) and isinstance(targets, list):
                out[plugin] = sorted(str(t) for t in targets if isinstance(t, str))
        return out

    def granted(self, plugin: str, target: str) -> bool:
        return target in self.grants().get(plugin, [])

    def grant_service(self, plugin, target) -> dict:
        """Lets that service plugin plan on that target (decision 3: once per plugin and target), from the page alone;
        kept through the login."""
        return self._grant(plugin, target, True)

    def revoke_service(self, plugin, target) -> dict:
        """Stops letting it: its services stay as they are (decision 3)."""
        return self._grant(plugin, target, False)

    def _grant(self, plugin, target, on: bool) -> dict:
        self._need_page(C.GRANT if on else C.REVOKE)
        name, tid = str(plugin or "").strip(), str(target or "").strip()
        if not C.NAME.match(name):
            raise Refusal(f"not a service plugin's name: {name[:40]!r}")
        if on:
            self.target(tid)
        g = self.grants()
        now = set(g.get(name, []))
        now = now | {tid} if on else now - {tid}
        if now:
            g[name] = sorted(now)
        else:
            g.pop(name, None)
        where = Store(self._grants_var(), lambda: self.login).put(json.dumps({"v": 1, "grants": g}, sort_keys=True))
        said = (f"{name} may run its services on {tid}" if on else
                f"{name} may no longer plan on {tid}: its services there stay as they are")
        return {"said": said, "ok": True, "lines": [where]}

    # -- reads --------------------------------------------------------------------------------------------------------
    def _rows(self, owner: str = "") -> list[dict]:
        """Every service on every ready target, as its runtime reads it, with what the base adds: its ports' here and
        lan words, whether this platform made it, its volumes."""
        out = []
        mine = self._platform()
        for t in self.targets():
            if not t.ready:
                continue
            try:
                rt = self.runtime_of(t)
                rows, _ = self._read_target(t, rt)
            except Exception:  # noqa: BLE001 - a target that cannot be read now lists nothing
                continue
            for r in rows:
                if owner and not str(r.get("sid", "")).startswith(owner + "/"):
                    continue
                out.append(self._hosted_row(t, rt, r, mine))
        return out

    def _hosted_row(self, t: Target, rt: Runtime, r: dict, mine: str) -> dict:
        try:
            spec = ServiceSpec.of(r.get("spec") or {})
        except Refusal:
            spec = None
        current = [p for p in r.get("parts") or [] if p.get("role", "current") == "current"]
        previous = [p for p in r.get("parts") or [] if p.get("role") == "previous"]
        states = [str(p.get("state")) for p in current]
        if not current:
            state = "missing"
        elif all(s == "running" for s in states):
            state = "unhealthy" if any(p.get("health") == "unhealthy" for p in current) else "running"
        elif any(s in ("running", "restarting", "created") for s in states):
            state = "starting"
        else:
            state = "stopped"
        ports = []
        for q in (spec.parts if spec else ()):
            for p in q.ports:
                path, words = rt.lan(p.host, p.protocol) if p.lan else ("none", "on this machine alone")
                ports.append({"name": p.name, "host": p.host, "container": p.container, "protocol": p.protocol,
                              "bind": "every address" if p.lan else "this machine", "lan": p.lan,
                              "here": f"http://{rt.here(p.host)}", "path": path, "lan_words": words,
                              "part": q.name})  # 1.97.0: its part (ContainedService.WEB_PART)
        sid = str(r.get("sid", ""))
        owner, name = (sid.split("/", 1) + [""])[:2]
        exits = [f"{p.get('name')} exited with {p.get('exit')}" for p in current if p.get("state") == "exited"
                 and p.get("exit") not in (None, 0)]
        return {"sid": sid, "owner": owner, "name": name, "title": spec.title if spec else sid,
                "plugin": self.name, "target": t.id, "state": state, "why": "; ".join(exits),
                "lifecycle": r.get("lifecycle", "page"), "platform": r.get("platform", ""),
                "mine": r.get("platform", "") == mine, "made": r.get("made", ""), "spec": r.get("spec_sha", ""),
                "drift": self._drift(spec, current),
                "parts": current, "ports": ports,
                "volumes": [{"name": v.name, "volume": C.volume_name(sid, v.name), "path": v.path, "holds": v.holds,
                             "where": t.where_data} for v in (spec.volumes() if spec else [])],
                "previous": {"parts": previous} if previous else None,
                # 1.111.0: its last update is not proven (a …-before is there): Roll back… or Start…, no Update…
                "unproven": any(str(p.get("container") or "").endswith(C.BEFORE) for p in previous),
                # 1.116.3: an update's new container its undo named aside (its log not kept): Remove… removes it
                "failed": [p for p in r.get("parts") or [] if p.get("role") == "failed"],
                "work": next((w.work for w in self._svc.works.running() if w.sid == sid), None)}

    @staticmethod
    def _drift(spec: ServiceSpec | None, current: list) -> str:
        """Whether a container runs another image than its spec's ("" when none does): a pulled part by its digest; a
        part built here (1.97.0) by its image's ID against its liminal.built label."""
        if not spec or not current:
            return ""
        for p in current:
            sp = spec.part(p.get("name")) or spec.parts[0]
            if sp.build is not None:
                built, runs = str(p.get("built") or ""), str(p.get("image_id") or "")
                if not built or (runs and runs != built):
                    return f"{p.get('container')} runs another image than the one built here for it"
            elif p.get("digest") not in ("", None, sp.image.digest):
                return "a container runs another image"
        return ""

    def _check_built(self, rt: Runtime, sid: str, spec: ServiceSpec | None) -> None:
        """1.97.0: a part built here whose container runs another image than its liminal.built is drift: refused, as
        a pulled image's other digest is."""
        if spec is None or not any(p.build is not None for p in spec.parts):
            return
        current = []
        for p in spec.parts:
            st = rt.state(C.container_name(sid, p.name))
            if st is not None:
                current.append({**st, "name": p.name, "container": C.container_name(sid, p.name)})
        said = self._drift(spec, current)
        if said:
            raise Refusal(f"{said}: drift (Remove… and Install… again)")

    def hosting(self, owner: str = "", specs=None) -> dict:
        """Its targets, each with its fit for the asker's spec of that target's system (`specs`: {"linux": ...,
        "windows": ...}), and Liminal's services it hosts (the owner's alone, when named). Kept READ_S; starts
        nothing. Who asked is noted for its Service plugins table."""
        who = asking.asker()
        if who and who != asking.PAGE:
            with self._svc.lock:
                self._svc.askers.add(who)
        parsed = {}
        for system, raw in dict(specs or {}).items():
            if system in C.SYSTEMS and raw:
                parsed[system] = ServiceSpec.of(raw)
        g = self.grants()
        out = []
        for t in self.targets():
            row = t.as_dict()
            row["granted"] = sorted(p for p, ts in g.items() if t.id in ts)
            spec = parsed.get(t.system)
            if spec is not None:
                row["fit"] = self._fit(t, spec).as_dict()
            else:
                try:
                    said = self.no_spec_fit(t, who if who and who != asking.PAGE else str(owner or ""))
                except Exception:  # noqa: BLE001 - not said: none
                    said = None
                row["fit"] = said.as_dict() if isinstance(said, Fit) else None
            try:
                unset = self.unset_settings(t)
                row["settings"] = [{**s.as_dict(lazy=True), "value": self.setting_value(t.id, s.name)}
                                   for s in self.target_settings(t)]
            except Exception:  # noqa: BLE001 - not read: none said
                unset, row["settings"] = [], []
            row["unset"] = [s.label for s in unset]
            out.append(row)
        return {"plugin": self.name, "title": self.title or self.name, "runtime": self.RUNTIME, "targets": out,
                "services": self._rows(owner)}

    def _fit(self, t: Target, spec: ServiceSpec | None) -> Fit:
        """The runtime's fit, with what the base knows besides: a target that is not here or not ready, and a WSL
        distribution its plugin cannot hold up yet."""
        if not t.here:
            return Fit({"target": Aspect("cannot", t.why or "it is not on this machine: its data would live there")},
                       t.why or "it is not on this machine")
        try:
            rt = self.runtime_of(t) if t.ready else None
            fit = rt.fit(spec) if rt is not None else Fit()
            builds = rt is not None and spec is not None and any(p.build is not None for p in spec.parts)
            can_build = bool(rt.can_build()) if builds else True
        except Exception as e:  # noqa: BLE001 - a fit that cannot be read: not offered, in words
            return Fit({"target": Aspect("cannot", str(e)[:200])}, str(e)[:200])
        parts = dict(fit.parts)
        if not can_build:  # 1.97.0: a recipe whose image is built here is not offered where nothing builds one
            parts["build"] = Aspect("cannot", C.BUILD_NOT_YET)
        if t.wsl and not self._wsl_holds(t):
            parts["lifecycle"] = (Aspect("differs", f"{t.wsl} cannot be held up while the service runs (its "
                                                            "WSL plugin has no hold yet): it may stop when nothing "
                                                            "else keeps it running"))
        if rt is not None and spec is not None and not self._keeps_before(rt):
            # 1.111.0: an engine that cannot keep the mark of an update that is not proven says so (the user: "a
            # runtime that cannot keep it says so in its fit"); its own word for it, where it has one, stands
            parts.setdefault("undo", Aspect("differs", C.NO_BEFORE_WORDS))
        return Fit.judged(parts)

    @staticmethod
    def _keeps_before(rt) -> bool:
        """Whether the runtime keeps a …-before name (Runtime.keeps_before); False where it cannot say."""
        try:
            return bool(rt.keeps_before())
        except Exception:  # noqa: BLE001 - a runtime from before 1.111.0, or one that cannot say: it keeps none
            return False

    def _back_name(self, rt: Runtime, sid: str, part: str) -> str | None:
        """The container a Roll back… names back for a part: the one an update that is not proven set aside
        (…-before) where there is one, else its …-previous; None when neither is there."""
        names = (C.before_name(sid, part), C.previous_name(sid, part)) if self._keeps_before(rt) else (
            C.previous_name(sid, part),)
        return next((n for n in names if rt.state(n) is not None), None)

    def _wsl_holds(self, t: Target) -> bool:
        if not t.wsl:
            return True
        app = self.app
        try:
            face = (app.plugins() or {}).get(t.wsl_plugin) if app is not None and getattr(t, "wsl_plugin", "") else None
        except Exception:  # noqa: BLE001 - an app that cannot list its plugins: no hold
            face = None
        hooks = (face or {}).get("hooks") or [] if isinstance(face, Mapping) else []
        return C.HOLD in hooks and C.LET_GO in hooks

    def hosted(self, sid: str) -> dict:
        """One service as its runtime reads it, by its labels."""
        C.split_sid(sid)
        row = next((r for r in self._rows() if r["sid"] == sid), None)
        if row is None:
            return {"sid": sid, "plugin": self.name, "state": "missing",
                    "why": f"no container of {sid} is on a target of {self.title or self.name} that answers now"}
        return row

    def hosted_logs(self, sid: str, part: str = "", lines: int = 100) -> dict:
        """Its last 1 to LOG_MOST lines, output and errors in the order written, the spec's secrets masked. Asked by
        the page or the service's owner alone (a log may hold what the software prints itself)."""
        owner, _ = C.split_sid(sid)
        self._page_or(C.HOSTED_LOGS, owner)
        try:
            n = int(lines)
        except (TypeError, ValueError):
            raise Refusal(f"lines is a whole number, not {lines!r}") from None
        if not 1 <= n <= C.LOG_MOST:
            raise Refusal(f"a log is read 1 to {C.LOG_MOST:,} lines at a time")
        t, rt, row, spec = self._found(sid)
        pick = part or (spec.parts[0].name if spec else "")
        if spec is not None and spec.part(pick) is None:
            raise Refusal(f"{sid} has no part {pick[:20]!r}")
        if spec is not None:
            self._read_secrets(spec)
        got = [self._mask(line) for line in rt.logs(C.container_name(sid, pick), n)][-n:]
        return {"sid": sid, "part": pick, "lines": got}

    def exposures(self) -> dict:
        """What Liminal's services here publish beyond this machine, running or not: one Exposure each."""
        out = []
        for r in self._rows():
            lan = [p for p in r["ports"] if p["lan"]]
            if not lan:
                continue
            for proto in sorted({p["protocol"] for p in lan}):
                ps = [p for p in lan if p["protocol"] == proto]
                t = next((x for x in self.targets() if x.id == r["target"]), None)
                out.append({"rule": C.rule_name(r["sid"]), "ports": [p["host"] for p in ps], "protocol": proto,
                            "remote": "lan", "system": t.firewall if t else "", "path": ps[0]["path"],
                            "past_firewall": False, "sid": r["sid"], "title": r["title"], "plugin": self.name,
                            "target": r["target"], "running": r["state"] == "running", "words": ps[0]["lan_words"]})
        return {"exposures": out}

    def segments(self, sid: str = "", fresh: bool = False) -> dict:
        """Its segments on its own targets, Liminal's and the engines' own, each with its members. Starts nothing."""
        out = []
        for t in self.targets(fresh=bool(fresh)):
            if not t.ready:
                continue
            try:
                for s in self.runtime_of(t).segments():
                    if not sid or s.get("sid") == sid:
                        out.append({**s, "plugin": self.name, "target": t.id, "stack": t.stack})
            except Exception:  # noqa: BLE001 - a target that cannot be read lists no segment
                continue
        return {"segments": out}

    APPROVE_ARGS = (ACCEPT_LAN, ACCEPT_KEPT_SECRET, ACCEPT_DIFFERS, C.ACCEPT_BOOT, ACCEPT_NO_BACKUP, ACCEPT_DATA)

    def plan_words(self, plan: str) -> dict:
        """What the approval draws: its title, words and steps, the accepts it needs in turn, whether it is approved,
        when it expires; and `approve_args`, approve_plan's accepts in the order it takes them (the page's dialog sends
        them so). Asked by the page or the plan's owner."""
        p = self._svc.plans.get(plan)
        self._page_or(C.PLAN_WORDS, p.owner)
        builds = any(a.name == C.ACCEPT_BUILD for a in p.accepts)
        no_log = any(a.name == C.ACCEPT_NO_LOG for a in p.accepts)
        return {**p.as_dict(self.out.clock()), "approve_args": [
            *self.APPROVE_ARGS, *self.MORE_ACCEPTS, *((C.ACCEPT_BUILD,) if builds or no_log else ()),
            *((C.ACCEPT_NO_LOG,) if no_log else ())], "plugin": self.name}

    def _extra_accepts(self) -> tuple:
        """approve_plan's accepts after the base's six: the plugin's own (MORE_ACCEPTS), then 1.97.0's accept_build
        (last, so that a 1.95.0 plugin's own keep their places; listed in approve_args by a plan that builds), then
        1.116.3's accept_no_log (listed, after accept_build, by a plan that asks it)."""
        return (*self.MORE_ACCEPTS, C.ACCEPT_BUILD, C.ACCEPT_NO_LOG)

    def service_work(self, work: str, after: int = 0) -> dict:
        """A work's lines after `after`, whether it is done, and its answer: asked by the plan's owner alone."""
        w = self._svc.works.get(work)
        self._need_owner(C.WORK, w.owner)
        return w.page(after)

    def service_cancel(self, work: str) -> dict:
        """Asks a work to stop between its steps (a pull's child is ended): from the page or the owner."""
        w = self._svc.works.get(work)
        self._page_or(C.CANCEL, w.owner)
        w.cancel.set()
        for n in (w.plan.extra.get("network") or []):
            if n.get("work"):
                try:
                    self.ask_plugin(n["plugin"], NET_CANCEL, n["work"])
                except Exception:  # noqa: BLE001 - its own work ends with its step
                    pass
        return {"said": "asked to stop between its steps", "ok": True}

    # -- finding a service -------------------------------------------------------------------------------------------
    def _found(self, sid: str):
        """(target, runtime, its row, its spec as labelled) of a service hosted here; a Refusal when none is."""
        for t in self.targets():
            if not t.ready:
                continue
            try:
                rt = self.runtime_of(t)
                rows = rt.hosted()
            except Exception:  # noqa: BLE001 - not read now
                continue
            for r in rows:
                if r.get("sid") == sid:
                    try:
                        spec = ServiceSpec.of(r.get("spec") or {})
                    except Refusal:
                        spec = None
                    return t, rt, r, spec
        raise Refusal(f"{sid} is not hosted on a target of {self.title or self.name} that answers now")

    def _data_target(self, sid: str, given: str = "") -> Target:
        """The target that keeps a service's volumes (its containers may be gone): a Refusal when none does."""
        for t in self.targets():
            if not t.ready or (given and t.id != given):
                continue
            try:
                if self._volumes_of(self.runtime_of(t), sid):
                    return t
            except Exception:  # noqa: BLE001 - not read now
                continue
        raise Refusal(f"no target of {self.title or self.name} that answers now keeps {sid}'s data")

    def _volumes_of(self, rt: Runtime, sid: str) -> list[dict]:
        return [v for v in rt.volumes() if v.get("sid") == sid]

    # -- the plan -----------------------------------------------------------------------------------------------------
    def service_plan(self, action: str, sid: str, spec=None, target: str = "", options=None) -> dict:
        """A plan of `action` for the service `sid`, in this plugin's words, held for your approval; or one whose
        `refused` says why it cannot be done. Changes nothing on an engine. Asked by the service's own plugin alone."""
        owner, name = C.split_sid(sid)
        who = self._need_owner(C.PLAN, owner)
        act = str(action or "")
        if act not in C.ACTIONS:
            raise Refusal(f"a service is planned for one of {', '.join(C.ACTIONS)}, not {act[:20]!r}")
        if act == "boot":
            raise Refusal(C.SERVICE_MODE_WORDS)
        opts = dict(options or {})
        if not all(isinstance(k, str) for k in opts) or len(json.dumps(opts, default=str)) > 4096:
            raise Refusal("options are a small object of plain words")
        new_spec = ServiceSpec.of(spec) if spec is not None else None
        if new_spec is not None and (new_spec.owner != who or new_spec.sid != sid):
            raise Refusal(f"the spec is {new_spec.sid}'s, and {who} asked for {sid}")
        if act in ("install", "update") and new_spec is None:
            raise Refusal(f"{act} needs the service's spec")
        if act == "install":
            t = self.target(str(target or ""))
            existing = None
            try:
                existing = self._found(sid)
            except Refusal:
                existing = None
            if existing is not None:
                raise Refusal(f"{sid} is hosted already on {existing[0].id}: plan a change of it instead")
        elif act == "delete_data":
            t = self._data_target(sid, str(target or ""))
            new_spec = None
        else:
            t, rt0, row0, labelled = self._found(sid)
            if target and target != t.id:
                raise Refusal(f"{sid} is hosted on {t.id}, not {target}")
            if row0.get("platform") and row0.get("platform") != self._platform():
                raise Refusal(f"{sid} was made by the platform {row0.get('platform')}: only that platform changes it")
            if act == "update":
                if labelled is not None and new_spec is not None and new_spec.system != labelled.system:
                    raise Refusal("an update keeps its system")
                if labelled is not None and new_spec is not None:
                    opts = {**opts, **self._parts_added(sid, labelled, new_spec)}
            elif act == "expose":
                lan = opts.get("lan")
                if not isinstance(lan, bool):
                    raise Refusal("expose takes options {\"lan\": true} to open it to your network, false to close it")
                base = new_spec or labelled
                if base is None:
                    raise Refusal(f"{sid}'s spec cannot be read back from its labels: plan a remove and an install")
                env = self._expose_env(sid, base, opts.get("env"))
                new_spec = replace(base, parts=tuple(replace(p, ports=tuple(replace(x, lan=lan) for x in p.ports),
                                                             env={**p.env, **env.get(p.name, {})})
                                                     for p in base.parts))
            else:
                new_spec = labelled
            if new_spec is None and act not in ("remove", "delete_data", "stop", "remove_aside"):
                raise Refusal(f"{sid}'s spec cannot be read back from its labels")
        if not t.here:
            raise Refusal(f"{t.id} is not on this machine: only this machine's engines host services (its data would "
                          "live there)")
        if not t.ready:
            raise Refusal(f"{t.title} is {t.state}: {t.why or 'not ready'}. Nothing here starts it: start it on its "
                          "own page" + (f" ({t.wsl}'s WSL plugin)" if t.wsl else ""))
        self._settings_refusal(t, sid, new_spec)
        if new_spec is not None:
            unread = [x for p in new_spec.parts if p.build is not None for x in p.build.unread()]
            if unread:
                raise Refusal(f"{', '.join(unread)}: not pinned yet (read for the plugin's release): nothing is built "
                              "from a pin not read")
        if not self.granted(who, t.id):
            raise Refusal(f"{who} may not plan on {t.id} yet: let it on {self.title or self.name}'s page first "
                          "(Service plugins, Let it…)")
        rt = self.runtime_of(t)
        return self._planned(act, sid, who, t, rt, new_spec, opts)

    def _expose_env(self, sid: str, spec: ServiceSpec, raw) -> dict:
        """1.97.0 (S4): what a service plugin changes of its own settings with an Expose (GitLab's external_url), as
        {part: {setting: value}}: only settings its parts have already, plain text, never a secret's name or one of
        Liminal's; made with its containers inside the Expose's own approved work, and said on its plan."""
        if raw in (None, {}):
            return {}
        if not isinstance(raw, Mapping):
            raise Refusal("an Expose's settings are {part: {setting: value}}")
        out: dict = {}
        for pname, changes in raw.items():
            part = spec.part(str(pname))
            if part is None or not isinstance(changes, Mapping):
                raise Refusal(f"{sid} has no part {str(pname)[:20]!r} whose settings an Expose changes")
            secret_envs = {s.env for s in part.secrets}
            for k, v in changes.items():
                if not isinstance(k, str) or k not in part.env or k in secret_envs or k.startswith("LIMINAL_"):
                    raise Refusal(f"an Expose changes only {part.name}'s own settings it has already, not "
                                  f"{str(k)[:40]!r}")
                if not isinstance(v, str) or len(v) > C.ENV_CHARS or C._controls(v):
                    raise Refusal(f"{part.name}'s {k} is plain text of {C.ENV_CHARS:,} characters at most")
                out.setdefault(part.name, {})[k] = v
        return out

    def _parts_added(self, sid: str, labelled: ServiceSpec, new: ServiceSpec) -> dict:
        """1.95.0: an update's parts against those it runs: {} for a plain update; {"adds": [names]} for one that adds
        a part and changes no other (its own plan); refused for one that drops a part, or adds one and changes another
        too (two plans)."""
        had = {p.name: p for p in labelled.parts}
        now = {p.name: p for p in new.parts}
        dropped = [n for n in had if n not in now]
        if dropped:
            raise Refusal(f"an update keeps every part of {sid}: {', '.join(dropped)} would be left behind (Remove… and "
                          "Install… again to run it without)")
        added = [n for n in now if n not in had]
        if not added:
            return {}
        changed = [n for n, p in had.items() if not C.same_part(p, now[n])]
        if changed:
            raise Refusal(f"an update that adds {', '.join(added)} to {sid} changes no other part: update "
                          f"{', '.join(changed)} first (its own plan), then add {', '.join(added)}")
        if [p.name for p in new.parts][:len(had)] != [p.name for p in labelled.parts]:
            raise Refusal(f"a part added to {sid} comes after its parts, in their order")
        return {"adds": added}

    def _planned(self, act: str, sid: str, who: str, t: Target, rt: Runtime, spec: ServiceSpec | None,
                 opts: dict) -> dict:
        accepts: list[Accept] = []
        steps: list[str] = []
        keeps: list[str] = []
        loses: list[str] = []
        danger = False
        fit = self._fit(t, spec) if spec is not None and act in ("install", "update", "expose") else Fit()
        if fit.takes:
            raise Refusal(f"{t.title} cannot take {sid}: {fit.takes}")
        if fit.differs():
            accepts.append(Accept(ACCEPT_DIFFERS, "Done differently: accept it?", "; ".join(fit.differs()),
                                  "Accept the difference"))
        facts = self._plan_facts(rt, spec, sid)
        facts["target"] = {"id": t.id, "state": t.state}
        if act in ("start", "restart", "expose"):
            self._check_built(rt, sid, spec)
        builds = self._to_build(act, spec, opts, facts)
        if builds:  # 1.97.0: an image built here, asked every time one is built
            accepts.append(Accept(C.ACCEPT_BUILD, "An image built here: accept it?",
                                  C.BUILD_WORDS + ": " + "; ".join(
                                      f"{p.build.tag} from {p.build.base.pinned} and "
                                      + (", ".join(f"{f.name} ({f.host})" for f in p.build.files) or "no file")
                                      for p in builds), "Build it"))
        lan_words = []
        adds = list(opts.get("adds") or []) if act == "update" else []
        new_parts = [p for p in spec.parts if p.name in adds] if spec is not None else []
        if spec is not None and act in ("install", "update", "expose"):
            self._check_ports(sid, spec, t, act)
            self._check_secrets(spec, who)
            self._check_sizes(t, sid, spec)
            secrets = [s for p in new_parts for s in p.secrets] if adds else spec.secrets()
            if secrets:
                accepts.append(Accept(ACCEPT_KEPT_SECRET, "A secret kept by the engine: accept it?",
                                      self._secret_words(t, rt, spec), "Accept"))
            lan_new = [x for p in new_parts for x in p.ports if x.lan]
            if (spec.lan_ports() and act != "update") or lan_new:
                opened = lan_new if adds else [p for p in spec.lan_ports()]
                fw = self._lan_open_words(opened)
                for p in opened:
                    path, words = rt.lan(p.host, p.protocol)
                    lan_words.append(f"{p.protocol.upper()} {p.host} ({p.about or p.name}): {words}"
                                     + (f"; the firewall: {fw.get(str(p.host))}" if fw.get(str(p.host)) else ""))
                if act in ("install", "expose") or lan_new:
                    accepts.append(Accept(ACCEPT_LAN, "Published to your network: accept it?",
                                          "Published on every address: " + "; ".join(lan_words)
                                          + ". Plain http crosses your network in the clear.", "Publish it"))
        title = f"{act.replace('_', ' ').capitalize()} {spec.title if spec else sid} ({sid.split('/', 1)[1]}) in " \
                f"{self.title or self.name} on {t.id}"
        if act == "install":
            steps, keeps = self._install_words(sid, t, rt, spec, facts)
        elif act == "start":
            steps = [f"start {C.container_name(sid, p.name)}" for p in spec.parts] if spec else []
            if t.wsl:
                steps.append(f"keep {t.wsl} running while it runs (its WSL plugin holds it)")
        elif act == "stop":
            parts = spec.parts if spec else ()
            steps = [f"stop {C.container_name(sid, p.name)}: it is given {p.stop_s} s to end on its own" for p in parts]
        elif act == "restart":
            steps = [f"stop, then start {C.container_name(sid, p.name)}" for p in spec.parts]
        elif act == "update" and adds:
            title = (f"Add {', '.join(adds)} to {spec.title} ({sid.split('/', 1)[1]}) in {self.title or self.name} on "
                     f"{t.id}")
            steps, keeps = self._add_words(sid, t, rt, spec, adds, facts)
        elif act == "update":
            # 1.111.0: refused in words while its last update is not proven (read from the engine: _unfinished)
            self._unfinished(rt, sid, [p.name for p in spec.parts])
            steps, keeps, loses, need_no_backup = self._update_words(sid, t, rt, spec, facts)
            if need_no_backup:
                accepts.append(Accept(ACCEPT_NO_BACKUP, "No backup can be made: update anyway?",
                                      "its image has no tar, so its data is not backed up before the update: going "
                                      "back may not be possible", "Update without a backup"))
        elif act == "rollback":
            choice = str(opts.get("choice", "as-is"))
            if choice not in ("as-is", "backup"):
                raise Refusal("a rollback is on the data as it is (as-is) or with the update's backup put back (backup)")
            if not any(c.get("role") == "previous" for c in facts.get("containers", {}).values()):
                raise Refusal(f"{sid} has no previous container to go back to")
            names = set(facts.get("containers", {}))
            lacking = [p.name for p in (spec.parts if spec else ()) if not {C.previous_name(sid, p.name),
                                                                           C.before_name(sid, p.name)} & names]
            if lacking:
                raise Refusal(f"{sid}'s {', '.join(lacking)} has no previous container (added after its last update): "
                              "a rollback goes back with every part or not at all")
            steps = ["stop and remove the current container", "name the previous one back and start it"]
            if choice == "backup":
                # 1.111.0: the backup the update being undone made, as its containers name it (the user, 2026-11-30:
                # "Label with its backup"), whole for every volume (finding b), put back before the swap (answer 6)
                latest = self._labelled_backup(rt, sid, spec)
                if self._stages(rt):
                    put = (f"read the backup of {latest.name} (the one its last update made) back beside what each "
                           "volume holds, and only once every volume's is there put it in place of what the volume "
                           "holds (each needs room for both meanwhile)")
                else:
                    put = (f"put the backup of {latest.name} (the one its last update made) back into each volume in "
                           "turn, as its engine restores one (each needs room for both meanwhile)")
                steps = ["stop the current container", put, "remove the current container, name the previous one back "
                         "and start it"]
                keeps.append("everything as it is, the current container started again, if its backup cannot be put "
                             "back (it is checked whole before anything is changed)")
                loses.append("what was written since that backup")
                accepts.append(Accept(ACCEPT_DATA, "Put the backup back?", f"the data goes back to {latest.name}: what "
                                      "was written since is lost", "Put it back"))
                danger = True
                facts["backup"] = latest.name
            stopped = self._stopped_while_kept(sid, rt, spec, facts)
            if stopped:
                steps.append(stopped)
        elif act == "expose":
            # 1.116.5 (the T37d verify's not-blocking 2, the review's M1): "(a short restart)" only where no log is kept
            stopped = self._stopped_while_kept(sid, rt, spec, facts)
            steps = ["stop it, " + ("keep its log, " if stopped else "") + "make its container again with its ports "
                     + ("on every address" if opts["lan"] else "on this machine alone") + ", and start it again"
                     + (f": {stopped}" if stopped else " (a short restart)")]
            for pname, changes in sorted(dict(opts.get("env") or {}).items()):
                steps.append(f"its own settings changed with it, as its plugin asks: {pname}'s " + ", ".join(f"{k} = {v[:300]}" for k, v in sorted(changes.items())))
        elif act == "remove":
            names = sorted(facts.get("containers", {}))
            if not names:
                raise Refusal(f"{sid} has no container to remove")
            steps = [f"stop and remove {n}" for n in names] + ["remove its network"]
            vols = self._volumes_of(rt, sid)
            keeps = [f"the volume {v['name']} ({v.get('size') or 'its size not read'}): Install… uses it again"
                     for v in vols] + ["its image", "its backups"]
        elif act == "remove_aside":
            # 1.116.5 (T37d, the T37c review's m5): one container an update's undo set aside, removed alone
            aside = str(opts.get("container") or "")
            if not self._is_aside(sid, aside, facts):
                raise Refusal(f"{aside[:80] or 'that'} is no container of {sid}'s set aside here (an update's new "
                              "container its undo named …-failed-<UTC>): nothing is removed")
            title = f"Remove {aside}, set aside from {sid}, in {self.title or self.name} on {t.id}"
            steps = [f"keep {aside}'s log, then remove {aside} (stopped, set aside by a failed update)"]
            keeps = ["the service as it runs, its other containers and its volumes"]
        elif act == "delete_data":
            if facts.get("containers"):
                raise Refusal(f"{sid}'s containers still use its volumes: plan its Remove first")
            vols = self._volumes_of(rt, sid)
            if not vols:
                raise Refusal(f"{sid} keeps no volume on {t.id}")
            backups = str(opts.get("backups", "keep"))
            if backups not in ("keep", "delete"):
                raise Refusal("its backups are kept (keep) or deleted with it (delete)")
            steps = [f"delete the volume {v['name']} ({v.get('size') or 'its size not read'})" for v in vols]
            loses = [f"{v['name']}: everything it holds" for v in vols]
            if backups == "delete":
                steps.append(f"delete its backups in {self._backups_of(sid)}")
                loses.append("its backups")
            else:
                keeps.append(f"its backups in {self._backups_of(sid)}")
            accepts.append(Accept(ACCEPT_DATA, "Delete its data?", "; ".join(loses) + ": this cannot be undone",
                                  "Delete it"))
            danger = True
        if act in NET_ACTIONS or adds:
            network = self._network_plans(act, sid, who, t, spec, opts, rt)
        else:
            network = []
        facts["network"] = [n["plan"] for n in network]
        # 1.116.3 (the T37b review's M1, answered as recommended): a container of this service whose log could not be
        # kept is removed by a plan that would remove it only with your explicit accept, asked once. 1.116.4 (T37c, the
        # T37b verify's PC and PD): asked only for a container this plan itself removes, and bound to that container
        # (its engine's id), never to its name: a new container of the same name is never removed under it
        no_log = (self._unkept_of(sid, rt, self._plan_removes(act, sid, rt, spec, facts, bool(adds),
                                                              str(opts.get("container") or "")))
                  if act in NO_LOG_ACTS else {})
        if no_log:
            accepts.append(Accept(C.ACCEPT_NO_LOG, "Remove without its log?", "; ".join(
                f"{c}'s log could not be kept ({why}; its {_short(cid)})" for c, (cid, why) in sorted(no_log.items()))
                + ": this plan removes it, and what its engine logged of it is deleted with it, not kept. The accept "
                "holds for that container alone, never for another of its name", "Remove without its log"))
        accepts += self._more_accepts(act, sid, t, rt, spec, facts)
        words = self._words(title, steps, keeps, loses, lan_words, t, network, rt)
        plan = self._svc.plans.hold(owner=who, action=act, subject=sid, target=t.id, title=title, words=words,
                                    facts=facts, steps=steps, accepts=accepts, danger=danger,
                                    bound=digest({"spec": spec.sha() if spec else "", "options": opts}),
                                    extra={"keeps": keeps, "loses": loses, "lan": lan_words, "network": network,
                                           "fit": fit.as_dict(), "spec": spec.as_dict() if spec else None,
                                           "options": opts,
                                           "no_log": {c: cid for c, (cid, _why) in sorted(no_log.items())}})
        out = plan.as_dict(self.out.clock())
        out["approve"] = [{"plugin": self.name, "plan": plan.plan}] + [
            {"plugin": n["plugin"], "plan": n["plan"]} for n in network if n.get("plan") and not n.get("narrows")]
        return out

    def _words(self, title, steps, keeps, loses, lan_words, t: Target, network, rt: Runtime | None = None) -> str:
        said = [f"{title}?"] + [s[0].upper() + s[1:] + "." for s in steps if s]
        if keeps:
            said.append("It keeps " + "; ".join(keeps) + ".")
        if loses:
            said.append("It loses " + "; ".join(loses) + ".")
        root = ""
        try:
            root = str(rt.data_root() or "") if rt is not None else ""
        except Exception:  # noqa: BLE001 - not read: the target's own words alone
            root = ""
        if t.where_data or root:
            said.append(f"Its data lives {t.where_data or 'on its engine'}" + (f" ({root})" if root else "") + ".")
        for n in network:
            said.append(f"{n.get('title') or n['plugin']}: {n.get('words') or ''}")
        said.append("It starts and stops with the platform; nothing restarts it after a crash.")
        return " ".join(said)

    def _plan_facts(self, rt: Runtime, spec: ServiceSpec | None, sid: str) -> dict:
        """What a plan rests on (Runtime.facts), with 1.97.0's: a part built here is "on this engine" when its engine
        built the same pins before (its image found by its tag and its context's digest)."""
        facts = rt.facts(spec, sid)
        for p in (spec.parts if spec else ()):
            if p.build is not None:
                try:
                    have = bool(rt.built_image(p.build))
                except Exception:  # noqa: BLE001 - not read: built again
                    have = False
                facts.setdefault("images", {})[p.image.digest] = have
        return facts

    def _to_build(self, act: str, spec: ServiceSpec | None, opts: dict, facts: dict) -> list:
        """1.97.0: the parts whose image this plan builds here: those with `build` an install, an update or an
        addition makes, unless their engine built the same pins before (facts' images: the context's digest)."""
        if spec is None or act not in ("install", "update"):
            return []
        adds = list(opts.get("adds") or []) if act == "update" else []
        images = facts.get("images", {})
        return [p for p in spec.parts if p.build is not None and (not adds or p.name in adds)
                and not images.get(p.image.digest)]

    def _image_step(self, p: Part, images: Mapping, verb: str = "pull") -> str:
        """A part's image on a plan: pulled by digest, or (1.97.0) built here, its downloads and Dockerfile said
        whole."""
        pin = p.image
        if p.build is None:
            size = f"{pin.size / 1e6:,.0f} MB" if pin.size else "its size not pinned"
            here = "on this engine already" if images.get(pin.digest) else "not on this engine yet"
            return f"{verb} {pin.pinned} ({size}{', ' + pin.licence if pin.licence else ''}; {here})"
        b = p.build
        if images.get(pin.digest):
            return f"use {b.tag}, built here before from the same pins (its context {b.context()[:12]})"
        base = b.base
        files = "; ".join(f"fetch {f.name} from {f.host} ({f.size / 1e6:,.1f} MB, sha256 {f.sha256}"
                          + (f", {f.licence}" if f.licence else "") + ") and check it" for f in b.files)
        return (f"build {b.tag} here: pull its base {base.pinned} by digest ("
                + (f"{base.size / 1e6:,.0f} MB" if base.size else "its size not pinned")
                + (f", {base.licence}" if base.licence else "") + ")" + (f"; {files}" if files else "")
                + f"; then build it from this Dockerfile, its context those files alone: {b.dockerfile.strip()}")

    def _install_words(self, sid, t: Target, rt: Runtime, spec: ServiceSpec, facts: dict):
        steps, keeps = [], []
        images = facts.get("images", {})
        for p in spec.parts:
            steps.append(self._image_step(p, images))
        found = {v["volume"]: v for v in self._volumes_of(rt, sid)}
        for v in spec.volumes():
            name = C.volume_name(sid, v.name)
            if v.name in found:
                was = found[v.name]
                steps.append(f"use the volume {name} from before ({was.get('size') or 'its size not read'}, made "
                             f"{was.get('made') or 'when not known'}): {v.holds}")
            else:
                steps.append(f"make the volume {name}, new: {v.holds}")
        for p in spec.parts:
            ports = ", ".join(f"{x.protocol.upper()} {x.host} on " + ("every address" if x.lan else "this machine")
                              for x in p.ports) or "no port"
            steps.append(f"create {C.container_name(sid, p.name)}: at most {p.memory >> 20:,} MB of memory, {ports}, "
                         "--restart no")
        if t.wsl:
            steps.append(f"start it, and keep {t.wsl} running while it runs (its WSL plugin holds it)")
        else:
            steps.append("start it, and wait for it to answer")
        return steps, keeps

    def _add_words(self, sid, t: Target, rt: Runtime, spec: ServiceSpec, adds: list, facts: dict):
        """An update that adds parts: what is pulled, made and started; nothing it ran before is stopped."""
        steps, keeps = [], []
        images = facts.get("images", {})
        found = {v["volume"]: v for v in self._volumes_of(rt, sid)}
        for p in spec.parts:
            if p.name not in adds:
                continue
            steps.append(self._image_step(p, images))
            for v in p.volumes:
                name = C.volume_name(sid, v.name)
                steps.append(f"use the volume {name} from before: {v.holds}" if v.name in found else
                             f"make the volume {name}, new: {v.holds}")
            ports = ", ".join(f"{x.protocol.upper()} {x.host} on " + ("every address" if x.lan else "this machine")
                              for x in p.ports) or "no port"
            steps.append(f"create {C.container_name(sid, p.name)} on {sid}'s network: at most {p.memory >> 20:,} MB of "
                         f"memory, {ports}, --restart no")
            steps.append(f"start {C.container_name(sid, p.name)}, and wait for it")
        keeps = [f"{C.container_name(sid, p.name)} as it runs: it is not stopped" for p in spec.parts
                 if p.name not in adds]
        return steps, keeps

    def _backup_kinds(self, rt: Runtime, spec: ServiceSpec) -> dict:
        """Each part's backup kind (Runtime.backup_kind), "tar" where the runtime cannot say."""
        out = {}
        for p in spec.parts:
            try:
                kind = str(rt.backup_kind(p) or "tar")
            except Exception:  # noqa: BLE001 - not said: the base's own
                kind = "tar"
            out[p.name] = kind if kind in C.BACKUP_KINDS else "tar"
        return out

    def _update_words(self, sid, t, rt, spec: ServiceSpec, facts):
        steps, keeps, loses = [], [], []
        kinds = self._backup_kinds(rt, spec)
        no_tar = [p for p in spec.parts if p.volumes and (kinds[p.name] == "none" or
                                                          (kinds[p.name] == "tar" and not p.image.tar))]
        for p in spec.parts:
            for v in p.volumes:
                if no_tar:
                    steps.append(f"no backup of {C.volume_name(sid, v.name)} ("
                                 + ("its engine makes none" if kinds[p.name] == "none" else "its image has no tar") + ")")
                elif kinds[p.name] == "snapshot":
                    steps.append(f"snapshot the volume {C.volume_name(sid, v.name)} (its engine's own; noted in "
                                 f"{self._backups_of(sid)})")
                else:
                    steps.append(f"back up the volume {C.volume_name(sid, v.name)} into {self._backups_of(sid)}")
        images = facts.get("images", {})
        for p in spec.parts:
            if p.build is not None:  # 1.97.0: a rebuild is an update (its backup first, the previous container kept)
                steps.append(self._image_step(p, images).replace("build ", "rebuild ", 1))
            else:
                steps.append(f"pull {p.image.pinned}" + (f" ({p.image.size / 1e6:,.0f} MB)" if p.image.size else ""))
        # 1.111.1 (the user, 2026-11-30: "Keep it until answered"): where the engine keeps …-before, the older
        # …-previous is removed only once the new container has answered
        kept = self._keeps_before(rt)
        steps.append("stop it, and keep the current container as …-before until its new one has answered: only then is "
                     "the older …-previous removed and this one named …-previous" if kept else
                     "stop it, remove the older …-previous, and keep the current container as …-previous")
        steps.append("make a new container on the same volumes and choices, start it, and wait for it: undone if it is "
                     "not healthy in time")
        keeps = ["the previous container and its image, until the next update's new container has answered, or a "
                 "Remove…" if kept else "the previous container and its image, until the next update or Remove",
                 f"the last {C.BACKUPS_KEPT} backups, and the one its current version's update made (the one a Roll "
                 "back… puts back): a backup holds whatever the service keeps, its own secrets too"]
        loses = ["a newer version may convert its data on its first start: going back may need the backup"]
        return steps, keeps, loses, bool(no_tar)

    def _secret_words(self, t: Target, rt: Runtime, spec: ServiceSpec) -> str:
        """accept_kept_secret's words: its runtime's (Runtime.kept_secret_words), else the plugin's own
        _kept_secret_words."""
        try:
            said = str(rt.kept_secret_words(spec) or "")
        except Exception:  # noqa: BLE001 - not said: the plugin's own
            said = ""
        return said or self._kept_secret_words(t, spec)

    def more_accepts(self, act: str, sid: str, t: Target, rt: Runtime, spec: ServiceSpec | None,
                     facts: dict) -> list[Accept]:
        """1.95.0: its own second confirmations for this plan (each named in MORE_ACCEPTS): none by default."""
        return []

    def _more_accepts(self, act, sid, t, rt, spec, facts) -> list[Accept]:
        got = list(self.more_accepts(act, sid, t, rt, spec, facts) or [])
        for a in got:
            if a.name not in self.MORE_ACCEPTS or a.name in (*C.ACCEPTS, C.ACCEPT_BUILD) or not C.MORE_ACCEPT.match(a.name):
                raise Refusal(f"{self.name} asks an accept it does not declare ({a.name[:40]}): MORE_ACCEPTS names "
                              "each of its own")
        return got

    def _kept_secret_words(self, t: Target, spec: ServiceSpec) -> str:
        names = ", ".join(f"{s.variable} (as {s.env})" for s in spec.secrets())
        return (f"{names}: handed to the container by environment alone; the engine keeps it in the container's "
                "settings, which anyone who may use the engine can read (docker inspect)")

    # -- the plan's checks ---------------------------------------------------------------------------------------------
    def _check_ports(self, sid: str, spec: ServiceSpec, t: Target, act: str) -> None:
        from . import firewall

        apps = {p: a for a, p in firewall.app_ports(self.out.env).items()}
        taken = self._other_ports(sid)
        ranges = []
        try:
            ranges = list(self.excluded_ranges())
        except Exception:  # noqa: BLE001 - not readable: nothing excluded is known
            ranges = []
        for p in spec.ports():
            if not C.PORTS[0] <= p.host <= C.PORTS[1]:
                raise Refusal(f"port {p.host} is outside {C.PORTS[0]} to {C.PORTS[1]}")
            if p.host in apps:
                raise Refusal(f"port {p.host} is Liminal's {apps[p.host]} page")
            if p.host in C.SUITE_PORTS:
                raise Refusal(f"port {p.host} is one of the Linux suite's pages (9765 to 9795)")
            if (p.host, p.protocol) in taken:
                raise Refusal(f"port {p.host} is {taken[(p.host, p.protocol)]}'s")
            for lo, hi in ranges:
                if lo <= p.host <= hi:
                    raise Refusal(f"port {p.host} is inside {lo} to {hi}, a range Windows keeps for Hyper-V and WSL: "
                                  "pick another")
            if act == "install" and self.out.holders is not None:
                held = [h for h in (self.out.holders(p.host) or []) if h]
                if held:
                    raise Refusal(f"port {p.host} is held here by {'; '.join(str(h) for h in held[:3])}"
                                  + (": WSL's relay could not bring the service to 127.0.0.1" if t.wsl else ""))

    def _other_ports(self, sid: str) -> dict:
        """The ports other Liminal services publish (on this plugin's targets and the other container plugins') and the
        model servers serve: {(port, protocol): whose}."""
        out: dict = {}
        for r in self._rows():
            if r["sid"] != sid:
                for p in r["ports"]:
                    out[(p["host"], p["protocol"])] = f"the service {r['sid']} on {r['target']}"
        for name, answer, _e in self.ask_others(C.HOSTING):
            if isinstance(answer, Mapping):
                for r in answer.get("services") or []:
                    if r.get("sid") != sid:
                        for p in r.get("ports") or []:
                            out[(p.get("host"), p.get("protocol", "tcp"))] = f"{name}'s service {r.get('sid')}"
        for name, answer, _e in self.ask_others(C.SERVING):
            if isinstance(answer, Mapping):
                for row in answer.get("instances") or []:
                    port = row.get("port")
                    if isinstance(port, int) and row.get("local", True):
                        out[(port, "tcp")] = f"{answer.get('title') or name}'s model server {row.get('name', '')}"
        return out

    def _check_sizes(self, t: Target, sid: str, spec: ServiceSpec) -> None:
        """1.95.0: a volume's least against the size you set for it on this target (a "size" setting), when both say."""
        sizes = [s for s in self.target_settings(t) if s.kind == "size"]
        for s in sizes:
            v = self.setting_value(t.id, s.name, sid if s.per_service else "")
            if not v:
                continue
            have = C.size_bytes(v)
            for vol in spec.volumes():
                if vol.least and have < vol.least:
                    raise Refusal(f"{s.label} on {t.id} is {v}, and {sid}'s {vol.name} needs {vol.least >> 20:,} MiB at "
                                  "least: set a larger one on its page")

    def _check_secrets(self, spec: ServiceSpec, who: str) -> None:
        others = self._others_declare(who)
        values = []
        for s in spec.secrets():
            if s.variable in others:
                raise Refusal(f"the secret {s.variable} is {others[s.variable]}'s pair, not {who}'s")
            value = self._pair(s.variable)
            if not value:
                raise Refusal(f"{s.variable} is not set: set it on {who}'s page first")
            values.append(value)
        for part in spec.parts:
            for k, v in part.env.items():
                if any(val and val in v for val in values):
                    raise Refusal(f"the setting {k} holds a secret's value: a secret goes as a secret alone")
            for seed in part.seeds:
                if any(val and val in seed.text for val in values):
                    raise Refusal(f"the seed {seed.path} holds a secret's value: seed a hash, never the secret")

    def _others_declare(self, who: str = "") -> dict[str, str]:
        """The pairs other plugins declare among their keys: {variable: plugin}. The asker's own (`who`) are left out:
        a secret its own Settings set is its own to hand over (1.95.0; 1.93.0 refused it)."""
        out: dict[str, str] = {}
        app = self.app
        plugins = []
        try:
            known = getattr(app, "known_plugins", None) if app is not None else None
            plugins = list(known()) if callable(known) else []
        except Exception:  # noqa: BLE001 - an app that cannot say: nothing declared is known
            plugins = []
        for p in plugins:
            pname = str(getattr(p, "name", ""))
            if who and pname == who:
                continue
            for k in list(getattr(p, "keys", ()) or ()):
                for n in getattr(k, "names", (getattr(k, "name", ""),)):
                    if n:
                        out.setdefault(str(n), pname)
        return out

    def _pair(self, variable: str) -> str:
        try:
            value = (self.login.variables([variable]) or {}).get(variable, "") if self.login is not None else ""
        except Exception:  # noqa: BLE001 - a login that cannot be asked: not set
            value = ""
        self._keep_secret(value)
        return value or ""

    def _read_secrets(self, spec: ServiceSpec) -> dict[str, str]:
        return {s.env: self._pair(s.variable) for s in spec.secrets()}

    def _lan_open_words(self, ports: list[Port]) -> dict:
        out = {}
        for name, answer, _e in self.ask_others(C.LAN_OPEN, [p.host for p in ports], "tcp"):
            if isinstance(answer, Mapping):
                for port, said in dict(answer.get("ports") or {}).items():
                    if isinstance(said, Mapping):
                        out[str(port)] = f"{name}: {said.get('words') or said.get('state')}"
        return out

    def _firewall_for(self, stack: str) -> tuple[str, dict] | None:
        for name, answer, _e in self.ask_others(NETWORK_HOST):
            if isinstance(answer, Mapping) and (answer.get("own") == stack or stack in (answer.get("routes_to") or [])):
                return name, dict(answer)
        return None

    def _want(self, sid: str, t: Target, spec: ServiceSpec | None, act: str, opts: dict,
              rt: Runtime | None = None) -> dict:
        parts = [p.name for p in spec.parts] if spec else ["main"]
        adds = list(opts.get("adds") or []) if act == "update" else []
        lan_ports = [x for p in spec.parts if p.name in adds for x in p.ports if x.lan] if adds else (
            spec.lan_ports() if spec else [])
        ports = []
        part_of = {(x.name, x.host): q.name for q in spec.parts for x in q.ports} if spec else {}
        for p in lan_ports:
            # 1.96.0: the container's own port and its part too, where an Expose's proxy connects (its address)
            row = {"name": p.name, "host": p.host, "protocol": p.protocol, "container": p.container,
                   "part": part_of.get((p.name, p.host), "")}
            try:
                here = rt.here(p.host) if rt is not None else ""
            except Exception:  # noqa: BLE001 - not said
                here = ""
            if here and here != f"127.0.0.1:{p.host}":
                row["here"] = here  # 1.95.0: where this machine reaches it (a NodePort at its node's address)
            ports.append(row)
        lan = bool(ports) and (act != "expose" or bool(opts.get("lan")))
        want = {"stack": t.stack, "target": t.id, "network": C.network_name(sid), "parts": parts,
                "ports": ports, "lan": lan}
        want.update(self._net_want(rt, spec, sid))
        return want

    def _net_want(self, rt: Runtime | None, spec, sid: str) -> dict:
        """What the runtime says its engine has for the service's network (Runtime.network_want), its words only."""
        if rt is None:
            return {}
        try:
            got = dict(rt.network_want(spec, sid) or {})
        except Exception:  # noqa: BLE001 - not said: the service's own network
            got = {}
        return {k: got[k] for k in ("network", "found", "assigns", "shared", "route", "behind") if k in got}

    def _net_name(self, rt: Runtime, spec, sid: str) -> tuple[str, bool]:
        """(the network the service's containers join, whether it is the service's own: dropped with it).

        1.97.0 (P2): "shared" and "not the service's own" are two words. A network named for the service
        (containers.network_name: a Docker bridge, a cluster's NetworkPolicy) is its own, and dropped with it, even
        when the prefix it sits on is shared (a cluster's pods: the Want's `shared` is the firewall's word for the
        prefix); one its engine has under another name (Windows' nat) is never dropped."""
        want = self._net_want(rt, spec, sid)
        name = str(want.get("network") or C.network_name(sid))
        return name, name == C.network_name(sid)

    def _network_plans(self, act: str, sid: str, who: str, t: Target, spec, opts, rt: Runtime | None = None) -> list[dict]:
        """The firewall's plans this plan rests on (N2: two approvals). No firewall answering for the target's stack
        refuses (N12)."""
        fw = self._firewall_for(t.stack)
        if fw is None:
            raise Refusal(f"no firewall plugin routes and names {t.stack} segments now (N12: every service's network "
                          "goes through the firewall): turn on the firewall plugin for "
                          + ("Windows" if t.stack in ("windows", "wsl") else "Linux")
                          + " and let this plugin ask it on its Networks tab")
        net_act = "add" if act == "update" and opts.get("adds") else NET_ACTIONS[act]
        if act == "expose":
            net_act = "expose" if opts.get("lan") else "conceal"
        answer = self.ask_plugin(fw[0], NET_PLAN, net_act, sid, self._want(sid, t, spec, act, opts, rt))
        if not isinstance(answer, Mapping):
            raise Refusal(f"{fw[0]} answered no network plan")
        if answer.get("refused"):
            raise Refusal(f"{fw[0]}: {answer['refused']}")
        if answer.get("nothing") and not answer.get("plan"):
            return [{"plugin": fw[0], "plan": "", "nothing": answer["nothing"], "narrows": True,
                     "subnet": answer.get("subnet", ""), "gateway": answer.get("gateway", ""),
                     "addresses": dict(answer.get("addresses") or {}), "words": answer["nothing"]}]
        return [{"plugin": fw[0], "plan": str(answer.get("plan")), "narrows": bool(answer.get("narrows")),
                 "title": answer.get("title", ""), "words": answer.get("words", ""),
                 "subnet": answer.get("subnet", ""), "gateway": answer.get("gateway", ""),
                 "addresses": dict(answer.get("addresses") or {}), "names": list(answer.get("names") or [])}]

    # -- approve, decline, apply --------------------------------------------------------------------------------------
    def approve_plan(self, plan, accept_lan=False, accept_kept_secret=False, accept_differs=False, accept_boot=False,
                     accept_no_backup=False, accept_data=False, *more, **named) -> dict:
        """Your approval, from the page alone: refused, naming the accept it lacks, until every accept the plan needs
        is exactly True. Used once, until the plan expires. The plugin's own accepts (MORE_ACCEPTS) come after the
        base's, in that order (`more`), or by name."""
        self._need_page(C.APPROVE)
        extra = self._extra_accepts()
        unknown = [k for k in named if k not in extra]
        if unknown or len(more) > len(extra):
            raise Refusal(f"{self.name}'s approve_plan takes no {', '.join(unknown) or 'more accepts'}")
        answers = {ACCEPT_LAN: accept_lan, ACCEPT_KEPT_SECRET: accept_kept_secret, ACCEPT_DIFFERS: accept_differs,
                   C.ACCEPT_BOOT: accept_boot, ACCEPT_NO_BACKUP: accept_no_backup, ACCEPT_DATA: accept_data}
        answers.update(dict(zip(extra, more)))
        answers.update(named)
        p = self._svc.plans.approve(plan, answers)
        return {"said": f"approved: {p.title}", "ok": True, "plan": p.plan}

    def decline_plan(self, plan) -> dict:
        """Forgets the plan, and the firewall's plans it rests on."""
        p = self._svc.plans.get(plan)
        self._page_or(C.DECLINE, p.owner)
        self._svc.plans.decline(plan)
        for n in p.extra.get("network") or []:
            if n.get("plan"):
                try:
                    self.ask_plugin(n["plugin"], C.DECLINE, n["plan"])
                except Exception:  # noqa: BLE001 - one that expired already
                    pass
        return {"said": f"declined: {p.title}", "ok": True}

    def apply_plan(self, plan) -> dict:
        """Begins an approved plan, once, as a work this plugin owns: {"work": id} at once. The firewall's plans it
        rests on must be approved first (asked before any runtime command); the facts are read again, and anything that
        differs refuses."""
        p = self._svc.plans.get(plan)
        who = self._need_owner(C.APPLY, p.owner)
        if not p.approved:
            raise Refusal(f"{p.title}: not approved yet: approve it on the page first")
        for n in p.extra.get("network") or []:
            if n.get("plan") and not n.get("narrows"):
                said = self.ask_plugin(n["plugin"], C.PLAN_WORDS, n["plan"])
                if not (isinstance(said, Mapping) and said.get("approved") is True):
                    raise Refusal(f"{n['plugin']}'s plan for its network is not approved yet: approve it too")
        t = self.target(p.target)
        if not t.ready:
            raise Refusal(f"{t.title} is {t.state} now: {t.why}")
        rt = self.runtime_of(t)
        spec = ServiceSpec.of(p.extra["spec"]) if p.extra.get("spec") else None
        taken: list[Plan] = []

        def ready() -> None:
            facts = self._plan_facts(rt, spec, p.subject)
            facts["target"] = {"id": t.id, "state": t.state}
            facts["network"] = [n["plan"] for n in p.extra.get("network") or []]
            if p.extra.get("options", {}).get("choice") == "backup":
                try:  # 1.111.0: the one the update being undone made, as its containers name it
                    facts["backup"] = self._labelled_backup(rt, p.subject, spec).name
                except Refusal:
                    facts["backup"] = ""
            taken.append(self._svc.plans.take(plan, who, facts))
        w = self._svc.works.begin(p, t.id, lambda work: self._carry(work, taken[0], t, rt), self._mask, ready)
        return {"work": w.work}

    # -- carrying it out ------------------------------------------------------------------------------------------------
    def _carry(self, work: Work, p: Plan, t: Target, rt: Runtime):
        try:
            return self._carry_out(work, p, t, rt)
        finally:
            self.forget_targets()  # what it changed is read anew

    def _carry_out(self, work: Work, p: Plan, t: Target, rt: Runtime):
        spec = ServiceSpec.of(p.extra["spec"]) if p.extra.get("spec") else None
        act, sid = p.action, p.subject
        work.line(p.title)
        if act == "install":
            return self._do_install(work, p, t, rt, spec)
        if act == "start":
            return self._do_start(work, p, t, rt, spec)
        if act == "stop":
            return self._do_stop(work, t, rt, spec, sid)
        if act == "restart":
            self._do_stop(work, t, rt, spec, sid)
            return self._do_start(work, p, t, rt, spec)
        if act == "update" and p.extra.get("options", {}).get("adds"):
            return self._do_add(work, p, t, rt, spec, list(p.extra["options"]["adds"]))
        if act == "update":
            return self._do_update(work, p, t, rt, spec)
        if act == "rollback":
            return self._do_rollback(work, p, t, rt)
        if act == "expose":
            return self._do_expose(work, p, t, rt, spec)
        if act == "remove":
            return self._do_remove(work, p, t, rt, sid)
        if act == "delete_data":
            return self._do_delete(work, p, t, rt, sid)
        if act == "remove_aside":
            return self._do_remove_aside(work, p, t, rt, sid)
        raise Refusal(f"{act} is not carried out here")

    @staticmethod
    def _is_aside(sid: str, cname: str, facts: Mapping) -> bool:
        """1.116.5 (T37d, the T37c review's m5): whether `cname` is one of the service's containers an update's undo
        set aside (containers.failed_name, its role "failed"), there now."""
        row = dict(facts.get("containers") or {}).get(cname)
        prefix = C.container_name(sid, "")
        return (isinstance(row, Mapping) and row.get("role") == "failed" and cname.startswith(prefix)
                and C.is_failed_name(cname))

    def _do_remove_aside(self, work, p, t, rt, sid):
        """1.116.5 (T37d, the T37c review's m5): one container an update's undo set aside (…-failed-<UTC>) removed
        alone: its log kept first, as every removal keeps it (checked for room before anything is stopped; refused,
        with nothing removed, where it cannot be kept and you did not accept its removal without it, for its id alone).
        The service itself and its other containers are left as they are."""
        cname = str(dict(p.extra.get("options") or {}).get("container") or "")
        facts = rt.facts(None, sid)
        if cname not in dict(facts.get("containers") or {}):
            work.line(f"{cname} is not there any more: nothing to remove")
            return {"said": f"{cname} is not there any more: nothing was removed", "ok": True}
        if not self._is_aside(sid, cname, facts):
            raise Refusal(f"{cname} is no container of {sid}'s set aside any more: nothing is removed")
        self._logs_ready(work, rt, [cname])
        ran: list[tuple[str, None]] = []
        try:
            work.check()
            if dict(facts["containers"][cname]).get("state") in RUNNING:
                rt.stop(cname, 30)
                ran.append((cname, None))
            kept = self._keep_all(work, rt, [cname])
            removed = cname in kept and self._remove_after(work, rt, kept[cname])
            if removed:
                work.line(f"{cname} removed (never a volume)")
        except BaseException:
            self._started_again(work, t, rt, sid, ran)
            raise
        self.forget_targets()
        if not removed:  # (the T37d review's n1: another hand removed it meanwhile)
            return {"said": f"{cname} was not there any more on {t.id}: nothing was removed; {sid} is as it was",
                    "ok": True}
        return {"said": f"{cname} removed from {t.id}: {sid} is as it was", "ok": True}

    def _apply_network(self, work: Work, p: Plan) -> None:
        for n in p.extra.get("network") or []:
            if not n.get("plan"):
                continue
            work.check()
            self._net_follow(work, n)

    def _net_follow(self, work: Work, n: dict, undo: bool = False) -> None:
        """A firewall's plan begun as its work (noted on `n`: an undo takes back only what began) and followed to its
        end, its lines said. Your Cancel is passed on to it, except in an undo (1.111.0): the Cancel that failed a
        work has landed already, and what takes its opening away is carried out whole."""
        started = self.ask_plugin(n["plugin"], APPLY_NET, n["plan"])
        nid = str((started or {}).get("work", ""))
        n["work"] = nid
        after = 0
        while True:
            page = self.ask_plugin(n["plugin"], NET_WORK, nid, after)
            for line in page.get("lines") or []:
                work.line(f"{n['plugin']}: {line}")
            after = int(page.get("next") or after)
            if page.get("done"):
                if page.get("ok") is False:
                    raise Refusal(f"{n['plugin']}: {(page.get('answer') or {}).get('said') or 'its step failed'}")
                break
            if work.cancelled() and not undo:
                try:
                    self.ask_plugin(n["plugin"], NET_CANCEL, nid)
                except Exception:  # noqa: BLE001 - its step ends on its own
                    pass
            self.out.sleep(FOLLOW_S)

    def _network_back(self, work: Work, p: Plan, t: Target, rt: Runtime, spec: ServiceSpec | None, act: str | None,
                      what: str, ports: list | None = None, hint: str = "") -> None:
        """1.111.0: the firewall's part of a work that failed or was cancelled, taken back. A plan of the firewall's
        that never began is declined (the prefix it held is freed, and the next plan is not refused for it). One that
        began is taken back by the firewall's own plan that only takes away (`act`: "remove" after an install,
        "conceal" after an Expose… or an addition, of `ports` alone where any is given; None where nothing it made is
        taken back), which needs no approval, is followed to its end and is never cancelled. Nothing is raised from
        here: what could not be taken back is said, with where you take it away (`hint`)."""
        sid = p.subject
        for n in p.extra.get("network") or []:
            if not n.get("plan"):
                continue
            fw = n["plugin"]
            try:
                if not n.get("work"):
                    self.ask_plugin(fw, C.DECLINE, n["plan"])
                    work.line(f"undone: {fw}'s plan for {sid}'s network left: nothing of it was carried out")
                    continue
                if act is None:
                    continue
                want = self._want(sid, t, spec, "remove", {}, rt)
                if ports is not None:
                    want["ports"], want["lan"] = [dict(x) for x in ports], bool(ports)
                answer = self.ask_plugin(fw, NET_PLAN, act, sid, want)
                if not isinstance(answer, Mapping):
                    raise Refusal("it answered no plan")
                if answer.get("refused"):
                    raise Refusal(str(answer["refused"]))
                if not answer.get("plan"):
                    continue  # nothing of it is there to take back (the firewall's own work made none)
                if not answer.get("narrows"):
                    raise Refusal("its plan would not only take away")
                self._net_follow(work, {"plugin": fw, "plan": str(answer["plan"])}, undo=True)
                work.line(f"undone: {fw} took back {sid}'s {what}")
            except Exception as e:  # noqa: BLE001 - said, with where it is taken away
                if n.get("work") and act is not None:
                    work.line(f"{fw} could not take back {sid}'s {what}: {e}. "
                              + (hint or f"Take it away on {fw}'s Networks tab (Withdraw…)"))

    def _grant_of(self, p: Plan) -> dict:
        n = next((x for x in p.extra.get("network") or [] if x.get("subnet")), None)
        return dict(n) if n else {}

    def _create(self, t: Target, rt: Runtime, sid: str, spec: ServiceSpec, part: Part, grant: dict, role: str,
                name: str | None = None, built: str = "", backup: str = "") -> str:
        """A part's container made, not started. 1.111.0: `backup`, the name of the backup the update that makes it
        made (containers.BACKUP_LABEL), carried on it for a Roll back… from it."""
        cname = name or C.container_name(sid, part.name)
        if part.build is not None and not C.DIGEST.match(str(built or "")):
            raise Refusal(f"{cname}: no image was built here for it (its build's ID is not known): nothing is made")
        labels = C.labels(spec, part.name, role, self._platform(), self._now(), built=str(built or ""),
                          backup=backup)
        secret_env = self._read_secrets(replace(spec, parts=(part,)))
        missing = [s.variable for s in part.secrets if not secret_env.get(s.env)]
        if missing:
            raise Refusal(f"{', '.join(missing)} is not set any more: set it on {spec.owner}'s page")
        from .segments import aliases_for

        first = spec.parts[0].name == part.name
        rt.create(Create(cname, part, labels, tuple((C.volume_name(sid, v.name), v.path) for v in part.volumes),
                         tuple(part.ports), dict(part.env), secret_env, self._net_name(rt, spec, sid)[0],
                         str((grant.get("addresses") or {}).get(part.name, "")), part.hostname or part.name,
                         tuple(aliases_for(sid, part.name, first)) if grant else (), (), "no",
                         str(built or "") if part.build is not None else ""))
        return cname

    def _wait_healthy(self, work: Work, t: Target, rt: Runtime, spec: ServiceSpec, part: Part, cname: str,
                      cancels: bool = True) -> None:
        """Until the part's container answers its health, or its ready_s pass. `cancels`: False once nothing can be
        taken back (1.111.0: a Roll back… that put a backup back), so a Cancel does not end it half way."""
        h = part.health
        deadline = self.out.clock() + (h.ready_s if h else 60.0)
        port = next((x for x in part.ports if h and x.name == h.port), None)
        while True:
            if cancels:
                work.check()
            st = rt.state(cname) or {}
            if st.get("state") == "exited":
                raise Refusal(f"{cname} exited with {st.get('exit')}: its log says why (nothing restarts it)")
            if st.get("state") == "running":
                if port is None:
                    return
                host, _, number = rt.here(port.host).rpartition(":")
                check = self.out.health or _health_check
                if check(host, int(number), h.path if h else ""):
                    work.line(f"{cname} answers at {host}:{number}")
                    return
            if self.out.clock() > deadline:
                raise Refusal(f"{cname} did not answer within {h.ready_s if h else 60:g} s")
            self.out.sleep(HEALTH_EVERY_S)

    def _hold(self, work: Work, t: Target, sid: str) -> None:
        if not t.wsl or not self._wsl_holds(t):
            if t.wsl:
                work.line(f"{t.wsl} is not held up (its WSL plugin has no hold yet)")
            return
        with self._svc.lock:
            holders = self._svc.held.setdefault(t.wsl, set())
            first = not holders
            holders.add(sid)
        if first:
            self.ask_plugin(t.wsl_plugin, C.HOLD, t.wsl)
            work.line(f"{t.wsl} held up while {sid} runs")

    def _let_go(self, t: Target, sid: str, line=None) -> None:
        if not t.wsl:
            return
        with self._svc.lock:
            holders = self._svc.held.get(t.wsl, set())
            holders.discard(sid)
            last = not holders
        if last and self._wsl_holds(t):
            try:
                self.ask_plugin(t.wsl_plugin, C.LET_GO, t.wsl)
                if line:
                    line(f"{t.wsl} let go: no service of Liminal's runs there now")
            except Exception:  # noqa: BLE001 - the WSL plugin turned off meanwhile
                pass

    def _undone(self, work: Work, rt: Runtime, cname: str, stop_s: int, said: str,
                aside: Callable[[], str] | None = None) -> bool:
        """An undo's removal of a container its work made (1.111.0): one that runs is stopped first, given its part's
        time to end on its own (an engine refuses to remove one that runs, and nothing here is forced), then removed,
        and `said`. False when it is still there: what could not be done is said, and it is left as it is (stopped).
        1.116.3 (the T37b review's M2): one not removed because its log could not be kept is named aside where `aside`
        is given (an update's new container: containers.failed_name), stopped, its log with it, and True: its name is
        free for the one before. 1.116.4 (T37c, the T37b verify's PB): `aside()` gives a name that is free now
        (_free_failed_name), so a second failed update while one is set aside still runs the one before; the memory of
        its log not kept is its id's, which the rename keeps."""
        try:
            st = rt.state(cname)
            if st is None:
                return True
            if st.get("state") in RUNNING:
                rt.stop(cname, stop_s)
                work.line(f"undone: {cname} stopped (given {stop_s} s to end on its own)")
            try:
                self._remove_kept(work, rt, cname)
            except C.LogNotKept:
                if aside is None:
                    raise
                name = aside()
                rt.rename(cname, name)
                work.line(f"undone: {cname} named {name}, stopped, its log kept with it, so that the one before takes "
                          "its name back. Remove… removes it (its plan asks whether to remove it without its log)")
                return True
        except C.LogNotKept:  # said where it was refused
            work.line(f"{cname} is left as it is, stopped")
            return False
        except Exception as e:  # noqa: BLE001 - said, and left
            work.line(f"{cname} could not be removed: {_one_line(e)}: it is left as it is")
            return False
        work.line(said)
        return True

    def _free_failed_name(self, rt: Runtime, sid: str, part: str) -> str:
        """1.116.4 (T37c, the T37b verify's PB): a name to set an update's new container aside under that no container
        has now: …-failed-<this UTC second>, then -2 and on."""
        stamp = _dt.datetime.fromtimestamp(self.out.wall(), _dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for n in range(1, 100):
            name = C.failed_name(sid, part, stamp if n == 1 else f"{stamp}-{n}")
            if rt.state(name) is None:
                return name
        raise Refusal(f"no free name to set {C.container_name(sid, part)} aside under")

    def _runs(self, rt: Runtime, names) -> list[str]:
        """Those of `names` whose container runs now. One whose state cannot be read counts as running: nothing is
        let go on a guess."""
        out = []
        for cname in names:
            try:
                st = rt.state(cname)
            except Exception:  # noqa: BLE001 - not read: taken as running
                out.append(cname)
                continue
            if st is not None and st.get("state") in RUNNING:
                out.append(cname)
        return out

    def _let_go_stopped(self, work: Work, t: Target, rt: Runtime, sid: str, names, say: bool = True) -> None:
        """A failed work's end of its WSL hold (1.111.0): let go only when none of the service's containers runs. One
        that still runs keeps its distribution held up (said, unless that is how it should be): Stop… lets it go."""
        runs = self._runs(rt, names)
        if not runs:
            self._let_go(t, sid, work.line)
        elif say and t.wsl:
            work.line(f"{t.wsl} stays held up: {', '.join(runs)} still runs there (Stop… lets it go)")

    def _unfinished(self, rt: Runtime, sid: str, parts) -> None:
        """1.111.0: refuses an update over the one container there is to go back to. It is read from the engine
        itself (the user, 2026-11-27: "On the container itself"), so after any restart of the platform too: a part's
        …-before is there (its last update is not proven: it failed and its undo could not finish, the platform did
        not live to see its new container answer, or the one before could not be named on), or its container is gone
        while the one that ran before is still kept (an undo that could not name it back, or another hand). Over once
        a Roll back… named the one before back, a Start… (or the update itself) saw the new one answer, or a Remove….
        A runtime that keeps no …-before name (Runtime.keeps_before) is remembered here instead, for this run of the
        platform alone, and its fit says so; what its engine itself shows (its container gone, the one before kept) is
        read there too."""
        keeps = self._keeps_before(rt)
        marked: dict[str, str] = {}
        if not keeps:
            with self._svc.lock:
                pairs = list(self._svc.unfinished.get(sid) or ())
            marked = {c: p for c, p in pairs if rt.state(p) is not None}
            if not marked:
                with self._svc.lock:
                    self._svc.unfinished.pop(sid, None)
        again = "Remove… and Install… again keeps its data too"
        for name in parts:
            cname, prev, before = C.container_name(sid, name), C.previous_name(sid, name), C.before_name(sid, name)
            aside = (before if rt.state(before) is not None else None) if keeps else marked.get(cname)
            current = rt.state(cname)
            unkept = self._unkept_why(rt, prev) if keeps and aside is not None and current is not None else None
            if unkept is not None:
                # 1.116.3 (the T37b review's M1): it answered; the older …-previous was not removed for its log
                raise Refusal(f"{sid}'s last update is not proven: {cname} answered, but the older {prev} could not "
                              f"be removed ({unkept}), so {aside}, the one that ran before, could not take its "
                              "name. Start… it again: its plan asks whether to remove the older one without its log "
                              f"(or Roll back… to go back to {aside}); {again}")
            if aside is not None and current is not None:
                raise Refusal(f"{sid}'s last update is not proven: {cname} is the new version, which was not seen to "
                              "answer (the update failed and its undo could not remove it, or the platform ended "
                              f"meanwhile), and {aside} the one that ran before, which an update would remove. Roll "
                              "back… first to go back to it, or Start… it if the new one is the one to keep (an "
                              f"update is planned again once it has answered); {again}")
            if aside is not None:
                raise Refusal(f"{sid}'s last update failed and its undo could not finish: {aside}, the one that ran "
                              "before, could not be named back, and an update would remove it. Roll back… first names "
                              f"it back; {again}")
            if current is None and rt.state(prev) is not None:
                raise Refusal(f"{cname} is not there, while {prev}, the one that ran before, is still kept: an update "
                              f"would remove it. Roll back… first names it back; {again}")

    def _proven(self, work: Work, rt: Runtime, sid: str, parts) -> None:
        """1.111.0: every part answered: what runs now is the one to keep. The container an update set aside, kept as
        …-before until now, is named …-previous: the one a Roll back… goes back to, and the next update replaces. A
        runtime that keeps no such name forgets what it remembered. One that cannot be named on (the engine's own
        refusal: another container holds that name, or it does not answer) is said and left as it is: no update is
        planned over it until a Start… that ends healthy names it. Never raises. 1.111.1 (the user, 2026-11-30: "Keep
        it until answered"): the older …-previous, kept through the update, is removed here and no sooner, just before
        the one set aside takes its name; one that cannot be removed (one that runs: nothing is forced) is said, and
        both are left as they are, under the same guard."""
        if not self._keeps_before(rt):
            with self._svc.lock:
                self._svc.unfinished.pop(sid, None)
            return
        for name in parts:
            before, prev = C.before_name(sid, name), C.previous_name(sid, name)
            failed = f"{before} could not be named {prev}"
            try:
                if rt.state(before) is None:
                    continue
                if rt.state(prev) is not None:  # 1.111.1: the older one, kept until the new container answered
                    failed = f"the older {prev} could not be removed, so {before} could not take its name"
                    self._remove_kept(work, rt, prev)
                    work.line(f"the older {prev} removed: the new {C.container_name(sid, name)} has answered")
                    failed = f"{before} could not be named {prev}"
                rt.rename(before, prev)
            except Exception as e:  # noqa: BLE001 - said, and left: the guard stays
                said = "" if isinstance(e, C.LogNotKept) else f": {_one_line(e)}"  # 1.116.3: its words said already
                work.line(f"{failed}{said}. No update is planned over it until a Start… that ends healthy names it, or "
                          "a Roll back… goes back to it")
                continue
            work.line(f"{before} named {prev}: its new container answered, and it is kept for a Roll back…")

    def _pulled(self, work: Work, t: Target, rt: Runtime, part: Part) -> None:
        """A part's image on its engine: found, or pulled and its digest checked; a runtime whose engine pulls by
        digest itself answers containers.PULLED_BY_ENGINE, said as such (1.95.0). Any other digest is refused. Every
        work that pulls (install, an addition, and since 1.97.0 an update) asks this one."""
        self._pulled_pin(work, t, rt, part.image)

    def _pulled_pin(self, work: Work, t: Target, rt: Runtime, pin: ImagePin) -> None:
        if rt.has_image(pin):
            work.line(f"{pin.pinned} is on {t.id} already")
            return
        got = rt.pull(pin, work.line, work.cancelled)
        if got == C.PULLED_BY_ENGINE:
            work.line(f"{pin.ref}: pulled by its engine by its digest when it is made (not checked here)")
            return
        if got != pin.digest:
            raise Refusal(f"{pin.ref} came as {got}, not its pinned {pin.digest}")
        work.line(f"{pin.ref}: the digest checked")

    def _images(self, work: Work, t: Target, rt: Runtime, sid: str, parts) -> dict:
        """Each part's image on its engine (1.97.0): pulled by digest (_pulled), or built here (_built): {part: the
        built image's ID} for the parts built."""
        built = {}
        for part in parts:
            work.check()
            if part.build is not None:
                built[part.name] = self._built(work, t, rt, sid, part)
            else:
                self._pulled(work, t, rt, part)
        return built

    def _build_root(self, sid: str, part: str) -> Path:
        owner, _ = C.split_sid(sid)
        base = self.out.folder
        if base is None:
            from .ai import platform_folder

            base = platform_folder(self.out.env)
        return Path(base) / "containers" / "build" / f"{owner}-{part}"

    def _built(self, work: Work, t: Target, rt: Runtime, sid: str, part: Part) -> str:
        """1.97.0 (SERVICE-INTERFACE.md §10): a part's image built here, inside the approved work alone: found built
        from the same pins before (used as it is), or its base pulled by digest, each pinned file fetched into the
        context folder and checked by its sha256 (one found there already checked again first), then built from the
        context of those files alone. The built image's ID is answered."""
        from . import builds

        b = part.build
        have = rt.built_image(b)
        if have:
            work.line(f"{b.tag} was built here before from the same pins: used as it is ({have[:19]}…)")
            return have
        self._pulled_pin(work, t, rt, b.base)
        context = self._build_root(sid, part.name) / b.context()
        builds.make_private(context)
        fetch = self.out.fetch or builds.https_fetch
        for f in b.files:
            work.check()
            builds.fetched(context, f, fetch, work.line, work.cancelled)
        builds.prune(context.parent, keep=context.name)
        work.check()
        got = str(rt.build(b, context, work.line, work.cancelled) or "")
        if not C.DIGEST.match(got):
            raise Refusal(f"{b.tag}: its engine answered no image ID ({got[:40]!r}) after its build")
        work.line(f"{b.tag} built here: {got}")
        return got

    def _runs_image(self, rt: Runtime, sid: str, part: Part, container: str | None = None) -> str:
        """What a throwaway container of the part runs (a backup's, a restore's): its pin, or (1.97.0) the image built
        here that its container runs."""
        if part.build is None:
            return part.image.pinned
        st = rt.state(container or C.container_name(sid, part.name)) or {}
        got = str(st.get("built") or st.get("image_id") or "")
        if not got:
            raise Refusal(f"{C.container_name(sid, part.name)}: the image built here for it is not known")
        return got

    def _volumes_made(self, work: Work, rt: Runtime, sid: str, volumes) -> set:
        new_volumes = set()
        for v in volumes:
            work.check()
            name = C.volume_name(sid, v.name)
            if rt.make_volume_for(name, C.volume_labels(sid, v.name, self._platform(), self._now()), v):
                new_volumes.add(v.name)
                work.line(f"the volume {name} made")
            else:
                work.line(f"the volume {name} found from before: used as it is")
        return new_volumes

    def _do_install(self, work: Work, p: Plan, t: Target, rt: Runtime, spec: ServiceSpec):
        sid = p.subject
        made_containers: list[tuple[str, Part]] = []
        made_network = False
        grant = self._grant_of(p)
        network, own_network = self._net_name(rt, spec, sid)
        try:
            built = self._images(work, t, rt, sid, spec.parts)
            new_volumes = self._volumes_made(work, rt, sid, spec.volumes())
            work.check()
            if grant:
                made_network = rt.make_network(network, grant, C.segment_labels(sid, self._platform()))
                made_network = made_network and own_network
                work.line(f"its network {network} " + ("made" if made_network else "found") +
                          f" ({grant.get('subnet')})" + ("" if own_network else ": its engine's own, shared"))
            for part in spec.parts:
                work.check()
                cname = self._create(t, rt, sid, spec, part, grant, "current", built=built.get(part.name, ""))
                made_containers.append((cname, part))
                work.line(f"{cname} made, --restart no")
                seeds = [(f"{v.path.rstrip('/')}/{s.path}", s, v.owner) for s in part.seeds
                         for v in part.volumes if v.name == s.volume and v.name in new_volumes]
                if seeds:
                    rt.seed(cname, seeds, work.line)
                    work.line(f"{len(seeds)} file{'s' if len(seeds) != 1 else ''} seeded into its new volume")
            self._apply_network(work, p)
            self._hold(work, t, sid)
            for part in spec.parts:
                work.check()
                cname = C.container_name(sid, part.name)
                rt.start(cname)
                work.line(f"{cname} started")
                self._wait_healthy(work, t, rt, spec, part, cname)
        except BaseException:
            # 1.111.0: one that runs is stopped before it is removed; the network and the hold only once none is left
            left = [cname for cname, part in reversed(made_containers)
                    if not self._undone(work, rt, cname, part.stop_s,
                                        f"undone: {cname} removed (its volumes kept, the image kept)")]
            if made_network and not left:
                try:
                    rt.drop_network(network)
                    work.line(f"undone: its network {network} removed")
                except Exception as e:  # noqa: BLE001 - said, and left
                    work.line(f"its network {network} could not be removed: {e}")
            elif made_network:
                work.line(f"its network {network} is kept: {', '.join(left)} is still on it (Remove… takes both away)")
            # 1.111.0: the firewall's part too (a failed install left its route and its opened port in place)
            self._network_back(work, p, t, rt, spec, "remove", "route and what it opened to your network")
            self._let_go_stopped(work, t, rt, sid, left)
            raise
        finally:
            self.forget_targets()
        return {"said": f"{spec.title} ({sid.split('/', 1)[1]}) runs on {t.id}", "ok": True,
                "here": {x.name: f"http://{rt.here(x.host)}" for x in spec.ports()}}

    def _do_add(self, work: Work, p: Plan, t: Target, rt: Runtime, spec: ServiceSpec, adds: list):
        """Parts added to a service that runs: their images, volumes and containers on its network, the firewall's
        plan for their addresses and names, their seeds into their new volumes, their start. Nothing it ran before is
        stopped; a failure or a Cancel removes what this made (its volumes and images kept)."""
        sid = p.subject
        made: list[tuple[str, Part]] = []
        grant = self._grant_of(p) or self._grant_from_hosted(rt, sid)
        parts = [x for x in spec.parts if x.name in adds]
        try:
            built = self._images(work, t, rt, sid, parts)
            new_volumes = self._volumes_made(work, rt, sid, [v for x in parts for v in x.volumes])
            for part in parts:
                work.check()
                cname = self._create(t, rt, sid, spec, part, grant, "current", built=built.get(part.name, ""))
                made.append((cname, part))
                work.line(f"{cname} made, --restart no")
                seeds = [(f"{v.path.rstrip('/')}/{s.path}", s, v.owner) for s in part.seeds
                         for v in part.volumes if v.name == s.volume and v.name in new_volumes]
                if seeds:
                    rt.seed(cname, seeds, work.line)
            self._apply_network(work, p)
            for part in parts:
                work.check()
                cname = C.container_name(sid, part.name)
                rt.start(cname)
                work.line(f"{cname} started")
                self._wait_healthy(work, t, rt, spec, part, cname)
        except BaseException:
            for cname, part in reversed(made):
                self._undone(work, rt, cname, part.stop_s, f"undone: {cname} removed (its volumes kept, the image kept)")
            # 1.111.0: what the firewall opened for the added parts is closed again, and nothing else of the service's
            try:
                opened = list(self._want(sid, t, spec, "update", {"adds": adds}, rt)["ports"])
            except Exception:  # noqa: BLE001 - not said: nothing named, nothing closed
                opened = []
            self._network_back(work, p, t, rt, spec, "conceal" if opened else None,
                               "added ports' opening to your network", opened,
                               f"Close them from {sid}'s own page (Expose…, closed to your network)")
            raise
        finally:
            self.forget_targets()
        return {"said": f"{', '.join(adds)} added to {sid} on {t.id}", "ok": True,
                "here": {x.name: f"http://{rt.here(x.host)}" for x in spec.ports()}}

    def _do_start(self, work, p, t, rt, spec):
        sid = p.subject
        self._check_built(rt, sid, spec)  # 1.97.0: checked again at every start
        self._apply_network(work, p)
        self._hold(work, t, sid)
        try:
            for part in spec.parts:
                work.check()
                cname = C.container_name(sid, part.name)
                st = rt.state(cname) or {}
                if st.get("state") != "running":
                    rt.start(cname)
                    work.line(f"{cname} started")
                self._wait_healthy(work, t, rt, spec, part, cname)
        except BaseException:
            # 1.111.0: one it started may still run (it never answered, or a Cancel landed in its wait): held up while
            # it does
            self._let_go_stopped(work, t, rt, sid, [C.container_name(sid, part.name) for part in spec.parts])
            raise
        self._proven(work, rt, sid, [part.name for part in spec.parts])  # every part answered: the one to keep
        return {"said": f"{sid} runs on {t.id}", "ok": True}

    def _do_stop(self, work, t, rt, spec, sid):
        parts = spec.parts if spec else ()
        for part in reversed(parts):
            cname = C.container_name(sid, part.name)
            st = rt.state(cname) or {}
            if st.get("state") in ("running", "restarting", "paused"):
                rt.stop(cname, part.stop_s)
                work.line(f"{cname} stopped (given {part.stop_s} s to end on its own)")
        self._let_go(t, sid, work.line)
        return {"said": f"{sid} stopped on {t.id}", "ok": True}

    def _remove_kept(self, work, rt: Runtime, cname: str) -> None:
        """A container removed (`rt.remove`), what its engine logged of it kept first (`Runtime.full_logs`, every
        secret the base knows hidden as on its page) in <the platform's folder>/logs/containers/<name>.<UTC
        stamp>.log, a new file (never over one), and said (T47 review M4: removing a container deletes the engine's
        log of it).

        1.116.3 (the T37 security review's M5, question 2, and the T37b review's M1, answered as recommended):
        - where the runtime reads such logs (a `full_logs` or `stream_logs` of its own: DockerRuntime and the runtimes
          built on it), a log that is not given or cannot be kept stops the removal: said in a `warn` record and the
          work's lines, and containers.LogNotKept (a Refusal) raised, the container not removed. Each caller then
          leaves the service as it found it (_logs_ready asks first, before a work's first change) or as it says. The
          next plan that would remove it asks accept_no_log, and with it the container is removed without its log,
          said in a `warn` record;
        - an engine that keeps nothing of it to read (containers.NoLogToRead: a log driver that keeps none) loses
          nothing by its removal: removed, said in an `info` record;
        - a runtime that reads none (Liminal keeps no log of Incus' or Kubernetes' containers yet, though their engines
          keep one) removes it as before, said in an `info` record once it is removed.
        1.116.4 (T37c; the T37b review's m3): the log is streamed into its file a line at a time (Runtime.stream_logs,
        _LogWriter), never read whole into memory; one cut short (no room left, the engine's failure) keeps what was
        written and stops the removal. An accept_no_log holds for the container whose id it names alone (_cid)."""
        if not self._reads_logs(rt):
            self._remove_after(work, rt, _Kept(cname, _cid(cname, None), "unread"))
            return
        try:
            st = rt.state(cname)
        except Exception:  # noqa: BLE001 - not read: taken as there
            st = {}
        if st is None:
            work.line(f"{cname} is not there any more: nothing to remove")
            return
        self._remove_after(work, rt, self._keep_log(work, rt, cname, _cid(cname, st)))

    def _keep_log(self, work, rt: Runtime, cname: str, cid: str) -> _Kept:
        """1.116.4 (T37c): a container's log kept before its removal (see _remove_kept), said in the work's lines;
        never raises for the log itself: what became of it is the answer."""
        if not self._reads_logs(rt):
            return _Kept(cname, cid, "unread")
        gen = self._mask_gen()  # (1.116.5: read before the masks, as the check read it)
        writer = _LogWriter(self._log_folder(), cname, self._masker())
        checked = self._checked_blocks(work, cid, gen)
        sink = _Reuse(writer, checked) if checked is not None else None
        take = sink.line if sink is not None else writer.line
        try:
            stream = getattr(rt, "stream_logs", None)
            if callable(stream):
                stream(cname, take)
            else:  # a runtime that is no Runtime and gives full_logs alone
                Runtime.stream_logs(rt, cname, take)
            if sink is not None:
                sink.flush()
            writer.finish()
        except C.NoLogToRead as e:
            _flushed(sink)
            writer.close(keep_held=False)
            return _Kept(cname, cid, "none", self._why(_one_line(e)), writer.path)
        except Exception as e:  # noqa: BLE001 - said, and the answer
            _flushed(sink)
            said = _one_line(e)
            why = said if said.startswith("its ") else f"its log could not be kept: {said}"
            # 1.116.5 (T37d, the T37c verify's §4.1): the kept part's line and the work's say it masked before any cut
            writer.close(self._why(why))
            if writer.path is not None:
                work.line(f"{cname}'s log is kept in part in {writer.path} ({writer.written:,} bytes): "
                          f"{self._why(said)}")
            return _Kept(cname, cid, "failed", why, writer.path, isinstance(e, _NoRoom))
        work.line(f"{cname}'s log kept in {writer.path}")
        return _Kept(cname, cid, "kept", "", writer.path)

    def _remove_after(self, work, rt: Runtime, kept: _Kept) -> bool:
        """1.116.4 (T37c): a container removed once its log was kept (_keep_log), or refused for it (LogNotKept) unless
        the work's plan accepted that container's removal without its log (its id); one another hand removed meanwhile
        is said gone (n4). 1.116.5 (the T37d review's n1): whether it was removed here."""
        cname = kept.name
        accepted = kept.how == "failed" and self._reads_logs(rt) and kept.cid in self._no_log_ok(work)
        if kept.how == "failed" and not accepted:
            try:
                gone = rt.state(cname) is None
            except Exception:  # noqa: BLE001 - not read: taken as there
                gone = False
            if gone:  # n4: another hand removed it meanwhile
                work.line(f"{cname} is not there any more: nothing to remove")
                self._forget_unkept(kept.cid)
                return False
            raise self._log_refused(work, rt, [(cname, kept.cid, kept.why)], rooms=self._rooms([kept]))
        rt.remove(cname)
        self._forget_unkept(kept.cid)
        if kept.how == "none":
            words = f"{cname} removed: its engine keeps nothing of its output to read ({kept.why}), so no log was lost"
            work.line(words)
            self.log.info(self._mask(words), container=cname, removed=True, log_kept=False, engine_keeps_none=True)
        elif accepted:
            # 1.116.5 (the T37d review's M2): its reason said through _why, as everywhere else (masked before any cut)
            words = f"{cname} removed without its log, as you accepted: {self._why(kept.why)}" + (
                f" (what was read of it is in {kept.path})" if kept.path is not None else "")
            work.line(words)
            self.log.warn(self._mask(words), container=cname, removed=True, log_kept=False, accepted=True)
        elif kept.how == "unread":
            words = (f"{cname} removed with no log of it kept: Liminal keeps no log of "
                     f"{rt.mechanism or 'this runtime'}'s containers yet, so what its engine logged of it went with it")
            work.line(words)
            self.log.info(self._mask(words), container=cname, removed=True, log_kept=False)
        return True

    def _keep_all(self, work, rt: Runtime, names) -> dict[str, _Kept]:
        """1.116.4 (T37c, the T37b verify's PE): the logs of every container of `names` that is there kept before any
        of them is removed (each stopped already, so its log is whole), so that a work never ends half made for a log:
        one that cannot be kept (and is not accepted without it) refuses the work with nothing removed, every such
        container named in one refusal. {name: what became of its log}, for _remove_after."""
        ok = self._no_log_ok(work)
        kept: dict[str, _Kept] = {}
        refused: list[tuple[str, str, str]] = []
        unkept: list[_Kept] = []
        there: list[tuple[str, str]] = []
        for cname in names:
            try:
                st = rt.state(cname)
            except Exception:  # noqa: BLE001 - not read: taken as there
                st = {}
            if st is not None:
                there.append((cname, _cid(cname, st)))
        # the T37c review's M1 (PR8): a container accepted to be removed without its log is kept last, so that its log
        # never takes the room the check counted for another's
        for cname, cid in sorted(there, key=lambda c: c[1] in ok):
            k = self._keep_log(work, rt, cname, cid)
            if k.how == "failed" and k.cid not in ok:
                try:
                    gone = rt.state(cname) is None
                except Exception:  # noqa: BLE001 - not read: taken as there
                    gone = False
                if gone:
                    work.line(f"{cname} is not there any more: nothing to remove")
                    continue
                refused.append((cname, k.cid, k.why))
                unkept.append(k)
            kept[cname] = k
        if refused:
            raise self._log_refused(work, rt, refused, rooms=self._rooms(unkept))
        return kept

    def _rooms(self, kept: list[_Kept]) -> dict[str, int]:
        """1.116.5 (T37d, the T37c review's n5): of logs not kept, those not kept for room alone whose size the check
        before the work's first change counted: {its id: the bytes free beside the kept logs that keep it}."""
        with self._svc.lock:
            sized = dict(self._svc.sized)
        return {k.cid: sized[k.cid] + LOG_ROOM + LOG_SLACK for k in kept if k.room and k.cid in sized}

    def _forget_unkept(self, cid: str) -> None:
        """A container removed (or gone): what was remembered of its log let go."""
        with self._svc.lock:
            self._svc.unkept.pop(cid, None)
            self._svc.unkept_room.pop(cid, None)
            self._svc.sized.pop(cid, None)

    def _room_now(self, cid: str) -> bool:
        """1.116.5 (T37d, the T37c review's n5): whether the log of a container remembered as not kept for room alone
        has that room now (then the memory of it is let go: the next plan asks no accept for it, and its work keeps
        the log). A log not kept for any other cause is remembered until it is kept, removed, or the platform
        restarts."""
        with self._svc.lock:
            need = self._svc.unkept_room.get(cid)
        if need is None:
            return False
        try:
            free = _free_bytes(self._log_folder())
        except OSError:
            return False
        if free < need:
            return False
        self._forget_unkept(cid)
        return True

    def _mask_gen(self) -> tuple:
        """1.116.5 (the T37d review's M1): what the masks are made of now (the services' secrets, the logbook's
        register: redact.generation), read before a masker is made: a block the check found unmasked is taken as read
        only by a keeping whose masks are made of the same (one registered meanwhile masks the line again)."""
        from ..logbook import redact

        with self._svc.lock:
            values = tuple(sorted(self._svc.secrets))
        return values, redact.generation()

    def _keep_blocks(self, work, cid: str, gen: tuple, blocks: dict[int, bytes]) -> None:
        """1.116.5 (the T37d review's M1): a check's blocks of a container's log, for its work's keeping (at most
        REUSE_KEPT remembered, the oldest let go)."""
        key = (str(getattr(work, "work", "") or id(work)), cid)
        with self._svc.lock:
            self._svc.checked.pop(key, None)
            self._svc.checked[key] = (gen, blocks)
            for old in list(self._svc.checked)[:max(0, len(self._svc.checked) - REUSE_KEPT)]:
                self._svc.checked.pop(old, None)

    def _checked_blocks(self, work, cid: str, gen: tuple) -> dict[int, bytes] | None:
        """The blocks its work's check read of a container's log (let go), where the masks are those of then."""
        key = (str(getattr(work, "work", "") or id(work)), cid)
        with self._svc.lock:
            got = self._svc.checked.pop(key, None)
        return got[1] if got is not None and got[0] == gen else None

    def _masker(self) -> Callable[[str], str]:
        """1.116.4: _mask with the secrets known now, read once for a whole log (each line masked on its own).
        1.116.5 (T37d, the T37c verify's §4.4): a kept container log goes through the logbook's redaction too, line by
        line, after the services' own secrets: its shapes, the keys a Login handed out, a long secret's cut first
        characters (logbook.redact.text). (The T37d review's m1: a kept line is masked after docker's stamp, and a PEM
        block's lines decided at its END line, the T37d verify 2's B2, by _KeptMask.)"""
        from ..logbook import redact

        with self._svc.lock:
            values = sorted(self._svc.secrets, key=len, reverse=True)

        def mask(text: str) -> str:
            for v in values:
                text = text.replace(v, "<hidden>")
            return redact.text(text)
        return mask

    @staticmethod
    def _reads_logs(rt) -> bool:
        """1.116.3: whether the runtime reads its engine's log of a container (a `full_logs` of its own, or 1.116.4's
        `stream_logs`); found with a default (the T37b review's m4), so that a runtime that is no Runtime reads none."""
        for name in ("stream_logs", "full_logs"):
            own = getattr(type(rt), name, None)
            if own is not None and own is not getattr(Runtime, name):
                return True
        return False

    def _log_folder(self) -> Path:
        base = self.out.folder
        if base is None:
            from .ai import platform_folder

            base = platform_folder(self.out.env)
        return Path(base) / "logs" / "containers"

    def _no_log_ok(self, work) -> set[str]:
        """1.116.3: the containers the work's plan was approved to remove without their log (accept_no_log). 1.116.4
        (T37c, the T37b verify's PD): by their engine's ids (_cid), never their names."""
        plan = getattr(work, "plan", None)
        if plan is None or not any(a.name == C.ACCEPT_NO_LOG for a in getattr(plan, "accepts", ())):
            return set()
        named = (getattr(plan, "extra", None) or {}).get("no_log") or {}
        return set(named.values()) if isinstance(named, Mapping) else set()

    def _plan_removes(self, act: str, sid: str, rt: Runtime, spec: ServiceSpec | None, facts: Mapping,
                      adds: bool = False, aside: str = "") -> list[str]:
        """1.116.4 (T37c, the T37b verify's PC and PD): the containers a plan's work itself removes, there now: Remove…
        every one of the service's; Expose… and Roll back… its current ones; an Update… its older …-previous (an
        addition none); Start… and Restart… the older …-previous of an update that is not proven (its …-before there),
        which they remove once every part has answered. An update's own new container is never one: made by the work,
        it is set aside (…-failed-<stamp>) where its log cannot be kept, never removed without it. 1.116.5 (T37d):
        the removal of one set aside (remove_aside) that one (`aside`)."""
        there = set(dict(facts.get("containers") or {}))
        parts = [p.name for p in spec.parts] if spec is not None else []
        if act == "remove":
            return sorted(there)
        if act == "remove_aside":
            return [aside] if aside in there else []
        if act in ("expose", "rollback"):
            return [c for c in (C.container_name(sid, n) for n in parts) if c in there]
        if act == "update" and not adds:
            return [c for c in (C.previous_name(sid, n) for n in parts) if c in there]
        if act in ("start", "restart") and self._keeps_before(rt):
            return [C.previous_name(sid, n) for n in parts
                    if C.previous_name(sid, n) in there and C.before_name(sid, n) in there]
        return []

    def _stopped_while_kept(self, sid: str, rt: Runtime, spec: ServiceSpec | None, facts: Mapping) -> str:
        """1.116.5 (the T37d verify's not-blocking 2, the review's M1): what an Expose… or a Roll back… says of the
        time its service is stopped: while the logs of the containers it removes are kept (read again after the stop; a
        block the check found something to mask in is masked again line by line, so a large log, or one with much to
        mask, keeps it stopped longer), with their size where the last check counted it (_SvcState.sized). "" where
        its runtime reads no log (nothing is kept: a short restart)."""
        names = self._plan_removes("expose", sid, rt, spec, facts)
        if not names or not self._reads_logs(rt):
            return ""
        with self._svc.lock:
            sized = dict(self._svc.sized)
        sizes = []
        for cname in names if sized else ():
            st = rt.state(cname)
            got = sized.get(_cid(cname, st)) if st is not None else None
            if got is None:
                break
            sizes.append(got)
        logs = "its log is" if len(names) == 1 else "their logs are"
        if sizes and len(sizes) == len(names):
            return (f"the service is stopped while {logs} kept ({sum(sizes):,} bytes when last counted; longer where "
                    "more of it is masked)")
        return f"the service is stopped while {logs} kept (longer for a larger log, or one with more to mask)"

    def _unkept_of(self, sid: str, rt: Runtime, names) -> dict[str, tuple[str, str]]:
        """1.116.3: those of `names` (the service's containers, there now) whose log could not be kept in this run of
        the platform: {container: (its id, why)}. 1.116.4: found by their engine's id."""
        with self._svc.lock:
            unkept = dict(self._svc.unkept)
        out: dict[str, tuple[str, str]] = {}
        for cname in names if unkept else ():
            st = rt.state(cname)
            if st is None:
                continue
            got = unkept.get(_cid(cname, st))
            if got is not None and got[0] == sid and not self._room_now(_cid(cname, st)):
                out[cname] = (_cid(cname, st), got[2])
        return out

    def _unkept_why(self, rt: Runtime, cname: str) -> str | None:
        """1.116.4: why the log of the container there under `cname` could not be kept, where it could not (1.116.5:
        not where it was for room alone and that room is free now: _room_now)."""
        with self._svc.lock:
            if not self._svc.unkept:
                return None
        st = rt.state(cname)
        if st is None:
            return None
        with self._svc.lock:
            got = self._svc.unkept.get(_cid(cname, st))
        return got[2] if got is not None and not self._room_now(_cid(cname, st)) else None

    def _log_refused(self, work, rt: Runtime, items: list[tuple[str, str, str]], ahead: bool = False,
                     rooms: Mapping | None = None) -> C.LogNotKept:
        """1.116.3: a container's removal refused for its log, remembered for the next plan (accept_no_log) and said
        in the work's lines and a `warn` record: what to raise. `ahead`: asked before the work's first change.
        1.116.4 (T37c, the T37b verify's PA): every container that cannot be removed for its log, in one refusal
        (`items`: (name, id, why) each), so that one plan asks for all of them; remembered by their ids. 1.116.5
        (the T37c review's n5): `rooms`, {id: the bytes free that would keep it} of those not kept for room alone,
        remembered too (_room_now lets that memory go once the room is there)."""
        sid = str(getattr(work, "sid", "") or "")
        # 1.116.4 (the T37c review's B1): each reason masked (every secret the base knows) and cut to WHY_WORDS before
        # it is remembered or put in any words: the next plan's accept and an Update…'s refusal say it as it is kept
        items = [(cname, cid, self._why(why)) for cname, cid, why in items]
        with self._svc.lock:
            for cname, cid, why in items:
                self._svc.unkept[cid] = (sid, cname, why)
                if rooms and cid in rooms:
                    self._svc.unkept_room[cid] = int(rooms[cid])
                else:
                    self._svc.unkept_room.pop(cid, None)
        tool = "docker" if rt.mechanism in ("", "docker") else rt.mechanism
        logs = ", ".join(f"`{tool} logs {cname}`" for cname, _cid_, _why in items)
        if len(items) == 1:
            cname, _cid_, why = items[0]
            words = ((f"nothing of {sid or cname} is changed: this work would remove {cname}, " if ahead else
                      f"{cname} is not removed: ") + f"{why}, and removing it deletes what its engine logged of it. "
                     "Plan it again to be asked whether to remove it without its log, or keep its log yourself first "
                     f"({logs})")
        else:
            each = "; ".join(f"{cname} ({why})" for cname, _cid_, why in items)
            words = ((f"nothing of {sid} is changed: this work would remove {len(items)} containers whose logs cannot "
                      "be kept now: " if ahead else f"{len(items)} containers are not removed, their logs not kept: ")
                     + f"{each}; removing them deletes what their engine logged of them. Plan it again to be asked "
                     f"whether to remove them without their logs, or keep their logs yourself first ({logs})")
        work.line(words)
        for cname, _cid_, _why in items:
            self.log.warn(self._mask(words), container=cname, removed=False)
        return C.LogNotKept(words)

    def _why(self, why: str) -> str:
        """1.116.4 (the T37c review's B1): a reason a log was not kept, masked and cut to WHY_WORDS characters.
        1.116.5 (T37d, the T37c verify's §4.1): masked before any cut. A reason its runtime cut already (it ends "…":
        the engine's words, at most ENGINE_WORDS) loses its last word, which may be a secret cut in two that no mask
        knows by its first characters; then, masked whole, it is cut to WHY_WORDS."""
        why = " ".join(str(why).split())
        if why.endswith("…"):
            why = why[:-1].rsplit(" ", 1)[0] + " …" if " " in why else "…"
        why = self._mask(why)
        return why if len(why) <= WHY_WORDS else why[:WHY_WORDS - 1] + "…"

    def _log_size(self, rt: Runtime, cname: str, blocks: dict | None = None) -> int:
        """1.116.4: Runtime.log_size where the runtime gives one of its own, else 1.116.3's logs_readable (0 bytes).
        1.116.5 (T37d, the T37c verify's §4.2): where its log_size hands each line on (`line`, DockerRuntime's), the
        size is what the kept file will take, as the writer writes it (_LogCounter: decoded, masked, every turn of its
        output and errors marked), not the engine's raw bytes."""
        own = getattr(type(rt), "log_size", None)
        if own is not None and own is not Runtime.log_size:
            if _takes(rt.log_size, "line"):
                gen = self._mask_gen()  # (1.116.5, the T37d review's M1: read before the masks)
                counter = _LogCounter(cname, self._masker())
                rt.log_size(cname, line=counter.line)
                if blocks is not None:  # (what its keeping after the stop takes as read: _Reuse)
                    blocks.update(gen=gen, blocks=counter.blocks())
                return counter.size
            return int(rt.log_size(cname) or 0)
        probe = getattr(rt, "logs_readable", None)
        if callable(probe):
            probe(cname)
        return 0

    def _logs_ready(self, work, rt: Runtime, names) -> None:
        """1.116.3 (the T37b review's M2, answered as recommended): before a work's first change, each container it
        will remove (of `names`, those there) is asked whether its log can be kept now; one that cannot refuses the
        whole work with nothing changed, said as _log_refused says it. An engine that keeps none to read passes
        (nothing is lost), as does one approved to be removed without its log, and a runtime that reads none.
        1.116.4 (T37c, the T37b verify's PE and PA): each log's size is read (Runtime.log_size) and the room beside
        the kept logs is asked for all of them together, with LOG_ROOM and LOG_SLACK each to spare (1.116.3 asked a
        fixed 1 MiB, which a larger log passed and then could not be written); every container that fails is named in
        one refusal. The T37c review's M1: the logs of those approved to be removed without them are read and counted
        too (never refused: they are kept last, and where the room left would not hold them that is said); its m6: a
        Cancel is looked for before each read."""
        if not self._reads_logs(rt):
            return
        ok = self._no_log_ok(work)
        failed: list[tuple[str, str, str]] = []
        sized: list[tuple[str, str, int]] = []
        accepted: list[tuple[str, int]] = []  # (the T37c review's M1: counted too, and kept last)
        check = getattr(work, "check", None)
        for cname in names:
            if callable(check):
                check()  # (the T37c review's m6: a Cancel between the reads, each up to BACKUP_S, changes nothing)
            st = rt.state(cname)
            if st is None:
                continue
            cid = _cid(cname, st)
            got: dict = {}
            try:
                size = self._log_size(rt, cname, got)
            except C.NoLogToRead:
                continue
            except Exception as e:  # noqa: BLE001 - said, and refused
                if cid not in ok and rt.state(cname) is not None:  # (one removed meanwhile is no longer this work's)
                    failed.append((cname, cid, f"its log cannot be kept now: {_one_line(e)}"))
                continue
            if got:
                self._keep_blocks(work, cid, got["gen"], got["blocks"])
            with self._svc.lock:  # (1.116.5: the size a log not kept for room is remembered with: _rooms)
                self._svc.sized.pop(cid, None)  # (the T37d review's n5: one checked again is the newest)
                self._svc.sized[cid] = size
                del_over = len(self._svc.sized) - SIZED_MOST
                for old in list(self._svc.sized)[:max(0, del_over)]:
                    self._svc.sized.pop(old, None)
            if cid in ok:
                accepted.append((cname, size))
            else:
                sized.append((cname, cid, size))
        rooms: dict[str, int] = {}
        if sized or accepted:
            folder = self._log_folder()
            need = sum(n for _c, _i, n in sized)
            spare = LOG_ROOM + LOG_SLACK * len(sized)
            try:
                folder.mkdir(parents=True, exist_ok=True)
                free = _free_bytes(folder)
                if sized and free < need + spare:
                    rooms = {i: need + spare for _c, i, _n in sized}  # (n5: the room all of them need together)
                    raise OSError(f"only {free:,} bytes are free on the drive of {folder}, where "
                                  + (f"its {need:,}" if len(sized) == 1 else f"their {need:,}")
                                  + f" and {spare:,} to spare are needed")
                if sized and not os.access(folder, os.W_OK):
                    rooms = {}
                    raise OSError(f"{folder} cannot be written")
            except Exception as e:  # noqa: BLE001 - said, and refused
                failed += [(c, i, f"its log cannot be kept now: {_one_line(e)}") for c, i, _n in sized]
            else:
                more = sum(n for _c, n in accepted)
                if accepted and free < need + spare + more + LOG_SLACK * len(accepted):
                    work.line(", ".join(c for c, _n in accepted) + ": to be removed without "
                              + ("its log" if len(accepted) == 1 else "their logs")
                              + f", as you accepted: {more:,} bytes, kept after every other log as far as the room "
                              f"left holds them (only {free:,} bytes are free on the drive of {folder})")
        if failed:
            order = {c: n for n, c in enumerate(names)}
            raise self._log_refused(work, rt, sorted(failed, key=lambda f: order.get(f[0], 0)), ahead=True,
                                    rooms=rooms)

    def _backups_of(self, sid: str) -> Path:
        owner, name = C.split_sid(sid)
        base = self.out.folder
        if base is None:
            from .ai import platform_folder

            base = platform_folder(self.out.env)
        return Path(base) / "containers" / "backups" / f"{owner}-{name}"

    def _new_backup_folder(self, sid: str, stamp: str) -> Path:
        """1.111.0: a backup's own new folder, named by its time; a second within the same second is named -1, -2
        (newer by its name): never another backup's, whose files it would write over and whose folder a failure of
        its own would take away."""
        base = self._backups_of(sid)
        base.mkdir(parents=True, exist_ok=True)
        for n in range(100):
            folder = base / (stamp if n == 0 else f"{stamp}-{n}")
            try:
                folder.mkdir()
            except FileExistsError:
                continue
            if os.name != "nt":
                os.chmod(folder, 0o700)
            return folder
        raise Refusal(f"no new folder for a backup could be made in {base}")

    def _kept_backups(self, sid: str) -> list[Path]:
        """Its backups' folders, the newest first (their names are their times)."""
        try:
            return sorted((d for d in self._backups_of(sid).iterdir() if d.is_dir()), key=lambda d: d.name,
                          reverse=True)
        except OSError:
            return []

    @staticmethod
    def _holds_whole(folder: Path, volume: str) -> bool:
        """1.111.0: whether a backup's folder holds a whole backup of `volume` (a volume's name in the spec): its
        engine's snapshot noted, or a tar that ends as an archive does (containers.looks_whole: the cheap look)."""
        tar = folder / f"{volume}.tar"
        if tar.exists():
            return C.looks_whole(tar)
        return C.snapshot_note(folder / f"{volume}.snapshot.json") is not None

    def _whole_folder(self, folder: Path) -> bool:
        """1.111.0: whether a backup's folder is whole as it is: it holds a backup, and every tar and note in it is
        whole. What a backup cut short left (a tar cut inside an entry or before the archive's end) is not."""
        try:
            entries = list(folder.iterdir())
        except OSError:
            return False
        tars = [e for e in entries if e.name.endswith(".tar")]
        notes = [e for e in entries if e.name.endswith(".snapshot.json")]
        return bool(tars or notes) and all(C.looks_whole(t) for t in tars) and all(
            C.snapshot_note(n) is not None for n in notes)

    def _labelled_backup(self, rt: Runtime, sid: str, spec: ServiceSpec | None) -> Path:
        """1.111.0 (the user, 2026-11-30: "Label with its backup"): the backup a Roll back… with its backup puts back:
        the one the update that made the current containers made, as each of them names it (containers.BACKUP_LABEL,
        read back as its part's "backup"), never another. It was the newest backup whole (the review's finding b):
        after a later update made another whole backup and then replaced nothing (its pull failed, its new container
        never answered), that one held the data as the current version wrote it, not the data from before the update
        a Roll back… undoes. Its folder, checked whole for every volume of the service by the cheap look
        (containers.looks_whole; the work walks each tar's headers before anything is changed). Refused in words,
        nothing changed: a current container of a part with a volume that is not there, or that names none (made by an
        install, an addition, an update that made no backup, or a release before 1.111.0); names that are not one
        backup's; a backup that is not kept any more, or not whole."""
        volumes = [v.name for v in spec.volumes()] if spec is not None else []
        if not volumes:
            raise Refusal(f"{sid} keeps no volume: there is no backup to put back")
        named: dict[str, str] = {}
        for part in spec.parts:
            if not part.volumes:
                continue
            cname = C.container_name(sid, part.name)
            st = rt.state(cname)
            if st is None:
                raise Refusal(f"{cname} is not there: the backup its update made is read from it, so none is put "
                              "back, and nothing is changed (a Roll back… on the data as it is needs none)")
            name = str(st.get("backup") or "")
            if not name:
                raise Refusal(f"{cname} names no backup of its update (it was made by an install, an addition, an "
                              "update that made none, or before liminal-libs 1.111.0): none is put back, and nothing "
                              "is changed (a Roll back… on the data as it is needs none)")
            if not C.BACKUP_NAME.fullmatch(name):
                raise Refusal(f"{cname} names {name[:60]!r} as its update's backup, which is no backup's name: "
                              "nothing is changed")
            named[cname] = name
        if len(set(named.values())) > 1:
            raise Refusal(f"{sid}'s containers name different backups ("
                          + ", ".join(f"{c}: {n}" for c, n in sorted(named.items()))
                          + "): they were not made by one update, and nothing is changed")
        name = next(iter(named.values()))
        folder = self._backups_of(sid) / name
        if not folder.is_dir():
            raise Refusal(f"the backup {name} that {sid}'s last update made is not kept any more (in "
                          f"{self._backups_of(sid)}): nothing is changed")
        if not all(self._holds_whole(folder, v) for v in volumes):
            raise Refusal(f"the backup {name} that {sid}'s last update made is not whole for every one of its "
                          "volumes: nothing is changed")
        return folder

    def _do_update(self, work, p, t, rt, spec: ServiceSpec):
        sid = p.subject
        # 1.111.0: never over the one container an update that is not proven left to go back to
        self._unfinished(rt, sid, [part.name for part in spec.parts])
        # 1.116.3 (the T37b review's M2): the older …-previous it removes (before its swap, or once its new container
        # has answered) is asked first whether its log can be kept, before anything is backed up or changed
        self._logs_ready(work, rt, [C.previous_name(sid, part.name) for part in spec.parts])
        keeps = self._keeps_before(rt)
        backup_dir = None
        kinds = self._backup_kinds(rt, spec)
        if all(kinds[part.name] == "snapshot" or (kinds[part.name] == "tar" and part.image.tar)
               for part in spec.parts if part.volumes) and spec.volumes():
            stamp = _dt.datetime.fromtimestamp(self.out.wall(), _dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_dir = self._new_backup_folder(sid, stamp)
            try:
                labelled = self._found(sid)[3]
                for part in spec.parts:
                    for v in part.volumes:
                        work.check()
                        old = labelled.part(part.name) if labelled else None
                        pinned = self._runs_image(rt, sid, old or part)
                        n = rt.backup(C.volume_name(sid, v.name), pinned, backup_dir / f"{v.name}.tar", work.line,
                                      work.cancelled)
                        if kinds[part.name] == "snapshot" or isinstance(n, str):
                            (backup_dir / f"{v.name}.snapshot.json").write_text(json.dumps(
                                {"kind": "snapshot", "volume": C.volume_name(sid, v.name), "said": str(n)}), "utf-8")
                            work.line(f"the volume {C.volume_name(sid, v.name)} snapshotted by its engine: {n}")
                        else:
                            work.line(f"the volume {C.volume_name(sid, v.name)} backed up: {n:,} bytes in {backup_dir}")
            except BaseException:
                # 1.111.0 (the review's finding b): a backup that did not end (a failure, a Cancel) is no backup. Its
                # folder was left, the newest, and a Roll back… put it back; it took a kept backup's place too. Taken
                # away: nothing of the service was changed yet
                shutil.rmtree(backup_dir, ignore_errors=True)
                work.line(f"its backup did not end: what it made in {backup_dir} is taken away, and nothing of {sid} "
                          "was changed")
                raise
            named = self._named_backups(rt, sid)
            if named is None:  # 1.111.0: its containers not read: nothing is pruned, not the one they name either
                work.line(f"{sid}'s containers could not be read: no older backup is deleted this time")
            else:
                self._prune_backups(sid, named)
        # 1.97.0 (P1): through _pulled, as an install's (PULLED_BY_ENGINE said, any other digest refused); a part built
        # here is built again from its release's new pins (a rebuild is an update)
        built = self._images(work, t, rt, sid, spec.parts)
        grant = self._grant_from_hosted(rt, sid)
        # 1.111.0: each part as far as it got: whether it ran before, was set aside (and under which name), and its
        # new container made
        done: list[dict] = []
        names = [n for part in spec.parts for n in (C.container_name(sid, part.name), C.previous_name(sid, part.name),
                                                    C.before_name(sid, part.name))]
        try:
            self._hold(work, t, sid)  # 1.111.0: one that was stopped runs after its update: held up, as any start
            for part in spec.parts:
                work.check()
                cname, prev = C.container_name(sid, part.name), C.previous_name(sid, part.name)
                # 1.111.0: set aside as …-before until the new one has answered, where its engine keeps that name:
                # the engine itself then says that this update is not proven, whatever becomes of the platform
                aside = C.before_name(sid, part.name) if keeps else prev
                st = rt.state(cname)
                if st is None:  # 1.111.0: before the one before is removed, not after (its rename would fail then)
                    raise Refusal(f"{cname} is not there: nothing of it is updated, and {prev} is left as it is")
                step = {"cname": cname, "aside": aside, "part": part, "ran": False, "renamed": False, "made": False}
                done.append(step)
                if st.get("state") in RUNNING:
                    rt.stop(cname, part.stop_s)
                    step["ran"] = True
                    work.line(f"{cname} stopped")
                # 1.111.1 (the user, 2026-11-30: "Keep it until answered"): where the engine keeps the one set aside
                # under …-before, the older …-previous stays until the new container has answered (_proven removes it
                # then), so an update that fails after its swap keeps it to go back to. One that keeps no such name
                # gives that name to the one set aside at once: the older one goes first, as its fit says
                older = rt.state(prev) is not None
                if older and not keeps:
                    self._remove_kept(work, rt, prev)
                    work.line(f"the older {prev} removed")
                rt.rename(cname, aside)
                step["renamed"] = True
                work.line(f"{cname} kept as {aside}" + (
                    (": named …-previous once its new container has answered"
                     + (f" ({prev}, the one before it, is kept until then)" if older else "")) if keeps else ""))
                # 1.111.0 (the user, 2026-11-30: "Label with its backup"): the new container names this update's
                # backup, the one a Roll back… from it puts back (never a newer one a later update made)
                self._create(t, rt, sid, spec, part, grant, "current", built=built.get(part.name, ""),
                             backup=backup_dir.name if backup_dir is not None else "")
                step["made"] = True
                rt.start(cname)
                self._wait_healthy(work, t, rt, spec, part, cname)
            self._proven(work, rt, sid, [part.name for part in spec.parts])  # every part answered
        except BaseException:
            self._undo_update(work, t, rt, sid, done, names)
            if backup_dir is not None:
                work.line(f"its backup is {backup_dir}: the new version may already have changed the data")
            raise
        finally:
            self.forget_targets()
        return {"said": f"{sid} updated on {t.id}", "ok": True, "backup": str(backup_dir) if backup_dir else ""}

    def _undo_update(self, work: Work, t: Target, rt: Runtime, sid: str, done: list[dict], names: list) -> None:
        """A failed or cancelled update taken back (1.111.0), the parts in their reverse order: first each new
        container, stopped where it runs and then removed; then each one that ran before named back, and started again
        where it ran. Where a new container cannot be removed the one before is left named as it is (…-before, where
        its engine keeps that name: the mark that keeps the next update off it, read back after any restart), and
        said: the engine would refuse its name back, and nothing is forced. A runtime that keeps no such name is
        remembered here, for this run of the platform. 1.116.3 (the T37b review's M2): a new container not removed
        because its log could not be kept is named …-failed (containers.failed_name), stopped, with its log, and the one
        before is named back and started as for one removed."""
        stuck = {s["cname"] for s in reversed(done) if s["made"]
                 and not self._undone(work, rt, s["cname"], s["part"].stop_s, f"undone: the new {s['cname']} removed",
                                      aside=lambda s=s: self._free_failed_name(rt, sid, s["part"].name))}
        unfinished = []
        for s in reversed(done):
            cname, aside = s["cname"], s["aside"]
            if cname in stuck:
                unfinished.append((cname, aside))
                work.line(f"{aside} is left as it is, the one that ran before: the new {cname} is still there under "
                          "its name. Roll back… names it back; no update is planned over it before that")
                continue
            if s["renamed"]:
                try:
                    rt.rename(aside, cname)
                except Exception as e:  # noqa: BLE001 - said, left, and kept from the next update
                    unfinished.append((cname, aside))
                    work.line(f"{aside} could not be named back: {e}. Roll back… names it back; no update is planned "
                              "over it before that")
                    continue
            back = f"undone: {aside} named back {cname}" if s["renamed"] else ""
            if not s["ran"]:
                if back:
                    work.line(f"{back}: left stopped, as it was")
                continue
            try:
                rt.start(cname)
            except Exception as e:  # noqa: BLE001 - said: Start… starts it
                work.line((f"{back}; it" if back else cname) + f" could not be started again: {e} (Start… starts it)")
                continue
            work.line(f"{back} and started as it was" if back else f"undone: {cname} started again as it was")
        if unfinished and not self._keeps_before(rt):
            with self._svc.lock:
                self._svc.unfinished[sid] = unfinished
        self._let_go_stopped(work, t, rt, sid, names, say=False)  # every part's, those it never reached too

    def _grant_from_hosted(self, rt: Runtime, sid: str) -> dict:
        for s in rt.segments():
            if s.get("sid") == sid:
                addresses = {m.get("part"): m.get("ipv4") for m in s.get("members") or [] if m.get("ipv4")}
                return {"subnet": (s.get("subnets") or [""])[0], "gateway": (s.get("gateways") or [""])[0],
                        "addresses": addresses}
        return {}

    def _named_backups(self, rt: Runtime, sid: str) -> set[str] | None:
        """1.111.0 (the user, 2026-11-30: "Label with its backup"): the backups the service's current containers name
        (each the one the update that made it made: containers.BACKUP_LABEL, read back as its part's "backup"), which
        pruning keeps whatever their age: a Roll back… from them puts that one back. None when its containers cannot
        be read (nothing is pruned then)."""
        try:
            rows = [r for r in rt.hosted() if r.get("sid") == sid]
        except Exception:  # noqa: BLE001 - not read: said by the caller, and nothing is pruned
            return None
        return {str(p.get("backup")) for r in rows for p in r.get("parts") or []
                if p.get("role") == "current" and C.BACKUP_NAME.fullmatch(str(p.get("backup") or ""))}

    def _prune_backups(self, sid: str, keep=()) -> None:
        """The newest BACKUPS_KEPT whole backups kept, every other folder deleted. 1.111.0 (finding b): whole ones
        alone are counted (a failed backup's folder took a kept backup's place), and a folder that is not whole is no
        backup (the top session's "a backup is kept only if whole"): deleted too. 1.111.0 (the user, 2026-11-30:
        "Label with its backup"): a whole one named in `keep` (the one the current containers name: _named_backups)
        is kept besides them, whatever its age: two updates that made a backup each and then replaced nothing pruned
        the one a Roll back… puts back."""
        whole = 0
        for d in self._kept_backups(sid):
            if not self._whole_folder(d):
                shutil.rmtree(d, ignore_errors=True)
                continue
            if whole < C.BACKUPS_KEPT:
                whole += 1
                continue
            if d.name in keep:
                continue
            shutil.rmtree(d, ignore_errors=True)

    def _do_rollback(self, work, p, t, rt):
        """A Roll back…: each part goes back to the container its last update set aside (…-before where that update
        is not proven, else …-previous).

        1.111.0 (the user, 2026-11-27: "Restore first, swap after"). With its update's backup (choice "backup") it
        named the ones before back first and put the backup back after: a backup that could not be read back left the
        old version named in place on the newer version's data. Now, in this order: what each part goes back to is
        found, and the backup is checked whole on this machine, before anything is changed; the current containers
        that run are stopped; every volume's backup is read back beside what it holds (Runtime.stage_restore), and
        only once all are there is each put in place of what its volume holds; then the current containers are
        removed, the ones before named back, started and waited for. A failure before a volume is replaced (a backup
        that is not whole, no room for it beside the data, a read-back that fails, your Cancel) takes back what was
        read back and starts again what it stopped: as it was, and it can be asked again. A failure while the volumes
        are replaced leaves the containers stopped and says where the data is; asked again it ends (a restore takes
        what a restore left away first). A runtime that restores in one step (no stage_restore of its own) puts each
        volume back in turn before the swap; a failure there that its runtime does not say changed nothing
        (containers.Unchanged) leaves the containers stopped and says which volumes hold the backup. No Cancel is
        looked for once a volume is being put back. Without the backup: the current containers that run are stopped,
        then the swap, as before."""
        sid = p.subject
        _, _, row, spec = self._found(sid)
        choice = p.extra.get("options", {}).get("choice", "as-is")
        backs: dict[str, str] = {}
        for part in spec.parts:  # what each part goes back to, found before anything is changed
            work.check()
            back = self._back_name(rt, sid, part.name)  # 1.111.0: the one an unproven update set aside, or …-previous
            if back is None:
                raise Refusal(f"{C.previous_name(sid, part.name)} is not there any more: nothing is changed")
            backs[part.name] = back
        # 1.116.3 (the T37b review's M2): the current containers it removes are asked first whether their logs can be
        # kept, before anything is changed
        self._logs_ready(work, rt, [C.container_name(sid, part.name) for part in spec.parts])
        puts = self._backup_to_put(work, rt, sid, spec, backs) if choice == "backup" else None
        ran: list[tuple[str, Part]] = []
        began: list[str] = []  # the volumes that may hold the backup, whole or in part: no going back from there
        try:
            for part in reversed(spec.parts):
                work.check()
                cname = C.container_name(sid, part.name)
                st = rt.state(cname)  # none is there after an undo that could not name the one before back
                if st is not None and st.get("state") in RUNNING:
                    rt.stop(cname, part.stop_s)
                    ran.append((cname, part))
                    work.line(f"{cname} stopped (given {part.stop_s} s to end on its own)")
            # 1.116.4 (T37c, the T37b verify's PE): every current container's log kept now, stopped (whole), before
            # any volume is put back or any container removed: one that cannot be kept changes nothing
            kept = self._keep_all(work, rt, [C.container_name(sid, part.name) for part in spec.parts])
            if puts is not None:
                self._put_back(work, rt, sid, puts, began)
            else:
                work.check()  # the last look for a Cancel before the swap
        except BaseException:
            if began:  # a volume may hold the backup: never started again on it; said in the refusal
                self._let_go_stopped(work, t, rt, sid, [c for c, _ in ran], say=False)
            else:
                self._started_again(work, t, rt, sid, ran)
                # 1.116.4: one that could not start again lets its WSL hold go (none of its containers runs)
                self._let_go_stopped(work, t, rt, sid, [C.container_name(sid, part.name) for part in spec.parts],
                                     say=False)
            raise
        # the swap: no Cancel is looked for here, nor after a volume was put back. 1.116.3 (the T37b review's M2): every
        # current container is removed first, then the ones before are named back, so a removal refused leaves each
        # part either as it was or with its current one gone and the one before still kept: Roll back… again ends it
        removed: list[str] = []
        renaming = False
        try:
            for part in spec.parts:
                cname = C.container_name(sid, part.name)
                if cname in kept and rt.state(cname) is not None:
                    self._remove_after(work, rt, kept[cname])
                    removed.append(cname)
                    work.line(f"{cname} removed")
            renaming = True
            for part in spec.parts:
                cname, back = C.container_name(sid, part.name), backs[part.name]
                rt.rename(back, cname)
                work.line(f"{back} named back {cname}")
        except BaseException:
            if not removed and not began:  # nothing of it changed: as it was
                self._started_again(work, t, rt, sid, ran)
            else:
                work.line(f"{sid} is rolled back in part, its containers stopped: " + (
                    "what was named back is said above" if renaming else "Roll back… again ends it"))
            self._let_go_stopped(work, t, rt, sid, [C.container_name(sid, part.name) for part in spec.parts],
                                 say=False)
            raise
        labelled = self._found(sid)[3] or spec
        self._hold(work, t, sid)
        for part in labelled.parts:
            cname = C.container_name(sid, part.name)
            rt.start(cname)
            self._wait_healthy(work, t, rt, labelled, part, cname, cancels=not began)
        self.forget_targets()
        return {"said": f"{sid} rolled back on {t.id}", "ok": True}

    @staticmethod
    def _stages(rt) -> bool:
        """1.111.0: whether a Roll back… reads every volume's backup back before it replaces any (Runtime.stage_restore):
        only where the runtime's stage_restore is the first half of its own restore, that is, defined by the class that
        defines its restore or by one below it. A runtime built on DockerRuntime that restores its own way (Windows
        containers' PowerShell) restores in one step."""
        def owner(word: str):
            return next((k for k in type(rt).__mro__ if word in vars(k)), None)

        stage, restore = owner("stage_restore"), owner("restore")
        return stage is not None and stage is not Runtime and restore is not None and issubclass(stage, restore)

    def _back_image(self, rt: Runtime, sid: str, part: Part, back: str) -> str:
        """1.111.0: the image the container a part goes back to runs: its backup is read back through it (the image
        that made it). Read from its engine: its image by digest, else the image built here it runs; the part's own
        where the engine says neither."""
        try:
            st = rt.state(back) or {}
        except Exception:  # noqa: BLE001 - not read: the part's own
            st = {}
        image, dig = str(st.get("image") or ""), str(st.get("digest") or "")
        if image and C.DIGEST.match(dig):
            return f"{image}@{dig}"
        built = str(st.get("built") or st.get("image_id") or "")
        if C.DIGEST.match(built):
            return built
        return self._runs_image(rt, sid, part, back)

    def _backup_to_put(self, work: Work, rt: Runtime, sid: str, spec: ServiceSpec, backs: dict):
        """1.111.0: what a Roll back… with its backup puts back, found before anything is changed: the backup the
        update being undone made, as its containers name it (_labelled_backup; the user, 2026-11-30: "Label with its
        backup"), each tar's headers walked on this machine (containers.whole_tar), and the image each volume is read
        back through (_back_image). (its folder, [(volume, its backup's file, image)]); a Refusal that says nothing is
        changed when any of it is lacking."""
        latest = self._labelled_backup(rt, sid, spec)
        items = []
        for part in spec.parts:
            if not part.volumes:
                continue
            image = self._back_image(rt, sid, part, backs[part.name])
            for v in part.volumes:
                tar = latest / f"{v.name}.tar"
                if tar.exists():
                    try:
                        C.whole_tar(tar)
                    except Refusal as e:
                        raise Refusal(f"{e}: nothing is changed") from None
                    source = tar
                else:
                    source = latest / f"{v.name}.snapshot.json"  # 1.95.0: the engine's own snapshot, noted
                items.append((C.volume_name(sid, v.name), source, image))
        work.line(f"its backup of {latest.name} is whole: " + ", ".join(name for name, _, _ in items))
        return latest, items

    def _put_back(self, work: Work, rt: Runtime, sid: str, puts, began: list) -> None:
        """1.111.0: every volume of a Roll back… put back from its backup, its containers stopped (_do_rollback says in
        what order, and what a failure leaves). `began` is given each volume's name as it may begin to change: as
        its replace begins; for a runtime that restores in one step, as its restore is asked, and taken off again
        when that restore says it changed nothing (containers.Unchanged, a Cancel)."""
        latest, items = puts

        def said(n) -> str:
            return f"{n:,} bytes" if isinstance(n, int) else str(n)

        if self._stages(rt):
            staged: list[Staged] = []
            try:
                for name, source, image in items:
                    work.check()
                    s = rt.stage_restore(name, image, source, work.line, work.cancelled)
                    if s is None:  # a runtime that said it stages and does not: nothing replaced yet
                        raise Refusal(f"{name}: its runtime read nothing back")
                    staged.append(s)
                    work.line(f"the volume {name}: its backup of {latest.name} read back beside what it holds")
                work.check()  # the last look for a Cancel: from here on nothing stops it
            except BaseException:
                self._dropped(work, staged)
                raise
            for i, s in enumerate(staged):
                began.append(s.volume)
                try:
                    n = s.replace()
                except Exception as e:  # noqa: BLE001 - said, with where each volume's data is
                    rest = staged[i + 1:]
                    self._dropped(work, rest)
                    done = began[:-1]
                    raise Refusal(
                        f"{e}. " + (f"{', '.join(done)} already hold{'s' if len(done) == 1 else ''} the backup of "
                                    f"{latest.name}; " if done else "")
                        + (f"{', '.join(x.volume for x in rest)} {'is' if len(rest) == 1 else 'are'} as before; "
                           if rest else "")
                        + f"{sid}'s containers are left stopped, and a Roll back… asked again ends it") from None
                work.line(f"the volume {s.volume} put back from {latest.name} ({said(n)})")
            return
        for name, source, image in items:  # a runtime that restores in one step: each in turn, before the swap
            first = not began
            if first:
                work.check()
            began.append(name)
            try:
                n = rt.restore(name, image, source, work.line, work.cancelled if first else (lambda: False))
            except BaseException as e:
                if isinstance(e, (C.Unchanged, Cancelled)):
                    began.pop()  # its runtime says that it changed nothing of this volume
                if not began or not isinstance(e, Exception):
                    raise
                held = [v for v in began if v != name]
                raise Refusal(
                    f"{name}: {e}" + ("" if name in began else " (as it was)") + ". "
                    + (f"{', '.join(held)} already hold{'s' if len(held) == 1 else ''} the backup of {latest.name}; "
                       if held else f"whether {name} holds what it held is as said; ")
                    + f"{sid}'s containers are left stopped, and a Roll back… asked again puts it back") from None
            work.line(f"the volume {name} put back from {latest.name} ({said(n)})")

    def _dropped(self, work: Work, staged: list) -> None:
        """What a Roll back… read back of each volume's backup, taken away (1.111.0): the volume as it was. One that
        cannot be is said: what the volume holds is as it was all the same, and the next restore takes it away
        first."""
        for s in reversed(staged):
            try:
                s.drop()
                work.line(f"the volume {s.volume}: what was read back of its backup is taken away")
            except Exception as e:  # noqa: BLE001 - said
                work.line(f"the volume {s.volume}: what was read back of its backup could not be taken away ({e}); "
                          "what it holds is as it was, and the next restore takes that away first")

    def _started_again(self, work: Work, t: Target, rt: Runtime, sid: str, ran: list) -> None:
        """What a Roll back… stopped, started again where nothing of it was changed (1.111.0): as it was. One that
        cannot be is said (Start… starts it)."""
        for cname, _part in reversed(ran):
            try:
                rt.start(cname)
                work.line(f"{cname} started again: nothing of {sid} was changed")
            except Exception as e:  # noqa: BLE001 - said
                work.line(f"{cname} could not be started again: {e} (Start… starts it)")

    def _do_expose(self, work, p, t, rt, spec):
        sid = p.subject
        grant = self._grant_from_hosted(rt, sid)
        names = [C.container_name(sid, part.name) for part in spec.parts]
        ran: list[tuple[str, Part]] = []
        made_again: list[str] = []
        try:
            # 1.116.3 (the T37b review's M2): the containers it makes again are asked first whether their logs can be
            # kept, before anything is stopped (a refusal here declines the firewall's plan, below)
            self._logs_ready(work, rt, names)
            states: dict[str, dict] = {}
            for part in spec.parts:
                work.check()
                cname = C.container_name(sid, part.name)
                st = states[cname] = rt.state(cname) or {}
                if st.get("state") in ("running", "restarting", "paused"):
                    rt.stop(cname, part.stop_s)
                    ran.append((cname, part))
            # 1.116.4 (T37c, the T37b verify's PE): every part's log kept, each stopped, before any part is made again:
            # one that cannot be kept refuses with every part as it was (started again), never half made
            kept = self._keep_all(work, rt, names)
            for part in spec.parts:
                cname = C.container_name(sid, part.name)
                st = states[cname]
                if cname in kept:
                    self._remove_after(work, rt, kept[cname])
                made_again.append(cname)
                # 1.111.0: made again, it names the backup the one it replaces named (the same update's)
                self._create(t, rt, sid, spec, part, grant, "current", built=str(st.get("built") or ""),
                             backup=str(st.get("backup") or ""))
                work.line(f"{cname} made again with its ports " + ("on every address" if any(x.lan for x in part.ports)
                                                                      else "on this machine alone"))
            self._apply_network(work, p)
            self._hold(work, t, sid)
            for part in spec.parts:
                cname = C.container_name(sid, part.name)
                rt.start(cname)
                self._wait_healthy(work, t, rt, spec, part, cname)
            self._proven(work, rt, sid, [part.name for part in spec.parts])  # 1.111.0: made again, and it answered
        except BaseException:
            # 1.111.0: what the firewall opened for it is closed again (an Expose… that closes opened nothing); its
            # containers stay as this work left them, said above: Expose… again makes them and opens it
            self._network_back(work, p, t, rt, spec, "conceal" if p.extra.get("options", {}).get("lan") else None,
                               "opening to your network", [],
                               f"Close it from {sid}'s own page (Expose…, closed to your network)")
            # 1.116.3 (the T37b review's M2): what it stopped before anything was made again starts again, as it was;
            # its WSL hold is let go once none of its containers runs
            if not made_again:
                self._started_again(work, t, rt, sid, ran)
            self._let_go_stopped(work, t, rt, sid, names, say=False)
            raise
        self.forget_targets()
        return {"said": f"{sid} " + ("open to" if spec.lan_ports() else "closed to") + " your network", "ok": True}

    def _do_remove(self, work, p, t, rt, sid):
        facts = rt.facts(None, sid)
        names = sorted(facts.get("containers", {}))
        # 1.116.3 (the T37b review's M2): each container's log is asked for first, before anything is stopped; a
        # removal refused after a stop starts again what it stopped where none was removed, and the WSL hold is let go
        # once none of its containers runs
        self._logs_ready(work, rt, names)
        ran: list[tuple[str, None]] = []
        removed: list[str] = []
        try:
            for cname, c in sorted(facts.get("containers", {}).items()):
                work.check()
                if c.get("state") in ("running", "restarting", "paused"):
                    rt.stop(cname, 30)
                    ran.append((cname, None))
            # 1.116.4 (T37c): every container's log kept, each stopped, before any is removed
            kept = self._keep_all(work, rt, names)
            for cname in names:
                if cname not in kept:
                    continue
                self._remove_after(work, rt, kept[cname])
                removed.append(cname)
                work.line(f"{cname} removed (never its volumes)")
        except BaseException:
            if not removed:
                self._started_again(work, t, rt, sid, ran)
            else:
                work.line(f"{sid} is removed in part ({', '.join(removed)}): Remove… again ends it")
            self._let_go_stopped(work, t, rt, sid, names, say=False)
            raise
        self._let_go(t, sid, work.line)
        network, own = self._net_name(rt, None, sid)
        if own:
            try:
                rt.drop_network(network)
                work.line(f"its network {network} removed")
            except Exception as e:  # noqa: BLE001 - one that was not there
                work.line(f"its network: {e}")
        else:
            work.line(f"its engine's own network {network} is left as it is (shared)")
        self._apply_network(work, p)
        self.forget_targets()
        return {"said": f"{sid} removed from {t.id}: its data kept", "ok": True}

    def _do_delete(self, work, p, t, rt, sid):
        vols = [v["name"] for v in self._volumes_of(rt, sid)]
        if any(v.get("used_by") for v in self._volumes_of(rt, sid)):
            raise Refusal(f"a container uses {sid}'s volumes now: nothing deleted")
        rt.drop_volumes(vols)
        work.line("deleted: " + ", ".join(vols))
        if p.extra.get("options", {}).get("backups") == "delete":
            shutil.rmtree(self._backups_of(sid), ignore_errors=True)
            work.line(f"its backups deleted ({self._backups_of(sid)})")
        self._apply_network(work, p)
        return {"said": f"{sid}'s data deleted from {t.id}", "ok": True}

    # -- files, release, volumes ---------------------------------------------------------------------------------------
    def hosted_file(self, sid, part, readable) -> dict:
        """A file the service's spec names as readable (as labelled on its container), FILE_MOST at most: never a path
        the asker types. Asked by its owner alone, and logged (it is no read)."""
        owner, _ = C.split_sid(sid)
        self._need_owner(C.HOSTED_FILE, owner)
        t, rt, row, spec = self._found(sid)
        if spec is None or spec.part(str(part)) is None:
            raise Refusal(f"{sid} has no part {str(part)[:20]!r}")
        p = spec.part(str(part))
        r = next((x for x in p.readable if x.name == str(readable)), None)
        if r is None:
            raise Refusal(f"{sid}'s {p.name} names no readable file {str(readable)[:20]!r}")
        v = next(x for x in p.volumes if x.name == r.volume)
        raw = rt.read(C.container_name(sid, p.name), f"{v.path.rstrip('/')}/{r.path}", C.FILE_MOST)
        return {"sid": sid, "part": p.name, "readable": r.name, "text": raw[:C.FILE_MOST].decode("utf-8", "replace")}

    def hosted_run(self, sid, part, command, *args) -> dict:
        """1.97.0 (S2): a command its service's own recipe declares (the part's `commands`, as labelled on its
        container: never words the asker types), its arguments parsed by their kinds, run in that running part. Asked
        by the service's owner alone (whose page asks it of you, confirmed each time), never while a work of this
        plugin runs on that target; its output masked of the service's secrets."""
        owner, _ = C.split_sid(sid)
        self._need_owner(C.HOSTED_RUN, owner)
        t, rt, row, spec = self._found(sid)
        p = spec.part(str(part)) if spec is not None else None
        if p is None:
            raise Refusal(f"{sid} has no part {str(part)[:20]!r}")
        cmd = p.command_of(str(command))
        if cmd is None:
            raise Refusal(f"{sid}'s {p.name} declares no command {str(command)[:20]!r}: "
                          + (", ".join(c.name for c in p.commands) or "none"))
        argv = cmd.argv_for(args)
        if any(w.key == t.id for w in self._svc.works.running()):
            raise Refusal(f"a work of {self.title or self.name} runs on {t.id} now: run it once that work ends")
        cname = C.container_name(sid, p.name)
        if (rt.state(cname) or {}).get("state") != "running":
            raise Refusal(f"{cname} is not running: start it first (a command runs in a running part alone)")
        self._read_secrets(spec)
        code, out = rt.exec(cname, argv, float(cmd.timeout_s))
        lines = [self._mask(x) for x in str(out or "").splitlines() if x.strip()][-200:]
        return {"said": f"{cmd.title} in {cname}: " + ("done" if code == 0 else f"it ended with {code}"),
                "ok": code == 0, "code": code, "argv": [self._mask(w) for w in argv], "lines": lines}

    def release_owned(self) -> dict:
        """Stops the asker's "page" services (asked when you turn that plugin off)."""
        who = asking.asker()
        if who is None or who == asking.PAGE:
            raise Refusal(f"{self.name}'s release_owned is asked by a service plugin alone, for its own")
        lines = self._stop_page_services(lambda sid: sid.startswith(who + "/"))
        return {"said": f"{who}'s services stopped", "ok": True, "lines": lines}

    def forget_volume(self, target, volume, accept_data=False) -> dict:
        """Deletes a Liminal volume that no container uses, from the page alone, asked twice."""
        self._need_page(C.FORGET_VOLUME)
        t = self.target(str(target or ""))
        if not t.ready:
            raise Refusal(f"{t.title} is {t.state}: {t.why}")
        rt = self.runtime_of(t)
        v = next((x for x in rt.volumes() if x.get("name") == str(volume)), None)
        if v is None:
            raise Refusal(f"{str(volume)[:60]} is no volume of Liminal's on {t.id}")
        if v.get("used_by"):
            raise Refusal(f"{v['name']} is used by {', '.join(v['used_by'])}: nothing deleted")
        if accept_data is not True:
            raise Refusal(f"{v['name']} ({v.get('sid')}: {v.get('size') or 'its size not read'}) is deleted for good",
                          accept=ACCEPT_DATA)
        rt.drop_volumes([v["name"]])
        return {"said": f"{v['name']} deleted from {t.id}", "ok": True}

    # -- the plugin's end ----------------------------------------------------------------------------------------------
    def _stop_page_services(self, which: Callable[[str], bool] = lambda sid: True) -> list[str]:
        lines: list[str] = []
        for t in self.targets(fresh=True):
            if not t.ready:
                continue
            try:
                rt = self.runtime_of(t)
                rows = rt.hosted()
            except Exception:  # noqa: BLE001 - not read now: nothing to stop there
                continue
            for r in rows:
                sid = str(r.get("sid", ""))
                if not which(sid) or r.get("lifecycle", "page") != "page" or r.get("platform") not in ("",
                                                                                                         self._platform()):
                    continue
                for part in r.get("parts") or []:
                    if part.get("role", "current") == "current" and part.get("state") in ("running", "restarting"):
                        try:
                            rt.stop(part["container"], 30)
                            lines.append(f"{part['container']} stopped")
                        except Exception as e:  # noqa: BLE001 - said
                            lines.append(f"{part['container']} could not be stopped: {e}")
                self._let_go(t, sid)
        self.forget_targets()
        return lines

    def _turned_off(self) -> bool:
        app = self.app
        try:
            return self.name in (app.disabled() if app is not None and callable(getattr(app, "disabled", None))
                                 else ())
        except Exception:  # noqa: BLE001 - a platform that cannot say: not turned off
            return False

    def services_stopping(self) -> None:
        """The platform stops, or you turned this plugin off: every work asked to stop and joined, every "page" service
        stopped, every plan forgotten."""
        self._svc.works.cancel_all()
        self._svc.plans.forget_all()
        self._stop_page_services()

    def app_stopping(self) -> None:
        self.services_stopping()
        parent = getattr(super(), "app_stopping", None)
        if callable(parent):
            parent()

    def detach(self) -> None:
        """Plans are forgotten at every detach; only a detach because you turned it off cancels works and stops
        services (a detach for invalidity stops nothing)."""
        if self._turned_off():
            self.services_stopping()
        self._svc.plans.forget_all()
        super().detach()

    # -- the page ------------------------------------------------------------------------------------------------------
    def service_status(self, targets: list[Target] | None = None) -> dict:
        """What the base adds to its plugin's page: its tables (Liminal's services, Service plugins, Waiting for your
        answer, Kept data; Yours to define when it declares settings) and its forms (Approve…, Decline…, Let it…, Stop
        letting it…, Forget…, Set…). Never raises. `targets` (1.95.0): those its plugin read for its own status, kept
        (keep_targets) so that nothing is read twice."""
        if targets is not None:
            self.keep_targets(targets)
        try:
            return self._service_status()
        except Exception as e:  # noqa: BLE001 - a status never raises
            return {"tables": [], "forms": [], "problem": f"its services could not be read: {e}"}

    def _service_status(self) -> dict:
        rows = []
        wanted = self.service_reads_wanted()
        for r in (self._rows() if wanted else []):
            # 1.116.5 (T37d, the T37c review's m5): the containers set aside by its failed updates, said with its state
            asides = [str(p.get("container") or "") for p in r.get("failed") or []]
            names = ", ".join(asides)
            names = names if len(names) <= ASIDES_SAID else names[:ASIDES_SAID - 1] + "…"  # (the T37d review's n3)
            aside = (f"{len(asides)} set aside by a failed update, each with its log ({names}): Remove… one alone on "
                     "the service's page" if asides else "")
            rows.append([{"text": r["title"], "sub": r["sid"]}, r["target"],
                         {"text": r["state"], "sub": "; ".join(x for x in (r["why"], aside) if x) or None},
                         ", ".join(f"{p['host']}/{p['protocol']} at {p['here']}" for p in r["ports"]) or "–",
                         ", ".join(v["volume"] for v in r["volumes"]) or "–", r["work"] or "–"])
        waiting = []
        for p in self._svc.plans.waiting():
            waiting.append([{"text": p.title, "sub": p.words[:300]}, p.owner,
                            "approved: its plugin carries it out" if p.approved else
                            (", ".join(p.needs()) or "your approval"),
                            {"form": "approve", "title": "Approve…", "values": {"plan": p.plan},
                             "label": f"Approve {p.title}", "disabled": p.approved},
                            {"form": "decline", "title": "Decline…", "values": {"plan": p.plan}}])
        g = self.grants()
        with self._svc.lock:
            askers = sorted(self._svc.askers | set(g))
        plugins_rows = []
        for a in askers:
            plugins_rows.append([a, ", ".join(g.get(a, [])) or "none yet",
                                 {"form": "grant", "title": "Let it…", "values": {"plugin": a}},
                                 {"form": "revoke", "title": "Stop letting it…", "values": {"plugin": a}}])
        kept = []
        for t in (self.targets() if wanted else []):
            if not t.ready:
                continue
            try:
                _, vols = self._read_target(t, self.runtime_of(t), volumes=True)
            except Exception:  # noqa: BLE001 - not read now
                continue
            for v in vols:
                if not v.get("used_by"):
                    kept.append([v["name"], v.get("sid", ""), t.id, v.get("size") or "–", v.get("made") or "–",
                                 {"form": "forget", "title": "Forget…", "values": {"target": t.id,
                                                                                    "volume": v["name"]}}])
        targets = [{"value": t.id, "title": t.id, "note": f"{t.state} · {t.title}"} for t in self.targets()]
        defined = []
        for t in self.targets():
            try:
                declared = self.target_settings(t)
            except Exception:  # noqa: BLE001 - not said: none
                declared = ()
            for s in declared:
                v = self.setting_values(t.id).get(s.name, "")
                shown = (", ".join(f"{k}: {x}" for k, x in sorted(v.items())) or "none set") if isinstance(v, dict) \
                    else (v or "not set")
                defined.append([t.id, {"text": s.label, "sub": s.about or None}, shown,
                                {"form": "setting", "title": "Set…", "values": {"target": t.id, "setting": s.name}}])
        tables = [
            {"title": "Liminal's services", "rows": rows, "empty": "No service of Liminal's runs here.",
             "columns": [{"title": "Service"}, {"title": "Target"}, {"title": "State"}, {"title": "Ports"},
                         {"title": "Volumes"}, {"title": "Work"}],
             "note": "Start, Stop and every other change are asked on the service's own page."},
            {"title": "Waiting for your answer", "rows": waiting, "empty": "No plan waits for you.",
             "columns": [{"title": "Plan"}, {"title": "Asked by"}, {"title": "Needs"}, {"title": "Approve"},
                         {"title": "Decline"}]},
            {"title": "Service plugins", "rows": plugins_rows, "empty": "No service plugin has asked yet.",
             "columns": [{"title": "Plugin"}, {"title": "Let on"}, {"title": "Let"}, {"title": "Stop"}]},
            {"title": "Kept data", "rows": kept, "empty": "No volume of Liminal's is left without its container.",
             "columns": [{"title": "Volume"}, {"title": "Service"}, {"title": "Target"}, {"title": "Size"},
                         {"title": "Made"}, {"title": "Forget"}]},
        ]
        if defined:
            tables.append({"title": "Yours to define", "rows": defined, "empty": "",
                           "columns": [{"title": "Target"}, {"title": "Setting"}, {"title": "Value"}, {"title": "Set"}],
                           "note": "Liminal picks none of these for you: every plan on a target waits until each is "
                                   "set."})
        accept = [{"name": n, "type": "accept", "title": title, "yes": yes, "words": words} for n, title, yes, words in (
            (ACCEPT_LAN, "Published to your network?", "Publish it", "Its ports are published on every address."),
            (ACCEPT_KEPT_SECRET, "A secret kept by the engine?", "Accept", "The engine keeps a secret it is handed."),
            (ACCEPT_DIFFERS, "Done differently?", "Accept the difference", "A part is done otherwise than asked."),
            (C.ACCEPT_BOOT, "Service mode?", "Accept", C.SERVICE_MODE_WORDS),
            (ACCEPT_NO_BACKUP, "No backup?", "Update without a backup", "No backup can be made first."),
            (ACCEPT_DATA, "Data deleted or replaced?", "Go on", "Data is deleted or put back: it cannot be undone."),
            *((n, f"{n[len('accept_'):].replace('_', ' ').capitalize()}?", "Accept", "Asked by this plugin's own plan.")
              for n in self.MORE_ACCEPTS))]
        # 1.97.0: accept_build is not a field of this form (its fields are approve_plan's arguments in order, and a
        # plugin's own come first): a plan that builds is approved through the platform's dialog, by approve_args
        forms = [
            {"id": "approve", "hook": C.APPROVE, "title": "Approve a plan", "submit": "Review",
             "fields": [{"name": "plan", "label": "Plan", "type": "fixed"}, *accept],
             "confirm": {"title": "Approve {plan}?", "words": "The plan is carried out by the plugin that asked for it, "
                         "once, within ten minutes: each second confirmation it needs is asked in turn.",
                         "yes": "Approve"}},
            {"id": "decline", "hook": C.DECLINE, "title": "Decline a plan",
             "fields": [{"name": "plan", "label": "Plan", "type": "fixed"}],
             "confirm": {"title": "Decline {plan}?", "words": "Nothing is done; the plan is forgotten.",
                         "yes": "Decline"}},
            {"id": "grant", "hook": C.GRANT, "title": "Let a service plugin use a target",
             "fields": [{"name": "plugin", "label": "Plugin", "type": "fixed"},
                        {"name": "target", "label": "Target", "type": "choice", "choices": targets}],
             "confirm": {"title": "Let {plugin} run its services on {target}?",
                         "words": "Kept through your login until you stop letting it. Each change it asks for is still "
                                  "a plan you approve.", "yes": "Let it"}},
            {"id": "revoke", "hook": C.REVOKE, "title": "Stop letting a service plugin use a target",
             "fields": [{"name": "plugin", "label": "Plugin", "type": "fixed"},
                        {"name": "target", "label": "Target", "type": "choice", "choices": targets}],
             "confirm": {"title": "Stop letting {plugin} plan on {target}?",
                         "words": "Its services there stay as they are.", "yes": "Stop letting it"}},
        ]
        if defined and C.SET_SETTING in getattr(self, "HOOKS", ()):
            forms.append(
            {"id": "setting", "hook": C.SET_SETTING, "title": "Define a setting of a target",
             "fields": [{"name": "target", "label": "Target", "type": "fixed"},
                        {"name": "setting", "label": "Setting", "type": "fixed"},
                        {"name": "value", "label": "Value", "type": "text"},
                        {"name": "service", "label": "Service (for a setting of one service)", "type": "text"},
                        {"name": "confirm", "type": "accept", "title": "Go on?", "yes": "Go on",
                         "words": "Asked when the plugin needs a second confirmation for it."}],
             "confirm": {"title": "Set {setting} on {target}?", "words": "Kept through your login; Liminal picks "
                         "none of these for you.", "yes": "Set it"}})
        forms += [
            {"id": "forget", "hook": C.FORGET_VOLUME, "title": "Forget a kept volume",
             "fields": [{"name": "target", "label": "Target", "type": "fixed"},
                        {"name": "volume", "label": "Volume", "type": "fixed"},
                        {"name": "accept_data", "type": "accept", "title": "Delete it for good?", "yes": "Delete it",
                         "words": "{volume} is deleted with everything it holds: this cannot be undone."}],
             "confirm": {"title": "Forget {volume} on {target}?", "words": "Its data is deleted.", "yes": "Forget it",
                         "danger": True}},
        ]
        return {"tables": tables, "forms": forms}

    # -- other plugins, asked through the app ---------------------------------------------------------------------------
    def ask_plugin(self, name: str, hook: str, *args):
        """Another plugin's hook asked through the app: the platform's ask(name, hook, args) or the frame's
        ask(name, hook, *args). Holds no lock while it asks."""
        app = self.app
        if app is None:
            raise Refusal(f"{self.name} is not attached: it asks no other plugin")
        import inspect

        try:
            spread = inspect.signature(app.ask).parameters.get("args")
        except (TypeError, ValueError):
            spread = None
        if spread is not None and spread.kind is inspect.Parameter.VAR_POSITIONAL:
            return app.ask(name, hook, *args)
        return app.ask(name, hook, list(args))

    def ask_others(self, hook: str, *args) -> list[tuple[str, object, BaseException | None]]:
        """Each other attached plugin whose hooks list `hook`, asked it with no lock held: [(name, answer, error)]."""
        app = self.app
        if app is None:
            return []
        try:
            faces = dict(app.plugins() or {})
        except Exception:  # noqa: BLE001 - an app that cannot list its plugins asks none
            return []
        out = []
        for name, face in faces.items():
            hooks = face.get("hooks") if isinstance(face, Mapping) else None
            if name == self.name or not hooks or hook not in hooks:
                continue
            try:
                out.append((name, self.ask_plugin(name, hook, *args), None))
            except Exception as e:  # noqa: BLE001 - one that refuses is left out, in its words
                out.append((name, None, e))
        return out


__all__ = ["ContainerHost", "Create", "Outside", "Runtime", "Cancelled"]
