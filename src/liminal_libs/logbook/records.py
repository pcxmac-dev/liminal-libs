"""One record (D23 §3.1): its keys in their order, the caps and their marks, safe values, the three times, the levels
(§3.5) and the text a record is shown as (§3.8).

The keys, in this order (the wire keeps a map's order): t, tz, mono, source, level, msg, target, seq, app, fields,
trace, user, src, exc. `t` is the wall clock in nanoseconds since 1970 (UTC), `tz` the writer's offset then (`-08:00`),
`mono` monotonic nanoseconds for durations (logs.record_time). A value longer than its cap is cut at a UTF-8 boundary
and marked (CUT_MARK), a token cut in two dropped whole (so no head of a key is kept: the T37 review's M3); a value
that cannot become JSON is written as its repr, cut; an object whose str or repr raises is `<unprintable TYPE>`; text
UTF-8 cannot hold (a lone surrogate: a non-UTF-8 Linux file name, a JSON string with one) keeps its code as backslash-u text (the
review's M1); a dict's or a dataclass's values under a secret's name are hidden before its repr is taken (H2).
Nothing here raises for a value it is given."""
from __future__ import annotations

import json
import math
import os
import re
from datetime import datetime, timedelta, timezone

LEVELS = ("trace", "debug", "info", "warn", "error", "fatal")
NUMBERS = {"trace": 5, "debug": 10, "info": 20, "warn": 30, "error": 40, "fatal": 50}
# Python's logging names and Rust's and mongod's, as §3.5's table maps them
_ALIASES = {"warning": "warn", "critical": "fatal", "exception": "error", "notset": "trace",
            "d1": "debug", "d2": "trace", "d3": "trace", "d4": "trace", "d5": "trace",
            "i": "info", "w": "warn", "e": "error", "f": "fatal", "d": "debug"}
ORDER = ("t", "tz", "mono", "source", "level", "msg", "target", "seq", "app", "fields", "trace", "user", "src", "exc")
CAPS = {"tz": 6, "source": 64, "msg": 8 * 1024, "target": 128, "app": 64, "user": 64, "src": 256, "exc": 16 * 1024}
FIELDS_MOST = 32  # keys
FIELDS_BYTES = 4 * 1024
RECORD_BYTES = 32 * 1024  # a whole record at the most
LIST_MOST = 16  # a field's list: its first items
CUT_MARK = " [cut]"  # what a cut value ends with


def level_of(level) -> str:
    """A level as ours: our names, Python's logging names and numbers (levelno, never the text), mongod's `s`."""
    if isinstance(level, bool):
        return "info"
    if isinstance(level, (int, float)):
        n = int(level)
        for name in reversed(LEVELS):
            if n >= NUMBERS[name]:
                return name
        return "trace"
    text = str(level or "").strip().lower()
    if text in NUMBERS:
        return text
    return _ALIASES.get(text, "info")


def number(level) -> int:
    return NUMBERS[level_of(level)]


_TOKEN_TAIL = re.compile(r"[A-Za-z0-9_+/=.~-]+$")
_TOKEN_BYTE = re.compile(rb"[A-Za-z0-9_+/=.~-]")
TOKEN_DROP_MOST = 256  # a cut token longer than this keeps its head (a blob, not a key)


def clean(text: str) -> str:
    """`text` as UTF-8 can hold it: a lone surrogate kept as its code in backslash-u text, the rest as it is."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8", "replace")


def cut(text: str, most: int) -> str:
    """`text` at most `most` bytes of UTF-8, cut at a character's boundary and marked; as it is when it fits. A token
    the cut falls inside is dropped whole (up to TOKEN_DROP_MOST characters)."""
    text = clean(text)
    data = text.encode("utf-8")
    if len(data) <= most:
        return text
    keep = max(0, most - len(CUT_MARK))
    kept = data[:keep].decode("utf-8", "ignore")
    if _TOKEN_BYTE.match(data[keep:keep + 1]):
        m = _TOKEN_TAIL.search(kept)
        if m and m.start() > 0 and len(kept) - m.start() <= TOKEN_DROP_MOST:
            kept = kept[:m.start()]
    return kept + CUT_MARK


def text_of(value) -> str:
    """`str(value)`, or `<unprintable TYPE>` when its str raises; as UTF-8 can hold it (clean)."""
    if isinstance(value, str):
        return clean(value)
    try:
        return clean(str(value))
    except Exception:  # noqa: BLE001 - a value that cannot say itself
        return f"<unprintable {type(value).__name__}>"


def _repr(value) -> str:
    try:
        return repr(value)
    except Exception:  # noqa: BLE001
        return f"<unprintable {type(value).__name__}>"


def _hidden_repr(value) -> str | None:
    """A dict's (any mapping's) or a dataclass's repr with the values under a secret's name hidden (redact.field_hidden),
    one level down; None for anything else."""
    import dataclasses
    from collections.abc import Mapping

    from . import redact

    def one(k, v) -> str:
        hide = redact.field_hidden(text_of(k)) and v not in (None, "", True, False)
        return repr(redact.PLACEHOLDER) if hide else _repr(v)

    try:
        if isinstance(value, Mapping):
            items = list(value.items())
            body = ", ".join(f"{_repr(k)}: {one(k, v)}" for k, v in items[:64])
            return "{" + body + (", ..." if len(items) > 64 else "") + "}"
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            body = ", ".join(f"{f.name}={one(f.name, getattr(value, f.name, None))}"
                             for f in dataclasses.fields(value) if f.repr)
            return f"{type(value).__name__}({body})"
    except Exception:  # noqa: BLE001 - the plain repr then (the shapes still apply)
        return None
    return None


def safe(value, depth: int = 0):
    """A field's value as JSON can hold it: text, numbers (finite), booleans, None and short lists as they are;
    anything else its repr, cut (a dict's or a dataclass's with its secret-named values hidden)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -(2 ** 63) <= value < 2 ** 64 else cut(_repr(value), 256)
    if isinstance(value, float):
        return value if math.isfinite(value) else _repr(value)
    if isinstance(value, str):
        return cut(value, FIELDS_BYTES // 2)
    if isinstance(value, (list, tuple)) and depth == 0:
        return [safe(v, 1) for v in list(value)[:LIST_MOST]]
    hidden = _hidden_repr(value)
    return cut(hidden if hidden is not None else _repr(value), 512)


def safe_fields(fields) -> dict | None:
    """Fields kept: at most FIELDS_MOST keys and FIELDS_BYTES of JSON, each value made safe; None when there are none."""
    if not fields:
        return None
    out: dict = {}
    size = 2
    try:
        items = list(dict(fields).items())
    except Exception:  # noqa: BLE001 - fields that cannot be read: none
        return None
    for key, value in items:
        if len(out) >= FIELDS_MOST:
            out["cut"] = True
            break
        k = cut(text_of(key), 64)
        v = safe(value)
        piece = len(json.dumps({k: v}, ensure_ascii=False, default=str).encode("utf-8"))
        if size + piece > FIELDS_BYTES:
            out["cut"] = True
            break
        out[k] = v
        size += piece
    return out or None


def ordered(rec: dict) -> dict:
    """A record's keys in their order (ORDER), empty ones left out."""
    return {k: rec[k] for k in ORDER if rec.get(k) not in (None, "", {})}


def make(source: str, level, msg, *, times: dict, target=None, app=None, fields=None, trace=None, user=None,
         src=None, exc=None) -> dict:
    """A record (without its `seq`, which the log thread gives), every value capped and made safe."""
    rec = {"t": int(times["t"]), "tz": cut(text_of(times.get("tz") or ""), CAPS["tz"]), "mono": int(times["mono"]),
           "source": cut(text_of(source), CAPS["source"]), "level": level_of(level),
           "msg": cut(text_of(msg), CAPS["msg"])}
    if target:
        rec["target"] = cut(text_of(target), CAPS["target"])
    if app:
        rec["app"] = cut(text_of(app), CAPS["app"])
    f = safe_fields(fields)
    if f:
        rec["fields"] = f
    if trace:
        rec["trace"] = {k: cut(text_of(v), 32) for k, v in dict(trace).items() if k in ("id", "span", "parent")}
    if user:
        rec["user"] = cut(text_of(user), CAPS["user"])
    if src:
        rec["src"] = cut(text_of(src), CAPS["src"])
    if exc:
        rec["exc"] = cut(text_of(exc), CAPS["exc"])
    return rec


def dumps(rec: dict) -> str:
    """A record as its line (no line feed): JSON in its keys' order, at most RECORD_BYTES (the message cut further
    when the whole would be larger)."""
    rec = ordered(rec)
    try:
        text = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), allow_nan=False, default=str)
    except (TypeError, ValueError):
        rec = {k: (v if k != "fields" else {kk: _repr(vv) for kk, vv in v.items()}) for k, v in rec.items()}
        text = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(text.encode("utf-8", "replace")) > RECORD_BYTES:
        rec.pop("exc", None)
        rec["msg"] = cut(rec.get("msg", ""), 1024)
        text = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
    return text


def json_end(times: dict, seq: int, dropped: int) -> str:
    """The `end` line a graceful end writes last: {"end": {"t", "tz", "seq", "dropped"}}."""
    return json.dumps({"end": {"t": int(times["t"]), "tz": times.get("tz") or "", "seq": int(seq),
                               "dropped": int(dropped)}}, separators=(",", ":"))


# -- times -------------------------------------------------------------------------------------------------------------
def local_time(t: int, tz: str) -> datetime:
    """A record's time as the writer's local time: `t` (ns since 1970, UTC) at offset `tz` (`-08:00`)."""
    try:
        sign = -1 if tz[:1] == "-" else 1
        hours, minutes = int(tz[1:3]), int(tz[4:6])
        zone = timezone(sign * timedelta(hours=hours, minutes=minutes))
    except (ValueError, IndexError, TypeError):
        zone = timezone.utc
    seconds, ns = divmod(int(t), 1_000_000_000)
    return datetime.fromtimestamp(seconds, zone).replace(microsecond=ns // 1000)


def stamp_of(rec: dict) -> str:
    """A record's start as logs.line writes it: local time with microseconds and the writer's offset."""
    try:
        return local_time(rec["t"], rec.get("tz") or "+00:00").isoformat(timespec="microseconds")
    except (KeyError, OverflowError, OSError, ValueError, TypeError):
        return "????-??-??T??:??:??.??????+00:00"


# -- the text a record is shown as (§3.8) ------------------------------------------------------------------------------
_BIDI = re.compile("[‪-‮⁦-⁩]")
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")  # C0 but tab and line feed, DEL, C1


def shown(text: str) -> str:
    """Untrusted text made safe to show: control characters (ANSI and OSC sequences with them) as `\\x..`, the
    bidirectional controls removed, further lines indented by two spaces so a newline never forges a dated line."""
    text = text_of(text).replace("\r\n", "\n").replace("\r", "\n")
    text = _BIDI.sub("", text)
    text = _CONTROL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    return text.replace("\n", "\n  ")


def line(rec: dict, pid: int | None = None, levels: bool = True) -> str:
    """A record as one line: `<local stamp> [pid N source] LEVEL msg {k=v ...} trace8`. `levels` False: the level
    word only when it is not info (the apps' panels, which showed lines without one before D23)."""
    level = level_of(rec.get("level"))
    head = f"{stamp_of(rec)} [pid {os.getpid() if pid is None else int(pid)} {shown(rec.get('source') or '?')}]"
    word = f" {level.upper()}" if levels or level != "info" else ""
    text = f"{head}{word} {shown(rec.get('msg') or '')}"
    fields = rec.get("fields")
    if isinstance(fields, dict) and fields:
        text += " {" + " ".join(f"{shown(k)}={shown(text_of(v))}" for k, v in fields.items()) + "}"
    trace = rec.get("trace")
    if isinstance(trace, dict) and trace.get("id"):
        text += f" ~{shown(trace['id'])[:8]}"
    if rec.get("exc"):
        text += "\n  " + shown(rec["exc"])
    return text
