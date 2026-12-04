"""Redaction at the source (D23 §3.9): a record is masked on the log thread before it is written, never on the caller's.

- **Values it knows**, registered in the process and never evicted: what a Login hands out (EnvironmentLogin.vector),
  what secrets.get returns, the key-like values Settings.load reads, the IPC key file's text. Each at least HIDE_MIN (4)
  characters; at most REGISTER_MOST values or REGISTER_BYTES in all (past that a value is not registered, a `warn`
  record says so once, and the shapes still apply). A registered value is masked wherever it appears, as PLACEHOLDER.
- **Shapes it knows** (letter case ignored): headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie,
  X-Api-Key, APCA-API-KEY-ID, APCA-API-SECRET-KEY, any header whose name holds key, secret, token or password); in URLs
  and forms apikey=, api_key=, key=, token=, password=, secret=, signature= and user:password@; JSON text holding those
  names; PEM blocks and Bearer tokens.
- **Fields by name** (letter case ignored): password, secret, token, key, apikey, and names ending in _key, _token or
  _secret, whatever their value.

The cases both redactors (this one, and the Rust one at T39) must pass are kept in corpus/redaction.json."""
from __future__ import annotations

import re
import threading

HIDE_MIN = 4  # children.HIDE_MIN: a shorter value is never looked for inside text
PLACEHOLDER = "<the key kept for it>"  # children.PLACEHOLDER
REGISTER_MOST = 1024
REGISTER_BYTES = 64 * 1024
KEYISH = ("_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PASS")  # a variable whose value is registered (Settings.load)
# values a key-like variable may hold that are no secret, and would mask every such word in every record
NOT_SECRETS = frozenset({"none", "null", "true", "false", "demo", "test", "unset", "empty"})

_lock = threading.Lock()
_values: set[str] = set()
_sorted: list[str] = []  # the longest first
_bytes = 0
_overflowed = [False]  # a value refused for the cap (said once, by the log thread)
_said_overflow = [False]


def register(value) -> bool:
    """`value` masked in every record from now on (True), never evicted; False when it is too short, already known,
    or past the register's cap. Never raises."""
    global _bytes, _sorted
    try:
        value = str(value or "")
    except Exception:  # noqa: BLE001
        return False
    value = value.strip()
    if len(value) < HIDE_MIN or value.lower() in NOT_SECRETS:
        return False
    with _lock:
        if value in _values:
            return False
        size = len(value.encode("utf-8", "replace"))
        if len(_values) >= REGISTER_MOST or _bytes + size > REGISTER_BYTES:
            _overflowed[0] = True
            return False
        _values.add(value)
        _bytes += size
        _sorted = sorted(_values, key=len, reverse=True)
    return True


def register_variable(name: str, value) -> bool:
    """A variable's value registered when its name looks like a key's (KEYISH)."""
    upper = str(name or "").upper()
    if upper.endswith(KEYISH):
        return register(value)
    return False


def overflow_unsaid() -> bool:
    """Whether a value was refused for the cap and that is not said yet (then it is, once: True once)."""
    with _lock:
        if _overflowed[0] and not _said_overflow[0]:
            _said_overflow[0] = True
            return True
    return False


def reset() -> None:
    """The register emptied (tests only)."""
    global _bytes, _sorted
    with _lock:
        _values.clear()
        _sorted = []
        _bytes = 0
        _overflowed[0] = _said_overflow[0] = False


def known() -> int:
    return len(_values)


# -- shapes ------------------------------------------------------------------------------------------------------------
_WORDS = r"(?:[\w-]*(?:key|secret|token|password)(?:[-_]id)?(?![\w-]))"
_HEADER_NAMES = r"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|apca-api-key-id|apca-api-secret-key)"
_SHAPES = [
    # PEM blocks
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)", re.S), lambda m: PLACEHOLDER),
    # Bearer (and Basic) credentials
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), lambda m: f"{m.group(1)} {PLACEHOLDER}"),
    # a header line: name: value (to the line's end)
    (re.compile(rf"(?im)^(\s*(?:{_HEADER_NAMES}|{_WORDS})\s*:[ \t]*)(\S.*)$"), lambda m: m.group(1) + PLACEHOLDER),
    # JSON text: "name": "value"
    (re.compile(rf'(?i)("(?:{_WORDS}|apikey|api_key|signature|key)"\s*:\s*)"(?:[^"\\]|\\.)*"'),
     lambda m: m.group(1) + f'"{PLACEHOLDER}"'),
    # URLs and forms: name=value
    (re.compile(r"(?i)([?&;\s,(]|^)((?:apikey|api_key|key|token|password|secret|signature|access_token|[\w-]*_key|"
                r"[\w-]*_token|[\w-]*_secret)=)([^&\s#;,)\"']+)"),
     lambda m: m.group(1) + m.group(2) + PLACEHOLDER),
    # user:password@ in a URL
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)"), lambda m: m.group(1) + PLACEHOLDER + m.group(3)),
]
_FIELD = re.compile(r"(?i)^(?:password|secret|token|key|apikey|api_key|.*_key|.*_token|.*_secret)$")


def text(value: str) -> str:
    """`value` with every registered value and every known shape masked."""
    if not value:
        return value
    out = value
    for known_value in _sorted:  # (a snapshot: the list is replaced, never changed in place)
        if known_value in out:
            out = out.replace(known_value, PLACEHOLDER)
    for pattern, repl in _SHAPES:
        out = pattern.sub(repl, out)
    return out


def field_hidden(name) -> bool:
    return bool(_FIELD.match(str(name or "")))


def _value(value):
    if isinstance(value, str):
        return text(value)
    if isinstance(value, list):
        return [_value(v) for v in value]
    return value


def record(rec: dict) -> dict:
    """A record masked: its msg, exc, target and src; its fields' values (a field named like a key whatever its
    value). Returns the same dict, changed."""
    for key in ("msg", "exc", "target", "src"):
        v = rec.get(key)
        if isinstance(v, str) and v:
            rec[key] = text(v)
    fields = rec.get("fields")
    if isinstance(fields, dict):
        rec["fields"] = {k: (PLACEHOLDER if field_hidden(k) and v not in (None, "", True, False) else _value(v))
                         for k, v in fields.items()}
    return rec
