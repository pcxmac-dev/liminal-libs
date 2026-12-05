"""Redaction at the source (D23 §3.9): a record is masked on the log thread before it is written, never on the caller's.

- **Values it knows**, registered in the process and never evicted: the secrets a Login hands out (any realization's
  `vector`, for a pair named like a secret: `secret_name`; never a plan variable, an option or an account name: the
  T37 review's H1), a session token a login client keeps, what secrets.get returns, the key-like values Settings.load
  reads, the IPC key file's text, the generated passwords a service is given. Each at least HIDE_MIN (8) characters;
  at most REGISTER_MOST values or REGISTER_BYTES in all (past that a value is not registered, a `warn` record says so
  once, and the shapes still apply). A registered value is masked wherever it appears, as PLACEHOLDER; one shorter
  than BOUNDED_BELOW (16) only where it stands alone (no letter or digit on either side), so a registered number is
  never found inside a longer one. A run of PREFIX_MIN (8) or more of a long value's first characters that ends the
  token it is in (a value cut by its caller, or by the record's caps) is masked too (the review's M3).
- **Shapes it knows** (letter case ignored): headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie,
  X-Api-Key, APCA-API-KEY-ID, APCA-API-SECRET-KEY anywhere in a line; any header whose name holds key, secret, token or
  password at a line's start); in URLs and forms apikey=, api_key=, key=, token=, password=, secret=, signature=,
  sig=, X-Amz-Signature=, X-Amz-Credential=, X-Amz-Security-Token=, *_password= and user:password@; quoted values under
  those names (Python's dict and keyword reprs, JSON text, `NAME="value"`); webhook URLs with their token in the path
  (Slack, Discord, Telegram); PEM blocks and Bearer tokens (the review's H2).
- **Fields by name**: password, passwd, pwd, secret, token, key, apikey, auth, authorization, cookie, credentials,
  names ending in _key, -key, _token, -token, _secret, -secret, _password (any case), and camelCase ones ending in Key,
  Token, Secret or Password, whatever their value.

The cases both redactors (this one, and the Rust one at T39) must pass are kept in corpus/redaction.json."""
from __future__ import annotations

import re
import threading

HIDE_MIN = 8  # a shorter value is never looked for inside text (the T37 review's H1; children.HIDE_MIN keeps its 4)
BOUNDED_BELOW = 16  # a value shorter than this is masked only where it stands alone
PREFIX_MIN = 8  # a cut run of a long value's first characters this long is masked
PREFIX_OF = 12  # (of a value at least this long)
PLACEHOLDER = "<the key kept for it>"  # children.PLACEHOLDER
REGISTER_MOST = 1024
REGISTER_BYTES = 64 * 1024
KEYISH = ("_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PASS", "_PASSWD", "_PWD", "_KEY_ID", "_CREDENTIALS")
# values a key-like variable may hold that are no secret, and would mask every such word in every record
NOT_SECRETS = frozenset({"none", "null", "true", "false", "demo", "test", "unset", "empty", "disabled", "changeme"})
# a pair or variable named like a secret (massive-account-api-key, LIMINAL_SMTP_PASSWORD, apca-api-key-id): its value
# is registered; anything else a login hands out (a plan, an option, an account name, a host) is not
_SECRET_NAME = re.compile(r"(?i)(?:^|[-_.])(?:api[-_]?key|key|key[-_]id|secret|token|password|passwd|pass|pwd|"
                          r"credentials?)$")
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+/=.~")

_lock = threading.Lock()
_values: set[str] = set()
_sorted: list[tuple[str, object]] = []  # the longest first: (value, its standing-alone pattern, or None)
_long: list[str] = []  # the values whose cut first characters are looked for
# 1.116.5 (the T37d review's M1): every value's first HEAD characters; a text holding none of them holds no value and no
# cut first characters of one, so neither is looked for (each value is at least HIDE_MIN long, each cut run PREFIX_MIN)
HEAD = min(HIDE_MIN, PREFIX_MIN)
_heads: tuple[str, ...] = ()
_generation = [0]  # 1.116.5: one more at each value registered (and at a reset): what masks a text now
_bytes = 0
_overflowed = [False]  # a value refused for the cap (said once, by the log thread)
_said_overflow = [False]


def secret_name(name) -> bool:
    """Whether a pair or a variable is named like a secret (its value is registered when a Login hands it out)."""
    return bool(_SECRET_NAME.search(str(name or "").strip()))


def register(value) -> bool:
    """`value` masked in every record from now on (True), never evicted; False when it is too short, already known,
    or past the register's cap. Never raises."""
    global _bytes, _sorted, _long, _heads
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
        _sorted = [(v, None if len(v) >= BOUNDED_BELOW else
                    re.compile(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])"))
                   for v in sorted(_values, key=len, reverse=True)]
        _long = [v for v, _ in _sorted if len(v) >= PREFIX_OF]
        _heads = tuple(sorted({v[:HEAD] for v in _values}))
        _generation[0] += 1
    return True


def register_variable(name: str, value) -> bool:
    """A variable's value registered when its name looks like a secret's (secret_name: KEYISH)."""
    if secret_name(name):
        return register(value)
    return False


def register_pair(name: str, value) -> bool:
    """What a Login hands out for the pair `name`, registered when the pair is named like a secret (H1)."""
    if secret_name(name):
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
    global _bytes, _sorted, _long, _heads
    with _lock:
        _values.clear()
        _sorted = []
        _long = []
        _heads = ()
        _generation[0] += 1
        _bytes = 0
        _overflowed[0] = _said_overflow[0] = False


def known() -> int:
    return len(_values)


def generation() -> int:
    """1.116.5 (the T37d review's M1): changes whenever what text() masks by value changes (a value registered, the
    register emptied), so that a text found unchanged by text() is known to be so still while it is the same."""
    return _generation[0]


# -- shapes ------------------------------------------------------------------------------------------------------------
_WORDS = r"(?:[\w-]*(?:key|secret|token|password|passwd)(?:[-_]id)?(?![\w-]))"
_HEADER_NAMES = r"(?:authorization|proxy-authorization|set-cookie|cookie|x-api-key|apca-api-key-id|apca-api-secret-key)"
_NAMES = rf"(?:{_HEADER_NAMES}|{_WORDS}|apikey|api_key|signature|key|pwd|auth|credentials?)"
_FORM_NAMES = (r"(?:apikey|api_key|key|token|password|passwd|pwd|secret|signature|sig|access_token|x-amz-signature|"
               r"x-amz-credential|x-amz-security-token|[\w-]*_key|[\w-]*_token|[\w-]*_secret|[\w-]*_password|"
               r"[\w-]*_passwd|[\w-]*_pass)")
_SHAPES = [
    # PEM blocks
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)", re.S), lambda m: PLACEHOLDER),
    # quoted values under a secret's name: Python's dict reprs ('X-Api-Key': 'v'), JSON text ("api_key": "v")
    (re.compile(rf"""(?i)(?P<q>['"])(?P<n>{_NAMES})(?P=q)(?P<sep>\s*:\s*)(?P<v>['"])(?:\\.|(?!(?P=v)).)*(?P=v)"""),
     lambda m: f"{m['q']}{m['n']}{m['q']}{m['sep']}{m['v']}{PLACEHOLDER}{m['v']}"),
    # name='value' and name="value": keyword and dataclass reprs, `export NAME="value"`
    (re.compile(rf"""(?i)(?<![\w-])(?P<n>{_NAMES})=(?P<v>['"])(?:\\.|(?!(?P=v)).)*(?P=v)"""),
     lambda m: f"{m['n']}={m['v']}{PLACEHOLDER}{m['v']}"),
    # Bearer (and Basic) credentials
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), lambda m: f"{m.group(1)} {PLACEHOLDER}"),
    # a header line: name: value (to the line's end)
    (re.compile(rf"(?im)^(\s*(?:{_HEADER_NAMES}|{_WORDS})\s*:[ \t]*)(?!{re.escape(PLACEHOLDER)})(\S.*)$"),
     lambda m: m.group(1) + PLACEHOLDER),
    # the named headers anywhere in a line: their value to a quote, `;`, `,` or the line's end
    (re.compile(rf"(?i)(?<![\w-])({_HEADER_NAMES}\s*[:=])(?![ \t]*{re.escape(PLACEHOLDER)})([ \t]*)[^'\"\r\n;,]+"),
     lambda m: m.group(1) + m.group(2) + PLACEHOLDER),
    # URLs and forms: name=value
    (re.compile(rf"(?i)([?&;\s,(]|^)({_FORM_NAMES}=)([^&\s#;,)\"']+)"),
     lambda m: m.group(1) + m.group(2) + (m.group(3) if m.group(3).startswith("<the") else PLACEHOLDER)),
    # user:password@ in a URL
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)"), lambda m: m.group(1) + PLACEHOLDER + m.group(3)),
    # webhook URLs whose path is their secret
    (re.compile(r"(?i)(hooks\.slack\.com/(?:services|workflows|triggers)/)[^\s'\"?#<>]+"),
     lambda m: m.group(1) + PLACEHOLDER),
    (re.compile(r"(?i)(discord(?:app)?\.com/api/webhooks/)[^\s'\"?#<>]+"), lambda m: m.group(1) + PLACEHOLDER),
    (re.compile(r"(?i)(api\.telegram\.org/(?:file/)?bot)[^\s/'\"?#<>]+"), lambda m: m.group(1) + PLACEHOLDER),
]
_FIELD = re.compile(r"(?i)^(?:password|passwd|pwd|secret|token|key|apikey|api_key|auth|authorization|"
                    r"proxy-authorization|cookie|set-cookie|credentials?|.*[_-]key|.*[_-]key[_-]id|.*[_-]token|"
                    r".*[_-]secret|.*[_-]password|.*[_-]passwd)$")
_FIELD_CAMEL = re.compile(r"^[a-z][A-Za-z0-9]*[a-z0-9](?:Key|Token|Secret|Password|KeyId)$")


def _cut_prefixes(out: str, long_: list[str] | None = None) -> str:
    """Runs of PREFIX_MIN or more of a long registered value's first characters that end the token they are in (the
    value cut by its caller, or by a cap) masked."""
    for v in (_long if long_ is None else long_):
        head = v[:PREFIX_MIN]
        i = out.find(head)
        while i != -1:
            j = i + PREFIX_MIN
            while j < len(out) and j - i < len(v) and out[j] == v[j - i]:
                j += 1
            if j >= len(out) or out[j] not in _TOKEN_CHARS:
                out = out[:i] + PLACEHOLDER + out[j:]
                i = out.find(head, i + len(PLACEHOLDER))
            else:
                i = out.find(head, i + 1)
    return out


# 1.116.5 (the T37d review's M1): what every shape's match holds (letter case ignored): a text of ASCII alone that holds
# none of them matches no shape, so none is looked for (a text with any other character is always looked through)
_SHAPE_WORDS = ("key", "secret", "token", "passw", "_pass", "pwd", "auth", "cookie", "sig", "credential", "bearer",
                "basic", "://", "-----begin", "slack.com", "discord", "telegram.org")


def _may_shape(out: str) -> bool:
    """Whether any shape may match `out` (_SHAPE_WORDS)."""
    return not out.isascii() or any(map(out.lower().__contains__, _SHAPE_WORDS))


def text(value: str) -> str:
    """`value` with every registered value and every known shape masked. 1.116.5 (the T37d review's M1: a kept
    container log goes through here a line at a time): the values are looked for only in a text holding one of their
    first HEAD characters, and the shapes only in one holding a word each needs (_SHAPE_WORDS); the same answer."""
    if not value:
        return value
    out = value
    sorted_, long_, heads = _sorted, _long, _heads  # (snapshots: each is replaced, never changed in place)
    if heads and any(map(out.__contains__, heads)):
        for known_value, alone in sorted_:
            if known_value in out:
                out = out.replace(known_value, PLACEHOLDER) if alone is None else alone.sub(PLACEHOLDER, out)
        if long_:
            out = _cut_prefixes(out, long_)
    if _may_shape(out):
        for pattern, repl in _SHAPES:
            out = pattern.sub(repl, out)
    return out


def field_hidden(name) -> bool:
    text_ = str(name or "")
    return bool(_FIELD.match(text_) or _FIELD_CAMEL.match(text_))


def _value(value):
    if isinstance(value, str):
        return text(value)
    if isinstance(value, list):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {k: (PLACEHOLDER if field_hidden(k) and v not in (None, "", True, False) else _value(v))
                for k, v in value.items()}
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
