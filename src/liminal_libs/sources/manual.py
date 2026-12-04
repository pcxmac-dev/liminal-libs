"""Manual downloads (plugin API 2.5, liminal-libs 1.114.0): a feed whose source forbids automated collection.

The user, 2026-12-03: "in the case where downloading automatically is forbidden, allow for the plugin tab, to either
download them manually, or to proxy to a browser to allow manually downloading, and then searching the computer for
the recent download". B3's terms forbid automated collection ("vedada a coleta automatizada"), and there is no other
source of its COTAHIST files. So such a feed declares it (`FeedPlugin.manual`, a ManualDownloads: why, the terms'
links, the page its files are listed on, the plugin's files database they land under, and each kind of file it takes:
a name pattern, the name it lands under, the address the person opens, the days it covers, its caps), and then:

  - nothing is downloaded automatically, ever: its source holds a ManualClient, which refuses every request in words
    before anything is sent (errors.ManualOnly; the collector stops a run on it without a strike);
  - its page lists the files it wants and does not hold (`wanted`: the plugin's `wanted` hook, newest first, capped),
    each a plain link the person opens in their own browser: the browser downloads it, Liminal fetches nothing;
  - "Find my downloads" looks in the person's download folders (liminal_libs.downloads: one level, recent files, its
    names, nothing opened), and the person picks which to import; or they give a file by its path;
  - an import (`import_found`, `import_path`) copies the file (never moves, renames, writes or deletes the person's
    file) into where the plugin's own files are (its files database, `where`, and the kind's `folder`), checks the
    copy (the zip's guards, `open_archive`, then the plugin's own checks, its `check_file` hook) and only then puts it
    in place, under the feed's claim (a run reading its files is never changed under), and notes it in the main
    file's kv (`manual:<feed>`: canonical names, spans, sizes, sha256 and times; never a path or the person's own
    name for the file);
  - its run reads only what was imported: the source says which spans it holds (DataSource.held_spans: `day_runs`,
    `runs_ms`), the collector asks only those and leaves the rest as gaps for a later run, and a file imported after
    a symbol's last sync makes it due (DataSource.held_since). The integrator's pass holds its run only when an import
    waits to be read (`awaiting_load`).

`view` is the page's part (GET /api/plugins/manual), `entry` what the Plugins view's entry carries. Nothing here sends
anything over a network.
"""
from __future__ import annotations

import errno
import functools
import hashlib
import json
import os
import re
import secrets
import shutil
import time
import zipfile
import zlib
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Mapping

from .. import downloads, layout, mounts
from ..downloads import Refused  # noqa: F401 - the page's refusal, importable from here
from ..errors import ManualOnly, SourceError
from ..logbook import CURRENT
from .apis import Link

RECENT_DAYS = downloads.RECENT_DAYS  # a search's default: files changed in the last week
RECENT_CHOICES = (7, 30, 90)
WANTED_MAX = 32  # files the page lists (the rest counted)
LEDGER = "manual:{feed}"  # the main file's kv: the imports, newest first
# 1.114.1: the main file's kv: the import (the ledger's `last`) the feed's directory listings were last read after
DIRECTORY_MARK = "manual-directory:{feed}"
# 1.114.1: the main file's kv: when (UTC) the feed's latest run through all its watched symbols began, kept once it went
# through (collector.Collector.run): what a listing watched since, or a held session published since, is weighed against
FULL_RUN_MARK = "manual-run:{feed}"
LEDGER_KEEP = 50
MAX_MEMBERS = 2  # entries a zip may hold (one text file; a folder entry at most)
CD_MAX = 16 << 10  # a zip's central directory's bytes at most (its one or two entries take a few hundred)
MAX_RATIO = 100  # a member's unpacked size to its packed, at most (a real COTAHIST's is about 7 to 15)
LINE_MAX = 512  # a record line at most (bytes; B3's is 245 and its CRLF)
STALE_PART_S = 86_400  # an import's part file left this long is an import that died: swept
CHUNK = 1 << 20
ROOM_FACTOR = 3  # the disk must have this many times the file's size free
PART_MARK = ".import-"
_RENAMED = re.compile(r"\s?\(\d{1,3}\)(?=\.[^.]+$)")  # a browser's " (1)" or "(2)" before the extension
disk_usage = shutil.disk_usage  # (a test's stand-in)


@dataclass(frozen=True)
class FileKind:
    """One kind of file a manual feed takes. `pattern` is fullmatched (IGNORECASE, ASCII) against a name with a
    browser's renaming taken off, its named groups digits; `canonical` the name it lands under and `url` the address
    the person opens, each str.format(**groups); `span(groups)` the days it covers (None: no such file, 31022026);
    `folder` where under the plugin's files database it lands ("daily/"; "" its own folder); `max_bytes` the file at
    most, `max_unpacked` what its archive may unpack to (0: not an archive)."""
    name: str
    title: str
    pattern: str
    canonical: str
    url: str
    span: Callable[[Mapping[str, str]], "tuple[date, date] | None"]
    folder: str = ""
    max_bytes: int = 256 << 20
    max_unpacked: int = 0


@dataclass(frozen=True)
class ManualDownloads:
    """A feed's declaration that its source forbids automated collection (FeedPlugin.manual): why, in the terms' own
    words (`reason`), the terms (`terms`, Links of kind "terms"), the page the files are listed on (`page`), the
    plugin's files Database they land under (`where`, one of its databases with engine "files"), its kinds."""
    reason: str
    terms: tuple
    page: Link
    where: str
    kinds: tuple


@dataclass(frozen=True)
class Wanted:
    kind: str
    name: str
    url: str
    first: date
    last: date
    why: str


@dataclass(frozen=True)
class Held:
    kind: str
    name: str
    path: Path
    bytes: int
    mtime: float
    first: date
    last: date


@dataclass(frozen=True)
class Checked:
    """A file's checks passed (FeedPlugin.check_file): the days it holds, its records and those kept, in words; and
    the side files the check made beside the part (`extras`: (path, its final plain name): B3's year index)."""
    first: date
    last: date
    records: int
    kept: int
    words: str = ""
    extras: tuple = field(default_factory=tuple)


@dataclass(frozen=True)
class Imported:
    """An import's record: never a path, never the person's own name for the file."""
    name: str
    kind: str
    bytes: int
    sha256: str
    first: date
    last: date
    records: int
    kept: int
    replaced: bool
    same: bool
    at: str

    def as_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "bytes": self.bytes, "sha256": self.sha256,
                "first": self.first.isoformat(), "last": self.last.isoformat(), "records": self.records,
                "kept": self.kept, "replaced": self.replaced, "same": self.same, "at": self.at}


class ManualClient:
    """The client a manual-only feed's source holds (its build makes one): it refuses every request in words
    (errors.ManualOnly) before anything is sent. No session, no socket; requests_made stays 0."""

    def __init__(self, feed: str, reason: str):
        self.feed, self.reason = feed, reason
        self.requests_made = 0
        self.request_budget = None
        self.limits_seen: dict = {}
        self.last_headers: dict = {}
        self.base_url = ""

    def _refuse(self, *args, **kwargs):
        raise ManualOnly(self.feed, self.reason)

    get = get_bytes = post = text = _refuse


# -- the declaration --------------------------------------------------------------------------------------------------

def declared(plugin) -> ManualDownloads | None:
    m = getattr(plugin, "manual", None)
    return m if isinstance(m, ManualDownloads) else None


def entry(plugin) -> dict | None:
    """What the Plugins view's entry carries (cheap: nothing read)."""
    m = declared(plugin)
    if m is None:
        return None
    return {"reason": m.reason, "terms": [{"title": t.title, "url": t.url} for t in m.terms],
            "page": {"title": m.page.title, "url": m.page.url},
            "kinds": [{"name": k.name, "title": k.title} for k in m.kinds]}


@functools.lru_cache(maxsize=64)
def _compiled(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


def match(manual: ManualDownloads, name) -> "tuple[FileKind, dict[str, str]] | None":
    """The kind a file's name is and its groups, a browser's renaming (" (1)", "(2)") taken off; None for any other
    name, and for one holding a path."""
    if not isinstance(name, str) or not name or any(c in name for c in "/\\\0") or len(name) > 255:
        return None
    base = _RENAMED.sub("", name, count=1)
    for kind in manual.kinds:
        m = _compiled(kind.pattern).fullmatch(base)
        if m:
            fields = {k: v for k, v in m.groupdict().items() if v is not None}
            if all(v.isascii() and v.isdigit() for v in fields.values()):
                return kind, fields
    return None


def canonical(kind: FileKind, fields: Mapping[str, str]) -> str:
    """The name a file lands under, made of its groups alone (digits): it can never hold a path."""
    name = kind.canonical.format(**fields)
    if Path(name).name != name or any(c in name for c in "/\\:\0") or name in (".", ".."):
        raise Refused(f"{kind.name}: its name {name!r} is not a plain name", 422)
    return name


def url_of(kind: FileKind, fields: Mapping[str, str]) -> str:
    return kind.url.format(**fields)


def landing(manual: ManualDownloads, kind: FileKind, settings) -> Path | None:
    """Where a kind's files land: the plugin's files database and the kind's folder; None for a database in memory."""
    base = layout.locate(manual.where, settings.db_path)
    if base is None:
        return None
    return base / kind.folder if kind.folder else base


def held(manual: ManualDownloads, settings) -> list[Held]:
    """The files held, of each kind: one level of its folder, only names equal to their canonical names (part files
    and anything else left out), oldest first."""
    out: list[Held] = []
    for kind in manual.kinds:
        folder = landing(manual, kind, settings)
        if folder is None or not folder.is_dir():
            continue
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            found = match(manual, e.name)
            if found is None or found[0].name != kind.name:
                continue
            try:
                if canonical(kind, found[1]) != e.name:
                    continue
            except Refused:
                continue
            span = kind.span(found[1])
            if span is None:
                continue
            st = e.stat(follow_symlinks=False)
            out.append(Held(kind.name, e.name, Path(e.path), int(st.st_size), float(st.st_mtime), span[0], span[1]))
    out.sort(key=lambda h: (h.first, h.kind))
    return out


def stored_through(store, feed: str) -> date | None:
    """The newest day bar the feed stores for its watched listings; None when it stores none (or cannot say)."""
    try:
        watched = [w["ticker"] for w in store.watchlist(feed) if w.get("asset", "stock") == "stock"]
        if not watched:
            return None
        holders = {k: [f for f in v if f == feed] for k, v in store.series_holders().items()}
        newest = store.newest_many(watched, "day", holders)
    except Exception:  # noqa: BLE001 - a courtesy for the list of files wanted: none then
        return None
    ends = [v[1] for v in newest.values() if v]
    if not ends:
        return None
    from ..sessions import ET

    return datetime.fromtimestamp(max(ends) / 1000, ET).date()


def wanted(plugin, settings, store, today: date | None = None) -> tuple[list[Wanted], int]:
    """The files the feed wants and does not hold (its `wanted` hook), newest first, at most WANTED_MAX; and how many
    more."""
    m = declared(plugin)
    if m is None:
        return [], 0
    today = today or date.today()
    items = list(plugin.wanted(settings, held(m, settings), today, stored_through(store, plugin.name)
                               if store is not None else None))
    return items[:WANTED_MAX], max(0, len(items) - WANTED_MAX)


def can_import(settings, manual: ManualDownloads) -> str:
    """Why nothing can be imported here, in words; "" when it can."""
    from ..storage.common import read_only

    if getattr(settings, "read_only", False) or read_only():
        return "this copy of the app reads only (LIMINAL_READONLY): nothing is imported here"
    base = layout.locate(manual.where, settings.db_path)
    if base is None:
        return "the database is in memory here: there is no folder to import into"
    try:
        if mounts.foreign(base):
            return "the data folder is on another system's drive: import it from that system"
    except Exception:  # noqa: BLE001 - a mount table that cannot be read: as here
        pass
    return ""


# -- the zip's guards -------------------------------------------------------------------------------------------------

_DRIVE = re.compile(r"^[A-Za-z]:")


def _directory(source) -> None:
    """The zip's end record read before zipfile reads the central directory it points to (zipfile reads all of it
    into memory and makes an entry of each record, whatever MAX_MEMBERS says after): more than MAX_MEMBERS entries,
    or a directory over CD_MAX bytes, is Refused here, so a file of millions of entries costs nothing. The record is
    read by zipfile's own reader (zipfile._EndRecData, the numbers ZipFile then uses); a Python without it, or a file
    whose end record cannot be read, is left to ZipFile (which refuses what it cannot read)."""
    end = getattr(zipfile, "_EndRecData", None)
    if end is None:
        return
    if isinstance(source, (str, os.PathLike)):
        f, at = open(source, "rb"), None
    else:
        f, at = source, source.tell()
    try:
        rec = end(f)
    except Exception:  # noqa: BLE001 - an end record that cannot be read: ZipFile says why itself
        rec = None
    finally:
        if at is None:
            f.close()
        else:
            f.seek(at)
    if not rec:
        return
    entries, size = int(rec[4]), int(rec[5])  # _ECD_ENTRIES_TOTAL, _ECD_SIZE
    if entries > MAX_MEMBERS:
        raise Refused(f"the zip holds {entries:,} entries: its file holds one text file", 422)
    if size > CD_MAX:
        raise Refused(f"the zip's directory takes {size:,} bytes, more than {CD_MAX:,}: not its file", 422)


def open_archive(path, kind: FileKind) -> tuple[zipfile.ZipFile, zipfile.ZipInfo]:
    """A copy's zip opened with its guards: its end record first (_directory: at most MAX_MEMBERS entries in a
    directory of at most CD_MAX bytes, before ZipFile reads it), a zip of at most MAX_MEMBERS entries and exactly one
    .TXT member, no member named with a path (/, \\, .., :, a drive), not encrypted, stored or deflated, its declared
    size within the kind's cap and at most MAX_RATIO times its packed size. Nothing is extracted. Refused, in words, on
    any failure."""
    try:
        _directory(path)
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise Refused(f"not a zip ({e})", 422) from None
    except OSError as e:
        raise Refused(f"the file cannot be read ({type(e).__name__})", 422) from None
    try:
        infos = z.infolist()
        if not infos:
            raise Refused("an empty zip", 422)
        if len(infos) > MAX_MEMBERS:
            raise Refused(f"the zip holds {len(infos)} entries: its file holds one text file", 422)
        for i in infos:
            n = i.filename
            if (not n or "/" in n or "\\" in n or ".." in n or ":" in n or n.startswith(("/", "\\"))
                    or _DRIVE.match(n)):
                raise Refused(f"the zip names a member with a path ({n[:60]!r}): not its file", 422)
        texts = [i for i in infos if i.filename.upper().endswith(".TXT")]
        if len(texts) != 1:
            raise Refused(f"the zip holds {len(texts)} text files: its file holds one", 422)
        info = texts[0]
        if info.flag_bits & 0x1:
            raise Refused("the zip's member is encrypted: not its file", 422)
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise Refused(f"the zip's member is packed in a way its files never are ({info.compress_type})", 422)
        cap = kind.max_unpacked or kind.max_bytes
        if info.file_size > cap:
            raise Refused(f"the zip says it unpacks to {info.file_size:,} bytes, more than {cap:,}: not its file", 413)
        if info.file_size and (info.compress_size <= 0 or info.file_size / info.compress_size > MAX_RATIO):
            raise Refused(f"the zip's member unpacks to more than {MAX_RATIO} times its size: refused (a zip bomb?)",
                          413)
        return z, info
    except BaseException:
        z.close()
        raise


class _Capped:
    """A stream read through a cap: past `cap` bytes it is Refused (413), whatever the zip's header said; data that
    cannot be unpacked (zlib.error, a CRC that does not match, a stream cut short) is Refused (422), never zlib's
    error."""

    def __init__(self, stream, cap: int):
        self.stream, self.cap, self.read_bytes = stream, int(cap), 0

    def _count(self, data: bytes) -> bytes:
        self.read_bytes += len(data)
        if self.read_bytes > self.cap:
            raise Refused(f"the file unpacks to more than {self.cap:,} bytes, more than it said: refused", 413)
        return data

    def read(self, n: int = -1) -> bytes:
        try:
            data = self.stream.read(n)
        except (zlib.error, zipfile.BadZipFile, EOFError) as e:
            raise Refused(f"the zip's data is damaged ({type(e).__name__}: {str(e)[:120]}): not its file", 422) from None
        return self._count(data)

    def readline(self, limit: int = -1) -> bytes:
        try:
            data = self.stream.readline(limit)
        except (zlib.error, zipfile.BadZipFile, EOFError) as e:
            raise Refused(f"the zip's data is damaged ({type(e).__name__}: {str(e)[:120]}): not its file", 422) from None
        return self._count(data)

    def __iter__(self):
        return records(self)

    def close(self) -> None:
        self.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def capped(stream, cap: int) -> _Capped:
    return _Capped(stream, cap)


def records(stream, limit: int = LINE_MAX) -> Iterator[bytes]:
    """A text's lines, each read with readline(limit + 1): a longer line is Refused (422), so a member with no line
    ends never fills memory."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit:
            raise Refused(f"a line longer than {limit} bytes: not its file", 422)
        yield line


# -- the ledger -------------------------------------------------------------------------------------------------------

def _key(feed: str) -> str:
    return LEDGER.format(feed=feed)


def ledger(store, feed: str) -> dict:
    d = store.kv_json(_key(feed), {})
    if not isinstance(d.get("imports"), list):
        d["imports"] = []
    return d


def note_import(store, feed: str, imp: Imported) -> None:
    d = ledger(store, feed)
    d["imports"] = [imp.as_dict(), *d["imports"]][:LEDGER_KEEP]
    d["last"] = imp.at
    store.kv_set(_key(feed), json.dumps(d))


def _when(text) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def directory_due(store, feed: str) -> str | None:
    """The ledger's latest import (its `last`) when the feed's directory listings were not read from its files since
    (1.114.1); None when nothing was imported or they were. A manual feed's listings come from the files imported, so
    its run reads them again as soon as a file lands (collector.manual_directory), not once a day on a request budget."""
    last = ledger(store, feed).get("last")
    if not last or store.kv_get(DIRECTORY_MARK.format(feed=feed)) == str(last):
        return None
    return str(last)


def directory_listed(store, feed: str, last: str) -> None:
    """The feed's directory listings read after the import `last` (directory_due's answer)."""
    store.kv_set(DIRECTORY_MARK.format(feed=feed), str(last))


def full_run_began(store, feed: str, at: datetime) -> None:
    """The feed's run through all its watched symbols that began at `at` went through (collector.Collector.run)."""
    store.kv_set(FULL_RUN_MARK.format(feed=feed), at.astimezone(timezone.utc).isoformat(timespec="seconds"))


def newest_held_day(store, feed: str) -> date | None:
    """The newest session any import the ledger keeps holds (its `last` day); None when it keeps none."""
    days = []
    for imp in ledger(store, feed)["imports"]:
        try:
            days.append(date.fromisoformat(str(imp.get("last"))))
        except (AttributeError, TypeError, ValueError):
            continue
    return max(days, default=None)


def _tier(feed: str):
    """The feed's fixed plan (FeedPlugin.tier), else a plan of its name (freshness: end of day where none says)."""
    from ..config import Tier
    from .registry import providers

    tier = getattr(providers().get(feed), "tier", None)
    return tier if tier is not None else Tier(feed, requests_per_minute=None, history_years=None)


def _published(feed: str, tier, at: datetime, exchange: str | None) -> date | None:
    """The newest session the feed's plan has published by `at` (freshness.expected, as the collector judges it)."""
    from .. import freshness

    latest = freshness.expected(freshness.hours(feed, "stock"), tier, at, exchange).latest
    return latest.astimezone(freshness.ET).date() if latest is not None else None


def watch_due(store, feed: str, now: datetime | None = None, tier=None) -> str | None:
    """Why the feed's run is due for what it holds already, in words; None when it is not (1.114.1). Its files serve
    every listing, so with nothing new imported its run is still due for:

      - a stock watched on it since its latest run through all its watched symbols (FULL_RUN_MARK) and never synced:
        watched from the directory or a watchlist, its chart not opened, it stayed empty until the next import;
      - a session its files hold that its plan publishes now and had not when that run began: a run before 04:00 ET
        took its watched stocks only through the day before, and the session it held was never read.

    Each is weighed against the run's start, so the run it holds answers it (a symbol it could not serve is not asked
    again pass after pass). `now`: the clock (UTC now); `tier`: the feed's plan (its plugin's)."""
    rows = [w for w in store.watchlist(feed) if w.get("asset", "stock") == "stock" and w.get("closed_at") is None]
    if not rows:
        return None
    mark = _when(store.kv_get(FULL_RUN_MARK.format(feed=feed)))
    added = store.watch_added(feed)
    # added in the second the run began (both stamped to the second): due, once more at most (the next run's is later)
    new = [w["ticker"] for w in rows if w.get("synced_at") is None
           and (mark is None or (w["ticker"] in added and added[w["ticker"]] >= mark))]
    if new:
        return f"{len(new)} watched since its last run, never read: " + ", ".join(sorted(new)[:5])
    held_day = newest_held_day(store, feed)
    if held_day is None:
        return None
    tier = tier if tier is not None else _tier(feed)
    now = now or datetime.now(timezone.utc)
    for exchange in sorted({w.get("exchange") or "" for w in rows}):
        ex = exchange or None
        out = _published(feed, tier, now, ex)
        if out is None or out < held_day:
            continue
        before = _published(feed, tier, mark, ex) if mark is not None else None
        if before is None or before < held_day:
            return f"the session of {held_day:%a %b %d}, held, published since its last run"
    return None


def awaiting_load(store, feed: str, now: datetime | None = None, tier=None) -> bool:
    """Whether a file was imported after the feed's latest run began (finished or going), or its listings were not
    read into the directory since (1.114.1: directory_due; until then a run before 1.114.1 had read the files for the
    symbols and never listed them, and nothing held its run again), or (1.114.1: watch_due) a stock watched since its
    last full run, or a held session published since, waits for what is held already: its run is to be held, to read
    it. Nothing imported: never (it holds nothing to read)."""
    last = _when(ledger(store, feed).get("last"))
    if last is None:
        return False
    try:
        if directory_due(store, feed) is not None:
            return True
    except Exception:  # noqa: BLE001 - a mark that cannot be read: by the runs alone, as before
        pass
    starts = []
    try:
        done = store.last_runs().get(feed)
        if done:
            starts.append(_when(done.get("started_at")))
        starts += [_when(r.get("started_at")) for r in store.runs_going() if r.get("source") == feed]
    except Exception:  # noqa: BLE001 - runs that cannot be read: as none
        pass
    starts = [s for s in starts if s is not None]
    if not starts or last > max(starts):
        return True
    try:
        return watch_due(store, feed, now, tier) is not None
    except Exception:  # noqa: BLE001 - a watchlist or plan that cannot be read: by the imports alone, as before
        return False


# -- the spans held ---------------------------------------------------------------------------------------------------

def day_runs(days, spans, is_session: Callable[[date], "bool | None"]) -> list[tuple[date, date]]:
    """Held days (`days`) and spans (`spans`, inclusive (first, last)) merged into inclusive runs: weekends, and
    weekdays `is_session` calls no session (False), are bridged between held days; a weekday it cannot judge (None)
    is not. A run never reaches past its last held day."""
    parts = sorted([(d, d) for d in days] + [(a, b) for a, b in spans if a <= b])
    out: list[list[date]] = []
    for a, b in parts:
        if out:
            last = out[-1][1]
            if a <= last + timedelta(days=1) or _bridged(last, a, is_session):
                out[-1][1] = max(last, b)
                continue
        out.append([a, b])
    return [(a, b) for a, b in out]


def _bridged(after: date, before: date, is_session) -> bool:
    d = after + timedelta(days=1)
    while d < before:
        if d.weekday() < 5 and is_session(d) is not False:
            return False
        d += timedelta(days=1)
    return True


def runs_ms(runs, stamp: Callable[[date], int]) -> list[tuple[int, int]]:
    """Inclusive day runs as half-open [stamp(first), stamp(last + 1 day)) intervals in ms."""
    return [(stamp(a), stamp(b + timedelta(days=1))) for a, b in runs]


# -- the import -------------------------------------------------------------------------------------------------------

def _size(n: int) -> str:
    return f"{n / 1e6:,.1f} MB" if n >= 1e6 else f"{max(1, round(n / 1e3)):,} KB"


def _sweep_parts(dest: Path, now: float | None = None) -> None:
    """The app's own part files left by an import that died (older than STALE_PART_S): removed."""
    now = time.time() if now is None else now
    try:
        with os.scandir(dest) as it:
            for e in it:
                if PART_MARK in e.name and ".part" in e.name and e.is_file(follow_symlinks=False):
                    try:
                        if now - e.stat(follow_symlinks=False).st_mtime > STALE_PART_S:
                            os.unlink(e.path)
                    except OSError:
                        pass
    except OSError:
        pass


def _same_file(a, b) -> bool:
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) == (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns)


def _copy(src: Path, seen, part: Path, cap: int) -> tuple[str, int]:
    """The person's file read once (read-only; on Linux not through a link) and streamed into `part` (made new,
    O_EXCL), sha256 taken on the way; the file must still be the one found (fstat), and no bigger than `cap`."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src, flags)
    except FileNotFoundError:
        raise Refused("that file is not there any more: find your downloads again", 404) from None
    except PermissionError as e:
        if getattr(e, "winerror", None) == 32:
            raise Refused("that file is still being written: wait for the download to finish", 409) from None
        raise Refused("that file cannot be read (permission)", 409) from None
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Refused("that file was replaced by a link since it was found: find it again", 409) from None
        raise Refused(f"that file cannot be read ({type(e).__name__})", 409) from None
    h = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "rb") as f:
        if not _same_file(os.fstat(f.fileno()), seen):
            raise Refused("that file changed or was replaced since it was found: find it again", 409)
        out = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(out, "wb") as w:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise Refused(f"that file grew past {cap:,} bytes while it was copied: not imported", 413)
                h.update(chunk)
                w.write(chunk)
            w.flush()
            os.fsync(w.fileno())
    if total != seen.st_size:
        raise Refused("that file changed while it was copied: find it again", 409)
    return h.hexdigest(), total


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _plain(final) -> str:
    final = str(final)
    if not final or Path(final).name != final or any(c in final for c in "/\\:\0") or final in (".", ".."):
        raise Refused("the check named a side file with a path: not imported", 422)
    return final


def _import(plugin, settings, store, src: Path, seen, *, log: Callable[[str], None] = CURRENT, lock=None) -> Imported:
    """The import itself (import_found and import_path end here): see the module's words. `lock` (the app's lock on
    its store, held by its other requests) is taken only around the store's reads and writes (the ledger), never while
    the file is copied and checked: a year's check builds its index for minutes, and the app's other pages go on."""
    from ..logs import timed

    with timed(log, f"import ({getattr(plugin, 'name', 'a feed')})") as took:  # either path's, timed (1.115.0)
        return _imported(plugin, settings, store, src, seen, log=log, lock=lock, took=took)


def _imported(plugin, settings, store, src: Path, seen, *, log: Callable[[str], None] = CURRENT, lock=None,
              took=None) -> Imported:
    lock = nullcontext() if lock is None else lock
    m = declared(plugin)
    if m is None:
        raise Refused(f"{getattr(plugin, 'name', 'this plugin')} takes no files by hand", 404)
    feed = plugin.name
    found = match(m, src.name)
    if found is None:
        names = ", ".join(k.canonical.replace("{", "<").replace("}", ">") for k in m.kinds)
        raise Refused(f"not one of {feed}'s files by its name ({names})", 422)
    kind, fields = found
    if seen.st_size > kind.max_bytes:
        raise Refused(f"that file is {seen.st_size:,} bytes, more than {kind.title} ever is ({kind.max_bytes:,})", 413)
    why = can_import(settings, m)
    if why:
        raise Refused(why, 409)
    dest = landing(m, kind, settings)
    try:
        mounts.owner_only(dest, "importing a file you downloaded")
    except mounts.NotHere:
        raise Refused("the data folder is on another system's drive: import it from that system", 409) from None
    span = kind.span(fields)
    if span is None:
        raise Refused("not a real file's name (there is no such day)", 422)
    name = canonical(kind, fields)
    if took is not None:
        took.label = f"import {name}"  # its canonical name, never the person's own name for the file
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise Refused(f"{feed}'s folder cannot be made ({type(e).__name__})", 409) from None
    _sweep_parts(dest)
    try:
        free = disk_usage(dest).free
    except OSError:
        free = None
    if free is not None and free < ROOM_FACTOR * seen.st_size:
        raise Refused(f"no room: {_size(seen.st_size)} needs {_size(ROOM_FACTOR * seen.st_size)} free on the data "
                      f"folder's disk, {_size(free)} is", 507)
    stem, _, ext = name.rpartition(".")
    part = dest / f"{stem}{PART_MARK}{os.getpid()}-{secrets.token_hex(2)}.part.{ext}"
    sides: list[Path] = []
    try:
        sha, nbytes = _copy(src, seen, part, kind.max_bytes)
        try:
            checked = plugin.check_file(part, kind, dict(fields), settings)
        except Refused:
            raise
        except SourceError as e:
            raise Refused(e.message or str(e), 422) from None
        except OSError:
            raise  # the folder's or the disk's (below: no room, or the import failed)
        except Exception as e:  # noqa: BLE001 - any other failure of the check (zlib.error, a plugin's own) is a refusal
            raise Refused(f"the file failed its checks ({type(e).__name__}: {str(e)[:160]})", 422) from None
        if not isinstance(checked, Checked):
            raise Refused(f"{feed}'s check gave no answer it could be imported by", 422)
        extras = []
        for side, final in checked.extras:
            side = Path(side)
            sides.append(side)
            if os.path.dirname(os.path.realpath(side)) != os.path.realpath(dest):
                raise Refused("the check made a side file outside its folder: not imported", 422)
            extras.append((side, _plain(final)))
        target = dest / name
        replaced = target.exists()
        if replaced:
            with lock:
                imports = ledger(store, feed)["imports"]
            known = next((i.get("sha256") for i in imports if i.get("name") == name), None)
            if (known or _sha256(target)) == sha:
                imp = Imported(name, kind.name, nbytes, sha, checked.first, checked.last, checked.records,
                               checked.kept, False, True, datetime.now(timezone.utc).isoformat(timespec="microseconds"))
                log(f"{feed}: {name} is here already, the same; nothing changed")
                return imp
        from .. import claims, proc

        try:
            with claims.exclusive(settings.db_path, claims.feed_key(feed), proc.run_lock_path(Path(settings.db_path),
                                                                                              feed),
                                  what=f"{feed}: a file you downloaded, imported"):
                os.replace(part, target)
                for side, final in extras:
                    os.replace(side, dest / final)
        except claims.Taken:
            raise Refused(f"{feed}'s run is reading its files now: your file was checked and nothing was changed; "
                          "import it again when the run ends", 409) from None
    except OSError as e:
        if e.errno == errno.ENOSPC:
            raise Refused("no room on the data folder's disk: not imported", 507) from None
        raise Refused(f"the import failed ({type(e).__name__}): nothing was changed", 409) from None
    finally:
        for p in (part, *sides):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
    imp = Imported(name, kind.name, nbytes, sha, checked.first, checked.last, checked.records, checked.kept,
                   replaced, False, datetime.now(timezone.utc).isoformat(timespec="microseconds"))
    with lock:
        note_import(store, feed, imp)
    covers = checked.first.isoformat() if checked.first == checked.last else \
        f"{checked.first.isoformat()} to {checked.last.isoformat()}"
    log(f"{feed}: {name} imported ({_size(nbytes)}; {covers})" + (", replacing the one held" if replaced else ""))
    return imp


def import_found(plugin, settings, store, found_in, *, folder: str, name: str, size, mtime_ns,
                 log: Callable[[str], None] = CURRENT, lock=None) -> Imported:
    """A file a search showed, found again (downloads.again: same folder, name, size, change time) and imported
    (`lock`: _import's)."""
    try:
        size, mtime_ns = int(size), int(mtime_ns)
    except (TypeError, ValueError):
        raise Refused("a found file is named by its folder, name, size and change time", 400) from None
    path, st = downloads.again(found_in, folder, name, size, mtime_ns)
    return _import(plugin, settings, store, path, st, log=log, lock=lock)


def import_path(plugin, settings, store, text, *, log: Callable[[str], None] = CURRENT, lock=None) -> Imported:
    """A file given by its path (downloads.plain_file) and imported (`lock`: _import's)."""
    path, st = downloads.plain_file(text)
    return _import(plugin, settings, store, path, st, log=log, lock=lock)


def accepts(manual: ManualDownloads) -> Callable[[str], object]:
    """downloads.find's `accept` for a manual feed: falsy for a name not its, else the kind's cap in bytes."""
    def accept(name: str):
        found = match(manual, name)
        return found[0].max_bytes if found else None

    return accept


# -- the page's part --------------------------------------------------------------------------------------------------

def found_rows(manual: ManualDownloads, found: list, held_now: list[Held], led: dict) -> list[dict]:
    """A search's files as the page shows them: their folder's token and label, name, size, change time, the kind
    and canonical name, the days, and whether one of that name is held ({last, bytes})."""
    by_name = {h.name: h for h in held_now}
    lasts = {i.get("name"): i.get("last") for i in reversed(led.get("imports", []))}
    out = []
    for f in found:
        got = match(manual, f.name)
        if got is None:
            continue
        kind, fields = got
        span = kind.span(fields)
        if span is None:
            continue
        name = canonical(kind, fields)
        h = by_name.get(name)
        out.append({"folder": f.token, "where": f.where, "name": f.name, "size": f.size, "mtime": str(f.mtime_ns),
                    "modified": datetime.fromtimestamp(f.mtime_ns / 1e9, timezone.utc).isoformat(timespec="seconds"),
                    "kind": kind.name, "canonical": name, "first": span[0].isoformat(), "last": span[1].isoformat(),
                    "held": ({"last": lasts.get(name) or h.last.isoformat(), "bytes": h.bytes} if h else None)})
    return out


def find(plugin, login=None, days=RECENT_DAYS, now: float | None = None) -> dict:
    """POST /api/plugins/manual/find: the feed's files in the person's download folders (downloads.find)."""
    m = declared(plugin)
    if m is None:
        raise LookupError(f"{getattr(plugin, 'name', '')} takes no files by hand")
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = RECENT_DAYS
    days = days if days in RECENT_CHOICES else RECENT_DAYS
    where = downloads.folders(login)
    found, said = downloads.find(where, accepts(m), days=days, now=now)
    return {"found": found, "said": said, "days": days, "folders": where}


def view(plugin, settings, store, login=None, today: date | None = None) -> dict:
    """GET /api/plugins/manual: the page's Manual download part."""
    m = declared(plugin)
    if m is None:
        raise LookupError(f"{getattr(plugin, 'name', '')} takes no files by hand")
    feed = plugin.name
    today = today or date.today()
    want, more = wanted(plugin, settings, store, today)
    held_now = held(m, settings)
    led = ledger(store, feed)
    lasts = {i.get("name"): i.get("last") for i in reversed(led["imports"])}
    kinds = []
    for kind in m.kinds:
        mine = [h for h in held_now if h.kind == kind.name]
        if not mine:
            continue
        ends = [date.fromisoformat(lasts[h.name]) if lasts.get(h.name) else min(h.last, today) for h in mine]
        kinds.append({"kind": kind.name, "title": kind.title, "count": len(mine), "first": mine[0].first.isoformat(),
                      "last": max(ends).isoformat(), "names": [h.name for h in mine][-12:]})
    last_run = None
    try:
        run = store.last_runs().get(feed)
        if run:
            last_run = {"started": run.get("started_at"), "finished": run.get("finished_at"),
                        "status": run.get("status")}
    except Exception:  # noqa: BLE001
        pass
    try:
        watched = len(store.watchlist(feed))
    except Exception:  # noqa: BLE001
        watched = 0
    where = downloads.folders(login)
    why = can_import(settings, m)
    return {
        "plugin": feed, "title": getattr(plugin, "title", feed), "reason": m.reason,
        "terms": [{"title": t.title, "url": t.url} for t in m.terms],
        "page": {"title": m.page.title, "url": m.page.url},
        "wanted": [{"kind": w.kind, "name": w.name, "url": w.url, "first": w.first.isoformat(),
                    "last": w.last.isoformat(), "why": w.why} for w in want],
        "wantedMore": more,
        "held": {"files": len(held_now), "bytes": sum(h.bytes for h in held_now), "kinds": kinds},
        "imports": [{k: i.get(k) for k in ("name", "kind", "bytes", "first", "last", "at", "replaced")}
                    for i in led["imports"][:5]],
        "awaitingLoad": awaiting_load(store, feed), "lastRun": last_run,
        "folders": [f.as_dict() for f in where], "foldersKept": downloads.kept_where(login),
        "recentDays": RECENT_DAYS, "recentChoices": list(RECENT_CHOICES),
        "canImport": not why, "why": why, "watched": watched,
    }
