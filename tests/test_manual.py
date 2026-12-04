"""Manual downloads (plugin API 2.5, liminal-libs 1.114.0: sources/manual.py): the declaration, the names a feed takes,
the client that refuses every request, the zip's guards and the import (a copy checked, then put in place under the
feed's claim, the person's file never touched). A stand-in manual feed; tmp folders stand in for the data folder and
for Downloads; nothing is sent, started or read of the real profile."""
from __future__ import annotations

import io
import json
import os
import socket
import threading
import time
import zipfile
import zlib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from liminal_libs import claims, downloads, mounts
from liminal_libs.errors import ManualOnly, SourceError
from liminal_libs.layout import Database
from liminal_libs.sources import manual
from liminal_libs.sources.apis import Api, Link
from liminal_libs.sources.manual import Checked, FileKind, ManualClient, ManualDownloads, Refused, Wanted
from liminal_libs.sources.plugin import FeedPlugin
from liminal_libs.storage import Store


@pytest.fixture(autouse=True)
def nothing_sent(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a manual download's test sent something")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    try:
        import requests

        monkeypatch.setattr(requests.Session, "request", refuse)
    except ImportError:
        pass


def _day(f):
    try:
        d = date(int(f["yyyy"]), int(f["mm"]), int(f["dd"]))
    except ValueError:
        return None
    return d, d


def _year(f):
    y = int(f["yyyy"])
    return date(y, 1, 1), date(y, 12, 31)


DAILY = FileKind("daily", "a session's file", r"TESTFILE_D(?P<dd>\d{2})(?P<mm>\d{2})(?P<yyyy>\d{4})\.ZIP",
                 "TESTFILE_D{dd}{mm}{yyyy}.ZIP", "https://files.test/TESTFILE_D{dd}{mm}{yyyy}.ZIP", _day,
                 folder="daily/", max_bytes=1 << 20, max_unpacked=64 << 20)
YEARLY = FileKind("yearly", "a year's file", r"TESTFILE_A(?P<yyyy>\d{4})\.ZIP", "TESTFILE_A{yyyy}.ZIP",
                  "https://files.test/TESTFILE_A{yyyy}.ZIP", _year, max_bytes=4 << 20, max_unpacked=64 << 20)
FILES = Database("sources/handmade/", "the files you imported", engine="files")
TERMS = Link("Terms of use", "https://files.test/terms", "terms")
MANUAL = ManualDownloads("its terms forbid automated collection", (TERMS,),
                         Link("The files", "https://files.test/", "docs"), FILES.where, (DAILY, YEARLY))
CARD = (Api(name="Handmade files", maker="Files", about="files", kind="feed", base="https://files.test",
            links=(Link("Docs", "https://files.test/docs", "docs"),), verified="2026-12-03"),)


class Handmade(FeedPlugin):
    api, name, title, about = "2.5", "handmade", "Handmade", "a feed of files you download"
    assets = frozenset({"stock"})
    databases = (FILES,)
    manual = MANUAL
    apis = CARD

    def build(self, settings, request_budget):
        return None

    def wanted(self, settings, held, today, stored_through):
        have = {h.name for h in held}
        out = []
        for back in range(1, 61):
            d = today - timedelta(days=back)
            name = f"TESTFILE_D{d:%d%m%Y}.ZIP"
            if d.weekday() < 5 and name not in have and (stored_through is None or d > stored_through):
                out.append(Wanted("daily", name, DAILY.url.format(dd=f"{d:%d}", mm=f"{d:%m}", yyyy=f"{d:%Y}"), d, d,
                                  f"the session of {d:%a %b %d}"))
        return out

    def check_file(self, staged, kind, fields, settings):
        z, info = manual.open_archive(staged, kind)
        with z, manual.capped(z.open(info), kind.max_unpacked) as f:
            lines = list(manual.records(f))
        if not lines or not lines[0].startswith(b"HEAD"):
            raise Refused("not its file: no header")
        if lines[-1].startswith(b"BAD"):
            raise SourceError(200, "a record of another day")
        first, last = kind.span(fields)
        extras = ()
        if kind.name == "yearly":
            side = staged.with_name(staged.name + ".idx")
            side.write_text("an index")
            extras = ((side, f"TESTFILE_A{fields['yyyy']}.idx"),)
        return Checked(first, last, len(lines) - 1, len(lines) - 1, f"{len(lines) - 1} records", extras)


PLUGIN = Handmade()


def zipped(text: bytes = b"HEAD\r\nrow 1\r\nrow 2\r\n", member: str = "TESTFILE.TXT", more=(),
           how=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", how) as z:
        z.writestr(member, text)
        for name, data in more:
            z.writestr(name, data)
    return buf.getvalue()


def _named(name: str) -> bytes:
    """A zip whose member is named `name` as the bytes say (zipfile would tidy it when writing)."""
    raw = zipped(member="Q" * len(name))
    return raw.replace(b"Q" * len(name), name.encode())


def _central(raw: bytes, offset: int, value: int, width: int) -> bytes:
    at = raw.index(b"PK\x01\x02") + offset
    return raw[:at] + value.to_bytes(width, "little") + raw[at + width:]


@pytest.fixture
def world(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    downloads_ = tmp_path / "Downloads"
    downloads_.mkdir()
    settings = SimpleNamespace(db_path=data / "liminal.db", read_only=False)
    with Store(data / "liminal.db") as store:
        yield SimpleNamespace(settings=settings, store=store, data=data, dl=downloads_, said=[],
                              folder=downloads.Folder(downloads.token_of(downloads_), "Downloads", "windows",
                                                      downloads_, True))


def _given(world, name: str, data: bytes) -> Path:
    p = world.dl / name
    p.write_bytes(data)
    t = time.time() - 3600
    os.utime(p, (t, t))
    return p


def _import(world, name: str):
    st = (world.dl / name).stat()
    return manual.import_found(PLUGIN, world.settings, world.store, [world.folder], folder=world.folder.token,
                               name=name, size=st.st_size, mtime_ns=st.st_mtime_ns, log=world.said.append)


def _parts(world) -> list[str]:
    return [p.name for p in world.data.rglob("*") if ".part" in p.name]


# -- the declaration and the names ------------------------------------------------------------------------------------

def test_its_names_any_case_and_a_browsers_renaming_never_a_path():
    for name in ("TESTFILE_D30102026.ZIP", "testfile_d30102026.zip", "TESTFILE_D30102026 (1).ZIP",
                 "TESTFILE_D30102026(2).zip", "TESTFILE_D30102026 (12).ZIP"):
        kind, fields = manual.match(MANUAL, name)
        assert kind is DAILY and fields == {"dd": "30", "mm": "10", "yyyy": "2026"}, name
    assert manual.match(MANUAL, "TESTFILE_A2025.ZIP")[0] is YEARLY
    for name in ("TESTFILE_D30102026.ZIP.crdownload", "TESTFILE_D3010202.ZIP", "../TESTFILE_D30102026.ZIP",
                 "a/TESTFILE_D30102026.ZIP", "a\\TESTFILE_D30102026.ZIP", "TESTFILE_D30102026 (1234).ZIP",
                 "TESTFILE_D３０102026.ZIP", "", None, "notes.txt"):
        assert manual.match(MANUAL, name) is None, name
    kind, fields = manual.match(MANUAL, "testfile_d30102026 (1).zip")
    assert manual.canonical(kind, fields) == "TESTFILE_D30102026.ZIP"
    assert manual.url_of(kind, fields) == "https://files.test/TESTFILE_D30102026.ZIP"
    assert manual.entry(PLUGIN) == {"reason": MANUAL.reason, "terms": [{"title": "Terms of use",
                                                                        "url": "https://files.test/terms"}],
                                    "page": {"title": "The files", "url": "https://files.test/"},
                                    "kinds": [{"name": "daily", "title": "a session's file"},
                                              {"name": "yearly", "title": "a year's file"}]}
    assert manual.entry(FeedPlugin(name="plain")) is None and manual.declared(PLUGIN) is MANUAL


def test_the_client_refuses_every_request_and_sends_nothing():
    client = ManualClient("handmade", "its terms forbid automated collection")
    for call in (client.get, client.get_bytes, client.post, client.text):
        with pytest.raises(ManualOnly, match="nothing is downloaded automatically") as e:
            call("/TESTFILE_D30102026.ZIP")
        assert e.value.status == 0 and isinstance(e.value, SourceError)
    assert client.requests_made == 0 and client.limits_seen == {} and client.last_headers == {}


def test_the_files_held_are_their_canonical_names_alone(world):
    daily = world.data / "sources" / "handmade" / "daily"
    daily.mkdir(parents=True)
    (daily / "TESTFILE_D30102026.ZIP").write_bytes(b"z")
    (daily / "testfile_d29102026.zip").write_bytes(b"z")  # not its canonical name: not one of its files
    (daily / "TESTFILE_D28102026.import-1-ab.part.ZIP").write_bytes(b"z")
    (daily / "TESTFILE_D31022026.ZIP").write_bytes(b"z")  # no such day
    (world.data / "sources" / "handmade" / "TESTFILE_A2025.ZIP").write_bytes(b"zz")
    (world.data / "sources" / "handmade" / "TESTFILE_D27102026.ZIP").write_bytes(b"z")  # a daily file out of place
    held = manual.held(MANUAL, world.settings)
    assert [(h.kind, h.name, h.bytes) for h in held] == [("yearly", "TESTFILE_A2025.ZIP", 2),
                                                        ("daily", "TESTFILE_D30102026.ZIP", 1)]
    assert manual.held(MANUAL, SimpleNamespace(db_path=":memory:", read_only=False)) == []


# -- the zip's guards -------------------------------------------------------------------------------------------------

def _guard(raw: bytes, tmp_path, kind=DAILY, status=422, match=None):
    p = tmp_path / "x.zip"
    p.write_bytes(raw)
    with pytest.raises(Refused, match=match) as e:
        z, info = manual.open_archive(p, kind)
        with z, manual.capped(z.open(info), kind.max_unpacked) as f:
            list(manual.records(f))
    assert e.value.status == status, e.value.words
    return e.value


def test_the_zips_guards(tmp_path):
    p = tmp_path / "good.zip"
    p.write_bytes(zipped())
    z, info = manual.open_archive(p, DAILY)
    with z:
        assert info.filename == "TESTFILE.TXT"
    _guard(b"<html>Just a moment...</html>", tmp_path, match="not a zip")
    _guard(_central(zipped(), 24, 0xFFFFFFF0, 4), tmp_path, status=413, match="unpacks to")  # declares 4 GB
    _guard(zipped(bytes(50 << 20)), tmp_path, status=413, match="zip bomb")  # 50 MB of zeros, deflated
    for name in ("../x.TXT", "/x.TXT", "C:\\x.TXT", "a/b.TXT", "C:x.TXT"):
        _guard(_named(name), tmp_path, match="with a path")
    _guard(_central(zipped(), 8, 0x1, 2), tmp_path, match="encrypted")
    _guard(zipped(more=(("b.dat", b"x"), ("c.dat", b"y"))), tmp_path, match="3 entries")
    _guard(zipped(more=(("B.TXT", b"x"),)), tmp_path, match="2 text files")
    _guard(zipped(member="README.md"), tmp_path, match="0 text files")
    _guard(zipped(b"HEAD" + os.urandom(5000).replace(bytes([10]), b"a")), tmp_path, match="longer than 512")  # no line ends
    empty = io.BytesIO()
    zipfile.ZipFile(empty, "w").close()
    _guard(empty.getvalue(), tmp_path, match="empty zip")
    # a stream past its cap, whatever the header said
    with pytest.raises(Refused, match="more than 1,000") as e:
        manual.capped(io.BytesIO(b"x" * 2000), 1000).read()
    assert e.value.status == 413
    assert manual.capped(io.BytesIO(b"x" * 1000), 1000).read() == b"x" * 1000


def test_a_zips_directory_is_sized_from_its_end_record_before_zipfile_reads_it(tmp_path, monkeypatch):
    """zipfile reads a zip's whole central directory into memory and makes an entry of each record: a file of
    millions of entries is refused from its end record first, ZipFile never made (review, 1.114.0)."""
    real, made = zipfile.ZipFile, []

    def spy(*a, **k):
        made.append(1)
        return real(*a, **k)

    many = io.BytesIO()
    with real(many, "w", zipfile.ZIP_STORED) as z:
        for i in range(300):
            z.writestr(f"e{i}", b"")
    good = zipped()
    monkeypatch.setattr(zipfile, "ZipFile", spy)
    _guard(many.getvalue(), tmp_path, match="300 entries")
    assert made == []
    long_name = io.BytesIO()
    with real(long_name, "w") as z:
        z.writestr("A" * 20_000 + ".TXT", b"HEAD\r\n")
    _guard(long_name.getvalue(), tmp_path, match="directory takes")
    assert made == []
    # a zip as its files are still opened, from a path and from bytes (a stream left where it was)
    p = tmp_path / "good.zip"
    p.write_bytes(good)
    z, info = manual.open_archive(p, DAILY)
    z.close()
    stream = io.BytesIO(good)
    z, info = manual.open_archive(stream, DAILY)
    z.close()
    assert len(made) == 2 and info.filename == "TESTFILE.TXT"


def _damaged() -> bytes:
    """A zip whose headers are sound and whose deflate stream is not: its first block of the reserved type."""
    raw = bytearray(zipped(b"HEAD\r\n" + b"".join(b"row %d %d\r\n" % (i, i * 7919 % 104729) for i in range(2000))))
    at = 30 + len("TESTFILE.TXT")  # the local header, its name (no extra field): the stream's first byte
    raw[at] = 0x07
    with pytest.raises(zlib.error):
        zlib.decompressobj(-15).decompress(bytes(raw[at:at + 64]))
    return bytes(raw)


def test_data_that_cannot_be_unpacked_is_a_refusal_never_zlibs_error(tmp_path, world, monkeypatch):
    with pytest.raises(Refused, match="damaged") as e:
        p = tmp_path / "x.zip"
        p.write_bytes(_damaged())
        z, info = manual.open_archive(p, DAILY)
        with z, manual.capped(z.open(info), DAILY.max_unpacked) as f:
            list(manual.records(f))
    assert e.value.status == 422
    _given(world, "TESTFILE_D30102026.ZIP", _damaged())
    _refused(world, "TESTFILE_D30102026.ZIP", 422, "damaged")
    # any other failure of a plugin's check is a refusal in words too, the copy removed

    def broken(*a, **k):
        raise RuntimeError("the check fell over")

    monkeypatch.setattr(PLUGIN, "check_file", broken)
    _given(world, "TESTFILE_D30102026.ZIP", zipped())
    _refused(world, "TESTFILE_D30102026.ZIP", 422, "RuntimeError: the check fell over")
    assert not (world.data / "sources" / "handmade" / "daily" / "TESTFILE_D30102026.ZIP").exists()


class _Watched:
    """A stand-in for the app's lock on its store: whether it is held, and how often it was taken."""

    def __init__(self):
        self.lock, self.held, self.taken = threading.RLock(), False, 0

    def __enter__(self):
        self.lock.acquire()
        self.held, self.taken = True, self.taken + 1
        return self

    def __exit__(self, *exc):
        self.held = False
        self.lock.release()


def test_the_apps_lock_is_taken_for_the_ledger_alone_never_for_the_copy_and_check(world, monkeypatch):
    lock, during = _Watched(), []
    check = PLUGIN.check_file

    def watched(*a, **k):
        during.append(lock.held)
        return check(*a, **k)

    monkeypatch.setattr(PLUGIN, "check_file", watched)
    st = _given(world, "TESTFILE_D30102026.ZIP", zipped()).stat()
    manual.import_found(PLUGIN, world.settings, world.store, [world.folder], folder=world.folder.token,
                        name="TESTFILE_D30102026.ZIP", size=st.st_size, mtime_ns=st.st_mtime_ns, log=world.said.append,
                        lock=lock)
    assert during == [False] and lock.taken == 1 and not lock.held  # the ledger noted under it
    other = world.data.parent / "TESTFILE_D30102026.ZIP"
    other.write_bytes(zipped())
    imp = manual.import_path(PLUGIN, world.settings, world.store, str(other), log=world.said.append, lock=lock)
    assert imp.same and during == [False, False] and lock.taken == 2  # the same file: the ledger read under it


# -- the import -------------------------------------------------------------------------------------------------------

def test_a_found_file_is_copied_in_checked_and_put_where_its_kind_lands(world):
    raw = zipped()
    src = _given(world, "TESTFILE_D30102026 (1).ZIP", raw)
    before = (src.read_bytes(), src.stat().st_mtime_ns)
    imp = _import(world, "TESTFILE_D30102026 (1).ZIP")
    landed = world.data / "sources" / "handmade" / "daily" / "TESTFILE_D30102026.ZIP"
    assert landed.read_bytes() == raw and (src.read_bytes(), src.stat().st_mtime_ns) == before  # yours untouched
    assert (imp.name, imp.kind, imp.bytes, imp.records, imp.replaced, imp.same) == (
        "TESTFILE_D30102026.ZIP", "daily", len(raw), 2, False, False)
    assert imp.first == imp.last == date(2026, 10, 30) and _parts(world) == []
    # the ledger and the log: canonical names, never a path nor your own name for the file
    kept = world.store.kv_get("manual:handmade")
    assert "TESTFILE_D30102026.ZIP" in kept and "(1)" not in kept and str(world.dl) not in kept
    assert str(world.data) not in kept and json.loads(kept)["imports"][0]["sha256"] == imp.sha256
    assert world.said[0] == "handmade: TESTFILE_D30102026.ZIP imported (1 KB; 2026-10-30)"
    # its time, named by the canonical name too (libs 1.115.0: an import is one of the slow paths timed)
    assert len(world.said) == 2 and __import__("re").fullmatch(r"import TESTFILE_D30102026\.ZIP: \d+\.\d ms", world.said[1])
    assert not any(str(world.dl) in line or "(1)" in line for line in world.said)
    # the same file again: nothing changed
    again = _import(world, "TESTFILE_D30102026 (1).ZIP")
    assert again.same and not again.replaced and landed.read_bytes() == raw and _parts(world) == []
    # a year's file lands in the plugin's own folder with the index its check made
    _given(world, "TESTFILE_A2025.ZIP", zipped(b"HEAD\r\n" + b"row\r\n" * 10))
    imp = _import(world, "TESTFILE_A2025.ZIP")
    folder = world.data / "sources" / "handmade"
    assert (folder / "TESTFILE_A2025.ZIP").is_file() and (folder / "TESTFILE_A2025.idx").read_text() == "an index"
    assert imp.records == 10 and _parts(world) == []
    # a newer one replaces it
    _given(world, "TESTFILE_A2025.ZIP", zipped(b"HEAD\r\n" + b"row\r\n" * 12))
    assert _import(world, "TESTFILE_A2025.ZIP").replaced
    # by a path typed in full, from any folder
    elsewhere = world.data.parent / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "TESTFILE_D29102026.ZIP").write_bytes(raw)
    imp = manual.import_path(PLUGIN, world.settings, world.store, str(elsewhere / "TESTFILE_D29102026.ZIP"),
                             log=world.said.append)
    assert imp.name == "TESTFILE_D29102026.ZIP" and (elsewhere / "TESTFILE_D29102026.ZIP").read_bytes() == raw


def _refused(world, name: str, status: int, match: str | None = None):
    src = world.dl / name
    before = (src.read_bytes(), src.stat().st_mtime_ns)
    with pytest.raises(Refused, match=match) as e:
        _import(world, name)
    assert e.value.status == status, e.value.words
    assert (src.read_bytes(), src.stat().st_mtime_ns) == before  # yours untouched
    assert _parts(world) == []  # every part file removed
    return e.value


def test_every_refusal_leaves_your_file_and_what_is_held_as_they_were(world, monkeypatch):
    _given(world, "TESTFILE_D30102026.ZIP", b"<html>not a zip</html>")
    _refused(world, "TESTFILE_D30102026.ZIP", 422, "not a zip")
    _given(world, "TESTFILE_D30102026.ZIP", zipped(b"NOPE\r\n"))
    _refused(world, "TESTFILE_D30102026.ZIP", 422, "no header")
    _given(world, "TESTFILE_D30102026.ZIP", zipped(b"HEAD\r\nBAD\r\n"))
    _refused(world, "TESTFILE_D30102026.ZIP", 422, "another day")  # the plugin's SourceError, in its words
    _given(world, "TESTFILE_D31022026.ZIP", zipped())
    _refused(world, "TESTFILE_D31022026.ZIP", 422, "no such day")
    _given(world, "TESTFILE_D30102026.ZIP", b"x" * ((1 << 20) + 1))
    _refused(world, "TESTFILE_D30102026.ZIP", 413, "more than")
    with pytest.raises(Refused, match="not one of handmade's files"):
        p = world.data.parent / "other.zip"
        p.write_bytes(zipped())
        manual.import_path(PLUGIN, world.settings, world.store, str(p))
    good = zipped()
    _given(world, "TESTFILE_D30102026.ZIP", good)
    _import(world, "TESTFILE_D30102026.ZIP")
    landed = world.data / "sources" / "handmade" / "daily" / "TESTFILE_D30102026.ZIP"
    newer = zipped(b"HEAD\r\nrow 1\r\nrow 2\r\nrow 3\r\n")
    _given(world, "TESTFILE_D30102026.ZIP", newer)
    # the feed's run holds its claim: checked, nothing changed

    def taken(*a, **k):
        raise claims.Taken("feed:handmade", "process 4242")

    monkeypatch.setattr(claims, "hold", taken)
    _refused(world, "TESTFILE_D30102026.ZIP", 409, "run is reading its files now")
    assert landed.read_bytes() == good
    monkeypatch.undo()
    # reads only; another system's drive; no room
    world.settings.read_only = True
    _refused(world, "TESTFILE_D30102026.ZIP", 409, "reads only")
    world.settings.read_only = False
    monkeypatch.setattr(mounts, "foreign", lambda path, mounts=None: True)
    _refused(world, "TESTFILE_D30102026.ZIP", 409, "another system's drive")
    monkeypatch.undo()
    monkeypatch.setattr(manual, "disk_usage", lambda p: SimpleNamespace(free=10))
    _refused(world, "TESTFILE_D30102026.ZIP", 507, "no room")
    monkeypatch.undo()
    # changed since it was found
    st = (world.dl / "TESTFILE_D30102026.ZIP").stat()
    with pytest.raises(Refused, match="changed since it was found") as e:
        manual.import_found(PLUGIN, world.settings, world.store, [world.folder], folder=world.folder.token,
                            name="TESTFILE_D30102026.ZIP", size=st.st_size + 1, mtime_ns=st.st_mtime_ns)
    assert e.value.status == 409 and landed.read_bytes() == good
    # a file that grows past its kind's cap while it is copied (the change time check stood in for)
    monkeypatch.setattr(manual, "_same_file", lambda a, b: True)
    monkeypatch.setattr(manual, "CHUNK", 1024)
    big = world.dl / "TESTFILE_D30102026.ZIP"
    st = big.stat()
    big.write_bytes(b"x" * ((1 << 20) + 10))
    with pytest.raises(Refused, match="grew past") as e:
        manual._import(PLUGIN, world.settings, world.store, big, st)
    assert e.value.status == 413 and _parts(world) == [] and landed.read_bytes() == good


def test_parts_an_import_left_are_swept_when_stale(world):
    folder = world.data / "sources" / "handmade" / "daily"
    folder.mkdir(parents=True)
    stale = folder / "TESTFILE_D01102026.import-1-ab.part.ZIP"
    fresh = folder / "TESTFILE_D02102026.import-2-cd.part.ZIP"
    stale.write_bytes(b"x")
    fresh.write_bytes(b"x")
    old = time.time() - manual.STALE_PART_S - 60
    os.utime(stale, (old, old))
    _given(world, "TESTFILE_D30102026.ZIP", zipped())
    _import(world, "TESTFILE_D30102026.ZIP")
    assert not stale.exists() and fresh.exists()


def test_an_import_waits_for_the_feeds_next_run(world):
    assert not manual.awaiting_load(world.store, "handmade")
    _given(world, "TESTFILE_D30102026.ZIP", zipped())
    _import(world, "TESTFILE_D30102026.ZIP")
    assert manual.awaiting_load(world.store, "handmade")  # no run since
    later = (datetime.now(timezone.utc) + timedelta(seconds=5)).isoformat(timespec="seconds")
    with world.store.conn:
        world.store.conn.execute("INSERT INTO runs (source, command, started_at, status) VALUES (?, ?, ?, ?)",
                                 ("handmade", "sync", later, "running"))
    # a run that began after it reads it; until it listed the file's listings in the directory (1.114.1) it is held
    assert manual.awaiting_load(world.store, "handmade")
    due = manual.directory_due(world.store, "handmade")
    assert due == manual.ledger(world.store, "handmade")["last"]
    manual.directory_listed(world.store, "handmade", due)
    assert not manual.awaiting_load(world.store, "handmade") and manual.directory_due(world.store, "handmade") is None


# -- the spans held ---------------------------------------------------------------------------------------------------

def test_held_days_and_spans_merge_into_runs_bridging_weekends_and_holidays():
    holiday = date(2026, 11, 2)  # a Monday without a session
    cal = {holiday: False, date(2026, 11, 20): None}.get
    days = [date(2026, 10, 29), date(2026, 10, 30), date(2026, 11, 3), date(2026, 11, 4), date(2026, 11, 19),
            date(2026, 11, 23)]
    runs = manual.day_runs(days, [], lambda d: cal(d, True))
    # the weekend and the holiday bridged; Nov 20, which the calendar cannot judge, is not
    assert runs == [(date(2026, 10, 29), date(2026, 11, 4)), (date(2026, 11, 19), date(2026, 11, 19)),
                    (date(2026, 11, 23), date(2026, 11, 23))]
    # a year's span merges with the days after it, and a run never reaches past its last held day
    runs = manual.day_runs([date(2026, 1, 5)], [(date(2025, 1, 1), date(2025, 12, 31))], lambda d: True)
    assert runs == [(date(2025, 1, 1), date(2025, 12, 31)), (date(2026, 1, 5), date(2026, 1, 5))]
    runs = manual.day_runs([date(2026, 1, 2)], [(date(2025, 1, 1), date(2025, 12, 31))], lambda d: d != date(2026, 1, 1))
    assert runs == [(date(2025, 1, 1), date(2026, 1, 2))]
    stamp = lambda d: d.toordinal()  # noqa: E731
    assert manual.runs_ms([(date(2026, 1, 1), date(2026, 1, 2))], stamp) == [(date(2026, 1, 1).toordinal(),
                                                                              date(2026, 1, 3).toordinal())]


def test_the_pages_view(world, monkeypatch):
    monkeypatch.setattr(downloads, "folders", lambda login=None, **k: [world.folder])
    _given(world, "TESTFILE_D30102026.ZIP", zipped())
    _import(world, "TESTFILE_D30102026.ZIP")
    v = manual.view(PLUGIN, world.settings, world.store, today=date(2026, 12, 3))
    assert v["plugin"] == "handmade" and v["reason"] == MANUAL.reason and v["canImport"] and v["why"] == ""
    total = len(PLUGIN.wanted(world.settings, manual.held(MANUAL, world.settings), date(2026, 12, 3), None))
    assert total > manual.WANTED_MAX and len(v["wanted"]) == manual.WANTED_MAX
    assert v["wantedMore"] == total - manual.WANTED_MAX
    assert v["wanted"][0]["name"] == "TESTFILE_D02122026.ZIP" and v["wanted"][0]["first"] == "2026-12-02"
    assert v["wanted"][0]["url"] == "https://files.test/TESTFILE_D02122026.ZIP"
    assert v["held"]["files"] == 1 and v["held"]["kinds"][0]["last"] == "2026-10-30"
    assert v["imports"][0]["name"] == "TESTFILE_D30102026.ZIP" and v["awaitingLoad"] is True
    assert v["folders"] == [world.folder.as_dict()] and v["recentChoices"] == [7, 30, 90]
    assert "TESTFILE_D30102026.ZIP" not in [w["name"] for w in v["wanted"]]
    world.settings.read_only = True
    v = manual.view(PLUGIN, world.settings, world.store, today=date(2026, 12, 3))
    assert not v["canImport"] and "reads only" in v["why"]
    with pytest.raises(LookupError):
        manual.view(FeedPlugin(name="plain"), world.settings, world.store)
    # a search through the plugin's names
    out = manual.find(PLUGIN, None, days=12)
    assert out["days"] == 7 and [f.name for f in out["found"]] == ["TESTFILE_D30102026.ZIP"]
    rows = manual.found_rows(MANUAL, out["found"], manual.held(MANUAL, world.settings),
                             manual.ledger(world.store, "handmade"))
    assert rows[0]["canonical"] == "TESTFILE_D30102026.ZIP" and rows[0]["held"]["last"] == "2026-10-30"
    assert rows[0]["mtime"] == str(out["found"][0].mtime_ns) and rows[0]["first"] == "2026-10-30"
