"""The log thread (D23 §3.2, step 2): one per process, from its first record. No shipper yet (T39), no network.

It takes the records in order; below the floor keeps warn and above, below the stop floor fatal only, and counts the
rest before numbering (so a dropped record leaves no gap in `seq`); below the floor folds repeats (the same source,
level and message within the fold window become one record with `fields.repeated`); gives each kept record the
process's next `seq`; redacts it (§3.9); appends it to the process file in batches (every 250 ms, or at 512 records or
256 KiB), a gap record first when anything was dropped; syncs at once for error and worse, at least every 5 s while
anything is unsynced, and at the end; echoes each line to the console when a person's console is attached (the stdout
saved at the start is a terminal) and the caller made no console copy itself; counts what it cannot write, says so in
its next gap record that can be written, and never raises into the process. Settings are read again every 60 s, the
floor looked at every 60 s."""
from __future__ import annotations

import sys
import threading
import time

from . import floor as floor_
from . import records, redact
from . import settings as settings_

FLOOR_EVERY_S = 60.0
RETRY_OPEN_S = 5.0  # an unwritable folder is tried again this long after
FOLD_MOST = 1024  # repeats looked for at once (the RAM rule)
END_WITHIN_S = 2.0


class LogThread:
    """The log thread of one process's Terminal (`state`: logbook._State). `clock` (monotonic seconds), `free` (the
    free bytes now, or None) and `read_settings` stand in for the real ones in tests."""

    def __init__(self, state, clock=time.monotonic, free=None, read_settings=None):
        self.state = state
        self.clock = clock
        self._free = free
        self._read_settings = read_settings or settings_.read
        self.seq = 0
        self.floor_state = floor_.OK
        self._said_stop = False
        self._folds: dict[tuple, list] = {}  # (source, level, msg) -> [first seen, folded since, last record]
        self._pending_folds: list = []  # folds whose window ended, to be written
        self._last_gap = float("-inf")  # when the last gap record was written (below the floor: one a fold window)
        self._gap: dict[tuple[str, str], int] = {}  # drops not written yet: (reason, level) -> n
        self._dropped_total = 0
        self._last_sync = clock()
        self._next_settings = clock() + settings_.READ_AGAIN_S
        self._next_floor = clock()  # at the first cycle
        self._retry_at = float("-inf")
        self._thread: threading.Thread | None = None
        self._stopping = False
        self._want_flush = False
        self._flushed = threading.Event()
        self._busy = threading.Lock()  # held while a cycle runs
        self._start_lock = threading.Lock()
        self._in_hand = 0  # records taken from the queue and not yet written or counted (lost with a failed cycle)
        self.cycles = 0
        self.unwritable = 0  # records that could not become a line, written as a stand-in (the T37 review's M1)
        self._said_access = False  # (Windows) whether the log folder's other readers were looked for

    # -- the thread ---------------------------------------------------------------------------------------------------
    def ensure(self) -> None:
        if self._thread is not None or self._stopping:
            return
        with self._start_lock:
            if self._thread is None and not self._stopping:
                t = threading.Thread(target=self._run, name="liminal-log", daemon=True)
                self._thread = t
                t.start()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self) -> None:
        q = self.state.queue
        while not self._stopping:
            q.wake.wait(self.state.settings.size("batch_ms") / 1000.0)
            self.cycle()
        self.cycle()

    def cycle(self) -> None:
        """One pass: settings and floor when due, then every record queued, in batches. Never raises."""
        with self._busy:
            try:
                self._cycle()
            except Exception as e:  # noqa: BLE001 - the thread never dies of a record
                # (every record in hand is lost with the cycle: each counted, not 1: the T37 review's M1)
                self._note("the log thread failed", "info", max(1, self._in_hand), why=f"{type(e).__name__}: {e}")
                self._in_hand = 0
            finally:
                self.cycles += 1
                if self._want_flush and not len(self.state.queue):
                    self._sync()
                    self._want_flush = False
                    self._flushed.set()

    def _cycle(self) -> None:
        now = self.clock()
        if now >= self._next_settings:
            self._next_settings = now + settings_.READ_AGAIN_S
            try:
                self.state.apply(self._read_settings())
            except Exception:  # noqa: BLE001 - settings that cannot be read change nothing
                pass
        if now >= self._next_floor:
            self._next_floor = now + FLOOR_EVERY_S
            self._check_floor()
        s = self.state.settings
        while True:
            items, dropped = self.state.queue.take(int(s.size("batch")), int(s.size("batch_bytes")))
            self._in_hand = len(items)
            for key, n in dropped.items():
                self._gap[key] = self._gap.get(key, 0) + n
            for line in self.state.take_pending():
                self._emit_lines([line], [], [])  # (a `sources` or `legacy` line: no record, nothing to count)
            if not items and not self._gap and not self._folds_due(now):
                break
            self._write(items, now)
            self._in_hand = 0
            if not items:
                break
        if self.state.file.unsynced and (self._want_flush or self.clock() - self._last_sync >= s.size("sync_s")):
            self._sync()
        if not self._said_access and self.state.file.paths:
            self._said_access = True
            self._check_access()

    def _check_access(self) -> None:
        """(Windows) once a process: a `warn` record when the log folder allows others besides you, SYSTEM and
        Administrators (a folder made before 1.116.1, or changed since: the T37 review's security M2)."""
        import os

        if os.name != "nt":
            return
        try:
            from . import winacl

            folder = self.state.settings.folder
            others = winacl.others(folder)
        except Exception:  # noqa: BLE001
            return
        if others:
            self._system("warn", f"the log folder {folder} may be read by others besides you, SYSTEM and "
                         f"Administrators: {', '.join(others)}", others=others)

    # -- the floors ---------------------------------------------------------------------------------------------------
    def free(self) -> int | None:
        if self._free is not None:
            return self._free()
        return self._disk_free()

    def _disk_free(self) -> int | None:
        """The free bytes on the log folder's volume (the test guard stands in an ample reading: a test's result never
        depends on the machine's disk, the T37 review's M3)."""
        s = self.state.settings
        return floor_.free_bytes(s.folder, s.drive)

    def _check_floor(self) -> None:
        s = self.state.settings
        try:
            free = self.free()
        except Exception:  # noqa: BLE001
            free = None
        before = self.floor_state
        after = floor_.judge(free, before, s.floor, s.margin, s.stop)
        if after == before:
            return
        self.floor_state = after
        gib = f"{free / (1 << 30):.1f} GiB" if free is not None else "unknown"
        if after == floor_.STOP:
            if not self._said_stop:
                self._said_stop = True
                self._system("warn", f"writing stopped: {gib} free on the log folder's volume, below the stop floor "
                             f"of {s.stop / (1 << 30):g} GiB: only fatal records are kept, the rest are counted",
                             free=free, floor=s.stop, state="stop")
        elif after == floor_.LOW:
            self._system("warn", f"writing reduced: {gib} free on the log folder's volume, below the floor of "
                         f"{s.floor / (1 << 30):g} GiB: warn and above are kept, repeats folded, the rest counted",
                         free=free, floor=s.floor, state="low")
        else:
            self._said_stop = False
            folded = self._flush_folds(force=True)  # (the repeats folded below the floor: written, not lost: m1)
            if folded:
                self._put_now(folded, [True] * len(folded))
            self._system("info", f"writing resumed: {gib} free on the log folder's volume, above the floor and its "
                         "margin", free=free, floor=s.floor, state="ok")

    def _system(self, level: str, msg: str, **fields) -> None:
        """A record of the process's own about its log, kept whatever the floor (it is not filtered)."""
        from ..logs import record_time

        rec = records.make(self.state.main.source, level, msg, times=record_time(), target="liminal_libs.logbook",
                           app=self.state.main.app, fields=fields)
        self._put_now([rec], [True])

    def _put_now(self, recs: list, echo: list) -> int:
        """`recs` numbered and written now: how many were written whole. Those that were not have their numbers given
        again and are each counted; one cut by a failed write keeps its number and is said as cut (the T37 review's
        M4)."""
        if self.clock() < self._retry_at:
            self._lost(recs)
            return 0
        before = self.seq
        lines = [self._number(r) for r in recs]
        written, cut = self._emit_lines(lines, recs, echo)
        if written < len(lines):
            used = min(len(lines), written + (1 if cut else 0))
            self.seq = before + used
            if cut and written < len(recs):
                self._note("a record was cut by a failed write", recs[written]["level"])
            self._lost(recs[used:])
        return written

    def _kept(self, rec: dict) -> bool:
        n = records.NUMBERS[rec["level"]]
        if self.floor_state == floor_.STOP:
            return n >= records.NUMBERS["fatal"]
        if self.floor_state == floor_.LOW:
            return n >= records.NUMBERS["warn"]
        return True

    # -- folding repeats (below the floor) ------------------------------------------------------------------------
    def _fold(self, rec: dict, now: float) -> bool:
        """True when `rec` repeats one seen within the fold window (counted into it, not written)."""
        if self.floor_state == floor_.OK:
            return False
        key = (rec["source"], rec["level"], rec.get("msg"))
        got = self._folds.get(key)
        if got is not None and now - got[0] < self.state.settings.size("fold_s"):
            got[1] += 1
            got[2] = rec
            return True
        if got is not None:
            self._folds.pop(key, None)
            self._pending_folds.append(got)
        if len(self._folds) < FOLD_MOST:
            self._folds[key] = [now, 0, rec]
        return False

    def _folds_due(self, now: float) -> bool:
        window = self.state.settings.size("fold_s")
        return any(now - v[0] >= window and v[1] for v in self._folds.values()) or bool(self._pending_folds)

    def _flush_folds(self, force: bool = False, now: float | None = None) -> list:
        """The folded repeats whose window passed (or all, `force`), as records with `fields.repeated`."""
        now = self.clock() if now is None else now
        window = self.state.settings.size("fold_s")
        done = list(self._pending_folds)
        self._pending_folds = []
        for key, v in list(self._folds.items()):
            if force or now - v[0] >= window:
                self._folds.pop(key, None)
                done.append(v)
        out = []
        for first, n, last in done:
            if n:
                rec = dict(last)
                rec["fields"] = {**(rec.get("fields") or {}), "repeated": n}
                out.append(rec)
        if force and not done:
            self._folds.clear()
        return out

    # -- writing --------------------------------------------------------------------------------------------------
    def _number(self, rec: dict) -> str:
        """The record's line, given the process's next `seq` and masked. A record that cannot become a line (whatever
        slipped past records.make) is written as a stand-in saying so, with its source, level and times: the rest of
        its batch is never lost with it (the T37 review's M1)."""
        self.seq += 1
        rec["seq"] = self.seq
        try:
            redact.record(rec)
            return records.dumps(rec)
        except Exception as e:  # noqa: BLE001
            self.unwritable += 1
            why = records.cut(records.text_of(f"{type(e).__name__}: {e}"), 512)
            stand = {k: rec.get(k) for k in ("t", "tz", "mono", "source", "level", "target", "seq", "app")
                     if isinstance(rec.get(k), (int, str))}
            stand["msg"] = f"a record could not be written: {why}"
            stand["fields"] = {"unwritable": 1}
            try:
                return records.dumps(stand)
            except Exception:  # noqa: BLE001
                import json

                # (1.116.3, the T37b review's n2: `at` here too, as on every line: its `t` 0 at offset "")
                return json.dumps({"t": 0, "at": "1970-01-01T00:00:00.000000+00:00", "tz": "", "mono": 0,
                                   "source": "?", "level": "warn", "msg": "a record could not be written",
                                   "seq": self.seq})

    def _gap_record(self) -> dict | None:
        if self._gap and self.floor_state != floor_.OK:
            if self.floor_state == floor_.STOP:
                return None  # (below the stop floor only fatal is written: the counts go on, into the end line)
            if self.clock() - self._last_gap < self.state.settings.size("fold_s"):
                return None  # (below the floor one gap record a fold window, not one a batch)
        if not self._gap:
            if redact.overflow_unsaid():
                from ..logs import record_time

                return records.make(self.state.main.source, "warn",
                                    f"the redaction register is full ({redact.REGISTER_MOST} values): later values "
                                    "are masked by their shapes alone", times=record_time(),
                                    target="liminal_libs.logbook")
            return None
        total = sum(self._gap.values())
        reasons: dict[str, int] = {}
        levels: dict[str, int] = {}
        for (reason, level), n in self._gap.items():
            reasons[reason] = reasons.get(reason, 0) + n
            levels[level] = levels.get(level, 0) + n
        why = "; ".join(f"{n} {r}" if len(reasons) > 1 else r for r, n in reasons.items())
        from ..logs import record_time

        rec = records.make(self.state.main.source, "warn",
                           f"{total} record{'s' if total != 1 else ''} dropped: {why}", times=record_time(),
                           target="liminal_libs.logbook", app=self.state.main.app,
                           fields={"dropped": total, **{f"dropped_{lv}": n for lv, n in levels.items()},
                                   "reasons": "; ".join(f"{r}: {n}" for r, n in reasons.items())})
        return rec

    def _write(self, items: list, now: float) -> None:
        recs, echo = [], []
        for rec, _size, echoed in items:
            if not self._kept(rec):
                key = (f"the disk is below the {'stop ' if self.floor_state == floor_.STOP else ''}floor",
                       rec["level"])
                self._gap[key] = self._gap.get(key, 0) + 1
                continue
            if self._fold(rec, now):
                continue
            recs.append(rec)
            echo.append(echoed)
        for rec in self._flush_folds(now=now):
            recs.append(rec)
            echo.append(True)
        gap = self._gap_record()
        if gap is not None:
            recs.insert(0, gap)
            echo.insert(0, False)
        if not recs:
            return
        said = dict(self._gap) if gap is not None else {}
        written = self._put_now(recs, echo)
        if gap is not None and written >= 1:  # (the gap record written whole: the counts it said are taken out)
            self._last_gap = self.clock()
            self._dropped_total += sum(said.values())
            for key, n in said.items():
                left = self._gap.get(key, 0) - n
                if left > 0:
                    self._gap[key] = left
                else:
                    self._gap.pop(key, None)

    def _lost(self, recs: list) -> None:
        for r in recs:
            if r.get("target") == "liminal_libs.logbook" and r.get("fields", {}).get("dropped"):
                continue  # (a gap record not written: its counts stay)
            key = ("the log folder could not be written", r["level"])
            self._gap[key] = self._gap.get(key, 0) + 1

    def _emit_lines(self, lines: list[str], recs: list, echo: list) -> tuple[int, bool]:
        """The lines appended: (how many were written whole, whether the one after them was cut)."""
        from .files import PartialWrite

        try:
            self.state.file.write(lines)
        except Exception as e:  # noqa: BLE001 - a full disk, a folder that cannot be made: counted, tried again later
            self._retry_at = self.clock() + RETRY_OPEN_S
            try:
                self.state.file.close()
            except Exception:  # noqa: BLE001
                pass
            if isinstance(e, PartialWrite):
                self._echo(recs[:e.lines], echo[:e.lines])
                return e.lines, e.torn
            return 0, False
        if any(records.NUMBERS[r["level"]] >= records.NUMBERS["error"] for r in recs):
            self._sync()
        self._echo(recs, echo)
        return len(lines), False

    def _sync(self) -> None:
        try:
            self.state.file.sync()
        except Exception:  # noqa: BLE001
            pass
        self._last_sync = self.clock()

    def _echo(self, recs: list, echo: list) -> None:
        out = self.state.console
        if out is None:
            return
        for rec, done in zip(recs, echo):
            if done:
                continue
            try:
                out.write(records.line(rec, levels=False) + "\n")
                out.flush()
            except Exception:  # noqa: BLE001 - a console closed: no echo
                self.state.console = None
                return

    def _note(self, reason: str, level: str, n: int = 1, why: str = "") -> None:
        key = (f"{reason}{f' ({why})' if why else ''}", level)
        self._gap[key] = self._gap.get(key, 0) + n

    # -- flush and end --------------------------------------------------------------------------------------------
    def flush(self, within: float = END_WITHIN_S) -> bool:
        """Everything queued written and synced, waiting at most `within` seconds (True when done). From the log
        thread itself: one cycle, no wait."""
        if threading.current_thread() is self._thread:
            return False
        if self._thread is None or not self._thread.is_alive():
            self.cycle()
            self._sync()
            return not len(self.state.queue)
        self._flushed.clear()
        self._want_flush = True
        self.state.queue.wake.set()
        done = self._flushed.wait(max(0.0, within))
        return done

    def end(self, within: float = END_WITHIN_S) -> bool:
        """The graceful end: what is queued written within `within` seconds, then the `end` line, then a sync. True
        when the end line was written."""
        began = time.monotonic()
        self.flush(within)
        self._stopping = True
        self.state.queue.wake.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(max(0.0, within - (time.monotonic() - began)))
            if t.is_alive():
                return False  # (a write that hangs: no end line, the file reads as ended uncleanly)
        with self._busy:
            # (from here an emitter prints, as before any Terminal; until here every record went to the queue, so
            # what other threads logged during the end, and a windowless stdout's last partial line, are written: the
            # T37 review's m4 (a) and n1)
            self.state.ended = True
            try:
                self._cycle()
                folded = self._flush_folds(force=True)
                if folded:
                    self._put_now(folded, [True] * len(folded))
            except Exception:  # noqa: BLE001
                pass
            # (put or dropped after the last drain: counted into the end line, never silently lost)
            late = len(self.state.queue) + sum(dict(self.state.queue.dropped).values())
            if not self.state.file.opened and not self.state.file.paths:
                return False  # (nothing was ever written: no file, so no end line)
            from ..logs import record_time

            t_ = record_time()
            line = records.json_end(t_, self.seq, self._dropped_total + sum(self._gap.values()) + late)
            try:
                self.state.file.write([line])
                self.state.file.sync()
            except Exception:  # noqa: BLE001
                return False
            finally:
                self.state.file.close()
        return True
