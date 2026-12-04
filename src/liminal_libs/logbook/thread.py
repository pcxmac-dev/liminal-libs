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
        self.cycles = 0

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
                self._note("the log thread failed", "info", 1, why=f"{type(e).__name__}: {e}")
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
            for key, n in dropped.items():
                self._gap[key] = self._gap.get(key, 0) + n
            for line in self.state.take_pending():
                self._emit_lines([line], [], [])
            if not items and not self._gap and not self._folds_due(now):
                break
            self._write(items, now)
            if not items:
                break
        if self.state.file.unsynced and (self._want_flush or self.clock() - self._last_sync >= s.size("sync_s")):
            self._sync()

    # -- the floors ---------------------------------------------------------------------------------------------------
    def free(self) -> int | None:
        if self._free is not None:
            return self._free()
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
            self._flush_folds(force=True)
            self._system("info", f"writing resumed: {gib} free on the log folder's volume, above the floor and its "
                         "margin", free=free, floor=s.floor, state="ok")

    def _system(self, level: str, msg: str, **fields) -> None:
        """A record of the process's own about its log, kept whatever the floor (it is not filtered)."""
        from ..logs import record_time

        rec = records.make(self.state.main.source, level, msg, times=record_time(), target="liminal_libs.logbook",
                           app=self.state.main.app, fields=fields)
        self._emit_lines([self._number(rec)], [rec], echo=[True])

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
        self.seq += 1
        rec["seq"] = self.seq
        redact.record(rec)
        return records.dumps(rec)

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
        if self.clock() < self._retry_at:
            self._lost(recs)
            return
        before = self.seq
        lines = [self._number(r) for r in recs]
        if not self._emit_lines(lines, recs, echo):
            self.seq = before  # (nothing written: the numbers are given again)
            self._lost(recs)
            return
        if gap is not None:
            self._last_gap = self.clock()
            self._dropped_total += sum(self._gap.values())
            self._gap.clear()

    def _lost(self, recs: list) -> None:
        for r in recs:
            if r.get("target") == "liminal_libs.logbook" and r.get("fields", {}).get("dropped"):
                continue  # (a gap record not written: its counts stay)
            key = ("the log folder could not be written", r["level"])
            self._gap[key] = self._gap.get(key, 0) + 1

    def _emit_lines(self, lines: list[str], recs: list, echo: list) -> bool:
        try:
            self.state.file.write(lines)
        except Exception:  # noqa: BLE001 - a full disk, a folder that cannot be made: counted, tried again later
            self._retry_at = self.clock() + RETRY_OPEN_S
            try:
                self.state.file.close()
            except Exception:  # noqa: BLE001
                pass
            return False
        if any(records.NUMBERS[r["level"]] >= records.NUMBERS["error"] for r in recs):
            self._sync()
        self._echo(recs, echo)
        return True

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
            try:
                self._cycle()
                for rec in self._flush_folds(force=True):
                    self._emit_lines([self._number(rec)], [rec], [True])
            except Exception:  # noqa: BLE001
                pass
            if not self.state.file.opened and not self.state.file.paths:
                return False  # (nothing was ever written: no file, so no end line)
            from ..logs import record_time

            t_ = record_time()
            line = records.json_end(t_, self.seq, self._dropped_total + sum(self._gap.values()))
            try:
                self.state.file.write([line])
                self.state.file.sync()
            except Exception:  # noqa: BLE001
                return False
            finally:
                self.state.file.close()
        return True
