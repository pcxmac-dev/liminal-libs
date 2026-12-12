# Changelog

## 1.121.0 (2026-12-12)

T125b adds D61 guards for processes serving clients. See [hosted mode](docs/hosted.md) for startup and migration.

- Servers refuse root. Desktop serving requires `LIMINAL_DEPLOYMENT=desktop`, a local seat, loopback
  and no front or tunnel evidence. A forwarded request switches off local trust until restart.
  The desktop-only HTTP gate then returns 403, including for marked links between apps.
- Root, engine, program and URL hooks require a verified administrator in both modes.
  Hosted deployments have no grants for root, engines or user programs.
- `WorkRegistry` separates terminals and jobs by authenticated owner and revokes them on sign-out.
  Children inherit only named variables. Hosted plugins use the request vault and HTTP clients pin public addresses.
- Platform and Login still need the T125c integration. Native applications keep the launching account's access.

## 1.120.0 (2026-12-12)

T124a fixes account checks for linked apps and key checks for shared model servers.

- `apps.binding.forward` marks every request to a linked app. `web.this_account` checks for forwarding on each
  request before using the socket's cached owner. Passwordless Login and other machine-only actions require a
  direct request from this OS account. Sign in with a password when reaching Platform through Charts.
- `ModelServer.prepared` refuses a shared start when the Login key is missing, unreadable or invalid, the server
  checks no key, or the launch omits it from the child's environment. The page and boot log explain why. The
  saved settings stay intact and each boot retry reads the key again.

## 1.119.0 (2026-12-10)

Grok Bot's G1 (high): any local OS account could sign in to the login without a password, since every account reaches
127.0.0.1 and `web.from_this_machine` trusted every loopback peer.

- `peers.same_account(local, peer)`: whether the other end of a loopback TCP connection is a process of this OS
  account. Windows: its owner in GetExtendedTcpTable, that process's token user against this one's. Linux: its uid in
  /proc/net/tcp(6). Elsewhere: no.
- `web.from_this_machine` now also needs `web.this_account`, asked once per connection (about 0.7 ms on Windows) and
  kept with the socket, never by address and port. A stand-in handler with no socket is not this account.
- `winacl.process_sid(pid)`: another process's token user.
- `host.owner_key(path)`: the IPC key's owner-only, made-once key file, for any key this account keeps (the login's
  sealing key, G2). A new key folder is made 0700. The test guard (pytest plugin) gives every run its own
  LIMINAL_SEAL_DIR, as it does LIMINAL_IPC_DIR.

## 1.118.3 (2026-12-07)

T47b (O17): Linux appends to no log on another system's drive. The O17 probe
(Desktop/planning/logs/2026-12-07/O17-followups/probe/o_append.md) found O_APPEND over WSL's 9p mount of Windows'
drive (`/mnt/c`) not atomic across Linux processes (73.6% of four writers' bytes lost in each of three runs, no write
short, no error) and blind to a Windows writer's appends (all 20,000 of its lines lost to two Linux writers, flock or
not); on WSL's ext4 four writers lost nothing. Each change has a test that fails with it undone (the undo runs and the
probe rerun in Desktop/planning/logs/2026-12-07/T47b/).

- **This system's own copy (`logs.own_path`, `logs.shared_drive`)**: off Windows, a log named on another system's
  drive (`mounts.foreign`) is written as `<log folder>/foreign/<its whole path>` (the log folder: LIMINAL_LOG_DIR,
  else log/ in the project folder, Linux's own disk in the WSL suite), then `~/.liminal/logs/foreign` when the log
  folder is on that drive too, else (both on a share: a Linux host with a network home, never WSL) the name itself,
  as 1.118.2 wrote. The whole path kept is the file's, not its spelling (links followed; on a Windows drive seen from
  WSL, Windows' name in one letter case). Chosen over a lock (flock held among four Linux writers, but covers only
  one WSL kernel's processes, never a Windows writer, made each write about four times slower, and a hung holder
  stops every writer) and over a file per process (a file can have two writers in one process tree: the link's helper words and its notes,
  a keeper's command and its notes; and a file per start is the T47 review's M2). On Windows nothing changes.
- **Where it applies**: `logs.append_only` (every appender's open: the handle is the copy's) and `logs.move_aside`
  (the copy is what is moved); `keep.note`, `keep.rotate`, `keep.run_once` and `launch.note` (no folder made on the
  other drive, a keeper's log rotated where it is written); `children._Log` (a child's log and the calls log: its
  `path` is the copy) and `children.last_lines` (read from the copy, as a plugin's page reads its server's lines);
  `storage.link.error_file` (from WSL the default `link-linux.log` beside liminal.log on `/mnt/c`, which the
  integrator, the charts and their helpers' words appended to at once: the probe's exposed file, the T47 review's L4).
  Tests: test_t47b_shared_drive (7).
- **The T47b review's fixes** (Desktop/planning/logs/2026-12-07/T47b/review.md, fix.md): M1, the last way was a file
  of the process's own (`<stem>.<system>-<pid><suffix>`), which every caller that maps the name and then calls a
  function that maps it again named a second time: never moved aside, opened again for every line, unread by another
  process, keep's command and notes in two files; it is the name itself now, and `own_path(own_path(p)) ==
  own_path(p)`. m1: keep's notes and command and the link's error file make a copy's folder owner-only
  (`logs.own_path_made`), as append_only, serve's notes and a child's log did. m2: one file spelled several ways (a
  link, another letter case on drvfs) has one copy (`_one_name`). m3, m4: `logs.newest_first` and `logs.files_of` (so
  `logs.tail`, an app's panel, and `children.last_lines`) read the copy, then the name itself: the lines written there
  before 1.118.3, or since by a writer on an older library. Tests: test_t47b_review_fixes (9), each failing with its
  fix undone.
- **Not changed, and why**: the process files (`logbook/files.py`) have one writer each, made with O_EXCL, and Linux's
  log folder is its own disk (D23 §5.5); Logger has written no text file since 1.116.0 (its `logs/liminal-linux.log`
  is a legacy name its records point to); a container's log is a new file per run, one writer; mongod refuses a data
  folder on another system's drive (`mounts.owner_only`); linuxsys's journal and lock are root's local files.

## 1.118.2 (2026-12-07)

O17 follow-ups: what the T37d, T41, T42, T43 and T47 checks left for a later libs change (Desktop/planning/
2026-11-30.md; the checks in Desktop/planning/logs/2026-12-04/t37d/verify3.md, logs/2026-12-05/t41/verify.md,
logs/2026-12-05/t42/verify.md, logs/2026-12-05/t43/verify3.md and logs/2026-12-04/t47/review.md). Each change has a
test that fails with it undone (the undo runs in Desktop/planning/logs/2026-12-07/O17-followups/libs/).

- **A kept listing's tests (the T42 verify's not-blocking 2: UL5, UL6, UL12)** (`logbook/recent.py`, its code for these
  unchanged): a folder's listing is listed again once LIST_KEEP_S (60 s) is past, so a long-running process's file that
  fell out of the newest kept and writes again is seen then; a listing kept for fewer files than a read asks is listed
  again; `records_for` (logs.tail's merge) keeps its folders' listings between reads as `lines_of` does. Tests:
  test_logbook_recent's test_a_kept_listing_is_listed_again_after_list_keep_s,
  test_a_kept_listing_of_fewer_files_than_asked_is_listed_again and
  test_records_for_keeps_its_folders_listing_between_reads.
- **A file listed before its header is written (P9)** (`logbook/recent.py`, `_head_of`): no header is kept that was
  not there yet, as `_scan` keeps none: the next poll reads it again, so that process's lines show its own pid, not
  `[pid 0 ...]` for good (with `legacy_dir` too: its file was taken for its database's before, by `_scan`, which
  reads the header itself, only with pid 0). Test:
  test_a_file_listed_before_its_header_is_written_shows_its_pid_once_it_is.
- **The cached legacy scan advances once (P11)** (`logbook/recent.py`, `_scan`): two polls looking through one
  process file at once (the threaded servers) each read from the position they took, and the position is set under
  `_lock` from it, never added to twice; a `legacy` line in the bytes once skipped is read. Test (by its order: a
  second poll runs whole between the first's read and its advance):
  test_two_polls_scanning_one_file_at_once_advance_it_once. The paths a scan gives are a copy taken under `_lock`, so
  a poll looking through them while another adds to the shared set never raises (the O17 review's 8, there before;
  test_a_scans_paths_are_a_copy_no_later_scan_changes).
- **A plugin refused at its attach is let go inside its own emitter (the T43 verify 3's item 5)** (`apps/app.py`,
  `App.attach`): a plugin that does not keep the login its app attached it with is let go (`detach()`) inside its
  emitter, as `App.detach` lets it go since 1.118.0, so what it logs then is its record; and what it started is
  ended (`lifecycle.end_owned`, TERM within its STOP_DEADLINE_S), as `App.detach` ends it (the O17 review's 11).
  Tests: test_t43_review_fixes' test_a_plugin_refused_at_its_attach_is_let_go_inside_its_own_emitter and
  test_a_plugin_refused_at_its_attach_has_what_it_started_ended.
- **No record of a character cut in two after a skipped piece (the T43 verify 3's item 7, V3L3)**
  (`machines/children.py`, `_Lines.end`): while a skipped piece's line is still being dropped, the end gives nothing,
  its decoder's replacement character neither. Test: test_a_character_cut_in_two_after_a_skipped_piece_gives_no_record.
- **Moved logs read in the order they were moved, a clock stepped back too (the T47 review's L6)** (`logs.py`: `_move`
  names the file through `_after_newest`, which reads `rotated()`): a log's new dated name is never before the newest
  dated name already there (one microsecond after it then), so `rotated()` gives the files newest first and `tail()`
  reads the newest first even where the wall clock stepped back between two moves (NTP, a hand); a tie (the same
  microsecond) is still its `-n`. Cost: after a clock set forward and back, the names run ahead of the clock until it
  catches up; names made before 1.118.2 under a clock stepped back keep their order. The newest dated name sets the
  floor, not the oldest. A stray file beside the log named in the dated form that is no time (a month 13), or at the
  last time a datetime holds, never makes a move raise (`move_aside` never does): the first is passed over, the second
  leaves the clock's time (the O17 review's 1: before, every later move of that log raised, so a child's log stopped for
  good at its first move, or its reader thread ended). Tests: test_log_rotation's
  test_moves_under_a_clock_stepped_back_are_read_in_the_order_they_were_moved,
  test_the_newest_dated_name_sets_the_floor_not_the_oldest, test_a_stray_dated_name_never_makes_a_move_raise and
  test_a_childs_log_past_its_size_loses_no_line_beside_a_stray_dated_name.
- **The T41 verify's not-blocking 5** (`host.py`, `auditing.py`, `logs.py`): a host's work that fails is an
  `error` record (D23 §3.2: an uncaught failure; it was at `info`), its traceback the record's `exc` (16 KiB), so a
  long one never loses its last line, the exception, to `msg`'s cut from the end; `msg` names the exception (an extra
  output given as `log=`, print or a list, gets that line, no longer the traceback). A pull whose audit is a mismatch
  is said at `warn` where its log has levels (an emitter, or a `logs.Logger` shim, which now has `.warn`; a plain
  callable is called as before); a finding that is no mismatch stays at `info`. `Sweep.run`'s numbers count the pulls
  audited that did not match (`mismatch`, its cache pass and each series' visit: `Visit.mismatch`, its last field),
  which the integrator's auditors sum. Tests: test_shutdown's
  test_a_hosts_work_that_fails_is_an_error_its_traceback_whole_in_exc; test_auditors'
  test_a_pull_that_does_not_match_is_said_as_a_warning (a repaired one at info beside it),
  test_a_mismatch_through_a_logs_logger_shim_is_a_warning and test_a_sweep_counts_the_pulls_that_did_not_match (a
  pull that matches beside the one that does not).
- **Tests for 1.116.5's finer parts (the T37d verify 3's question 3: C03, C17, C23, C24, X08)**
  (`machines/containerhost.py`, unchanged): a PGP key with `MessageID:`, `Hash:` and `Charset:` armor headers is masked
  whole and counted (one more format of test_a_key_in_each_format_is_masked_whole_and_counted); a BEGIN line that a
  mask leaves as it is, last in its block, makes that block no clean one, so the key after it is masked whole
  (test_a_begin_line_a_mask_leaves_as_it_is_holds_its_block_masked_again); a log of standard error alone whose read
  ends mid-hold keeps the lines held as the placeholder
  (test_an_errors_only_log_ending_mid_hold_keeps_its_held_lines_as_the_placeholder); a write that fails while the other
  stream holds lines is followed by the closing line alone
  (test_a_write_failing_while_the_other_stream_holds_lines_is_the_files_last_line); a log its engine keeps none of
  says its reason masked and cut to WHY_WORDS (test_a_log_its_engine_keeps_none_of_says_its_reason_masked_and_cut).
- **Known limits named (the T37d verify 3's question 2, answered (a))**: the read's end and the byte bound mask
  ordinary lines, as the cap does (1.116.5's known limits, below, now say so).
- The CHANGELOG: 1.109.0, 1.110.0, 1.110.1 and 1.111.0 are no longer marked provisional (D23's NL5).
- The O17 review's fixes (Desktop/planning/logs/2026-12-07/O17-followups/libs/review.md, fix.md): its 1 (M) and
  its 2 to 11, each change with a test that fails with it undone, as above.
- Not here: the T43 verify 3's item 6 (blank records from a job's `log("")` and the tail of spaces its `finish`
  gives) is in liminal-platform's app.py (`job_output`), not in this library.

## 1.118.1 (2026-12-06)

CI review fixes (Desktop/planning/logs/2026-12-06/ci-review/).

- **The built-in Administrator is you, not another** (`logbook/winacl.py`). A list read back names a machine's
  built-in Administrator (RID 500) `LA`, not by its SID, so `others()` counted the owner of a folder made
  owner-only as another principal, when you are that account (the CI runners' user). `sddl_names(sid)` and
  `user_names()` give the SID and its alias (`LA`, `LG` for 501); `others()` leaves out all of them. Test:
  test_logbook_review's test_the_built_in_administrator_written_la_is_you_not_others, on every OS.
- Tests: the zone test sets TZ with `os.putenv` (`os.environ` is the conftest's stand-in, which tzset never
  reads); the linuxsys entry runs past pytest's assertion rewriter (no `get_code` for runpy); the named pipe's
  list is compared through `user_names()`.

## 1.118.0 (2026-12-05)

T43 of D23 (Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md, §3.6 and N10 (a)): a platform plugin's
children through the Terminal path. Built on 1.117.0 (T42). Each change has a test that fails with it undone
(tests/test_children_records.py and the tests named below; the checks in Desktop/planning/logs/2026-12-05/t43/).

- **A child's lines are its plugin's records** (`machines/children.py`). A child's own file stays a text file with
  1.115.0's stamped lines, and each line is also given to its plugin's emitter at `debug`, target `child:<name>`,
  without the stamp: the record has its own `t`, `tz` and `mono`. A line in our own form (a note of this module's)
  loses its stamp and `[pid N source]` too. Lines are cut where the file's are (a lone carriage return ends one), at
  LINE_CHARS, with the secrets the file never holds replaced the same way; a blank one is left out; the last line, not
  ended, is given at the close. At the default `info` nothing is made of them, so a model server's lines appear when
  its source is at debug (`LIMINAL_LOG_LEVELS=plugin-ollama=debug`). Before a process's Terminal runs nothing is given
  (the default emitter would print them). A log that can no longer be written still gives its lines.
  - `_Log(emit=)`: the emitter; `child_emitter(log, name)`: `log`'s source and app (logbook.CURRENT: the one current
    now) with target `child:<name>` and none of its extra outputs (an app's `print` echoes no child's line).
  - `Child(emit=)` and `Piped(emit=)`: the emitter given, else the one current when it is started: the plugin's, inside
    an app's ask of it (App.ask, attach) or the platform's (liminal-platform 0.43.0). A Piped's error output is given
    the same way; its standard output stays its plugin's messages, not records.
- **Their files under the log folder:** `children.folder_of(plugin)` is `<log folder>/plugin-<name>/children/`; a
  model server's log (`ModelServer.log_path`) and a protocol plugin's calls log (`ProtocolPlugin.calls_log`, its lines
  the plugin's records too, target `child:calls`) are kept there as their plugins restart. The folder is made by the
  first file opened in it (`_Log.open` and `launch.note` make their folders with `logbook.files.make_folder`: 0700 on
  Linux, a protected list on Windows), never by a read. The files before stay where they were for Q13's move:
  `ModelServer.old_log_path` (home/logs/<name>.log); a removed instance says where each of its logs stays.
- **`ModelServer.log_of`** reads the log under the log folder and, while it holds fewer than LOG_LINES, the last lines
  of the one before (a server not started again since, or one a boot task with an older library still runs); the
  file written last comes last.
- **`launch serve`** writes its notes to the same file under the log folder, and starts the server inside its plugin's
  emitter (`_plugin_emitter`: its own once attached, else `plugin-<name>`'s), so the server's lines are its plugin's
  records, not serve's own (`launch`). The boot task's own log (`<name>.boot.log`) stays where its task writes it.
- **`MachinePlugin.LOG_HOOKS`** (N10 (a); Q7: only the admin reads logs): a plugin's hooks whose answer is a log's
  lines, `()` by default; `ModelServer.LOG_HOOKS = ("log_of",)`. liminal-platform 0.43.0 asks them only for its login's
  admin, signed in at its page.
- No rotated child file is replaced or cut (T47's rule): a log pushed past its size many times with its records beside
  it keeps every line once in its files, and gives each once.
- Tests: tests/test_children_records.py (new; stand-ins, no process: run apart from test_children.py), and in
  tests/test_launch.py, test_protocol.py and test_modelserver.py the instance's log and the calls log under each test's
  own log folder, a round's server inside its plugin's emitter, the calls log's records, `log_of` over both files.

The T43 review's fixes (Desktop/planning/logs/2026-12-05/t43/review.md; Q1 to Q4 taken as recommended; the checks in
fix-undo.log beside it, tests/test_t43_review_fixes.py and the tests named below):

- **M1 (2):** `Plugin.signal` runs its `app_stopping` and the end of what the library started for it inside its own
  emitter (`logbook.use(self.log)`), so what a plugin logs as it stops is its record whichever app stops it.
  (liminal-platform 0.43.0 sets it around the calls it makes into a plugin itself, as its CHANGELOG names them.)
- **M2 (1), Q1 (a):** an exited model server's status says `exited (code N): Log says why`, never its log's last line:
  a status is read by anyone at the page and by a program with no sign-in. The admin reads the line through Log.
- **M2 (2), Q2 (a) and Q3 (a): more LOG_HOOKS.** `ContainerHost.LOG_HOOKS = ("hosted_logs",)`: at the page the
  admin's, its owner still asking it through the app (it is one of its SERVICE_HOOKS). `ContainedService.LOG_HOOKS =
  ("service_log",)`, the relay of it on a service plugin's page. `ProtocolPlugin.LOG_HOOKS = ("calls",)`, its audit
  ring. Still open, as Q4 (a) leaves them for T45: Docker's and Kubernetes' own `logs` hooks, and the MCP plugin's
  Calls tab (`calls_tab`, the same ring), in their plugins' repositories.
- **m3:** `ModelServer.log_of` reads both files, LOG_LINES lines in all, the file written last at the end and its
  lines taken first, whatever the other holds (a new file of 40 lines or more hid the live one).
- **m5:** the calls log is written whatever the home's drive says (it is the log folder's file now), and a line whose
  file cannot be opened is still the plugin's record (and said by the next status).
- **m6:** the conformance check reads LOG_HOOKS: a tuple of hook names, each one of its HOOKS (a bare string, a missed
  comma, is a problem in words).
- **n1:** a child's lines below their source's threshold are neither split nor parsed: `logbook.enabled(source,
  level)` is asked first (`_Log._wanted`). A stand-in emitter, no logbook.Emitter, is given every line as before.
- **n2:** launch.py's and modelserver.py's words say where a server's log is now. **n4:** the Log forms say "(admin
  only)". **n5:** `logbook.files.make_folder` looks once at a folder made already, not at each parent (each calls-log
  line opened its file through it). **n6:** `launch serve` writes its notes in the file its plugin names
  (`log_path`), once the plugin is found.

The T43 verify's fixes (Desktop/planning/logs/2026-12-05/t43/verify.md; the checks in fix2-undo.log beside it;
tests/test_t43_review_fixes.py):

- **Blocking 2:** `App.detach` runs the plugin's `detach()` and the end of what the library started for it
  (`lifecycle.end_owned`) inside its emitter (`plugin-<name>`), as `App.attach` runs its attach, so a plugin let go
  when it is turned off (the platform's switch, the tray's right click) logs its stop as its own records. The calls
  the library's App makes into a plugin inside its emitter are now its `attach`, its `detach` and that end, `App.ask`
  (and a node's request, `nodes.PluginHillock`), and `Plugin.signal`'s `app_stopping` and end.
- **VL1:** a child's line written across a change of its source's threshold is never two lines joined in one record,
  nor a piece of one: a piece not looked at (`_Lines.skip`) drops the line held before it and the line it ends
  inside, and resets the decoder. **VL3:** `_Log.write` and `close` ask `_wanted()` inside their try, so nothing of
  the records stops the child's own file, even a `logbook.enabled` that raises.

## 1.117.0 (2026-12-05)

T42 of D23 (Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md, §1.3 and N10 (a)): what liminal-charts
0.2.35's log panels read, for the admin alone. Each change has a test that fails with it undone
(tests/test_logbook_recent.py; the checks in Desktop/planning/logs/2026-12-05/t42/undo.log).

- **`logbook.recent.lines_of(sources, lines, most_bytes, folder, keep, read_most, legacy_dir)`**, the design's
  `recent`: the newest lines of named sources, oldest first, as `(t, line)` in logs.line's form (as `records_for`).
  `sources` are main sources (their folders' names) or fnmatch patterns (`host-*`), or one name as a str; only the
  matching folders are listed, and a read does not depend on the name an old file had on a system (L12: the Linux
  suite's panels looked for Windows' `liminal.log` while Linux's processes named `liminal-linux.log`). `keep(record)`
  picks the records a panel shows before the newest are taken; `legacy_dir` keeps only the processes that name an old
  file in that folder (one database's, whatever the file's name). Bounded: the newest FILES_MOST files, `most_bytes`
  of each, at most READ_MOST (4 MiB) in all a call; each file's pid read once from its header. Read only; never raises.
- **A folder's listing bounded and kept** (the T37 review's L4): `_files(folder, sources, most)` keeps each folder's
  newest `most` as the listing goes (`heapq.nlargest` over the scandir stream, a `Path` made for those alone), and
  keeps that listing LIST_KEEP_S (60 s): a read in between stats the folder and the files kept, and lists the folder
  again at once when its own time changed (a process started in it) or is within RACY_NS (2 s) of the listing (a
  coarse clock). A poll costs one stat a folder plus FILES_MOST at most, however many files a hosts' folder holds
  until T44 moves taken files away; a long-running process's file that fell out of the kept files and writes again is
  seen at the next listing, within 60 s. `records_for` (the old panels' path) lists the same way.
- **`logs.tail(path, lines, most_bytes, follow=False)`**: the text file and its moved files alone, without the records
  of the processes that name it (a panel that reads its sources' records itself would show them twice). `follow`
  is True by default: the panels of an app before 0.2.35 read as before.
- **`logs.own_file(path)`**: this system's own text log for a path: the path itself, or beside a database on another
  system's drive `<stem>-<system><suffix>` (logs/liminal-linux.log), the rule `Logger` already used (it now calls this).

The T42 review's fixes (Desktop/planning/logs/2026-12-05/t42/review.md; the checks in fix-undo.log beside it):

- **M1:** the listing above. 1.117.0 as first built said a read no longer grew with the folders, but it still listed
  and sorted every file of the hosts' folders (259 of the live folder's 267 files; 26,000, about 90 days, took 98 ms
  and 11 MiB a poll): a `Path` and a tuple for every file, sorted, before FILES_MOST were taken.
- **m3:** `legacy_dir`, for liminal-charts' panels of one database: a file's header is enough when it names that
  folder (a process names its database's as it starts); else its later lines are looked through (`_scan`, read on
  from where it was last read, at most 16 MiB a file, outside the read's budget).
- **n1:** `read_most` is an upper bound once the first file was read (a call read up to READ_MOST plus a file).
- **n2:** one source given as a str is that source (its characters matched nothing, silently).

## 1.116.5 (2026-12-04)

T37d: the container-log work finished, the T37c verify's §4 (Desktop/planning/logs/2026-12-04/t37c/verify.md) and the
parts the T37c review left (review.md). Each change has a test that fails with it undone
(tests/test_service_containers.py, tests/test_contained_service.py; the checks in
Desktop/planning/logs/2026-12-04/t37d/build-tests.log and build-tests-ubuntu.log).

- **Masked before any cut (§4.1, the verify's probe V7):** docker's own words for a log it did not give were cut to 300
  characters (ENGINE_WORDS) in the runtime before the host masked them, so a secret across that cut kept its first
  characters unmasked in the refusal, the work's answer and lines, the next plan's accept, the memory (and an Update…'s
  refusal), the warn records and the kept part's "not whole here" line. Now the runtime cuts them far wider (4,096), and
  `ContainerHost._why` drops a last word its runtime cut, masks, then cuts to WHY_WORDS (400); the kept part's line and
  the work's line about it say that. `_mask` (and so every work line, answer and reason) goes through the logbook's
  redaction after the services' own secrets, which masks a run of a long secret's first characters that ends its word (a
  value cut before it came). A work's line is masked whole, then cut to 2,000 characters (it was cut first).
- **The check counts what will be written (§4.2, its probe P8):** the room asked before a work's first change counted
  `docker logs`' raw bytes, while the kept file holds each line decoded (a byte that is no UTF-8 takes three) and masked
  (a short secret's mask is longer). `DockerRuntime.log_size(container, line=)` hands each line on, and the host counts
  it as the writer writes it (`_LogCounter`, `_as_kept`): on a drive with exactly that, LOG_ROOM and LOG_SLACK free the
  log is kept whole; a byte less, and the work is refused before anything is stopped (P8's drive too).
- **Every turn of output and errors counted (§4.5, the M2 note):** where a runner takes `err=`, its output and errors
  come through two pipes and each turn writes a marker line; the count adds the most turns they can take (min(errors,
  output + 1) to its errors, min(errors, output) back), so the order they arrive in never passes the room checked.
  LOG_SLACK (64 KiB a log) is now what a running container may add between the check and its stop.
- **Kept logs through the logbook's redaction (§4.4):** each line of a kept container log is masked by the services' own
  secrets, then by `logbook.redact.text`: its shapes (an Authorization header, a Bearer token, a URL's password,
  `password=`), the keys a Login handed out, a long key's cut first characters. A secret shown with a shape is said
  `<the key kept for it>` there, where it was `<hidden>`. (After docker's stamp, and a PEM block's lines decided at its
  END line: below, m1 and the T37d verify 2's B2.)
- **Tests for what was untested (§3):** V04 (an Update… refused for its older …-previous asks the accept for it next and
  ends with it), V10 (an Update…'s refusal finds the log not kept by the container's id), V29 (two logs not kept after
  the check: one refusal naming both), V48 (a pipe still written to after its command ended is no whole log), V50 (a
  runtime that streams its log alone keeps it).
- **The containers set aside, shown and removed alone (the review's m5):** a service plugin's page (ContainedService)
  lists each container its service's failed updates set aside (Set aside: the service, the container, when, its state)
  with a Remove… of each: `service_change("remove_aside", name, container)`, a confirmed change (danger) planned by its
  container plugin as `remove_aside` (containers.ACTIONS), which asks accept_no_log for that container alone (by its id)
  where its log was not kept, keeps its log, removes it, and leaves the service and its other containers as they are.
  The container plugin's Liminal's services table names them beside the service's state. Anything that is not one of the
  service's set aside is refused before a plan is held.
- **The review's nits:** n1, the named pipe's access list is this user's alone (protected; Microsoft's default let
  Everyone and the anonymous account read it). n4, a kept log whose last buffered bytes cannot be written as it is
  closed (its drive full meanwhile) still ends with its "not whole here" line, written on its own where there is room,
  and the writer then counts what the file holds. n5, a log not kept for room alone is remembered with the room that
  keeps it, and once that much is free the memory is let go: the next plan asks no accept for it and its work keeps the
  log (one not kept for any other cause is asked for until it is kept, removed, or the platform restarts).
- **The plugins (M2):** plugin-platform-docker 0.5.6, -windows-containers 0.3.6 and -lxd 0.4.5 give their runners
  `err=`, so a container's standard error streams through a pipe of its own too (it was held whole). Kubernetes keeps no
  log through this library yet: unchanged.

The T37d review's fixes (Desktop/planning/logs/2026-12-04/t37d/review.md; each with a test that fails with it undone:
fix-undo.log, fix-undo-ubuntu.log):

- **The review's M1, each clean block of a log masked once, and fast:** the logbook's redaction made every kept line
  about 50 to 90 times slower to keep (3.5 to 5.5 MB/s), twice per removal (the check's count, then the keeping after
  the stop), so Expose… and Roll back… kept a service stopped about 3 minutes per GB of log, and a log over 12 to 23 GB
  could not be read within BACKUP_S. Now `logbook.redact.text` looks for the registered values only in a text holding
  one of their first 8 characters (`_heads`), and for its shapes only in one holding a word each match holds
  (`_SHAPE_WORDS`, text of ASCII alone): the same answer (the corpus, and 12,000 texts made at random, are tested
  against 1.116.4's), at 93 to 97 MB/s on the review's probe (M-cost, 0 to 200 keys sharing their first characters),
  about 11 MB/s with 200 keys whose first characters all differ. And the check, which masks each line as it counts it,
  keeps a digest of each block of 1,024 lines (or 1 MiB) of each stream whose lines its mask left as they were
  (`_Blocks`); the keeping after the stop writes such a block as it is read, where it is the same block, the masks are
  made of the same (`ContainerHost._mask_gen`: the services' secrets and `redact.generation()`) and its stream is not
  inside a PEM block (`_Reuse`); any other block is masked line by line. So where the check found nothing to mask in a
  block (a clean block), a service is stopped only while that block is read again, as 1.116.4 read it: the review's RV3
  (a Remove… with a clean 20 MB log, stand-in engine, Windows) takes 0.51 s in all and 0.14 s from the stop to the `rm`
  (it was 7.43 s and 3.78 s; 1.116.4 0.12 s and 0.08 s). A block with something masked in it is masked again after the
  stop: with a masked value in every block of 1,024 lines the service stays stopped about 25 s per GB of log, and about
  70 s per GB with 200 Login keys whose first characters all differ (the T37d verify's VP3; 1.116.4: 4 to 8 s per GB). A
  log the check cannot read within BACKUP_S is refused before any change, as in 1.116.4.
- **The review's M2:** a removal accepted without its log said its reason raw in its work's line and `warn` record (V7's
  case then the accept: a secret's first characters in the record); now through `_why`, as everywhere else.
- **The review's m1:** a kept line is masked after docker's stamp (`_KeptMask`), so a shape anchored at a line's start
  (a header line, `password: ...`) meets the container's own text; and from a line that begins a PEM block to its END
  line, the lines of its stream are masked whole (how its body's lines are told from ordinary ones, and bounded: the
  T37d verify's B1, then verify 2's B2, below). The check counts each line the same way.
- **The review's m2 and n6:** through a runner that takes `err=`, the last line of its standard error that is not empty
  (and the empty ones after it) is handed on only once `docker logs` ended well: where it fails, that line is docker's
  own words, said and never kept as the container's, so a failure before any output leaves no part file of docker's
  words. Only that line is held (it held the last 20).
- **The review's nits:** n1, a remove_aside whose container another hand removed meanwhile says nothing was removed. n2,
  the Set aside table says an image by its first 19 characters and "…", as Its services does. n3, the container plugin's
  services row names its containers set aside within 200 characters (ASIDES_SAID). n4, a write or a flush the operating
  system refuses for a full drive (ENOSPC, EDQUOT, ERROR_DISK_FULL) is no room (`_NoRoom`), so n5's memory lets it go
  once the room is there. n5, a size checked again is remembered as the newest. Not done: n7 (older than T37d: a FIFO
  whose reader cannot open it leaves the runner's open waiting on Linux) and n8 (the check's room for the turns of two
  pipes is the worst case: safe).
- **The plugins (m3):** plugin-platform-docker 0.5.6, -windows-containers 0.3.6 and -lxd 0.4.5 need liminal-libs 1.116.5
  (1.116.4 asks `err` too, but counts no turn of two pipes and cuts docker's words before it masks them).

The T37d verify's fixes (Desktop/planning/logs/2026-12-04/t37d/verify.md; each with a test that fails with it undone:
fix2-undo.log, fix2-undo-ubuntu.log):

- **B1, a PEM block's state bounded:** a line holding a PEM header with no END line after it (a stray BEGIN line, an
  error line quoting `"-----BEGIN CERTIFICATE-----"`) masked every later line of its stream, so the kept log lost them
  all while the removal said its data kept (the verify's VP8: 0 of 5,000 lines kept as they came; 1.116.4 kept them).
  Now the state holds only while each line can be one of a PEM block's body (`_pem_body`), at most PEM_LINES (1,024)
  lines; the line that ends it is masked as any line and may begin a block of its own. `_LogCounter` masks through the
  same `_KeptMask`, so the check counts the same lines. (Each line was judged as it came, before its END line could:
  verify 2's B2, below, decides at the END line.)
- **A test for each shape word that had none:** 'secret', '_pass', 'pwd', 'credential' and '-----begin' (a secret=, a
  client_secret:, a CLIENT_SECRET='…', a db_pass=, a pwd=, a JSON "credentials", a certificate's header): each fails
  with its word left out of `redact._SHAPE_WORDS` (the verify's M05, M08, M09, M13, M17).
- **VP7 (older than T37d):** a container's last standard-error line with no line feed that says "does not support
  reading", docker's failure words after it on the same line, was taken for a log driver that keeps nothing, and the
  container removed without asking. Now only docker's own words for that, whole (`containers.NO_LOG_TO_READ_WORDS`),
  are one; any other words are a log not given, refused. Tested through both kinds of runner (with and without
  `err=`).
- **The words of M1's remaining cost:** Expose…'s plan no longer promises "(a short restart)" where its container's log
  is kept: it says the service is stopped while its log is kept, with the size the last check counted where one is
  remembered (`_stopped_while_kept`); Roll back…'s plan says the same. "(a short restart)" is said only where its
  runtime keeps no log.
- **Tests for undo checks no test caught:** Y04 (a log of errors alone counted with its one turn), S06 (`_is_aside`
  reads the role), S09 (remove_aside looks at the room before it stops anything), S11 (one refused at the keeping is
  started again), S15 (one gone before its work: nothing removed, said), N06 (a close's line written once), N12 (a later
  refusal for another cause lets go the room remembered), M30 to M32 (a block ended by its bytes; the checks' blocks
  bounded, and let go once taken); and the platform's floor (S19, liminal-platform 0.42.7). X08 is left (its reason
  is masked again in the work's line).
- **Not done here (a follow-up of its own):** the review's option (a) for M1: keep the bulk of each log while its
  container still runs, then only the tail after the stop (`docker logs --since` the last stamp kept), so a service is
  stopped only for the tail whatever its log holds.

The T37d verify 2's fixes (Desktop/planning/logs/2026-12-04/t37d/verify2.md; its B2 answered (a), decide at the END
line, as recommended; each with a test that fails with it undone: fix3-undo.log, fix3-undo-ubuntu.log):

- **B2, a PEM block decided at its END line:** B1's state judged each line as it came, before the block's END line could
  come, so a real key's body was kept in clear where its lines were over 76 characters (a body unwrapped on one line, as
  a program that builds its own PEM writes it; one wrapped at 80) or where it held an armor's headers (`Version:`,
  `Comment:`), while ordinary lines shaped like a body (bare words, numbers, a hex digest, empty lines) after a stray
  header were kept as the placeholder alone. Now `_KeptMask` holds a stream's lines after a line that begins a PEM block
  while each can be one of a body (`_pem_body`: base64 of any length, an RFC 1421 header, an RFC 4880 armor header
  (Version, Comment, MessageID, Hash, Charset), an armor's checksum line (`=` and four base64 characters), an empty
  line; its spaces at either end left out, so a CRLF line or an indented one is one). Its END line masks every line held
  whole, and its own rest as any line's (a BEGIN after it on the same line begins the next block). The first line that
  cannot be one of a body shows the header stray: the lines held are given as they came (masked as any line), then that
  line, masked as any line (it may begin a block of its own). At PEM_LINES (1,024) lines or PEM_BYTES (64 KiB) held, and
  where the read ends (a file finished or closed not whole), the lines held are masked whole. `_LogCounter` decides
  through the same class: a line held is no clean line (its block is masked again at the keeping), and lines still held
  where the check's read ends are counted at the larger of their two sizes, since the keeping may read on past them and
  decide them either way. `_Reuse` writes a block as read only while its stream holds nothing. Every key of the verify's
  W1 is masked whole now (PKCS#1 and PKCS#8 at 64, unwrapped on one line, at 80, MIME at 76, encrypted, OpenSSL's
  encrypted form, OpenSSH at 70, EC, Ed25519, CRLF, indented, an armor with headers or without, its checksum line too),
  and every ordinary line of its W2 is kept as it came where a line that cannot be one of a body ends the hold (the
  lines held to the cap are masked).
- **Tests for the parts that had none (verify 2's not-blocking 1):** B07 to B10 (a body line of any length, CRLF and
  indented lines, a BEGIN after an END on one line, OpenSSH's and MIME's widths) are held by the tests of each key
  format, of two keys back to back and of the lines after a stray header; E04 by a test that Expose… still promises "(a
  short restart)" where its runtime reads no log.
- **Known limits (no line's shape tells them):** a key split across its container's two streams is kept in clear (two
  pipes do not keep the order between them): the part on the stream that has no header always, and the part after its
  header too where ordinary lines follow it on that stream (as a key cut short; the verify 2's W5 split case: 50 of 50
  lines in clear, 25 on 0d29b53, 50 on 1.116.4); a key with a logger's prefix on each line is kept in clear, as 1.116.4
  kept it (nothing tells its lines from ordinary ones); a key cut short before its END line, then followed by ordinary
  lines, is given as it came (the cost of deciding at the END line; one cut short where the read ends is masked). A
  block over PEM_LINES lines or PEM_BYTES bytes is masked to the bound and kept as it came after it (no real key comes
  near: an RSA-16,384 key is about 200 lines, 12 KB). The ordinary lines these rules mask (named in 1.118.2, the
  T37d verify 3's question 2 (a)): the read's end and the byte bound mask ordinary lines, as the cap does: lines held
  where the read ends (a stray header near a log's end, then single words or empty lines) are masked whole (Z3: 21 of
  71 kept), and so are base64 lines held to PEM_BYTES (Z4: 64 of 130, 50 of 51 and 50 of 114 kept); after a stray
  header, a line quoting an END header is taken for the block's END: the words before its marker become the
  placeholder, and the body-shaped lines held between are masked (Z1: 100 of 104 kept); and where the check's read
  ends mid-hold, the check counts the lines held at the larger of their two sizes, so it may ask more room than the
  keeping takes (Z5: up to 2,370 bytes over), never less. The first three each keep safe a key that could not be
  told apart; the last errs toward more room, never less.

## 1.116.4 (2026-12-04)

T37c: the T37b verify's points not blocking its landing (Desktop/planning/logs/2026-12-04/t37b/verify.md §5, its probes
PA to PF), and the T37b review's m3 done rather than noted. Each change has a test that fails with it undone
(tests/test_service_containers.py, tests/test_logbook_at.py; the checks in Desktop/planning/logs/2026-12-04/t37c/
build-tests.log and build-tests-ubuntu.log; the review's fixes in fix-tests.log and fix-tests-ubuntu.log).

- **An accept_no_log is for the container it names (PD, PC):** a plan asks it only for the containers its own work
  removes (`ContainerHost._plan_removes`: Remove… every one of the service's; Expose… and Roll back… the current
  ones; an Update… the older …-previous; Start… and Restart… the older …-previous of an update that is not proven),
  so Start…, Restart… and Update… no longer ask it for a current container after a Remove… was refused, and can be
  approved without it. It is bound to the container's engine id (`id` now in DockerRuntime's part rows; the memory of
  a log not kept is by that id, and follows a container through a rename), never its name: a new container of the same
  name is never removed under it. A failed update's new container whose log cannot be kept is always set aside with
  its log, never removed without it (its id is in no accept: it was made by that work).
- **A second failed update keeps the service running (PB):** the aside takes a free name, …-failed-<UTC second>
  (`containers.failed_name(sid, part, stamp)`, `-2` and on where that name is taken; `is_failed_name` reads both
  forms, 1.116.3's …-failed too), so the undo always names its new container aside and the one before back. Of the
  two ways the verify named, this one, not refusing the Update… while a …-failed is there: both lose no log and leave
  no service down, but a refusal would hold every later update until a Remove… of the whole service took the aside
  away, whereas each aside here keeps its own log until Remove… removes them all (asking accept_no_log for each by
  its id). Each aside is a container kept, stopped, until then.
- **Room for each log's size, before the first change (PE):** the check before a work's first change reads each log
  it will need for its size (`Runtime.log_size`; DockerRuntime counts `docker logs --timestamps` as it streams, keeping
  nothing) and asks room for all of them together with LOG_ROOM (1 MiB) to spare, where 1.116.3 asked a fixed 1 MiB.
  Then Remove…, Expose… and Roll back… stop what they stop, keep every log (each container stopped: its log whole)
  and only then remove any (`_keep_all`): a log that still cannot be kept (it grew, the drive filled meanwhile)
  refuses the work with nothing removed and what was stopped started again (its WSL hold let go where that cannot
  start), so a two-part Expose… never ends half made. A Roll back… keeps the logs before it puts any backup back.
- **Every container that fails, in one refusal (PA):** the check names each container whose log cannot be kept, with
  why, in one refusal and one `warn` record each, so the next plan asks accept_no_log for all of them: a two-part
  Remove… on a full drive takes two plans, not three.
- **The log streamed, a line at a time (m3):** `docker logs --timestamps` is streamed into the kept file
  (`Runtime.stream_logs`, `_LogWriter`), never read whole into memory: its output through a pipe the runner writes to
  by the `out=` it already takes (`machines/linepipe.py`: a named pipe on Windows, a FIFO in a folder of its own
  elsewhere; nothing of it lands on a disk unmasked), each line masked on its own as it comes, empty lines kept, a last
  line without a line feed given one, nothing cut or dropped; its standard error after a line saying so, as before.
  Where a runner takes `err=` its standard error comes through a pipe of its own too, and where output and errors take
  turns each turn is marked (`--- <name>: its standard output ---`); the plugins' runners take no `err=` yet, so
  their command's standard error is still given back whole once it ends (then written a line at a time, masked). The
  room beside the file is looked at before its first byte and every ROOM_EVERY (1 MiB) after; once it runs short, or a
  write fails, nothing more is written: what was is kept, closed with a line saying it is not whole and why, and the
  removal is refused (said: "kept in part in …"). A line is held whole (one without a line feed for a long while
  too). `full_logs` is kept, read through stream_logs.
- **Tests for what was untested (verify §5 item 5):** the aside's memory, now by id (K23); Roll back…'s start again
  and its WSL hold let go after a refusal, for a log and for the engine's own refusal in its swap (K25, K26); the
  refusal's words said once, in _proven and in an undo (K30, K31); the compact `sources` and `legacy` lines (L19).
- **The T37c review's fixes (Desktop/planning/logs/2026-12-04/t37c/review.md; the user's questions 1 and 2 taken as
  recommended):**
  - B1: a `docker logs` that fails after it gave its output, through a runner that takes no `err=` (every plugin's),
    gives back the container's whole standard error with docker's own last line after it. Now docker's words are that
    last line alone, cut to ENGINE_WORDS (300) characters, and "does not support reading" is looked for there alone
    (m1: the container's own words are never taken for a log driver that keeps nothing); the container's standard error
    before it is kept as its lines in the part kept. A reason a log was not kept is masked (every secret the base
    knows) and cut to WHY_WORDS (400) characters before it is remembered or put in any words: it was shown unmasked,
    unbounded, in the next plan's accept words and an Update…'s refusal.
  - M1: the writer keeps LOG_ROOM free beside each write, as the check counts it (it asked ROOM_EVERY more, so a log
    the check passed was refused after the stop and then lost under the accept), and looks at the room before every
    write once the room last seen is within ROOM_EVERY of the floor. The check asks LOG_SLACK (64 KiB) more for each
    log, for the lines the kept file adds. The logs of containers accepted to be removed without them are read for
    their size and counted too (where the room would not hold them, said in the work's lines), and kept after every
    other log, so they never take the room counted for another (PR8).
  - m2: lines are split at line feeds alone (`containerhost.lines_of`): a bare carriage return stays inside its line.
  - m3: a line that comes after a log's writer was finished or closed raises; it opened a second file, never closed.
  - m6: a Cancel is looked for before each log's size read (each may take up to BACKUP_S).
  - n1: the named pipe refuses remote clients (PIPE_REJECT_REMOTE_CLIENTS); its default security descriptor is kept.
  - n2: an accept_no_log is bound to a container's name where its runtime gives no id or its state cannot be read
    (said in `_cid`); every runtime that reads logs today gives the id.
  - n3: a FIFO that cannot be made takes its folder away, and the pipe of a runner's output is ended where the pipe of
    its standard error cannot be made.
  - m4: tests now catch a runner without `err=` failing after its output (its standard error kept as lines), and a
    writer that connected to the named pipe before its reader waited (ERROR_PIPE_CONNECTED, ERROR_NO_DATA).
  - Left for tasks of their own: M2 (the plugins' runners take no `err=` yet, so their standard error is still given
    back whole, and a line is held whole: T37d), m5 (the set-aside …-failed-<stamp> containers shown and removable
    alone), n4 (a close that fails for room), n5 (the memory of a log not kept cleared when its cause clears) and the
    named pipe's owner-only DACL.

## 1.116.3 (2026-12-04)

T37b: the user's decision of 2026-12-04 on the log's raw lines, and the T37 security review's M5 question 2 answered
as recommended (Desktop/planning/logs/2026-12-04/t37/review-security-ops.md L6, M5). Each change has a test that fails
with it undone (tests/test_logbook_at.py, tests/test_service_containers.py; the checks in
Desktop/planning/logs/2026-12-04/t37b/build-tests.log and build-tests-ubuntu.log).

- **`at` on every line of a process file:** beside `t`, its `t` as ISO 8601 local time with microseconds and the
  offset `tz` (`2026-12-04T11:06:36.861111-08:00`, as the text form shows it), made from the same `t` and `tz`, so
  the two never disagree: records (keys `t`, `at`, `tz`, `mono`, ...), the header (again at the head of each
  continuation file), the `{"t", "at", "tz", "sources": [...]}` and `{"t", "at", "tz", "legacy": [...]}` lines, the
  end line (`{"end": {"t", "at", "tz", "seq", "dropped"}}`) and `FORMAT.json`. Made on the log thread as the line is
  written (`records.dumps`, `timed`, `json_line`; a `sources` or `legacy` line waits as its fields until then), never
  on the caller's thread; the offsets' zones are cached. An `at` given is made again from `t` and `tz`.
- **`FORMAT.json` says the line format** in words (`lines`: `files.LINES`) beside its `at`; a mark made earlier is
  never rewritten.
- **Readers take lines with and without `at`:** `logs.tail` and `logbook.recent` (the apps' panels, charts' activity
  tail) show records of files written by 1.116.2 and 1.116.3 alike; `logs.parse` reads a process file's record by its
  `at`, or by `t` and `tz` when it has none, with its `source`; the text form reads `t` and `tz` as before. Two
  readers' faults since 1.116.1 fixed with them: a `legacy` line written after the header (`{"t": ..., "legacy": ...}`)
  was not followed, as only lines beginning `{"legacy"` were looked for, and a `sources` line (its `t` first) was
  shown in a panel as an empty record; now any form of `legacy` line is followed and only a record (`level`,
  `source`) is shown. The `sources` and `legacy` lines are written compact, as records are.
- **A container whose log is not kept is not removed** (containerhost `_remove_kept`): where the runtime reads the
  engine's log of a container (`full_logs`: DockerRuntime and the runtimes built on it, the Windows engine's and
  liminal-oci's Docker), a log that is not given or cannot be kept stops the removal: a `warn` record (`container`,
  `removed: false`), the work's lines and its result (`containers.LogNotKept`, a Refusal) say so. A runtime that reads
  none (Incus, Kubernetes: their engines keep a log, which Liminal does not keep yet) removes it as before, and says in
  an `info` record written once it is removed (`log_kept: false`) and the work's lines that no log of it was kept.

The T37b review's fixes (Desktop/planning/logs/2026-12-04/t37b/review.md: M1, M2, m1 to m5, n1, n2, n4, n5; its four
questions taken as recommended), each with a test that fails with its fix undone (fix-tests.log and
fix-tests-ubuntu.log beside it). Without them a container whose log the engine could never give could never be removed
inside Liminal, and a refusal in the middle of an update's undo, a Roll back…, an Expose… or a Remove… left the
service down or half changed, where 1.116.2 recovered.

- **A log driver that keeps nothing to read loses nothing (M1 (c)):** Docker's "configured logging driver does not
  support reading" (`none`, a remote driver with its cache disabled, `etwlogs`) is `containers.NoLogToRead`, raised
  by `DockerRuntime.full_logs`; the container is removed, said in an `info` record (`engine_keeps_none: true`).
- **Remove it without its log, asked once (M1 (b)):** a container whose log could not be kept is remembered for this
  run of the platform, and the next plan that would remove it (Start…, Update…, Roll back…, Expose…, Remove…) asks
  `accept_no_log` ("Remove without its log?"), listed in `approve_args` after `accept_build`; with it the container is
  removed, said in a `warn` record (`accepted: true`). The refusal's words name that way, and `docker logs <name>`.
- **Asked before the first change (M2):** a work that would remove a container asks first whether its log can be kept
  now (`Runtime.logs_readable`: `docker logs --tail 0`, which reads none of it; the folder made, at least 1 MiB free
  beside it, writable): Remove… before it stops anything, Expose… and Roll back… likewise, an update before it backs
  up (the older …-previous it removes). One that cannot refuses the work with nothing changed.
- **A refusal after a stop (M2):** Remove… and Expose… start again what they stopped where nothing was removed yet, and
  let the WSL hold go once none of the service's containers runs; a Roll back… removes every current container before
  it names any one before back, so a removal refused leaves each part as it was or with its current one gone, and Roll
  back… again ends it (what it stopped starts again where nothing was removed). An update's undo that cannot remove
  its new container for its log names it …-failed (`containers.failed_name`, read back as the role "failed", listed
  as the service's `failed`), stopped, its log with it, and names the one before back and starts it: the service runs
  as before. A part's name may not end in -failed.
- **True words (M1, m2, n4):** an update whose older …-previous was not removed (its log) says the new version
  answered and that Start… (asking accept_no_log) ends it, not that it "was not seen to answer"; the words for a
  runtime that reads none no longer say its engine gives none to read; a refused removal's words are said once (an
  undo no longer wraps them), never "left in place" after a stop; a container another hand removed meanwhile is said
  gone.
- **The contract (m4):** `Runtime.full_logs` says what a None and a failure mean where a runtime gives its own; a
  runtime that is no Runtime is read as one that reads none (`getattr`), never an AttributeError.
- **The streaming note (m3):** `docker logs` is still read whole into memory, its standard error too. Streaming it to
  the kept file through the runner's `out=` (as `DockerRuntime.backup` does) would leave the unmasked bytes on disk
  until a second, line-by-line pass masked them, and standard error is captured whole: not done. A log too large to
  read whole now stops the removal until you accept it without its log.
- **Smaller (n1, n2, n5):** every new line is at most 120 characters; the last-resort stand-in line carries `at`
  too; `logs.parse` reads a line by `t` and `tz` only where `t` is in nanoseconds (another program's seconds get no
  time, as before); an offset written `+HHMM` keeps its minutes (it read +HH:00).
- **Not done:** `IncusRuntime.full_logs` (m2 question 3: its own task); the live log folder's FORMAT.json keeps its
  1.116.2 content, never rewritten (m6, accepted); charts' status window (m5) is charts 0.2.33's.

## 1.116.2 (2026-12-04)

The T37 verify's two blockers and two of its smaller points (Desktop/planning/logs/2026-12-04/t37/verify.md §2, §3
item 1, §6), each with a test that fails with its fix undone (round2-fix-tests.log and round2-fix-tests-ubuntu.log
beside it).

- **B1 across two threads:** the `logging` bridge's handler holds no lock of its own around `emit` (`createLock` gives
  a no-op lock; `emit` is thread-safe behind the queue's lock), and a windowless stdout's LineWriter splits its lines
  under its lock but makes and puts their records after letting it go. No thread waits for the queue's lock while
  holding a lock that a finalizer run under the queue's lock (a GC pass in `put` or in the log thread's `take`) would
  wait for, so the two can no longer wait on each other for good. Tests: two threads each, joined with a timeout.
- **`take` after a finalizer's put:** `_oldest` reads each level's head once and passes over a level emptied under it,
  and `take` looks again when the level it chose was emptied by a finalizer's put (its trim) before it took from it:
  no IndexError ends the cycle.
- **App and Host are Terminals** (D23 §1.2): `apps.App(Terminal)` and `host.Host(Terminal)`, as sources.Plugin is;
  `terminal_identity()` of an App, a Host and a Plugin is tested. The 1.116.0 entry said this already; it was not so.
- **The at-fork registration** is tested by a real fork on Linux (the child only reads and writes a pipe, then ends at
  once): the child has no Terminal and logging's own lock is free in it.

## 1.116.1 (2026-12-04)

The T37 reviews' fixes (Desktop/planning/logs/2026-12-04/t37/review-correctness.md, review-security-ops.md), each
with a test in tests/test_logbook_review.py (or the corpus) that fails with its fix undone (53 undo checks on Windows
and 7 on Linux, each caught: fix-tests.log and fix-tests-ubuntu.log beside the reviews).

- **No hang under the queue's lock (B1):** the queue's lock is re-entrant and nothing under it makes a container
  object, so a finalizer that logs, run by a GC pass there, re-enters instead of waiting on itself for good; one deque
  a level, so a full queue finds the oldest of the lowest level at once (m2). A windowless stdout's write re-entered on
  its own thread (a finalizer that prints) is taken after the outer one.
- **Text UTF-8 cannot hold (M1):** a lone surrogate (a non-UTF-8 Linux file name, a JSON string holding one) is kept as
  backslash-u text; a record that still cannot become a line is written as a stand-in saying so; a cycle that fails
  counts every record it held, not 1.
- **Short writes (M4, L3):** written on until done; after a failed write the whole lines stay, the cut one is said
  ("a record was cut by a failed write") and the next write to that file begins with a line feed; no number given
  twice. A folder gone is made again and a new file begun (m5); on Linux a file moved away is noticed at the next sync.
- **Tests (M3, M6, m12, security M4, L11):** the guard stands in an ample free-disk reading (CI's small disks), empties
  the redaction register before each test, and counts a file under the real folder as this run's only when its start
  is not older than the run (pids are reused). Under pytest an unpinned process writes a temporary folder of its own,
  whatever LIMINAL_LOG_DIR its environment holds, and your saved values are never read.
- **Redaction (H1, H2, security M1, M3):** only secrets are registered: `Login.__init_subclass__` wraps every
  realization's `vector` (EnvironmentLogin, LoginClient, the login app's sessions) and registers a pair named like a
  key, password, secret or token (`redact.secret_name`), never a plan variable, option, account name or host; a
  LoginClient's session token, a service's generated passwords (containerhost) and a run's secrets (ai) are registered
  too. At least 8 characters; under 16 masked only where it stands alone (never inside a longer number or word). New
  shapes: quoted values under a secret's name (dict and keyword reprs, `NAME="v"`), the named headers anywhere in a
  line, `*_password=`, `sig=`, `X-Amz-*`, Slack/Discord/Telegram webhook URLs; fields `api-key`, `accessToken`,
  `cookie`, `auth`, `passwd` ...; a dict's or a dataclass's values under such names hidden before its repr. A cut
  drops a token it falls in, and a cut head (8+ characters) of a registered value is masked.
- **Windows access (security M2, L9):** each log folder is made with its own protected list (you, SYSTEM,
  Administrators: logbook/winacl.py, ctypes), a folder others may read is said once; a process file is opened without
  FILE_SHARE_DELETE.
- **The end (m4, n1):** a Terminal takes records until its last drain (what other threads log while it ends, and a
  windowless stdout's last partial line, are written; anything later is counted into the end line); its end is
  registered for the exit when logbook is imported, so later modules' exit lines come first; drops counted before any
  Terminal ran are said in its first gap record.
- **Smaller:** folded repeats are written when writing resumes (m1); `use(CURRENT)` stands for the emitter current then
  (m3); a windowless stream keeps `fileno()`, `buffer`, `reconfigure`, `errors` (m6); `FORMAT.json` made once, never
  replaced (m8); runner, publications and sources.manual default to `log=logbook.CURRENT` (m9); the root logger's level
  is only ever lowered (m10); a record from a thread of its own carries `fields.thread` (m11); the header,
  `sources` and `legacy` lines carry `t` and `tz` (n2, L6); source names file-safe for folders and files (n3, L8);
  the excepthook's and the Logger shim's copies on a stream that is a file are masked (L1); a relative LIMINAL_LOG_DIR
  is the project folder's, and the sizes have floors (L7); a forked child's locks are made anew (n5); tests pin the
  three times across both of 2026's zone changes (POSIX: TZ and tzset) and a wall clock stepping back (m7).

## 1.116.0 (2026-12-04)

T37 of the logging design (D23; Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md §1.2, §3, §5.1 step 1,
§5.3, §5.4, §7's T37 row; picks N1-N12; design-final §11): the Terminal base, every process's own file of records,
the bridges, the settings and redaction, in Python, files only. No network (no shipper, no socket: T39), no Rust.
docs/LOGGING.md describes it. The old text logs (liminal.log, platform.log, login.log, the children's logs) are left
where they are, never moved or removed here (Q13 moves them).

- **`liminal_libs.terminal.Terminal`**: the base every app, plugin and host is to inherit (here only sources.Plugin
  did: App and Host inherit it since 1.116.2); its `log` is the current logbook.Emitter (`log("text")`,
  `log.info/warn/error/fatal/debug/trace/exception`, `log.bind(**fields)`,
  `log.span()`, `log.timed()`). `liminal_libs.net.Hillock` (ABC, D23's node face; `request`, `integrate`, `admits`,
  `attach`, `detach`, `shutdown` with defaults) is what `nodes.make_node` now requires: PluginHillock, AppHillock,
  platform's DatabasesHillock and part hillocks and stop's SignalCommand inherit it. sources.Plugin inherits Terminal
  (its `log` set to `plugin-<name>` at attach, kept with no app at detach); conformance flags a plugin class that
  defines its own `log`. machines/terminal's PTY class is now `Pty` (`Terminal` kept as its alias there).
- **`liminal_libs.logbook`**: records (`t` ns UTC, `tz`, `mono` ns; then source, level, msg, target, seq, app,
  fields, trace, user, src, exc; msg 8 KiB, exc 16 KiB, fields 32 keys / 4 KiB, a record 32 KiB, cut with " [cut]",
  never refused); the emitter (never blocks, never raises into its caller); the bounded queue (2048 records / 2 MiB,
  256 places kept for warn and above; full, the oldest of the lowest level is dropped and counted, a gap record says
  how many); the log thread (batches every 250 ms or at 512 records / 256 KiB, a sync at once for error and above and
  at least every 5 s, the settings read again every 60 s, the disk floor looked at every 60 s, an `end` line at a
  graceful end); `logbook.CURRENT` (the innermost Terminal's emitter: `logbook.use()`, App.ask and attach set the
  plugin's); `logbook.flush()` (nodes' KILL path flushes before os._exit).
- **The process file**: `log/<source>/<source>.<yyyymmddThhmmssZ>-<pid>[.n].jsonl`, made with O_EXCL (a taken name is
  never written), 0700/0600 on Linux, a header line (`v`, `format`, `proc` with its start, `sources`, `ships: false`,
  `folder`, `scope` (SHA-1 of the folder, 10 hex), `sink` (the pipe Xiu's log host will listen on), and `legacy`, the
  old text files it stands for), `{"sources": [...]}` / `{"legacy": [...]}` lines for what came later. Past `file`
  (8 MiB) it continues in `.1`, `.2`, ...; a batch is never split across two files. Nothing renames, cuts or
  removes one.
- **The disk floor** (N1, N9: all four measures): below the floor (50 GiB free; inside WSL the lower of ext4's and
  /mnt/<drive>'s) only warn and above are kept and repeats within 60 s fold into one (`fields.repeated`), a `warn`
  record says so; below the stop floor (10 GiB) only fatal, with one "writing stopped" record; back to normal only
  above floor + margin (5 GiB).
- **The settings** (`LIMINAL_LOG_DIR`, `_LEVELS`, `_FLOOR`, `_SIZES`, `_NET`, `_COMPRESS`): your saved value wins over
  a process's inherited copy unless `LIMINAL_LOG_PINNED=1`; Windows' REG_EXPAND_SZ values are expanded
  (`authorization.saved_variables(expand=)`); on Linux ~/.liminal/environment (only when 0600). EnvironmentLogin gives
  the saved `LIMINAL_LOG_*` value precedence the same way. Levels per source, with `@<time>` ending a raised level.
- **Redaction on the log thread**: registered values (what EnvironmentLogin.vector, secrets.get and Settings.load's
  key-like variables hand out, Host.key's; at least 4 characters; 1024 values / 64 KiB, past that a `warn` once),
  known shapes (Authorization and key-like headers, URL and form parameters, JSON names, PEM blocks, Bearer/Basic,
  user:password@) and fields named like keys. logbook/corpus/redaction.json holds the cases both redactors pass.
- **The bridges** replace logs.install's: one `logging` handler (levelno, the logger's name as target, `extra`'s plain
  values as fields; a library's logger at warn and above), warnings, sys/threading excepthooks (an error record, then
  a flush), and a windowless process's stdout/stderr (None or the null device; on Windows NUL is told from a console
  by GetConsoleMode) as records, a traceback one error record. A console a person reads is never taken over.
- **The source table** (1.115.0's names): charts -> app-charts; a command (sync, history, derive, auditor, ...) ->
  app-<NAME> with `fields.command`; fetcher -> host-fetcher (the fetcher host's process: the integrator's `host`
  action and charts' `host fetcher` name it so); host-*, plugin-*, app-* as they are; serve -> launch; link, keep,
  xiu fixed.
- **The shims keep working**: `logs.Logger` (a record of its mapped `source`, `.short` the name given, the console
  line as before; it no longer writes, rotates or makes its file), `log_to`, `logs.install`, `logs.timed` (records
  with `fields.ms`, `label`, `raised`). `logs.tail` merges the old file's last lines with the newest records of the
  process files that name it (`logbook.recent`), so charts' activity panel, its plugins' status lines and
  children.last_lines show current lines. `nodes.serve` gives a served plugin its own Terminal; the link helper's
  writes files only (`ships=False`). log=print defaults became `log=CURRENT` in 60 places (App, platform, the
  stand-ins and Host keep print, as an extra output).
- **The test guard** (`pytest11` entry point `liminal-log-guard`, liminal_libs.logbook.pytest_plugin): a run's own
  LIMINAL_LOG_DIR and LIMINAL_IPC_DIR, pinned; the Terminal ended after each test; a backstop for the real folder.
  An unguarded test run falls back to the temp folder's `liminal-test-log/<pid>`.
- Deviations from the design, said: the header's `legacy` key (the panels follow the process files by it); fetcher
  mapped to host-fetcher; a NOT_SECRETS stoplist (none, true, demo, ...) so a key-like variable's placeholder value
  masks nothing; a batch never split across files.
- Not here: the shipper, LIMINAL_LOG_NET's effect and liminal-net (T39); LogAnalyst (T39/T46); Q13's move of the old
  files; the admin-only panels (N10, T42's page); a job thread's own current emitter; liminal-login's session tokens
  registered (its repository); the platform tray's low-disk state (its page).
- Tests: tests/test_logbook.py (69, each failing when its feature is undone: 56 undo cases); test_log_rotation's,
  test_log_timestamps', test_link_process' and test_no_outside's follow the shim.

## 1.115.1 (2026-12-04)

T47 of the logging design (Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md, ops B1, N8 (a)): today's
deleting rotations stop (the user: "Keep all logs until an agent analyzes them"). Nothing here deletes, replaces or
cuts a log file any more.

- **A full log moves to a new dated name** (`logs.move_aside`): `<stem>.<its end, UTC, microseconds>.<suffix>`, e.g.
  `liminal.log` to `liminal.20261204T091530.123456Z.log`, by a rename that never replaces a file (Windows' rename;
  Linux's renameat2 with RENAME_NOREPLACE; elsewhere a hard link, then the old name's removal while both name one
  file, under a lock, below). A name already taken gets `-1`, `-2`, ... The size is looked at again just before the
  move (`move_aside(most=)`), so of two processes that saw the log full at once, the second finds it moved and writes
  on, on every system. A log that cannot be moved (held open) is written on and tried again `RETRY_S` (5 s) later.
  `logs.moved_name`, `MOVED_STAMP`.
- **`Logger`** (liminal.log, platform.log, login.log): past `LOG_MAX_BYTES` it moves the file aside; it no longer
  shifts `.1` to `.5` and deletes the oldest. `LOG_KEEP` stays as a name (liminal-charts imports it) and caps nothing.
- **`keep.rotate`** (a boot task's keeper log, launch's boot logs): moves to a dated name past its size, never over
  `<log>.1`; it returns the new path (None when it did not move).
- **`children._Log`** (every child's log, and the calls log through it): moves to a dated name, never cut and never
  copied over `<log>.1`. A log held open grows and the move is tried again `RETRY_S` (5 s) later.
- **The link helper's error output** goes to a named file that outlives the link (`link.error_file`):
  `logs/link-<system>.log` in the data folder's logs/ beside liminal.log (`link.logs_folder()`: LIMINAL_DB's folder,
  else `layout.data_dir()`; or `Link.start(log_dir=)`), one file every start appends to after a stamped line naming
  it, moved to a dated name past `LINK_LOG_MAX` (1 MB); ~/.liminal/logs when that folder cannot be written;
  `LIMINAL_LINK_LOG` still names one. A helper that could not be started says so there.
- **The readers follow the new names**: `logs.rotated(path)` (the dated files by their end time, newest first, then
  the numbered ones of before, `.1` newest), `logs.files_of(path)`, `logs.tail(path, lines)` (an app's log panel),
  and `children.last_lines` reads on from the newest moved file. `liminal.log.1` to `.5` and any `<log>.1` of before
  are left as they are, and read as the oldest.
- Tests: tests/test_log_rotation.py (each fails against 1.115.0's rotation); test_children's, test_keep's,
  test_launch's, test_protocol's and test_link's expectations follow the new names.

The T47 review's fixes (Desktop/planning/logs/2026-12-04/t47/review.md), each with a test that fails when undone:

- **B1, the POSIX move**: on Linux one step that never replaces (renameat2, RENAME_NOREPLACE, through ctypes);
  where there is none (macOS, a file system without it), the link and the unlink run under an exclusive lock on
  `.<name>.rotating` beside the log (fcntl.flock; a file with nothing in it, never removed), the size looked at again
  under it, the unlink only while both names are one file, and a move half done (its unlink refused: drvfs while a
  Windows program holds the file) finished at the next try instead of making another name. Without hard links, the
  new name is made first (O_EXCL), so one that appears meanwhile is never replaced. `files_of` and `tail` read a
  half-moved file once. Two rotators no longer remove the fresh log, and a refused unlink no longer adds a name at
  every line.
- **H2, appends that overwrite**: `logs.append_only(path)`, every log writer's handle: on Windows a handle with
  FILE_APPEND_DATA and no FILE_WRITE_DATA (Python's "a" mode seeks, then writes: two writers lost 44.6% of their bytes
  in the review's probe), elsewhere O_APPEND. Used by `Logger`, `keep.note`, `keep.run_once`'s handle for its
  command, `launch.note`, `children._Log` (not shared for a move: moved closed) and the link's error file.
  `logs.as_bytes` keeps Windows' CR LF line ends, as the text-mode writers wrote them.
- **M3**: the command `keep.run_once` runs is given that append-only handle, so the keeper's notes while it runs are
  never written over by its words.
- **M1**: `logs.tail` and `children.last_lines` go on to an older file only when the newer one was read whole; a cut
  window is the newest there is (the moved file's days-old end no longer comes before it). liminal-charts 0.2.31
  reads a plugin's status lines through a 256 KiB window.
- **M2**: the readers read the log first and list the folder only for more (`logs.newest_first`); the link writes
  one file per data folder, not one per process start.
- **M4**: before a service container is removed (an update's swap, a restore's, a recreate, a removal), all its
  engine's log is written to <the platform's folder>/logs/containers/<name>.<UTC stamp>.log (a new file, every
  secret the host knows hidden), and the work says where (`Runtime.full_logs`; DockerRuntime: `docker logs
  --timestamps`). The stand-in docker gives all of a log without `--tail`, as docker does.
- **L1**: `Logger` tries a full log it could not move again `RETRY_S` later, not at every line.
- **L4**: the link's file sits beside liminal.log whichever SQLite file a process reached first, never in the
  system's temporary folder, and its name is not the dated form of a `link.log`.

## 1.115.0 (2026-12-04)

Timestamps on every log for performance review (the user, 2026-12-04: "Make sure timestamps on all logs for
performance review"). The audit: Desktop/planning/logs/2026-12-04/log-timestamps/audit.md.

- **One line start for every log** (`logs.stamp`, `logs.prefix`, `logs.line`): ISO 8601 local time with microseconds
  and the UTC offset, then the writing process's id and its source, e.g.
  `2026-12-04T00:49:16.123456-08:00 [pid 1234 integrator] fetcher: pass: 812.4 ms`. A message's further lines (a
  traceback) are indented by two spaces, so they never read as lines of their own.
- **`Logger(path, source=None)`** writes that line to its file and prints the same stamped line (the console copy had
  no stamp at all). Its source: given, else `LIMINAL_LOG_SOURCE`, else the file's name (liminal, platform, login).
  `log_to(db_path, source=None)`; `logs.console(source)`: a stamped stand-in for `print`.
- **`logs.timed(log, label)`**, a context manager and a decorator on `time.perf_counter`: `label: 123.4 ms`, or
  `label: failed after 123.4 ms (TypeError)` (raised on). Used once per slow step: `collector.sync` (`sync <feed>`),
  `derive.run`, `composite.refresh` (`composites`), `datasets.fetch`, `manual.import_path` (`import <file>`), each
  plugin's pass in `runner` (`<plugin>: its pass`), `mongo.attach`, `live.attach`, a host's work. `splitfeeds`' steps
  say milliseconds from `perf_counter` (whole seconds before).
- **`logs.parse(line)`** reads every form the logs hold: the standard one, the older one (`2026-12-04T00:49:16 msg`:
  seconds, no offset, taken as local time), mongod's JSON (`t.$date`), a calls log's JSON row, Docker's and kubectl's
  `...Z` stamps (nanoseconds cut to microseconds); a continuation line is None. `logs.when`, `logs.shown` (a Docker
  stamp shown in the standard form).
- **`logs.install(source, log=None)`**: the `logging` module's records (facts, infrastructure, sources.plugin: dropped
  or bare on stderr before) go to the process's log at INFO for our loggers and WARNING for a library's, and an
  uncaught traceback (main thread or any thread) is written stamped to stderr and to the log's file. Called by the
  link helper and by a served plugin's node; the apps call it at serve.
- **The other writers**: `keep.note` (`[pid N keep] keep: ...`), `launch.note` (`[pid N serve] liminal: serve: ...`)
  and a child's own lines (`[pid N liminal] liminal: ...`) carry the prefix. **A child's output is stamped as it
  arrives** (`children._Log(stamp_lines=True, name=)`: every child log, model servers, MCP servers, harnesses) with the
  child's pid and name; a line that starts with a stamp already (a child logging through `Logger`) and a blank line
  are left as they are. A child's last line in its plugin's state is said without the stamp (`modelserver`).
- **The calls log's `at`** is in the standard form (local, microseconds, offset), and the row names the writer's
  `pid`; the in-memory ring and the page keep their UTC `at`.
- **A served plugin's lines** (`nodes.serve`) go to the platform's `logs/plugin-<name>.log` (they were dropped).
- **`dockerruntime.logs`** shows Docker's stamps in the standard form (was `HH:MM:SS` in UTC).
- **mongod** is started with `--timeStampFormat iso8601-local` (its own precision stays milliseconds).
- **D23's record time**: `logs.record_time()` gives `t` (wall-clock ns, UTC), `tz` (the offset then) and `mono`
  (monotonic ns, for durations).

The review's fixes (review.md, same folder):
- `__version__` says 1.115.0 (it still said 1.114.1); a test compares it with pyproject.toml.
- **A child's own stamp of another form** (a UTC `...Z` one: Codex CLI, goose, Node and Go loggers) gets our prefix
  before it; only a line already in our form (`logs.OURS`: `<stamp with microseconds and offset> [pid `) is left as
  it is. A fresh line's first bytes are held until it is known whether it is ours, so a line split between two reads
  is never stamped twice; a lone carriage return (a progress line) starts a line, so the page's tail shows each one
  stamped.
- **Every import is timed**, by either path (`_import`: the page's found file and a path), named by its canonical
  name, never the person's own name for the file.
- `logs.install` also sends Python's warnings (pandas' `FutureWarning`) to the log, stamped; `keep.main` and
  `launch.main` install it, so the keeper's and serve's own tracebacks in the boot log are stamped.
- `logs.when`, `logs.shown` and `logs.parse` never raise (year 1, before 1970 on Windows' Python 3.12, an offset of a
  day): a reader of a container's log no longer loses the whole read.
- The DuckDB copy's time and the ledger's wait on a busy database are measured with `perf_counter` and said in
  milliseconds (whole seconds from `monotonic` before).
- `record_time()`'s `mono` comes from `perf_counter_ns` (monotonic_ns ticks every 15.6 ms on Windows before 3.13).

## 1.114.1 (2026-12-03)

B3 end to end on the live app (plugin-integrator-b3 0.4.0, its 2024, 2025 and 2026 yearly files imported): searching
"Petrobras" or "PETR4" found only the US ADRs (PBR, PBR.A), and its run said "0 rows saved". Logs:
Desktop/planning/logs/2026-12-03/b3-manual (e2e-*).

- **A manual feed's listings reach the directory** (`collector.manual_directory`, `is_manual`): the directory's
  placeholders were read only on the requests a run left over (`directory_allowance`: its daily cap less
  `DAILY_RESERVE`), and B3's 400 a day were all reserve, so its listings never reached the directory (no
  `directory:b3` was ever kept). A manual feed's are read from its files (no request) before its symbols: at once
  after an import (`manual.directory_due`, the import the directory was last read after, kv `manual-directory:<feed>`;
  by a run for chosen symbols too), else daily (`refresh_directory(force=)`); it fetches no icon. On the copies of the
  live indexes: 1,167 listings on BVMF, PETR3.SA and PETR4.SA (PETROBRAS ON N2, PN N2) among them.
- **`manual.awaiting_load`** also holds a manual feed's run while its listings were not read since its latest import,
  so the fetcher's standing pass runs B3 once more after this lands (its runs before read the files and listed
  nothing, and nothing held its run again).
- **A watched listing, or a held session published since, holds a manual feed's run with nothing new imported**
  (`manual.watch_due`, called by `awaiting_load`; the review's finding): the fetcher's pass held B3's run only after
  an import, so a listing watched from the directory (its chart not opened) stayed empty until the next import, and a
  session its files held but its plan had not published when its run began (a run at 02:03 ET, before 04:00 ET, took
  PETR4.SA through the day before) was never read. Now its run is due for a stock watched since its last run through
  all its watched symbols and never synced, and for the newest session the ledger's imports hold once its plan
  (freshness.expected, the feed's plugin's tier) publishes it after that run began. Each is weighed against that run's
  start (kv `manual-run:<feed>`, kept by `Collector.run` when a manual feed's full run went through:
  `manual.full_run_began`; a run for chosen symbols keeps none), so a listing its files cannot serve is not run for
  pass after pass. `Store.watch_added` (each row's `added_at`), `manual.newest_held_day`.
- **A run's rows count every bar it stored** (`Collector.run`): the daily bars first (the sweep's, the whole-market
  file's) were counted only when the run stopped, so B3's run said "0 rows saved" after "PETR4.SA day: 1 rows (daily
  bars first)", and the runs table kept 0.
- Tests: test_collector_manual.py (the listings from the files on no request budget, read again after an import by
  a run for chosen symbols, held until read; the sweep's rows counted; a listing watched since the last full run, and
  a held session published since, due with nothing imported, once), test_manual.py (awaiting_load until listed);
  each fails with its fix undone. test_run_classes.py and test_symbol_claims.py count the sweep's day bars now.

## 1.114.0 (2026-12-03)

Plugin API 2.5: a feed whose source forbids automated downloads takes its files by hand. The user, 2026-12-03: "in the
case where downloading automatically is forbidden, allow for the plugin tab, to either download them manually, or to
proxy to a browser to allow manually downloading, and then searching the computer for the recent download". B3's terms
forbid automated collection (plugin-integrator-b3 0.4.0 is the first such feed). Design and logs:
Desktop/planning/logs/2026-12-03/b3-manual.

- **`FeedPlugin.manual`** (`sources/manual.py`, new): a `ManualDownloads` declaration (the reason in words, the terms'
  links, the page listing the files, where the files go, and each `FileKind`: a name pattern, the canonical name, a
  link pattern, the folder under `where`, its caps). Two hooks join the contract: `wanted()` (a read: the files it
  wants and does not hold, newest first) and `check_file()` (a run hook, `internal.KIND_RUN["feed"]`: a file given
  checked as its downloads always were). `registry.manual_only(name)`; the conformance check reads the declaration
  (https links, a terms link, a plain folder under one of its databases, compiling patterns that take their own
  canonical names, sane caps, both hooks given, API 2.5 at least).
- **`ManualClient`** answers every request with `errors.ManualOnly` (status 0): the collector stops the run without
  a strike. `errors.NotHeld` (404) is a file not imported yet: the symbol is "waiting" in the queue, never a refusal
  nor a strike, and the run's summary says how many wait.
- **The collector asks only the spans held**: `DataSource.held_spans(timespan)` (None: everything, as before) is
  intersected with each gap; what is left out stays a gap (`sync_bars(left_out=)`), so a symbol is never marked
  backfilled while years are not held; `DataSource.held_since(when)` makes a synced symbol due once a file lands.
- **The import** (`manual.import_found`, `manual.import_path`): found again by folder, name, size and change time, or
  given by its path; copied (never moved) to a part file opened exclusively, hashed while copied and checked against
  what was seen; a zip opened with guards (no member path, a cap per kind, a ratio cap; nothing extracted); the
  plugin's `check_file`; then swapped in under the feed's run lock (`claims.exclusive`), recorded in the main file's
  ledger (`manual:<feed>`), with the run asked. The same file again changes nothing.
- **`downloads.py`** (new): the person's download folders (the Windows known folder, XDG, the Windows user's from WSL,
  and their own, kept through their login: the pair `download-folders`, else `LIMINAL_DOWNLOAD_FOLDERS`), and a
  search one level deep for recent names a feed takes (partials, links, cloud placeholders and older files skipped;
  nothing opened or read). Refusals carry their HTTP status (`downloads.Refused`).
- Nothing is downloaded by the library for such a feed, not even once; no port, no new dependency. Own code, 0BSD.
- Tests: tests/test_downloads.py, test_manual.py, test_collector_manual.py and test_manual_contract.py (new); the
  pinned versions and API in five others.
- The review's fixes: the zip's end record is read before `zipfile.ZipFile` (`manual._directory`, through zipfile's
  own `_EndRecData`): more than `MAX_MEMBERS` entries, or a central directory over `CD_MAX` (16 KiB), is refused before
  zipfile reads it all into memory. A deflate stream that cannot be unpacked (`zlib.error`, a bad CRC, a stream cut
  short) is refused (422) by `manual.capped`, and any other failure of a plugin's `check_file` is a refusal in words,
  never a 500. `import_found` and `import_path` take the app's `lock`, held only around the ledger's read and write,
  never while the file is copied and checked (a year's index build takes minutes).

## 1.113.0 (2026-12-03)

Three T25(a) fixes from the failed-tasks log, each built in its own branch and reviewed adversarially until sound (workflows t25a-fixes and rounds 2-4; logs in Desktop/planning/logs/2026-12-02/T25a). Before landing: the canary check on the whole suite (3870 passed, nothing forced or written) and the plain suite (3870 passed, 11 skipped).

### The stand-in environment for every test (the failed-tasks log's 1.75.4 entry)

Every test runs in the stand-in environment, asked for or not (the failed-tasks log's 1.75.4 entry: "Widen it,
tests only"). Tests only: the library's own code did not change.

- **`stand_in_environment` is autouse** (tests/conftest.py). Until now a test file asked for it (47 did) or a test
  named it, and a test that did not, and whose code took this process's environment for an `env` it was not given
  (`env = os.environ if env is None else env` and its like, some twenty places in the library), held this user's
  real environment in that frame: a failure there wrote it, its locals with -l, its arguments by default. 1.75.4's
  skeptics counted 130 tests whose failure wrote a canary with -l then; on 1.112.7 the check below found 8 (in
  test_authorization, test_facts (2), test_harness, test_linuxsys_cli, test_modelserver (2) and test_uv). Being
  autouse it is set up before every fixture of a test file, and the files that still name it are given the same
  one. test_imports reads OPENBLAS_NUM_THREADS, which the library sets in this process's own environment when
  imported, once at its import.
- **The check** (a pytest plugin of the check's own, not in the repository): the run's environment scrubbed to a
  few system variables and a canary; every frame of the library's code traced while a test sets up, runs and tears
  down; the first time one of its locals is this process's own os.environ, or a dict holding the canary, a failure
  is raised in that frame, and the output is searched for the canary. Run with -l and with -l -vv on the 35 test
  files that did not ask for the stand-in and whose tests call code that takes the environment (by name: the
  functions above, EnvironmentLogin, os.environ): on 1.112.7, 8 tests forced, 8 failures writing the canary; with
  this change, none forced and none written (801 passed, 4 skipped); with only the autouse taken out, the same 8
  again. The 48 files that name it pass as before (1040 passed, 5 skipped).
- **The guard's own test** (new tests/test_environment_everywhere.py, a file that asks for nothing): os.environ is
  the stand-in; three functions given no environment (`stop.app_port`, `children.environment`,
  `EnvironmentLogin.names`) read what the test set in it; `launch.forget_inherited` takes a pair out of it, and
  nothing reaches this process's own nor the system's (os.putenv and os.unsetenv noted). With the autouse taken out
  each of its three tests fails, before anything is set or taken out.
- **What is not claimed.** The canary check ran on those 35 files, not on the whole suite; the other files were not
  run under it here. It saw the main thread's frames, one per test (the first), and a local that is os.environ or a
  dict copy of it, not a list of its pairs or a string made of them. A fixture wider than a function (a module's,
  the session's) is set up before the stand-in: none of the suite's reads the environment today. What a module
  reads when imported, a name bound to os.environ at import (the library has none) and what C code reads are out of
  reach, as before. `no_real_hosts` still sets LIMINAL_HOSTS_RECORDING in this process's own environment for each
  test (taken back after), and pytest sets PYTEST_CURRENT_TEST there; neither is this user's.

### GeoIP: MaxMind's .tar.gz read, every tar's headers bounded (library support; no source uses it yet)

The GeoIP installer can read a .tar.gz, as MaxMind's GeoLite2 comes (item 20; the failed-tasks log's entry of
2026-11-22: the installer read plain and gzipped files only). **Library support only: no source reaches it yet.** No
GeoIP source names `packing: "tar.gz"`, and none could reach MaxMind as things stand: `geosources` refuses a query in a
file's address and sends a key only as the address's one query parameter (`KEY_WAYS` none or query), while MaxMind's
download addresses carry a query of their own (`?suffix=tar.gz`) and its current ones take the account and licence key
by HTTP basic auth. A MaxMind source waits on the user's decision. Additive: the plugin API stays as it was.

- **`geo.install_mmdb(..., packing="tar.gz")`**, new: a gzipped tar gunzipped to a temporary file as any gzip is
  (every bound as before; the SHA-256 the download's own), then its one regular `.mmdb` member copied out to another
  (`_untar`); the rest is passed over and nothing is written by a member's name. Refused whole: an archive that names
  a path out of its folder (a whole path, a drive, a `..` step, on any member) or holds a control character in a name;
  a link, a hard link or a device named `.mmdb`; more than one `.mmdb` or none; an empty one; one whose header says it
  is past `limit` bytes (refused as that header is read, before the rest of the tar or any of its bytes; through
  `install_mmdb` only a header can say so, the gunzipped tar being bounded by `limit` itself); more than `TAR_MEMBERS`
  (256) entries; and, each extended header charged the whole 512-byte blocks tarfile reads of it (a header that says
  1 byte is read and parsed as 512): one past `TAR_HEADER` (1 MiB); a row of them before one member past `TAR_HEADER`
  together (tarfile reads each next one by calling itself and holds the row at once: 8 headers of 1 MiB of one-key
  records were read through holding about 131 MiB, refused now at the second, about 16 MiB held) or longer than
  `TAR_IN_ROW` (8; 3,000 empty ones ended at Python's recursion limit); all of them past `TAR_HEADERS` (16 MiB);
  global PAX headers past `TAR_GLOBAL` (4 KiB) in all, since tarfile keeps what they say and copies it onto every
  later member (2,032 that each said 1 byte, 8 before each member, were charged 2,032 bytes and read through, tarfile
  holding 94,644 global keys; git archive's one header is 52 bytes, charged 512); a sparse file, GNU's `S` type or
  any of the three PAX forms (0.0, 0.1, 1.0), its map never read; a tar cut short. No member passed over is kept
  (tarfile alone keeps them all), so what is held of the headers at once is one row's (`TAR_HEADER` bytes at most
  as read), the `.mmdb`'s own and the globals' (`TAR_GLOBAL` at most): 975,000 bytes of global header before 64
  members held about 248 MiB at once before (tracemalloc), refused now holding about 1.4 MiB; 48 per-member headers
  of 128 KiB held about 36 MiB, about 4 MiB now. A caller's `timeout` bounds the tar's reading too, said as "the
  install took more than N s, its tar still being read after the download had ended"; world's installs give none
  (`timeout=None`: their download has its own time). "auto" stays plain or gzipped: a .tar.gz is read only when its
  source names it.
- **`machines/download.unpack`** takes the same bounds for a tar (`GLOBAL_MOST` 4 KiB and `IN_ROW_MOST` 8, new,
  beside `HEADER_MOST` and `HEADERS_MOST`, each header charged the blocks tarfile reads, a row bounded together) and
  keeps no member once passed (its .tar.gz, .tgz, .tar.xz and .tar.zst, through the system's zstd too). 2,040 global
  headers that each said 1 byte, 8 before each of 255 members, were charged 2,040 bytes and unpacked, tarfile holding
  85,060 global keys copied onto every member it kept: about 319 MiB at once from a .tar.gz of about 210 KB; refused
  now at the ninth, about 0.7 MiB held. 48 members with a PAX header of 128 KiB each held about 36 MiB, about 4 MiB
  now. Its words for a global header past its bound, a row past HEADER_MOST and a row longer than IN_ROW_MOST are
  new; a PAX header refused for HEADERS_MOST is said as before.
- **`tarheads`**, new: the bounds and their checks, shared by `geo` (`_TarMember`) and `machines/download`
  (`_Bounded`), each giving its own words: `read_of` (the blocks tarfile reads for a header), `Bounded` (the
  `TarInfo` that stops tarfile before it reads), `next_member` (the next member, tarfile keeping none).
- **`geosources.PACKINGS`** takes `"tar.gz"`, so a source may say its file comes so; `world.file_stem` names a
  monthly download whose address ends in `.tar.gz` without its `.tar` (no source has such an address yet).
- Tested in `tests/test_geo.py` (GeoLite2's layout from bytes, a path and a trickling stream; sixteen hostile
  archives, each leaving the current copy and nothing else; the bounds and the deadline; a tar cut short; a global
  header flood and git archive's small one; members not kept, by peak memory; a chain of empty headers; each PAX
  sparse form; an .mmdb whose header says it is too big, nothing copied out of it though `limit` is past one read;
  global headers charged by the block; a row of headers bounded together; taken out: `packing` refuses "tar.gz"),
  `tests/test_download.py` (global headers charged by the block, a row bounded together and in length, members not
  kept), `tests/test_tarheads.py`, `tests/test_geosources.py` and `tests/test_world.py`.

### The stored series kept from each feed's change log, with a cache file (charts' /api/symbols)

The stored series listed in full at a feed's first listing in a process unless a cache file vouches for the file,
then kept up to date from each feed's change log, with full listings again where the log cannot vouch (T25a, the
charts' symbol list). Additive: the plugin API stays as it was.

- **`stored_series()`** made each feed's listing again, a loose index scan (a seek per series and table), whenever
  its file had changed and STORED_SERIES_S had passed, and every store made it afresh: about 127,000 seeks through
  massive.db's 1 TB. With the sync writing every second that was every minute, and at every wake of the chart app
  from quiet (its stores opened again). The live app's `/api/symbols` took 22-34 s cold (2.6 s on an immediate
  repeat); that cold time was not reproduced here (Windows' file cache cannot be emptied without admin), so how much
  of it these scans were is not measured. Now `feeds._Listing`, one per feed file in a process (`_LISTINGS`, shared
  by every store on it and kept when a store closes; 1.7 MB for massive.db's 10,000 tickers), lists in full and
  then asks only what the change log (its triggers, every writer's) names: a series the listing lacks (whatever its
  stamp: a pull file loaded late keeps its old one), and a listed one written or removed since the last look less
  `SERIES_RECHECK_MIN` (10, for writers' clocks), two seeks each in one statement. A series the log names without
  bars is asked again only once written again. A feed unchanged since a store last asked (its data_version and the
  store's own writes) is not looked at. The log is read row by row: a look holds the series it names that the
  listing lacks and its `SERIES_ANCHORS` newest entries (a bounded heap), not the whole grouped log, and the
  listing is copied only when a look changes it.
- **Listed in full again** whenever the log was pruned since the last look (`changes_since` moved; derive's pass
  prunes at most once a CHANGES_PRUNE_MS, an hour), since a prune can take entries no look has seen (a new series
  loaded with a stamp older than CHANGES_KEEP_MS) and the entries a series found without bars was remembered by;
  when the file does not go on from the one of the last look (`_stamp`, `_goes_on`: another identity, st_dev,
  st_ino and birth time, or a smaller size, an older mtime or fewer pages, SQLite's `PRAGMA page_count` through the
  feed's own connection, which counts the committed pages still in the write-ahead log); when the log no longer
  holds its newest entries of the last look (`SERIES_ANCHORS`, 32, each with at least the rows it counted) or holds
  fewer rows in all (SUM(n): between two prunes a write only adds to it); and at the first `stored_series()` once
  `SERIES_RELIST_S` (6 h, a stand-in clock in the tests) have passed since the last full listing, whether or not
  the feed changed since, so what the log missed (a removal committed more than SERIES_RECHECK_MIN after its
  statement began, a writer without the triggers) is put right then; a feed nobody lists in that time keeps it
  until it is next listed. What these checks catch of a backup copied over the file in place (which keeps the
  file's identity on Windows): one that lacks an entry the last look saw (its log has fewer rows, or lacks a newest
  entry), one smaller on disk than the file the last look saw (tested), one as large on disk holding fewer pages
  than the last look counted (tested), and one with an older mtime (shutil.copy2; in the code, not tested on its
  own). What they do not: a backup copied in place that is not smaller on disk, holds no fewer pages, has a new
  mtime, and whose log was written again past the last look's rows in all before the next look and still holds its
  32 newest entries; it is put right at the next full listing (after a prune, about hourly while derive runs, or
  after SERIES_RELIST_S).
- **The feed file is never opened outside SQLite.** The stamp is os.stat (identity, size, mtime) and the page count
  SQLite reports, nothing else. On Linux and macOS a process's locks on a file belong to the process, and closing
  any handle on the file drops them all, SQLite's included (SQLite's "How To Corrupt An SQLite Database File",
  2.2); round 3's stamp opened the file to read its header's change counter, at every look, in processes holding
  connections on it. The round-3 review showed committed rows lost that way in WSL Ubuntu on a throwaway file
  (another process's close deleted the -wal under a live connection; integrity_check still 'ok'). Round 3 was never
  released; Windows, where locks belong to each handle, is not affected, nor was the user's setup (Windows owns the
  feed files; WSL reads them through the link's helper). Tested: a look made with open()/io.open/os.open refusing
  the feed files' names (and their -wal, -shm, -journal) through a full listing, a kept look, a resumed one and a
  full listing again once due, and feeds.py's source read for any open(), fdopen, mmap or a Path read or write
  outside the cache file's two functions. With the header read put back, both fail. Not tested on Linux itself:
  the tests run on this PC (Windows), one process.
- **The cache file** `feeds/stored-series.cache.json`, beside the feed files: each feed file's listing with its
  stamp, `changes_since`, the minute of the look, its 32 newest entries, its rows in all and when it was last listed
  in full, written whole through a temporary file and a rename after a full listing, else at most once a
  `SERIES_CACHE_S` (10 minutes). At a process's first listing of a feed its entry is taken when it vouches for the
  file as it is now (the file goes on from the stamped one, the same `changes_since`, its full listing younger than
  SERIES_RELIST_S), then held to the same checks as a listing kept in the process (the newest entries, the rows in
  all) and brought up to date from the log; a feed it does not vouch for is listed in full, the others are taken. A
  corrupt file, one made for another folder (copied from elsewhere) or a malformed entry is ignored and written
  afresh at the next save. A process that reads only (LIMINAL_READONLY) writes no cache file, and still takes one
  another process wrote; nor is one written into another system's folder (a file's layout is its owner's). So where
  the chart app runs with LIMINAL_READONLY=1 it resumes only from a cache file the integrator (or another process
  listing the stored series) saved.
- On the real files, read only (mode=ro, query_only, this process read-only, the cache entries written to the
  scratchpad and none beside the feed files), round 3: the first listing in a new process, with the file cache warm
  from a run seconds before, massive 1.26 s (66,686 series), boats 0.19 s, alpaca 0.04 s (the first run of the session,
  file cache unknown and the look traced by tracemalloc, which slows it: massive 3.8 s); a new process 60 s later
  resuming from those entries, the sync writing meanwhile: massive 0.20 s, boats 0.012 s, alpaca 0.021 s, each equal
  to a full scan made right after (massive 1.15 s); reading the 0.73 MiB of entries 0.009 s. A truly cold listing
  (an empty file cache) and the chart app's `/api/symbols` with this version were not measured. The first version's
  figures (`ChartApp.symbols`, file cache warm: the first listing in a process 3.8-5.3 s before against 3.9-4.8 s;
  a store opened again seconds after the last look 4.6 -> 2.5-2.7 s) were taken before round 2 added the log read
  to the full listing.
- Tested in `tests/test_series_listing.py` (stand-in files): another writer's new and removed series without a
  second full listing, a store opened again, a late write stamped days back, a series removed and written again with
  an older stamp, a removal by a clock behind, a log pruned past the last look, a feed unchanged not asked, a file
  put in place of another, stores in memory; from the first review: a series found without bars written again after
  a prune in the same shape, a new series loaded late and pruned before the next look, a backup copied over the file
  in place with a log begun at the same moment, a removal the log missed put right after SERIES_RELIST_S (on
  stand-in clocks, the drift kept through two looks first) and on a feed not written since; from the second: a
  backup copied over in place holding the newest entries, the log read row by row (under 1 MB traced for 20,000
  series), a smaller backup restored and written past the last look (kept in the process, and at a process start);
  and the cache file: resumed from where it vouches, a feed it does not vouch for listed in full and the others
  taken, a file put in place with the same log, a backup copied over in place (copyfile, copy2), a log pruned since
  it was saved, a corrupt, foreign, malformed or aged one ignored and written afresh, a process that reads only;
  from the third: no look opens a feed file outside SQLite (a look under refusing opens, and the source read), no
  cache file or temporary file written into another system's folder (own_files standing in as false; the control
  on this system's own folder writes one), a backup restored as large on disk with fewer pages (kept, and at a
  process start).
  Each check taken out alone, the file restored after each (round 4, logs symbols-r4-*): these fail a test at its
  listing or its file assertion: the log pruned since the last look (in a process, and the cache file's), the
  newest entries (`_same_log`), the rows in all, the relist once due, the stamp's size, its page count, the stamp
  checked in a process, the read-only guard, the other-system guard (`own_files`), and the header read put back.
  These fail only at the count of resumed listings in the tests as written: the cache file's age and its folder
  (the listing stays right, kept so by other checks), and the stamp's identity. The identity is needed for a right
  listing all the same: the review's probe on stand-in clocks keeps a series for a file that does not hold it when
  the identity check is taken out; its test here passes only because the missed removal falls within the recheck
  minutes. Not proven alone: the stamp's mtime (taken out, all 34
  pass) and the write through a temporary file and a rename (writing the target directly, all 34 pass). On round
  2's feeds.py the round-3 tests fail or cannot run (the stand-in clock has nothing to stand in for).

## 1.112.7 (provisional, 2026-12-02)

The platform's Databases node stays served while the platform runs. Additive: the plugin API stays as it was.

- **`Platform.serve_databases(..., timing=None)`** gives its node `DATABASES_TIMING` (new, with `RESIDENT_SECONDS`: a
  thirty years, tokio's own far future, for `start_wait` and `grace`) unless times are given. liminal-net's own times, 30 s for a first synapse and
  10 s after the last, are for nodes a launcher starts on demand: with them `platform-databases` ended itself half a
  minute after every platform start, on Windows and on Linux, silently (nothing joins the served task), and a part's
  change asked through the node was refused as `NOT_RUNNING` (503). Found when the WSL suite's platform got
  liminal-net. The platform's stop still ends the node (`_end_server`). Tested in `tests/test_platform_base.py`: the
  times the node is made with (taken out: the stand-in's times are None); and in the new
  `tests/test_platform_bridge.py`, the real bridge, where installed, taking them and serving until its stop.

## 1.112.6 (provisional, 2026-12-02)

A body that is used comes within a time (the later patch: the third gap the two gaps patch, 1.112.2, saw and left).
Additive: the plugin API stays as it was.

- **`GET /api/traffic?last=`** reads its number without int() of a long string: more than 4,300 digits made
  int() raise ValueError and the handler end with no answer (the review's note). Over three digits is 400 rows,
  as any number over 400 was. Tested in `tests/test_traffic.py` (taken out: the ValueError).
- **`web.read_body(handler, seconds=None, clock=...)`**, new: a request's body that is used, read by its length within
  `seconds` (`LINGER_SECONDS`, 5 s, drain's time, read at each call), counted from its start (each read waits for
  what is left of it), the connection's own timeout put back after. Until now a body that was used was read with no
  time limit (`rfile.read(length)`): a client that said a length and sent less, slowly or not at all, held the
  handler's thread for as long as it kept its connection open, as a refused one did before drain had its time.
  It refuses as every refusal does (`refuse_json`, what is left read after the answer): a Transfer-Encoding
  (`by_length`: 411, or 400), a Content-Length that is no length (400), one over MAX_BODY (413). A body not all come
  within its time is answered 408 Request Timeout (`{"error": "the body did not come within 5 s"}`); one that ends
  before its length, 400 (`{"error": "the body ended before its Content-Length"}`, where it was read as the shorter
  body). Either way the connection ends with its request and nothing more is read: a client that slow is not waited
  on a second time (`linger` would hold the thread 5 s more), so its 408 may be lost to a reset on Windows. A handler
  with no connection, or one with no timeout to set (a test's stand-in, its body in memory: the platform's
  tests/test_rpc_route.py has one), has its body read as it is.
- **The frame's writes and `forward` read their bodies with it** (apps/app.py, apps/binding.py): the same refusals as
  before (411, 400, 413), and a body too slow to come refused 408, never passed on. Every app on the frame (the
  integrator, the platform, the login) and every front through `forward` (the charts front, 8765) has it.
- **A Content-Length of thousands of digits is answered** (web.py: the new `content_length`, which drain and
  read_body ask). `raw.isdecimal()` then `int(raw)` raised ValueError for more than 4,300 digits (Python's limit on
  converting them; leading zeros count), and the handler ended with no answer at all. The leading zeros are stripped
  and the digits counted first: more than MAX_BODY has is too large (413) without being converted, and
  `"0" * 4301 + "5"` is 5. Not decimal digits alone: 400, as before.
- **A request's line and headers come within 10 s** (web.py: `HeadTimeout`, `HEAD_SECONDS`; the frame's handler,
  apps/app.py). They were read with no time limit: a client that sent part of a request line or of its headers, then
  nothing, held a handler's thread for as long as it kept its connection open. The handler's class `timeout` is set
  on the connection before each request's line, the standard handle_one_request ends the connection on its
  TimeoutError (nothing answered), and parse_request takes it off once the headers are read, so a body keeps
  read_body's own time and an answer (an event stream) as long as it takes. 10 s: the head is one round of a few
  hundred bytes, on loopback or the LAN, and the same order as the body's 5 s; a browser's idle preconnection is closed
  after it, which browsers expect. A connection with no timeout to set (a stand-in) is read as it is. The charts
  front's and data API's handlers take the same class (liminal-charts 0.2.22).
- Tests: tests/test_web.py (`read_body`: by its length and no more, nothing answered; its refusals, each read after
  the answer; a slow sender on a stand-in clock, 408 at 5 s, nothing read after; a body ended early, 400; on a real
  connection, a socket pair: 3 bytes of 10, then nothing, given up at 0.3 s, the timeout put back, a whole body read
  whole; `content_length` on lengths of up to 5,000 digits, and read_body and drain given them),
  tests/test_apps.py (a frame write whose body comes too slowly: 408; a head that stalls, in its request line or
  its headers, closed within its time, a body sent after the head's time still read; the timeout set only on a
  connection that has one), tests/test_binding.py (a body too slow through `forward`: 408, the bound app never
  reached). Taken out once each, `read_body`'s time, the frame's and `forward`'s use of it, its reading without a
  socket (test_binding's Idempotency-Key test, whose stand-in handler has none), `content_length`'s digit count,
  the frame's HeadTimeout, its taking the timeout off after the headers, and its stand-in check each fail their
  tests.

## 1.112.5 (provisional, 2026-12-01)

No test starts a process (Monday list item 12's follow-up, the user's "Follow-up patch": the three real processes
the suite still started, all of them reading only). One line of the library's own code changes, provenance's
`git status`; the rest is tests.

- **`git status` writes nothing** (provenance.py, `code_version`): it is asked with `--no-optional-locks`, so it never
  refreshes the index of the checkout it reads (the library's own, which may be a live checkout the apps run from).
- **A test's code version is a stand-in's** (tests/conftest.py, `_no_git_for_provenance`, every test): a derived
  result records the code that computed it, `git rev-parse` and `git status` on the library's own checkout, asked
  once a process, so the first test of a run to record one (test_planning_classes' builder, or another by the order)
  started git. Now no test starts it.
- **WSL is asked of a stand-in** (tests/test_docker.py, `test_what_is_said_when_docker_fails_or_is_not_there`): the
  description of a local engine that is not installed asked this PC `wsl --status` before the test's own stand-in.
- **No test's rows of what this process started outlive it** (tests/test_shutdown.py, `_nothing_left`, as
  test_lifecycle.py and test_clean_shutdowns.py have): the untied child's test left its stand-in row there (pid
  8101), so the next test whose app stopped (`test_serve_ends_when_its_stop_event_is_set`) read Windows' process
  table for real to end it (one PowerShell); nothing was ended, its start time matching no process.
- test_docker.py and test_shutdown.py run under `no_outside` now (a test there that starts, opens or connects anything
  for real fails), and test_no_outside.py has the provenance tests (a derivation recorded, git refused: the code's
  version a stand-in's; `git status` asked with no optional lock, git stood in for). Each fix taken out once fails one
  of them, nothing started.
- A whole run with every process start refused (an audit hook on Windows' CreateProcess, os.system, os.startfile, the
  spawns and execs, and the process-starting functions looked up through ctypes) found these three and nothing else;
  with them fixed it finds none.

## 1.112.4 (provisional, 2026-12-01)

Its tests keep nothing in this user's environment (Monday list item 12: tests that write the user's real
environment). Tests only: the library's own code did not change.

- **A setting a test saves stays in the process** (tests/conftest.py, `_nothing_kept_in_this_users_environment`,
  every test; the platform's suite has had its own since 2026-11-26). On Windows `config.UserEnvironment.save` writes
  this user's Environment key in the registry: under `save_user_variable`, and under `EnvironmentLogin.save`, the
  login an app given none of its own holds and the one a plugin is lent before it is attached (`lent_login`). In a
  test such a save is kept in this process's environment and undone at the test's end; a stand-in registry a test
  hands the code is written as before, and off Windows nothing changes. A full run on 2026-12-01 under an audit hook
  that refused every registry write found none; the guard keeps it so for the tests to come.
- **A secret a test puts stays in the process** (`_nothing_kept_in_this_users_credentials`, every test): on Windows
  the Credential Manager (`secrets`) is a stand-in in the process for each test (`KeptHere`), so a secret put is kept
  nowhere else and none of this user's is read. `test_windows_credential_manager_keeps_a_secret_for_this_user` wrote
  one of this user's credentials (`liminal:TEST_` and 8 hex digits) on every run on Windows and removed it at its end
  (it stayed, had a run stopped between); it now runs only when asked, `LIMINAL_TEST_REAL_CREDENTIALS=1`. None was
  found left on 2026-12-01.
- Tests: tests/test_no_outside.py (a setting saved and a secret put while the registry's and the Credential
  Manager's own ways in are refused: both kept in the process, nothing reached; with either guard taken out its test
  fails, nothing written), tests/test_secrets.py (the real store's own check, when asked).

## 1.112.3 (provisional, 2026-12-01)

Two of the page gaps the live checks found (Monday list item 11), both in the WSL base's sessions: the windowless
`wsl.exe` session (`keep_running`) that holds a distribution up, since WSL stops one that has none. Additive: the
plugin API stays as it was.

- **An install started from its page no longer outlives the platform's stop** (machines/wsl.py, `app_stopping`).
  Start keeps such a session, a child of the platform as a hold's is, and 1.108.1 ended only the holds' at the stop:
  the session started by Start went on after the platform ended (as the hold's did on 2026-11-26 at 23:06), keeping
  the distribution running with nothing of the platform's left to stop it. Established by the code and that record;
  nothing was started to see it. Now its app's stop ends it too, as it ends the holds': its own `wsl.exe` session
  alone, the distribution not stopped (WSL stops one that nothing uses). Start and its button now say "it runs until
  Stop, or until the platform stops".
- **A new platform knows of the sessions an earlier one left** (machines/wsl.py: `Wsl.left_sessions`, `left_rows`,
  `LeftSession`; `WslDistribution._take_over`, `taken_over`). A platform ended before its stop could end its sessions
  (a crash, an end by force) left them holding their distributions up, and the next platform knew nothing of them:
  nothing ended them but a Stop from the page, and a hold started a second session beside one. Once, as a WSL plugin
  is first read, it looks for them in Windows' process table (`wsl.exe` running `keep_running`'s command, whose
  parent is gone or whose parent's id now names a later process; one PowerShell, windowless) and takes over the ones
  holding an install of its own system up: a hold then starts no second session, Stop ends them with the install, and
  its app's stop ends them as its own. Nothing ends and nothing starts as they are found: the install, and any service
  in it, runs on. Off Windows, and with a stand-in runner, none are looked for.
- Tests: tests/test_network_196.py (an install started from its page ends its session at its app's stop, nothing
  stopped, a second stop finding nothing, Start's button saying so; the sessions an earlier app left looked for once,
  the one of its own system taken over and the other left, a hold starting no second session, a let-go leaving it,
  its app's stop ending it; a Stop ends it with the install; `left_rows` tells them from a running app's own, a
  terminal and wsl's own child, and `LeftSession` ends only the process its id still names),
  tests/test_wsl_installs.py (Start's words; a session taken over goes with its install renamed or uninstalled),
  tests/test_imports.py (the version).

## 1.112.2 (provisional, 2026-12-01)

The two gaps 1.112.1's report left seen and not changed, on the user's "Fix in a later patch" (2026-12-01): a body by
chunks through a front, and drain's wait. Additive: the plugin API stays as it was.

- **A body by chunks is refused, 411, and read after the answer** (web.py: the new `by_length`; apps/binding.py
  `forward`; apps/app.py, the frame's writes). A request sent with a Transfer-Encoding (chunked) and no length went
  through a front as one with no body: the bound app answered it so (a write acted on an empty body), and the chunks
  were left unread on the connection. Windows resets such a connection when it closes, and the answer may be lost;
  kept alive, the chunks were read as the next request. The frame's own writes did the same. No server here reads a
  body by its chunks: `by_length` refuses one, 411 Length Required (`{"error": "Content-Length required"}`), and
  reads it after the answer as every refusal's (`refuse_json`, `linger`: 10 MiB and 5 s at the most), the connection
  then closed. A length said beside a Transfer-Encoding does not count, and one whose last coding is not chunked
  leaves no telling where the body ends: 400 (`{"error": "bad Transfer-Encoding"}`), read after the answer the same
  way (RFC 9112, 6.3). Every line of the header counts, in order. A front of an app's own
  (liminal-charts' front, 8765) passes requests on through `forward`, and answers its login and its Codebase views
  through the frame (serve_object): both refuse such a body now.
- **drain reads within its time** (web.py: `drain(handler, seconds=LINGER_SECONDS, clock=...)`). It read a body by its
  length, MAX_BODY at the most, with no time limit: a client that said a length and sent less, slowly or not at all,
  held the handler's thread for as long as it kept its connection open. It now reads for `LINGER_SECONDS` (5 s) at
  the most, counted from its start (each read waits for what is left of it: a client that sends a byte now and then
  does not stretch it), and puts the connection's own timeout back after. What is not read by then is left, as a body
  it cannot read by its length is: a refusal reads it after its answer (`refuse`, `refuse_json`). Whenever something
  is left, drain ends the connection with its request (`close_connection`), so that it is never read as the next
  request. A refusal now waits 5 s at the most for a body before its answer, and 5 s after it.
- **The frame's two 503s for the login it inherits** (the app ending; the login not made) read a body with drain and
  answered: they are refusals as every other now (`refuse_json`), so what drain leaves is read after the answer.
- Tests: tests/test_web.py (drain's time on a stand-in clock, counted from its start and not from each read; on a real
  connection, a socket pair, which the guard refuses: 3 bytes of 10 said, then nothing, given up at its time, the
  connection's own timeout put back, a whole body read whole; drain ends the connection whenever something is left;
  `by_length` refuses a body by chunks, 411, with or without a length beside it, a last coding other than chunked
  400, on one line or several, and reads it after the answer, and lets every other request through untouched),
  tests/test_binding.py (a front's 411, in order: the head alone, its
  answer read, then the chunks and the client's end; the front's handler, about to close, finds nothing unread),
  tests/test_apps.py (the same on the frame's writes, and on the frame's two 503s of its login). The ordered tests
  now wait for the handler's look: a ThreadingHTTPServer's handlers are daemon threads, which its `server_close` does
  not wait for (1.112.1's tests counted on it). Taken out once each, the 11 pieces each fail one of them.

## 1.112.1 (provisional, 2026-12-01)

The flaky test of 2026-11-30 (the failed-tasks log), on the user's "Fix both" (2026-12-01): a front's refusal no
longer loses its answer to a reset on Windows, and its test says so every run. Additive: the plugin API stays as it
was.

- **A refused body is read after the answer when it cannot be read before** (web.py: `drain` says whether it read all
  of the body; `linger`; `refuse`, and the new `refuse_json`, use both). A front (apps.binding.forward) refused a body
  whose Content-Length is no length (400), or is over MAX_BODY (413), and closed with it unread. Windows resets a
  connection closed with data unread or still arriving, and the client could read no answer at all: the 400 of
  tests/test_binding.py's first test, sent with a 2-byte body, was lost 24 and 31 times in 1,000
  (ConnectionAbortedError, WinError 10053). The answer now goes first; then the connection is half closed (its end
  follows the answer) and kept the request's last, and what the client still sends is read and dropped until the
  client's end: twice MAX_BODY (10 MiB) and `LINGER_SECONDS` (5 s) at the most. A larger body, or one still coming
  then, is cut off with its connection. A body whose length is within MAX_BODY is read before the answer as before
  (1.61.1), and a request with no body is answered as before. Every refusal through `refuse` does the same (the 403s
  of `local_only` and `from_this_app`, the frame's 403 and 404), and so for a body with a Transfer-Encoding (no
  length to read it by) or one shorter than said.
- **tests/test_binding.py's step** sends the bad length alone (its 400); the body that came with it is the new
  test's, which needs no luck.
- Tests: tests/test_binding.py (a front's 400 and 413 whose body is still arriving after the answer, in order: the
  head alone, its answer read, then the body and the client's end; the front's handler, about to close, finds nothing
  unread), tests/test_web.py (linger on a stand-in connection: the answer's end first, then reads until the client's
  end; at most twice MAX_BODY; its time, on a stand-in clock; a client gone; refuse and refuse_json read after the
  answer what drain could not, and nothing more when drain read it or there was none). Taken out once each, the 11
  pieces each fail one of them. Asked 1,000 times each way on this PC, the bad length with a 2-byte body and alone was
  answered 400 every time, where 24 and 31 answers had been lost.
- **The frame's own 400 and 413 do the same** (apps/app.py, the writes of `make_handler`: a Content-Length that is no
  length, or one over MAX_BODY), answered by `refuse_json` as a front's. Its own commit, to be kept or dropped on the
  user's word (the answer of 2026-12-01 named the front). Test: tests/test_apps.py (the same, in order, on the frame's
  handler); each of its two pieces taken out fails it.

## 1.112.0 (provisional, 2026-11-30)

The charts' symbol list (`/api/symbols`) took 6.9 s for 9,454 symbols on seven feeds, warm, and 18.6 s cold; most of
it working out the same market sessions again for every symbol (a profile of 2026-11-30). Nothing changes for the
plugins: the plugin API stays as it was. Made on 1.110.1 as 1.111.0 (#6, perf-symbols), renumbered
1.112.0 on 1.111.1 (2026-11-30).

- **One pass's memo of the calendar** (sessions.py): `calendar_pass()`, a context manager; within it each
  `MarketCalendar.sessions` question (asset, dates, product, extended hours, overnight, exchange) is worked out once,
  not once a symbol (some 61,000 times for the symbol list, the same few days each time). The memo is the pass's own
  (a context variable: this thread's, gone when the pass ends), so a new day or official schedules taken since
  (`freshness.use_official`) are never answered from an older pass; within a pass an answer stands only while the
  calendar holds the very schedules it was worked out from. A pass keeps at most `PASS_ENTRIES` (4,096) answers; a
  pass inside another is the outer one's. Outside a pass nothing changes. Liminal-charts 0.2.16 runs its Fetcher rows
  and its symbol list in one.
- Tests: tests/test_calendar_pass.py (the answers with and without a pass, around Thanksgiving 2026, abroad, futures,
  official schedules; the memo gone with the pass; a new day and a closure taken since answered fresh; the cap).

## 1.111.1 (provisional, 2026-11-30)

The user's answer of 2026-11-30 to what NL 6 left open ("Keep it until answered"), with a test that fails without
each piece. Additive for the plugins: the plugin API stays 2.4.

- **An update keeps the older `…-previous` until its new container has answered** (machines/containerhost.py
  `_do_update`, `_proven`, `_update_words`, `Runtime.keeps_before`; machines/containers.py `before_name`,
  `PREVIOUS_KEPT_UNTIL_ANSWERED`, `NO_BEFORE_WORDS`). An update removed the older `…-previous` before it set the
  current container aside. One that failed after that (its new container never answered, a Cancel landed in its
  wait) named the one before back and left nothing older: a Roll back… was refused ("has no previous container to go
  back to") until the next update. Where the engine keeps the one set aside under `…-before`
  (`Runtime.keeps_before`), the older `…-previous` now stays through the update and is removed only once every new
  container has answered, just before the one set aside takes its name (`_proven`; so too after a Start… or an
  Expose… that proves an update the platform did not see answer). An update that fails keeps it, and a Roll back…
  goes back to it; a Roll back… of an update that is not proven goes back to `…-before` and keeps the older one, for
  a second Roll back…. One that cannot be removed then (one that runs: nothing is forced) is said, and both are left
  as they are under the guard of an update that is not proven: the new version runs, no update is planned over it
  until a Start… that ends healthy names the one before on. The plan's words say when the older one goes. A runtime
  that keeps no such name gives the `…-previous` name to the one set aside at once, so it still removes the older
  one first; its fit says so now (`NO_BEFORE_WORDS`). For a container plugin: during an update a part can have three
  containers (its new one, `…-before`, `…-previous`), and a runtime whose rows are its own reads both kept names as
  `previous` (Docker's already does). `PREVIOUS_KEPT_UNTIL_ANSWERED` is there for a plugin's tests to read.
  plugin-platform-kubernetes 0.3.5 and plugin-platform-lxd 0.4.3 keep `…-before` from now on, so this holds on every
  engine Liminal has.
- Tests: an update whose new container never answers, and one cancelled in its wait, keep the older `…-previous`,
  and a Roll back… goes back to it; while a proven update waits, all three containers are there, and the older one
  is removed only after the new one answered and just before the name is taken; a Start… and an Expose… that prove
  an update remove it first; a Roll back… of an update that is not proven keeps it; one that cannot be removed leaves
  the update running and guarded until a Start…; a runtime that keeps no `…-before` still removes it first, and its
  fit and its plan say so. Each piece taken out once fails one of them (8 of 8).

## 1.111.0 (2026-11-27)

Seven more findings of the complete review (Monday list item 14): the service containers' undo, the login an app
inherits, the Databases section's node and the database plugins' changes. Each is fixed with a test that fails
without it; one was not as found, and what was open there is said. Then the user's answers (2026-11-27) to what the
fixes left open: an app whose login is turned off, the guard after an update's unfinished undo, the order of a Roll
back…. liminal-platform 0.42.2 has the platform's half. Additive for the plugins: the plugin API stays 2.4.

- **An undo stops a container that runs before it removes it** (machines/containerhost.py `_undone`,
  `_let_go_stopped`, `_undo_update`, `_unfinished`): a failed or cancelled install or update took back what it made
  with a plain removal, which an engine refuses for a container that runs. The install then dropped the network
  under it and let its WSL hold go; the update could not name the one before back. Every undo now stops what it
  made, given its part's own time to end, then removes it (nothing is forced). A network is dropped only once none
  of its containers is left on it, a hold let go only once none runs. An update's undo names the one before back
  and starts it where it ran; where that cannot be done it is said, and no update is planned over it until a Roll
  back…, a Remove… or a Start… (read from the engine itself: the next entry). An update holds WSL up while its new
  container runs. The stand-in docker (`FakeDocker`) refuses what Docker refuses: a running container's removal, a
  rename to a taken name, a network under a running container.
- **The mark of an update that is not proven is on the container itself** (machines/containers.py `before_name`;
  machines/containerhost.py `_do_update`, `_unfinished`, `_proven`, `_back_name`, `Runtime.keeps_before`;
  machines/dockerruntime.py `keeps_before`; the user: "On the container itself"). What kept the next update off the
  one container there is to go back to was kept in memory: a restart of the platform forgot it, and the next update
  would have removed the one good container. An engine gives an existing container no new label, so the mark is its
  name. From the moment an update sets the current container aside until its new container has answered, the one
  before is named `…-before`; only then is it named `…-previous`. No update is planned, or carried out, while a
  `…-before` is there, or while a part's container is gone and the one before is still kept. That is read from the
  engine each time: after any restart, for an update whose undo could not finish (the engine itself not answering
  among them), and for one the platform did not live to finish. It is over once a Roll back… named the one before
  back (it goes back to `…-before` where there is one), once a Start… or an Expose… saw the new one answer (the one
  before is named on then), or after a Remove…. A hosted row says `unproven`. A runtime says whether its engine
  keeps that name (`Runtime.keeps_before`: False by default, True for Docker's and so for Windows containers'). One
  that keeps none is asked for none: the one before is `…-previous` from the start as before, an undo that could
  not finish is remembered until the platform is restarted, and the target's fit says so (`undo`: differs, so its
  plans ask accept_differs). For a service plugin: a part is not named `previous` or `before`, and its name does not
  end in `-previous` or `-before` (a kept container is read back by the end of its name: refused in a spec).
- **A failed work takes the firewall's part back too** (machines/containerhost.py `_network_back`, `_net_follow`;
  machines/segments.py): an install that failed after the firewall's plan was carried out left the route and the port
  opened to your network. Its undo asks the firewall for its own plan that only takes away (no approval, as a
  Remove…'s), follows it to its end and never passes a Cancel on to it; a firewall plan that never began is
  declined. An Expose… that fails closes what was opened for it; an addition that fails closes the ports it opened
  and no other (a conceal that names ports closes those alone). What cannot be taken back is said, with where you
  take it away.
- **A restore reads the backup back beside the data, then replaces it** (machines/dockerruntime.py `restore`): it read
  the whole backup into memory, emptied the volume, and only then extracted: a backup that could not be read back
  left the volume empty. The backup is now fed to the image's tar from its file (mapped, never read whole) into a
  folder of its own inside the volume; only once all of it is there is the old data deleted and the new moved into
  its place. A backup that is gone, empty or unreadable, or a Cancel meanwhile, leaves the volume as it was. For a
  container plugin: the restore also runs `mkdir` and `rmdir` as the image's entrypoint (beside `tar` and `find`,
  whose `-exec` runs `mv`), and the volume needs room for the backup's data beside what it holds.
- **An app whose login could not be made shows no one** (apps/app.py `present`, `login_problem`, `at_the_page`):
  `present` answered None when the login an app inherits could not be made (liminal-login not installed, its store
  not opened), and every gate read None as "no login" and opened. It answers False there. `login_problem` says why
  and what puts it right, and a refusal ends with it. The page is served as before.
- **An app whose login is turned off shows no one either** (apps/app.py `present`, `login_turned_off`,
  `login_problem`; the user: "Refuse page-only asks"). An app started with its `LOGIN_VAR` or `LOGIN_URL_VAR` saying
  none or off answered None too, so everything a person alone asks was any program's on this machine. With no login
  there is no person to show: `present` answers False for an app that declares a login and holds none, however that
  came about, and None only for one that declares none at all (the login app itself, which asks its own session
  first; a bare stand-in). What only a person may ask is refused (401) in words that name the variable, its word,
  and how the login is turned on (the app started again without it). Its page is served with no sign-in as before,
  and its plain reads answer. `signed_in` is unchanged (None without a login object): it says which page is served.
  The words for a login that could not be made no longer offer the variable as a way out. In the library's base, so
  the platform, the integrator and the charts behave alike.
- **A stand-in login for the suites** (apps/standins.py `PersonLogin`, `use`, `nobody`, `by_cookie`; the user: "give
  tests a stand-in login that shows a person (a fixture), rather than keeping an open path for tests"): a suite
  whose app must answer what is a person's gives it this login instead of turning the login off. It is made as the
  frame makes a login, opens no store and no port, and shows a person to every request (a test's request of None
  too), to no one, or to the request that carries its cookie, as the test says.
- **The codebase's remotes** (`POST /api/codebase/fetch`): found open on the integrator, the charts and the login
  apps. Not as found: the first two declare `LOGIN`, so their `present` is their login's word, and the login app asks
  its own session first. What was open is the login that could not be made and the login turned off, both above:
  each refuses now. A test on a frame declared as theirs holds the gate.
- **A database's instance is changed from the platform's page alone** (apps/platform.py `DatabasesHillock.request`,
  `Platform.api`): the node's `change` made for any peer what the platform's route refuses unless its login shows a
  person there, and the integrator's own route carries any program's form to the node. The node asks the platform's
  login with no browser at all and refuses (401) wherever the platform declares a login: one it holds, one that
  could not be made, one turned off (the refusal that crosses to the asker says which, and what puts it right). Its
  reads stay any peer's. The base's own route asks the login too.
- **One change of a database plugin's instances at a time** (storage/databases.py `_one_change`): two "New database"
  asks at once both found the name free, and the second's failure undid what the first had made. A change (new,
  connect, share, forget, credentials, port) asked while another of the same plugin is under way in this process is
  refused at once, in words, before it reads or makes anything; a read is never held up.

The review's second pass (2026-11-30): three more findings, a service's log, backups that are not whole and a secret's
name, and the user's answers of 2026-11-27 about a Roll back…: its order, and a restore with no room for both copies;
and of 2026-11-30: which backup it puts back. Each with a test that fails without it. Additive for the plugins: the
plugin API stays 2.4.

- **A Roll back… puts its backup back before it swaps the containers** (machines/containerhost.py `_do_rollback`,
  `_backup_to_put`, `_put_back`, `_stages`, `_back_image`, `Runtime.stage_restore`, `Staged`;
  machines/dockerruntime.py `stage_restore`; machines/containers.py `Unchanged`; the user: "Restore first, swap
  after"). With its update's backup it named the ones before back first and put the backup back after: a backup that
  could not be read back left the older version named in place on the newer version's data. Now nothing is changed
  until what each part goes back to is found and the backup is checked whole on this machine. Then the current
  containers that run are stopped; every volume's backup is read back beside what it holds, and only once all are
  there is each put in place of what its volume holds; only then are the current containers removed and the ones
  before named back, started and waited for. A failure before a volume is replaced (a backup that is not whole, no
  room for it, a read-back that fails, your Cancel) takes back what was read back and starts again what it stopped:
  as it was, said, and it can be asked again. A failure while the volumes are replaced leaves the containers stopped
  and says which volumes hold the backup; asked again it ends. Once a volume is being put back no Cancel ends it half
  way. The backup is read back through the image the one gone back to runs (the one that made it). The plan's words
  say this order, and that everything stays as it is if the backup cannot be put back. For a container plugin: a
  runtime whose restore is its own (no `stage_restore` from the class that defines its `restore`) is asked to restore
  each volume in turn, before the swap; it raises `containers.Unchanged` for a restore that changed nothing (refused
  before it began, or taken back), so the rollback starts again what it stopped, and any other failure leaves the
  containers stopped, said.
- **A restore with no room for both copies is refused, nothing changed** (machines/dockerruntime.py `stage_restore`,
  `_room`; the user: "refused, nothing changed"): before a volume's backup is read back beside what it holds, the room
  on the disk that holds it is read (`df -Pk /v` through the service's own image, the volume read-only, no network)
  and set against the bytes the backup's entries hold. Too little: refused in words with the numbers (needed, free,
  how many more), the volume as it was (`containers.Unchanged`). Room that cannot be read (an image without df) is
  said, and the restore goes on; a read-back that then runs out of room leaves the volume as it was. For a container
  plugin: its API card names `df` beside `tar`, `find`, `mkdir` and `rmdir`.
- **A service's log is no read anyone here may ask** (machines/containerhost.py `READ_HOOKS`; the review's finding a):
  `hosted_logs` was declared a read, so over HTTP the platform asked it without its login's word (as the page, until
  liminal-platform 0.42.2): a log holds what its software prints (Jenkins its unlock password). It stays a service
  other plugins ask (its owner, through the app); over HTTP the platform asks its login for it, as for every hook but
  a declared read. The hook itself still takes the page or the owner alone.
- **A backup is kept, chosen and put back only whole** (machines/containers.py `whole_tar`, `looks_whole`, `TarSeen`,
  `snapshot_note`; machines/containerhost.py `_new_backup_folder`, `_labelled_backup`, `_prune_backups`, `_do_update`;
  machines/dockerruntime.py `backup`, `stage_restore`; the review's finding b): a backup that did not end (a failure,
  a Cancel) left its folder, the newest by its name. A Roll back… put that back, cut short or lacking a volume, and
  it took a kept backup's place when backups were pruned. A backup's tar is now kept only once it is whole, its
  headers walked on this machine (never its bytes read): every entry's bytes there, and the two empty blocks that end
  an archive after the last. An update whose backup did not end takes its own folder away and says so, and a backup
  made in the same second as a kept one gets a folder of its own (`-1`), never the kept one's. A Roll back… takes the
  backup its update made (below), whole for every volume of the service (refused in words when it is not), and each
  tar's headers are walked again before anything is changed. Pruning counts whole backups alone (two are kept, and the
  one the current containers name besides) and deletes what is not whole. A restore refuses a tar that is not whole
  before its engine is asked anything.
- **A Roll back… puts back the backup its own update made** (machines/containers.py `labels`, `BACKUP_LABEL`,
  `BACKUP_NAME`; machines/containerhost.py `_create`, `_do_update`, `_do_expose`, `_labelled_backup`,
  `_backup_to_put`, `_named_backups`, `_prune_backups`; machines/dockerruntime.py `_part_row`; the user, 2026-11-30:
  "Label with its backup"). It put back the newest backup whole. After a later update made another whole backup and
  then replaced nothing (its pull failed, a Cancel landed in it), that newest one held the data as the current version
  wrote it, not the data from before the update being undone; and two such updates pruned the right one away (two are
  kept). Now each container an update makes carries the name of the backup that update made (`liminal.backup`, read
  back as its part's `"backup"`), and an Expose… keeps it on the container it makes again. A Roll back… with its backup
  puts back exactly that one: the plan names it, and the plan is refused in words, nothing changed, when a current
  container names none (made by an install, an addition, an update that made no backup, or a release before this
  one), when they name different ones or a name that is no backup's, or when that backup is not kept any more or not
  whole. A Roll back… on the data as it is goes back as before. Pruning keeps the one the current containers name
  besides the two newest, and deletes nothing where those containers cannot be read (said). For a container plugin:
  a runtime whose rows are its own reads `liminal.backup` back as each part's `"backup"` (from its labels,
  annotations or configuration keys); where it does not, a Roll back… with its backup is refused (its containers
  name none), and one on the data as it is still goes back.
- **A secret is never handed over under a name the engine's client or the shell reads** (machines/containers.py
  `Secret.of`, `steers_client`, `STEERING`, `STEERING_PREFIXES`; the review's finding d): a secret is laid over the
  environment of the engine's own client as this machine runs it (docker, kubectl, incus; through WSL, named in
  WSLENV). A secret named `DOCKER_HOST`, `PATH`, `WSLENV`, `KUBECONFIG` or `LD_PRELOAD` would steer the command, not
  reach the software. Such names, and those that begin `DOCKER_`, `WSL`, `KUBE`, `LD_`, `SSH_`, `GIT_`, `PYTHON`,
  `LIMINAL_` and the like, are refused in a spec in words, whatever their case. For a service plugin: a secret's
  `env` is its software's own variable; the ones the service plugins hand over are all taken.

## 1.110.1 (2026-11-27)

Two findings of the complete review (Monday list item 14) that 1.110.0's fix of the instances' pool left, each fixed
with a test that fails without it. Nothing changes for the plugins: the plugin API stays as it was.

- **A MongoDB instance's client in use** (stores.py, storage/documents.py): 1.110.0's cap closes no connection a call
  holds, but a MongoDocuments on an instance the user added kept its database for good and took no hold, so the cap
  could close its client under a call, and every call after was refused ("Cannot use MongoClient after close"). Each
  call now takes the database from a session (`MongoDocuments(db, kind, session=)`; `every` holds it until its cursor
  is read to its end) and keeps none between calls; the session counts the call in the client (`_Held.users`), and
  the cap closes no client a call is counted in. PyMongo's client is thread-safe and pools its own connections, so the
  calls share it rather than wait for one another. A MongoDocuments given a database works as before.
- **The MongoDB server here's client** (stores.py): MongoDB's own instance (`mongodb:local`, the server here) is given
  through this process's own client (mongo.client), which no caller closes. A pick never names it (`canonical` makes
  it the bare engine), but `named_backend` asked for it pooled it with that client's close, so the cap or
  `close_instances` closed the process's own client, and every MongoDB call of the process after was refused. Its
  pooled connection now closes nothing: the pool lets it go and the client stays open.

## 1.110.0 (2026-11-27)

Thirteen P3 findings of the complete review (Monday list item 14), the builder's share, each fixed with a test that
fails without it. Nothing changes for the plugins: the plugin API stays as it was.

- **The globe's data sets** (machines/infrastructure.py, infrastore.py, hostbook.py, netstat.py, hostsvia.py,
  shapefile.py):
  - an atlas-latest install sets its probes on a copy of the data set, no longer on the one the Index holds for the
    plugin's life (every probe stayed reachable from it);
  - the orbits are kept by set and number (`PRIMARY KEY (set_id, norad)`, infrastore `USER_VERSION` 3, an older file
    keyed again in its migration's one transaction): one set's download no longer takes another's satellite, nor its
    removal deletes it; `Store.orbits` reads one row a satellite and constellation, the newest epoch's;
  - `HostBook.unplaced` is a read alone: a plugin's ask with an old or empty stamp no longer changes what new
    connections are placed from; the owner says its stamp (`place`, the new `in_use`);
  - a download asked while a set refreshes by itself is refused naming that refresh (`BY_ITSELF`), and the table's
    Here and note say it (`install(by_itself=True)`, NetstatView's refresh);
  - an answer that is not OK the database could not keep (its lock held past `TIMEOUT_S` by a long region write) is
    said in the log and held in the process until the set is downloaded, so the set is not refreshed again at every
    look and its pause holds;
  - a shapefile is read over a view of the download's bytes (`_Held`): the whole answer is no longer copied once more.
- **The platform's plugins** (apps/platform.py): `attach_kinds` attaches a plugin whose needs are unmet only for the
  moment (a Windows feature off, no internet now); one this machine can never meet is still left out.
- **The machine's facts** (facts.py): a Network List Manager that hangs holds one COM thread, not one more each read;
  an nmcli that did not answer in time is killed, then reaped and its pipe closed (`REAP_S`, 2 s).
- **liminal-stop --kill** (stop.py, lifecycle.py `inside_jobs`, `IN_STARTERS_JOB`): the job of a starter a data
  holder could not leave (its breakaway refused) is left, so the holder is never forced.
- **Hosts** (host.py): a connection accepted holds a host until its hello is read, so a host whose last client has
  just let it go does not end under one attaching; a client met by a host that closed the pipe as it ended asks once
  more with its start.
- **The instances' pool** (stores.py): past `POOL_MOST` the oldest connection no call is using is closed, never one a
  call holds; a call that waited for one closed meanwhile takes another.
- **MongoDB** (mongo.py): `ask_shutdown` says "asked" only when a server took the command, not when nothing answered.

## 1.109.0 (2026-11-27)

Six findings of the complete review (Monday list item 14) and a test that failed on CI, each fixed with a test that
fails without it.

- **A refreshed set's every failure kept** (machines/infrastructure.py, satellites.py): a set refreshed by itself
  (CelesTrak) whose reader raised anything but InfrastructureError (csv.Error for a line past csv's field limit)
  kept no answer, so the tab's next look, two seconds later, downloaded it all again. `install` keeps every failure
  of a refreshed or paused set (code 0), and a csv.Error is the reader's refusal.
- **A region's ways kept segment by segment** (machines/infrastructure.py `_osm_way`): Overpass' global bbox crops
  `out geom`, a point outside the piece an nd with no coordinates, and the whole way was dropped "off the globe".
  Each segment between two placed points is kept by the piece its first point is in (coming in from outside the
  region: its second); the segments a piece keeps that follow one another are one line. That holds cropped or not;
  a way crossing pieces is now several lines meeting at their points. The World Wide Web plugin's query may still
  ask for whole geometry (`out tags geom(-90,-180,90,180) qt;`).
- **Idempotency-Key passed on** (apps/binding.py `FORWARDED`): every Trading Desk order through the charts' front
  (8765) reached the integrator without its key and was refused 400.
- **The process ledger's hold** (lifecycle.py `Ledger._held`): a folder that could not be made left the thread lock
  held and every later spawn and end_owned waited on it for good; the lock file is taken only from a holder gone (or
  after `LOCK_HELD_MOST_S`, 120 s), and a hold removes only its own lock file.
- **The recorder's minutes audited** (live.py, auditing.py, storage/pulls.py): with audit-on-update off, or an audit
  that met a busy database, the live recorder's pulls piled up unaudited and, at the cap, every bars fetch stopped.
  The recorder audits its own minutes at its start and every `AUDIT_SECONDS` (60 s) whatever the policy says; a
  bars-only process neither asks for them nor counts them against its cap. Nothing goes unaudited.
- **The audit queue** (audit.py, storage/audits.py, a table `audit_tries`): an entry the auditing feed could not serve
  (NotEntitled) held the head of the oldest-first queue for a week; a try that could not run puts it behind the ones
  that feed has not tried, the oldest try first.
- **Tests**: on Python 3.12 (CI, windows-latest) a test's own `import unittest.mock` imported asyncio for the first
  time under the guards' stand-in for Popen, a function, and asyncio stayed broken for the rest of the run. The
  stand-ins for Popen are classes, conftest imports asyncio and unittest.mock before any guard, and the test patches
  with monkeypatch.

## 1.108.1 (2026-11-27)

A WSL plugin's holds end when its app stops (found at the first live restart with a service running: Jenkins in
Liminal-Ubuntu). The container stopped cleanly, but the hold that kept its distribution running, the WSL plugin's own
idle session, was let go only by an ask from the container plugin, which is not carried while the platform stops: the
session outlived the platform, the stop waited its whole timeout on it, and the distribution kept running with nothing
in it. `WslDistribution.app_stopping` ends every hold session itself and forgets its holders; the distribution is not
stopped (WSL stops one nothing uses). Not covered: a distribution you started from the page (its kept session).

## 1.108.0 (2026-11-26)

Street maps on the globe (Monday list item 25; the user, 2026-11-20: "lets include streetmaps in to the globe as well
just need to show major roads, and buildings"; 2026-11-22: "the street maps should account for all states/counties/
countries/ and cities world wide", "so the world map should look a lot more detailed"; decided 2026-11-26: "From 64x"
and "Your area only"). Additive for the plugins: the plugin API stays 2.4; nothing is downloaded until the user's
click in the Internet infrastructure table, each data set's file, source, size and licence said first. An older
server's page draws as before; the platform's page shows the new layers once the platform is restarted.

- **Eight layers** (machines/infrastructure.py `LAYERS`, the globe's `MAX_LAYERS` 24): the countries' and the states'
  names (mark `label`: names alone, the map's own lettering) and the states' boundaries, from the start; the counties'
  names from 16x (`LAYER_FROM`), and inside a region their boundaries; the cities and towns from 32x; a region's major
  roads and buildings from 64x. `RANKED` layers' features each say the zoom they are drawn from: a name's rank
  (Natural Earth's MIN_LABEL, one web zoom early: `WEB_ZOOM`, `LABEL_EARLY`), a town's people (`TOWN_ZOOMS`: 100,000
  and more from 32x, then 64x, 128x, 256x), a road's class (`ROAD_ZOOMS`: motorway to secondary 64x, tertiary 128x),
  a building's size (from where it spans `BUILDING_PX` 1.5 pixels, never before 64x), a county 16x. `BY_AREA` layers
  are never read whole and never full: one read answers `MAX_POINTS` and `MAX_VERTICES` at most, as before, while a
  download keeps `MAX_AREA_POINTS` (400,000) and `MAX_AREA_VERTICES` (8,000,000), its lines packed (`Packed`, 8
  bytes a vertex) and not looked at for repeats.
- **Read by area and zoom** (machines/infrastore.py): each feature's `zoom` (a column; an older file gains it at
  its first write and reads as before until then, `USER_VERSION` 2); `Store.layer(upto=)` reads only the features
  drawn from that zoom or nearer out, the nearest out first, and says each one's (`zooms`); an area's read keeps the
  features whose box meets it, so an area smaller than a cell reads what it shows. `Index.layer(zoom=)` reads up to
  twice the zoom asked; a ranked layer with nothing yet answers no parts, not a refusal. `Index.layers()` says a
  layer's `from` and `ranked`.
- **Natural Earth's names** (`label` of a shapefile set: its records' lon, lat and rank fields): the .dbf alone is read
  (`shapefile.records`), never its shapes. **liminal_libs.shapefile** checks every record first and then reads the
  shapes one at a time as they are asked for, so the states' boundaries are never held as Python's pairs at once.
- **GeoNames' places** (format `geonames-places`, its second file named by `also`): cities500.zip read a line at a time
  from the zip, each town a point of `towns`, and admin2Codes.txt's second-order divisions, each named at the middle
  of its towns (a division with no town of the file is not placed, counted).
- **A region's roads, buildings and counties' boundaries** (format `osm-xml`, `region` {km, piece}): the region's box
  round its place (`DataSet.placed`: its id the template's and the place's to 0.01 degree, osm-streets-n4886e00235)
  asked of Overpass a piece at a time (`REGION_PIECES` 100 at most), each piece's XML read as it streams through the
  parser (`XML_FEED` 64 KiB) and let go before the next piece is asked, so one piece's bytes are held at most; a way
  crossing pieces is kept once, by the piece its first point is in (or, outside the region, the first that brings
  it); a document type or an entity declared, or a remark that is an error, refuses the whole answer. A region's
  answers in all are its limit (`most`).
- **The regions** (`Index.place_regions`, `Index.region_forms`, worldweb's `world_region` and `REGIONS_VAR`
  LIMINAL_WWW_REGIONS): a template is listed as its regions, round the globe's home (as the globe draws it), round
  each region added on the page (Add a region…: a place and a name, kept through the plugin's login, `REGIONS_MOST`
  8), and round any other kept in the database; each a row with its own Download…; Remove… of one added forgets it
  too, downloaded or not. Round no place, the template's row says what it needs.
- **The globe** (ui/static/liminal-globe.js): a layer's `from` (nothing asked or drawn below it, its button says from
  when, its credit only while it is drawn: OpenStreetMap's "© OpenStreetMap contributors" while a region's roads or
  buildings are); a ranked layer asked by the zoom's band (`BAND_OF`, its whole copy at `BAND_MOST` 4 at most, its
  area's at `AREA_ZOOM` at least, no whole copy for one drawn only past `AREA_ZOOM`), its features drawn from their
  own zooms; the area asked shrinks nearer in (`AREA_TILES`: 10, 2, then 0.5 degrees); a label layer's names centred
  on their places, the lowest zoom first and then the nearest the middle, never one over another nor at the rim,
  `MAP_LABELS` 60 at most, under every mark and line, the first label layer in capitals.

The independent review's findings, each with a test that fails without its fix:

- **A region's XML** (`_osm_piece`) is read by expat's own handlers, no tree: of a way only its tags and its points are
  held until it ends, `WAY_POINTS` (2,000, OpenStreetMap's own limit) at most (a longer way is left out, counted) and
  `PIECE_POINTS` (2,000,000) in a piece (more refuses the answer). It is read as UTF-8 whatever it declares, and a
  document type or an entity declared is refused by the parser itself (a UTF-16 answer passed the byte check before).
  A piece is half-open, its last row and column closed, so a way on an edge two pieces share is kept once.
- **The limit across pieces**: each piece (and each batch of a set asked in several requests) is asked with what is
  left of its set's limit, so it is cut off as it passes it, never read whole first; the form of a region says that a
  dense city may be larger and is refused past its limit, nothing kept.
- **The pieces where the region is**: `DataSet.placed` counts them at its place (a degree of longitude narrows toward
  the poles: 16 at the equator, 168 at 85 degrees for 20 km) and refuses more than `REGION_PIECES`; the download looks
  again before it asks anything.
- **The store**: the zoom column is added in one transaction, the file's version read again inside it and the column
  added only where it is not there yet (a file left half done is finished); `Store.put` makes each row as it writes
  it, never every row of a region's first.
- **liminal_libs.shapefile**: a record's check unpacks no coordinate (its flag was overwritten by the points' count);
  more records than the most are refused from the .dbf's header, before any row is made.
- **The regions**: world_region is declared page-only (as 1.107.0's closed default would make it, its refusal now in
  the declaration's words); home's place is not added as a region, and a Remove… forgets every region added at its
  place, whichever row it was. `pack()` reads lines that carry their zoom.
- **The globe**: a layer's credits only while it draws a feature at this zoom; the layers' names kept off the map's own
  names; a ranked layer's bands either side of this zoom's kept, so a step back and forth over a band's edge asks
  nothing again (the routes session's ask).

## 1.107.0 (2026-11-26)

Closed by default (the user, 2026-11-26: "Yes, closed by default"). The security sweep of 2026-11-26 found that a
plugin's change hooks were open to any program on the machine asking the platform over HTTP, and to every other
plugin, unless the plugin had named them in `PAGE_ONLY_HOOKS`: a hook nobody thought about was everybody's. Now a
hook a plugin answers and declares for no one is its page's alone. Nothing is added to the plugin contract (the
plugin API stays 2.4): the words there were say a hook's audience, and they keep their meaning.

- **A hook's audience** (`internal.audience(plugin, hook)`, `internal.audiences(plugin)`): "read", anyone on this
  machine (`READ_HOOKS`, and a tab of its own `TABS`: a tab is asked as a read); "plugin", other plugins through the
  app, and its page (`SERVICE_HOOKS`; `PLUGIN_ONLY_HOOKS` for them alone); "page", a person at its page alone
  (`PAGE_ONLY_HOOKS`); "route", the one hook its `RPC_HOOK` names. Anything else it answers is "page": closed by
  default. `JOB_HOOKS` and `CANCEL_HOOKS` say how a hook is run, not who may ask it.
- **The gate.** `internal.closed(plugin)` lists the hooks left to the default, and `internal.page_alone(plugin)`
  holds them beside the declared ones for a gate (`page_only` stays what the plugin says: plugins' own tests read
  it). `apps.asking` (`refusal`, `check`, and with them `App.ask` and the platform's ask) refuses them to another
  plugin, to the plugin itself and to an ask that names no one, in words that say the hook was never declared and
  how it is declared. The contract's own ask by name holds the default too (`Plugin.ask`, `asking.check_closed`):
  an app that asks a plugin by name without `asking.check` cannot leave such a hook open. Code that calls the
  method itself asks nothing by name, as before (a command line, an app's own calls: `App.CALLS`). Over HTTP the
  platform asks its login whether a person is at the page from liminal-platform 0.42.0 (`internal.audience`); an
  older platform asks it for `PAGE_ONLY_HOOKS` alone, so the two land together.
- **A plugin written before this** is not broken silently: its page asks as the page and works as it did. What
  changes for it: another plugin's ask of a hook it never declared, an app's own ask by name outside a page's
  route, and a test that asks one with `plugin.ask(...)` are refused, in words. It declares a read anyone may ask
  in `READ_HOOKS`, a hook other plugins ask in `SERVICE_HOOKS`, and may say `PAGE_ONLY_HOOKS` in so many words.
- **Conformance.** `conformance.warnings(plugin)`: each hook left undeclared, in words (`internal.undeclared`: the
  closed hooks less the contract's own, which an app runs by a route or code of its own and never by name: `scan`,
  `setup`, `run`, a database's `open`, `make` and `own_port`, a publisher's `read`). A warning is no problem:
  `problems` and `assert_conforms` are unchanged. A plugin's own test asserts
  `conformance.warnings(MACHINE) == []`.
- **The library's bases declare their own.** `Firewall` names its changes page-only (a rule made or removed, the
  groups' moves and labels, the hosts database's recording and forgetting), `WorldWideWeb` the rest of its own (the
  traffic watched, the globe's choices, a data set removed), `Admin` its four (`service`, `startup`, `register`,
  `unregister`): the plugins had said nearly all of them themselves. `AiPlugin`'s `install` and `uninstall`
  stay named by `ModelServer` and `Harness` (a `ProtocolPlugin`'s HOOKS leave both out). The asks between plugins
  that worked before work still: the service interface (`service_plan`, `service_apply` and the rest of
  `ContainerHost.SERVICE_HOOKS`), the firewalls' `network_plan` and `NetworkHost.SERVICE_HOOKS`, a model server's
  `serving` and `models_of`, what the World Wide Web plugin asks of a firewall and a firewall's `places` of it, the
  MCP plugin's client hooks, WSL's `hold` and `let_go`; the Databases section calls
  its plugins' methods and asks nothing by name.
- **The Internal API tab says each hook's audience.** `internal_of`'s hook rows carry `audience` ("read", "plugin",
  "page", "route"; "" for a hook left to the contract) and `declared` (False: page-only by the default), and
  `internal.js` draws it beside the two words it drew before: asked by anyone here, by other plugins and its page,
  only through its route, or "asked only from its page: declared for no one". A hook left undeclared no longer
  reads as one "its page, a client or another plugin" may ask. Additive: an older page ignores the two keys.
- **`POST /api/codebase/fetch`** (the same sweep): the frame let any program on the machine have git ask every
  repository's remote. It is a person's at the page alone now, as a hook only its page asks: refused (401) when the
  app's login says no one is shown to be there (`App.present` False), asked when it says so or when the app holds
  no login.
- **Tests.** `tests/test_closed_default.py`, each gate failing a test when it is taken out; the frame's route in
  `tests/test_codebase.py`. `tests/test_fetch_cache.py`'s busy-ledger test named its other holder `linux::Ubuntu`,
  the reader's own name inside a WSL distribution called Ubuntu; it is a name no machine has now. Stand-in plugins
  in the older tests declare the hooks they meant anyone to ask.

With liminal-platform 0.42.0 the login is asked over HTTP for every hook but a declared read (a service asked by
name there is a person's too). Fifteen plugins' own tests ask an undeclared hook by name and fail on this library
until the plugin declares it (61 hooks): the survey of every plugin's hooks under the default, with the word proposed
for each, is the notes folder's `closed-default-survey-2026-11-26.md`.

## 1.106.1 (2026-11-26)

The firewall's Networks tab: every button is a form the page draws and confirms (found at the first live install of a
service: the Windows firewall's "Let it…" for Docker was never drawn, so no install could be planned).

- "Let it…", "Stop letting it…", "Forget…" and "Decline…" were cells naming a hook, which the platform's page never
  draws in a table; they are forms now (net-grant, net-revoke, net-forget, net-decline), each asking you to confirm,
  as Docker's own grant does.
- "Approve…" and the leftovers' "Remove…" sent a field shown only for its words (the label) as their hook's second
  argument: approve_plan took it for accept_lan, remove_leftover refused it. A form's fields are its hook's arguments
  alone; Approve… also lists accept_shared and accept_wan, each asked only when its plan needs it.
- A test holds every button of the tab, in each of its states, to that: a form the tab lists, a hook the page may ask,
  fields that are the hook's parameters in order.

## 1.106.0 (2026-11-26)

The routes on real infrastructure, their cities and hubs named (Monday list item 27; the user, 2026-11-22, on the
routes' heat map: "this clearly shows vectors direct to different places, what i need is real maps of infrastructure
lines, etc, the straightlines are meaningless, they need to show the cities that the lines go to, the hubs, the fiber
bones, etc."). Its first part, no straight lines (only installed lines carry the heat; a leg not known on them waits),
was 1.70.0's, and the roads and railways standing in for fibre 1.104.0's. Additive for the plugins: the plugin API stays
2.4; the platform's page shows it once the platform is restarted (the globe's script keeps drawing an older server's
page as before).

- **The lights only on the short links** (machines/network.py): each origin's `links`, from the place to the junction its
  way along the lines ends at, and from the junction its way begins at to home, each only when it is at most `LINK_KM`
  (150 km, the user's); longer, it is not drawn and the place (or home) shows its dot. A place whose way does not reach
  it on the lines (its last leg waits) has no link, nor home where the first leg waits. 1.70.0's `tail` (a light along
  the last 250 km of the lines) goes. The globe strokes each link lit in the lights' glow, still or moving, and its
  light travels it alone; the legend says so. An older server's page keeps its tail.
- **Never a straight line, even when the routes fail**: a heat that fails is left empty (its hubs and links with it),
  not removed, and the World Wide Web tab's globe always has one: the globe draws a page without a heat with straight
  lines (an older server's, and the exchanges globe's), which this tab's must never do. Why it failed is said:
  `globe["heat_error"]` (its words, `HEAT_ERROR` 300 characters at most), the Routes table's note and the page's note
  ("No route is drawn this time: ..."), and the app's log once a change (and again when it works); the legs of the
  page before are not kept.
- **The hubs each route passes** (machines/network.py `HUB_LAYERS`): the cable landing stations, exchange points, data
  centres, backbones' points of presence, backbone models' cities and cities of the installed data sets that a route's
  lines run within `HUB_KM` (10 km) of, at a vertex of theirs: `globe["hubs"]` ({id, lat, lon, kind, what, name, sub,
  w, routes}: the connections through each, each route's once, and how many routes; `MAX_HUBS` 400, the busiest kept)
  and each origin's `hubs` (their ids in its way's order, `ROUTE_HUBS` 32 at most: `HUB_ENDS` (4) at each end kept,
  then the landings, exchange points, points of presence, models' cities and data centres before the cities
  (`HUB_RANK`), a kind too many for the room sampled evenly along the way, so the far end always shows). Of each
  kind, the `EDGE_HUBS` (3) nearest a stretch of the lines are kept, the named first (a city's data centres are many).
  Each stretch's hubs are read
  by the 1-degree cells within `HUB_KM` of its line (`Index.points`, `Store.points`: the cells' index, 500 cells a
  query, `HUB_READ` points a page at most), never a layer whole, and kept with the graph and the hub layers' versions
  (`MAX_HUB_EDGES`), so a page asked again reads nothing new: only the stretches read whole are kept (a read cut at
  `HUB_READ` says the first cell it did not finish, and the stretches reaching it are read again next time), a read
  that fails (`Index.points` answers None) keeps nothing and changes nothing kept, and a graph made again lets the old
  one go (nothing kept holds it). The cells near a line are every cell of its points' boxes (every column between
  their corners; all 360 near a pole), and the query starts from the cells (`cells CROSS JOIN features`, by id,
  `LIMIT`ed).
- **On the globe** (ui/static/liminal-globe.js): the hubs drawn under the routers' places with their layers' marks, and
  both larger and brighter by the connections through them (a log scale up to the busiest); named after the routers'
  places by the same placing (the busiest first, `HUB_NAMES` by zoom, never over another name; an unnamed one, and one
  whose own layer names its marks at this zoom, left out). A hub is told on hover and picked whole (`globe:hub:<id>`:
  what it is, the connections through it, its routes, the places it is on the way to); a place picked tells its way
  (home, its routers' places, the place) and the hubs it passes, in order: told in the right-hand panel (side.js) as
  every pick is. Only the names placed count against the budget (a name with no room uses up nothing, so home's
  crowded metro leaves the far routers and hubs named). A short link several places share (home's) is one route,
  stroked lit once a frame and one light, its places together (lit with any of them picked). Checked in headless Edge
  over stand-ins: the names drawn, the links stroked lit, a hub hovered, clicked, let go and gone after an update, an
  older page, no throw, the far names in a crowded metro, home's shared link once.
- The Routes table's note says the short links and the hubs; docs/PAGES.md names a hub among a globe's picks.

## 1.105.0 (2026-11-26)

The right-hand panel, and the page standard (Monday list item 31; the user, 2026-11-22: "the right hand menu holds the
'tool' selected on the left hand menu in the top portion of it's menu. However, if there is amplifying information
selected from the main screen (in between) it shows up as amplifying information underneath the plugin or tools' info
in the right hand menu, this needs to be global for all apps too"; "a global interface standard"). Additive: nothing
renamed or removed, and a page that passes none of the new options sees nothing change.

- **docs/PAGES.md, the page standard.** The five spaces (the controller menu, the left-hand menu, the main screen, the
  tools overhead, the right-hand menu), each app's, the controller menu in an app built on others, and what a page does
  with a pick.
- **`ui/static/standard.json` and `ui.standard`.** Which tools can be picked at the same time, app by app, as data: each
  group's space, how many at once (one, one-or-none, any), what it belongs to (`of`) and when it may hold anything but
  its default (`with`, `only`). `after`, `problems` and `check`; tests/data/ui_standard_cases.json is the table both
  this and side.js's twin are run on.
- **`ui/static/side.js`, `LiminalSide`.** The right-hand menu's two slots: the tool picked on the left at its top, drawn
  again alone, and the row picked in the middle told in full under it. Rows picked by a click, Enter, Space or a tap;
  Escape, Unpick or a second click let go; a pick kept by its key through a redraw, marked "no longer shown as of" when
  its row goes; a phone scrolled to it. liminal.css styles it on the themes' variables.
  The panel applies the rules: its scope's tool and tab and each pick are steps of `after`, so the pick goes by the
  rules' `of` and a pick they refuse is not made (`panel.state`, `panel.problems()`). tests/pages/side-check.html, run
  by hand in headless Edge (tests/pages/run_edge.py), runs it and the shared cases.
- **`apps.tabs.detail()`, and a table's `details` and `pick`.** What each row of a tab page's table tells when picked,
  plain words cut at the caps. The World Wide Web tab gives them for its ports (here and elsewhere), its places, the
  hosts view's hosts and the hops' routers; the GeoIP sources' table is not picked.
- **The globe's `onPick`.** `LiminalGlobe.draw(el, spec, {onPick})`: what a click, a tap or Enter picked (a place, home,
  a router, a layer's feature) in the tooltip's own words, in full, and null when let go; a hover never picks. A second
  pick of the same one lets it go, as a table's row does (the user, 2026-11-26). The handle's `describe(key)` and
  `unpick()`; `LiminalGlobe.describe(item)`; `handle.update(next, more)` passes the draw's options on (the layers'
  `load` and the sky's loader, which a page gives again with a new spec).
- **Codebase with a panel.** `LiminalCodebase.mount(data, side, {panel, scope})`: the side's whole is the panel's top
  and the repository picked is the pick; `repoSpec(r)`.

The World Wide Web tab as a plugin of its own (Monday list item 33; plugin-platform-worldwideweb 0.1.0 is built on it).
**Not additive for the firewalls:** the tab and its seventeen hooks (1.104.0's sky's three among them) leave the
Firewall base, which keeps its rules, the Netstat tab and the hosts' recording. A firewall plugin written before still
loads, without the tab; firewall-windows 0.11.0 and firewall-linux 0.14.0 need this release and keep nothing of the tab
(the user, 2026-11-26: "Delete now"). Settings and files keep their names, so nothing kept is lost.

- **`machines.worldweb.WorldWideWeb`.** The World Wide Web tab's base, its code moved from the Firewall base method by
  method: the traffic watched, the GeoIP sources and installs, the watching's switch, the home, the globe's choices,
  the infrastructure's layers and data sets, the routes, and 1.104.0's sky (`world_sky`, the sgp4 package's
  `world_sky_get` and `world_sky_remove`, page-only and refused inside themselves when not asked from the page;
  `SKY_PACKAGE`, the pin a subclass names; `make_netstat_view` sets the satellites' view up where a data set names
  them, `sky_onto`). `world_layer(layer, area=None, zoom=None)` reads a layer by area as the globe comes nearer.
  LIMINAL_HOME_PLACE, LIMINAL_TRAFFIC_WATCHING, the GeoIP sources chosen and each licence accepted keep their names, the
  sgp4 package's licence too (licence-sgp4-<version>, one acceptance a version). What only a firewall knows it asks through the platform (ASKS,
  plugin ""): the firewall serving it is the one LIMINAL_WWW_FIREWALL names, else the first that answers netstat_seen,
  chosen again after a refusal; with none, the tab draws the traffic captured alone and says why. It offers `places`.
  No lock is held while asking, and no service asks back.
  A port of Busiest ports here picked is told the serving firewall's rules covering it (rules_covering, the ten
  busiest ports, each asked again after 30 s, a refusal too), those naming the port first; one no rule covers says so.
- **The Firewall base's services.** `netstat_seen`, `hosts_found`, `hosts_routes` and `rules_covering` (reads), and
  `hosts_keep_route`, `hosts_keep_places` and `hosts_clear_places` (changes only another plugin may ask:
  PLUGIN_ONLY_HOOKS). Each refuses on a machine the plugin is not for.
- **The Firewall base without the tab.** TABS is the Netstat tab alone; HOOKS loses world, world_geoip, world_asn,
  world_watching, the three GeoIP sources' hooks and netstat.GLOBE_HOOKS; JOB_HOOKS, CANCEL_HOOKS and PAGE_ONLY_HOOKS
  go with them; `keys` is LIMINAL_HOSTS_RECORDING alone; KEEPS is the rules' labels alone. `world_view(make=False)` is
  kept and answers None; `world_view()` raises LookupError in words. The Netstat tab's places are asked of the World Wide
  Web plugin's `places`, once a page, and its note says why when no plugin answers.
- **`machines.hostsvia`.** `HostsVia`, the HostBook face NetstatView's globe paths call, each method one ask of the
  serving firewall; `PlacesVia` and `GeoVia`, the WorldView and GeoIP faces a firewall's Netstat tab places with.
- **`NetstatView(records=False)`, the globe's mode.** Its reader answers a firewall's reading and its book is that
  firewall's database: nothing fed, no thread, the recording setting and the forgetting refused in words.
  `netstat.FIREWALL_HOOKS` and `netstat.GLOBE_HOOKS` split `netstat.HOOKS` (unchanged).
- **`HostBook.unplaced_hosts(stamp, most)`** names the hosts the next `place` would look up, and `place(..., only=)`
  marks no other row, so places looked up by another plugin are kept for those hosts alone.

## 1.104.0 (2026-11-26)

The firewalls' globe gets its Monday list items 24, 27, 28, 29 and 32: fibre on land and its stand-ins, the
infrastructure kept in the plugin's own database and read by area, TopoHub's backbones and RIPE Atlas as sources of the
composite database, and Starlink, OneWeb and HughesNet in the sky (the user, 2026-11-26: "Build first, ask per
download"). Every data set and the sgp4 package is offered on the World Wide Web tab for the user's click, its size and
licence said first, exactly as the eight installed sets are: nothing is downloaded by the library, and no host is named
in it (each address is its plugin's). Additive for the plugins: a data set's new keys are all optional, the plugin API
stays 2.4.

- **`liminal_libs.shapefile`**: ESRI shapefiles read from a zip in memory with the standard library (Natural Earth's
  roads and railways come so, and the venv holds no reader). Lines, points, polygons and multipoints, their Z and M
  forms read as the plain ones, the .cpg's code page; refused in words: any coordinate system but WGS 84's longitude and
  latitude, a record or a part that does not fit, a .dbf that does not match, a member or a count over its bound.
- **`liminal_libs.mvt`**: Mapbox Vector Tiles read with the standard library (AfTerFibre's site now serves its fibre
  only as its map's tiles): the protocol buffer, the geometry's commands, Web Mercator's inverse, the tiles covering a box.
  Only the fields asked for are decoded, so a contributor's name or address is never read into anything.
- **Item 24, `machines/infrastructure.py`.** A data set may name its layer, a shapefile's stem, the records it keeps and
  leaves out, whether it stands in for fibre, the degrees between kept vertices and the hosts a redirect may go to
  (Natural Earth's link goes to its CDN). New formats `shapefile` and `mvt` (a set's tiles asked one after another on
  the one click, the form saying how many requests; a tile not there is empty, any other failure stops it with nothing
  kept). New layers: fibre on land, and the major roads and railways, dashed, said as stand-ins for fibre.
  `machines/network.py` follows fibre and, where none is mapped, the stand-ins, a stand-in's km weighed 1.5 times in
  the search so real fibre wins where it is near enough; a leg or a run of heat on stand-ins alone says so.
- **Item 27, `machines/infrastore.py`** (the user, 2026-11-23: "Kept here, from my downloads"): infrastructure.db,
  SQLite, in the data folder's infrastructure/, each system's own. A download is written in one transaction (its older
  rows replaced, a failed write leaving them), with the licence's words the user accepted and when; each feature with
  its box, its vertices, a coarse copy, and the 1-degree cells it crosses. install() and Index work on it; an older
  `<id>.json` of a download made before is read in once and then left where it is (Remove... takes it too).
  `Index.layer(layer, area, zoom)` reads by area at every vertex from 6x, the coarse whole below it, everything when
  neither is given; the `world_layer` hook takes them, the tab's globe says `layer_area`, and the globe asks the view's
  area in 10-degree steps, once a view and never while it glides, and only of a loader that takes the area as its
  second argument (one that takes the layer's id alone is asked each layer once, whole, as before). The globe lists 16
  layers, not 10.
- **Items 28 and 29.** Format `topohub`: TopoHub's node-link model, its cities to a layer of their own (modelcities,
  its title saying no licence is stated for its data) and its edges to a new models layer (a model's links, never
  cables), and into the composite database each city a place and each edge a link. Format `atlas-probes`: RIPE Atlas's
  bzip2 probes file to a probes layer and table, its owners' words never kept. Format `atlas-latest`: a measurement's
  newest results for the connected probes it `ask`s (its anchors, or every probe) of its IP `family` (4 or 6), 300 ids
  a request, read with the probes it `needs` (not offered before them); a router within 1 ms of its probe is claimed
  at the probe's place, consecutive hops are links, private addresses never kept, and a refusal asking for credentials
  stops it with nothing kept. `Composite.record` takes places and sourced links; SOURCES gains topohub (0.3) and atlas
  (0.7).
- **Item 32, `machines/satellites.py`** (the user chose CelesTrak and the sgp4 package). Footprints at 25 degrees'
  elevation, the IAU 1982 sidereal time, TEME to WGS 84, CelesTrak's CSV; the orbit math is sgp4's, imported only from
  the folder its download unpacked to, and without it the layer says it needs the package and draws nothing. Format
  `omm-csv` with the keys CelesTrak's usage policy asks for: no retry (the words say why, and the 15 minutes after a
  500 or 503), an Update held back two hours, gzip asked (`world.fetch_url`'s `encodings`), a constellation, several
  queries (HughesNet's satellites by number) and a geostationary satellite's beams (the countries it serves, where a
  plugin names them: none does, each drawn with its full cap). The
  plugin pins the package (`Firewall.SKY_PACKAGE`): its row in the data sets' table, a form naming the file, host, size
  and sha256, the licence accepted next; `world_sky_get` (a job) checks the size and sum, unpacks the wheel only once
  every file matches its RECORD, into the data folder's packages/sgp4-2.27/; `world_sky_remove` takes it away. The
  read hook `world_sky` answers each constellation's places, now and a minute later, with their footprints.
- **`ui/static/liminal-globe.js`.** The sky: each constellation's footprints one path, filled once in its colour
  (--sky-1 to --sky-3) so the area is brighter inside and never stacked, the band the same path stroked in a very faint
  pink with the area taken out of it (destination-out) so it lies outside the outer edge alone; a geostationary
  satellite's footprint its beams' countries cut to its cap; asked of the page's `sky` loader once a minute at most,
  moved once a second (every ten under reduced motion). The platform's page loaders for areas and for the sky are
  asked of its own session: until then the layers are asked whole, once each, as before, and the sky is not drawn.
- **The user's answers of 2026-11-26.**
  - A data set may raise its own size limit (`most`: more than MAX_ANSWER's 32 MB, 128 MB at most), every other set
    keeping 32 MB; it bounds its answers in all (a set asked in several requests is now held to its limit in all), and
    what it unpacks to and the records it holds in proportion. Its confirmation says the raised limit.
  - RIPE Atlas: `ask` and `family` (above); ATLAS_RESULTS 20,000; the confirmation counts one request for each 300
    probes it asks, from the probes kept (it said "0 requests" before).
  - CelesTrak's "Refresh by itself": a set whose `refresh` is true is downloaded again by itself once its `every` has
    passed, after the user's first yes, while the World Wide Web tab is open (the tab's hook, asked by a person at the
    page, starts the one due download on a thread of its own: NetstatView.refresh) and never while it is closed. An
    answer that is not OK is kept in infrastructure.db's `answers` and stops it until the user's own Update succeeds;
    after a 500 or 503 nothing is asked of its host for its `pause` (15 minutes), the user's own Download or Update
    included. The table says when the next refresh is due, or why it is not refreshed.
  - The sgp4 package's licence is kept per version (licence-sgp4-2.27, `firewall.sky_licence`).
  - The words: a link sent on to another host says so (Natural Earth's one redirect to naciscdn.org); a set never asked
    twice no longer says it is asked once more; a refreshed set says when; a download made before infrastructure.db is
    said kept, and deleted with its data set's removal; the sgp4 package's removal says a loaded one is marked removed
    and deleted when the platform next starts.
- **`linuxsys`: no console window.** The system's runner and spawn (`_run`, `_spawn`: the probe, sudo's listing and
  conversation) pass creationflags, CREATE_NO_WINDOW on Windows and 0 elsewhere, as every start in the library does (the
  charts' test_no_console_windows found them without it). Test: tests/test_linuxsys_plain.py
  `test_its_two_starts_open_no_window`.

## 1.103.0 (2026-11-26)

What every plugin needs of the machine it runs on, and the judgement of it against this machine (Monday list item 19,
part two, release 1, round one: the needs plan's revision 2 of 2026-11-24, with the user's twenty answers of
2026-11-25). The user, 2026-11-18: every plugin has a "needs" requirement (the operating system, the hardware
platform, GPUs, the internet); a plugin whose needs this machine cannot meet is not shown in the left-most list; the
Connections view gets a tab of all of the app's plugins, red for those that could but do not meet current conditions,
shaded for those that never can here. This release is the library's part; liminal-platform 0.40.0 draws it. Additive
but for one rename (below); the plugin API stays 2.4, and an older library reads no NEEDS at all.

- **`liminal_libs.needs`** (plain: the standard library alone). A plugin says what it needs in `NEEDS`, a plain tuple
  of rows on its class, `(attribute, value[, strength[, words]])`, added to a base's only through
  `NEEDS = (*getattr(Base, "NEEDS", ()), ...)`, never a property and never annotated. VOCABULARY 1's attributes:
  kernel, windows.build, windows.feature, architecture, cpu, virtualization, memory, wsl, linux.feature, init,
  internet, library, disk, desktop, tool, plugin and rights, with a `windows:` or `linux:` prefix for one system's;
  the strengths required, part and preferred (tools, rights, other plugins, the disk and the desktop are never
  required: the user's answer 1). `Plugin` has none, so a plugin that says nothing ("It has not said what it needs
  yet") is told apart from one that needs nothing (`NEEDS = ()`). `problems(plugin)` is what a plugin's test holds
  its rows to: an attribute the vocabulary does not know (gpu, libc: release 2) is never a problem, and judged
  unknown. `judge(rows, facts, ...)` is pure and never raises: each row met, unmet, unknown or na, each unmet one of
  the machine (shaded: nothing can change it here) or of the moment (red: something can), what was read and what
  would meet it. A fact that cannot be read never hides a plugin (answer 10); a running hypervisor on bare metal meets
  the processor's three virtualization flags, which read no while it runs; inside a virtual machine or on Windows on
  Arm a no never seen read right is unknown; a Windows feature that is off is a need of the moment (answer 18), one
  absent is the edition's, unknown on a Server; the internet is no only once two readings 15 s apart agree (answer
  2), taken as there by the platform's switch (answer 3), and not there while the app is set offline
  (LIMINAL_OFFLINE, LIMINAL_READONLY: answer 5). `state_of` and `held_for` are the rules the platform calls.
- **`liminal_libs.facts`**: this machine's facts, read without sending anything, one reader a process. On Windows:
  `sys.getwindowsversion()`, the CurrentVersion key, kernel32 (IsWow64Process2, IsProcessorFeaturePresent, the
  memory), CPython's own `_wmi` (Win32_ComputerSystem, Win32_Processor, Win32_OperatingSystem, and the features
  declared in a thread of their own), the Network List Manager's verdict in a COM thread joined at 2 s, the proxies
  and the hosts file against NCSI's probe hosts (a proxy or a sunk probe host leaves the internet unknown). On Linux:
  `linuxsys.kernel.read` of its files (it owns the kernel, WSL and container facts: one reading for both readers),
  then needs' own files and NetworkManager's last verdict through `lifecycle.spawn`, waited 5 s at most and never
  inside WSL, where nothing judges the internet (answer 4). What cannot change is read once, the internet kept 15 s,
  the disk, the tools and /dev/kvm 60 s, one read in flight for each slow read. While a test runs every real read is
  refused, each fact unknown in words, unless `LIMINAL_REAL_FACTS=1` (yours to run, in process only).
- **`liminal_libs.needs_machines`**: the recorded machines every package's needs test judges against: this PC as the
  needs plan's map read it on 2026-11-17, ten Windows machines made from Microsoft's documentation, every linuxsys
  recorded machine by its own name with needs' own files beside it, and six variants (WSL 1, WSL 2 without nesting,
  NetworkManager, no route, a proxy, a small virtual machine). `facts_of(name)`, `reader(name)`.
- **`ui/static/needs.js`**: `LiminalNeeds.table`, `line`, `row` and `style`, drawn alike on every app's page; shaded
  only for what nothing can meet here, red with its words for what is not met now. It asks nothing of any server.
- **The bases' rows.** FeedPlugin and PublisherPlugin: the internet for their fetching, a part (answer 7: listed and
  loaded offline, serving what they fetched). AssistantPlugin: the internet, required. AuditorPlugin: `NEEDS = ()`.
  WslDistribution: Windows, the build from MIN_BUILD, the three virtualization rows, and the internet and a desktop
  as parts; each distribution adds its architecture and its disk. No other base declares any: each plugin says its
  own. Conformance checks the rows' shape of a plugin that declares any; their values are its own package's test's.
- **The frame.** Every app answers `GET /api/needs` (`?fresh=1` reads again, `?plugin=NAME` one, 404 for a name it does
  not know): this machine's facts and each plugin it knows with its needs judged, asking a plugin nothing but its
  `not_for_here()`, which a needs-judging app reads as one more unmet need of the machine. `App.needs_of`,
  `machine_facts` and `needs_report`; `internet_rule()` ("system") is a subclass's to answer, `offline()` read
  from the app's settings or its login (below). The frame holds nothing by them (`held` and `switch` False): the platform does. `GET
  /api/plugins/{name}/needs` stays the declaration as `lifecycle.ask_of` gives it.
- **The Internal API.** The route's row, and `needs_of`, `machine_facts` and `needs_report` among what an app offers; a
  plugin's rows as it declares them (`internal_of`'s `needs`, never judged: internal.py imports neither needs nor
  facts) and an app's `needs` ({route, reads}); internal.js's fold "What it needs of this machine", open while a
  required one is not met.
- **The Platform core's rename** (the user's "Rename it"): "needs" is what a plugin needs of the machine, so the kinds
  a Platform attaches are `KINDS`, `PLATFORM_KINDS`, `kinds`, `takes(kind)` and `attach_kinds()`. `NEEDS`,
  `PLATFORM_NEEDS`, `needs(kind)` and `attach_needs()` still work for this release (the charts and the integrator set
  the old attribute); the nearest class of its line says which name is read. `attach_kinds` leaves out a plugin
  whose required needs are unmet here (item 38: never started), a failed judgement hiding nothing.
- **After the review: a confirmed no stays no.** The internet's readings were kept by count (four), so four quick
  reads again (`?fresh=1`) within seconds pushed a confirmed no out of the window and brought an offline plugin back
  as unknown; `facts.keep_readings` keeps the current run's first reading (and the one before it) in place of the
  oldest, so a no stays no until a reading that is not no arrives.
- **After the review: the old name read gives the kinds.** `PLATFORM_NEEDS` read on a class that sets only
  `PLATFORM_KINDS` (liminal-platform 0.40.0) gave the base's `()`; it is now read as the kinds declared by either
  name, the nearest class of its line winning, and a subclass that sets it (the charts, the integrator) sets it as
  before.
- **After the review: the frame reads offline.** The frame's `offline()` always said None, so the integrator's and
  the charts' `GET /api/needs` ignored LIMINAL_OFFLINE; it now reads the settings an app holds (`settings_now()`,
  else `settings`: their `read_only` and `offline`), else LIMINAL_READONLY and LIMINAL_OFFLINE as an
  `EnvironmentLogin` furnishes them (no other login is asked), and only for a plugin with an internet row.
- **Tests**: every test's facts are a recorded machine's (conftest's autouse `stand_in_facts`: this-pc). New:
  test_needs.py (with the rows of codex-cli, lmdeploy, mcp and pi, which declared NEEDS before this module, held as
  written), test_facts.py, test_needs_machines.py, test_ui_needs.py, test_needs_contract.py, test_needs_frame.py.
- **Not yet**: `liminal-signal ASK --plugin NAME needs` finds a plugin only where an app holds it attached, and for
  any other it may start the plugin's node, which attaches it with the environment's login and judges nothing; a
  change to stop.py and nodes.py is proposed to their owner. GPUs, libc and the AI plugins' rows are release 2.

## 1.102.0 (2026-11-26)

Liminal's own `liminal` user and group on Linux, made, changed and removed from the Linux administration plugin's page
or by one root command (Monday list item 19, part one, release one: "Accounts and elevation"; the linuxperm plan's
revision 2 of 2026-11-24, with the user's fourteen answers of 2026-11-25). Release one is the accounts and the way root
is had, nothing more: no grant, unit, package or capability is made, nothing runs as the user yet, and nothing is
written under /usr/local. Additive: nothing renamed or removed, and the plugin API stays 2.4.

- **`liminal_libs.linuxsys`, a plain package.** The standard library, its own modules and `proctree`, nothing more: no
  plugin contract, no app's frame, no process ledger, no `machines/`. So the root command runs no frame as root.
  tests/test_linuxsys_plain.py holds every module to that, by its imports and by what loading it brings in.
  - `shared`: what it and `machines/linux.py` both use: sudo's words with sudo-rs's, ROOT_HEAD, the reader of sudo's
    listing, the whole-text scrub of a password, and the cleaner of every word that goes into root's file or script.
  - `kernel`: the Linux kernel, WSL and container facts, from files' texts and the environment alone, for this package
    and the needs reader both.
  - `facts`: PROBE, one POSIX sh read as the platform's user (it never runs sudo, but `sudo -V`), and SystemFacts.
  - `plan`: a change as data, each step an Action its tool renders into sh; the one root script (the lock, the chain
    check, the journal's folder, the guards, a begin and a done line around each step, a TERM trap that stops it
    after its step), 96 KiB at most; `TOOLS`, every program a probe or a script runs, with its maker.
  - `journal`: /var/lib/liminal-linux/MADE (0644 in a 0755 folder only root writes: the user's answer 3), a line
    before each step and one after it, synced; `fold` reads what Liminal made back, a change stopped part way
    included, so undo can always take it back.
  - `elevation`: how root is had (root, sudo or sudo-rs, doas, su, run0 or pkexec only, none) and the sudo
    conversation: the password written once, only after sudo's own marker, the pipe kept open until the script's
    begin line, sudo killed at a second prompt so it never reads end of input there. No field for a system account.
    doas and su say the one command (the user's answer 7: a terminal in the page comes later).
  - `accounts`: the account tools (systemd-sysusers 255 or later on Debian and Ubuntu and every systemd system: the
    user's answer 5; shadow; BusyBox; NixOS, refused with its configuration lines), and the plans of Make them...,
    Add and Remove a member... and Remove them.... A group `liminal` found here is taken only as a system group of
    persons' accounts, asked twice by name; Liminal's own WSL distributions' login user is adopted, never removed
    (the user's answer 4); undo deletes what the journal says Liminal made and that still matches (the user's
    answer 2), and refuses while a grant names `%liminal`.
  - `system(runner, spawn)`, LinuxSystem: the facts kept 300 s, sudo's listing read at most once in 300 s (each read
    may write a line in the system's log), the digest a form confirmed checked again, one sudo per confirmed click.
  - `cli`, `__main__`: the root command, `python -I -B -m liminal_libs.linuxsys facts | check | plan | apply | member
    | undo`, run once as root from a terminal. It asks nothing, writes nothing outside its plan, and runs the same
    script as the page.
  - `standin` and `recorded/`: a dozen recorded machines (the user's Ubuntu, with its person renamed, among them),
    each with its SOURCE. The stand-in answers PROBE, plays a plan's Actions on a file tree with their tools' side
    effects, and plays sudo's conversation over byte pipes. It runs nothing.
- **`machines.linuxadmin.LinuxAdmin(Admin)`, the Linux standard interface.** admin-linux's next release is built on
  it. `linux_facts` is a read any plugin may ask through the platform; `linux_apply`, `linux_member` and `linux_undo`
  are asked only from its page (PAGE_ONLY_HOOKS, the user's answer 6), and the base holds them to that itself. Their
  arguments are words: parts, a user's name, an action, the plan's sha256, an accept, the password. Where no password
  is asked (the platform as root, a NOPASSWD rule for everything), every change is asked twice. A click gets one
  second confirmation at most. Its page draws "How root is had" and "Liminal's user and group" first, with their
  forms, and "This Linux" last. `app_stopping` makes every change refuse, ends a conversation before its script began,
  and lets a script that began finish its step, waiting at most STEP_WAIT_S (5 s), inside the platform's
  PLUGINS_DEADLINE_S.
- **`machines/linux.py`**: what it shares with linuxsys moves into `linuxsys/shared.py` and is imported back under the
  names it had, so the firewall's code reads it as before. sudo-rs's words join DENIED and PASSWORD_REFUSED. `_scrub`
  replaces the whole text where the password is anywhere in it. Shell.run's own `sudo -S` road stays the firewall's
  grant's until release two moves it onto the conversation.
- Tests: tests/test_linuxsys_plain.py, _shared.py, _kernel.py, _facts.py, _plan.py, _standin.py, _elevation.py,
  _accounts.py, _cli.py and _admin.py, on the recorded machines only (the user's answer 14). No test runs sudo, makes
  an account or starts a process.

## 1.101.0 (2026-11-26)

More GeoIP sources for the firewalls' World Wide Web tab, phase 1 (Monday list item 20; the user, 2026-11-19: "add a
way to download different GEOIP sources"; the design of 2026-11-24 with the user's answers of 2026-11-25). The framework
for a choice of sources, places and networks chosen apart, DB-IP the default for both; DB-IP's two licence acceptances
recorded in the signed-in person's own login store; three hooks only that person may ask from the platform's page; and
IPinfo Lite for networks built whole but not offered (a plugin names it with `offered: false`: no card, no key asked,
nothing downloaded) until the user says yes. MaxMind GeoLite2 (phase 2) and IP2Location LITE (phase 3) are not built.
Nothing changes for DB-IP until another source is chosen, but that each acceptance of its licence is now recorded.
- **`machines/geosources.py`** (new). A plugin's GEOIP_SOURCES (plain dicts: every host, address, licence and credit
  its own) read as `GeoSource` and `GeoFile` and refused in words as a data set is: https only, no user name in an
  address, plain host names, a known role (places, networks), packing (mmdb, mmdb.gz), shape (geoip2, ipinfo-lite),
  checksum and way of sending a key, licence words of 1,500 characters at most ending with the pointer to the full
  licence, a credit of 160 at most, and an offered source's keys among those the plugin declares. `folder` keeps each
  source's files apart (the default's in geoip/ and geoip/asn/, as before; any other in geoip/<id>/ and its asn/), so
  no install prunes another source's file. `due` says fresh, update or expired from a file's build date, asking nobody;
  `stamp` and `cleared` are the places' stamps. A key is read only in its download's job, through the asking person's
  login (`credentials`), checked (`checked`: keys.clean, then the maker's form), and never said: `redact` takes it out
  of every word in the forms an error may print it (as typed, percent-encoded both ways, repr-escaped, its base64 and
  the base64 of id:key).
- **`geo.py`.** `install_mmdb(..., packing=, name_of=, sha256=)`: a plain or a gzipped file insisted on, a fixed
  address's file named from its own build date after the check (never "download"), and the bytes as downloaded
  compared with the maker's SHA-256 before anything is put in place. `GeoIP.find(asn=, usable=)`: the networks file
  read beside (the folder's own asn/ as before, none, or another folder's), and a `usable` test that passes over a file
  too old to be read, in `find_asn`, the new `newest` and a let-go reader's reopening too. `remove` closes every reader
  of a file for good, then removes it and its notes (<stem>.json), which the prune takes with their file as well.
- **`machines/world.py`.** `fetch_url(hosts=)`: a redirect followed, and the answer taken, from the hosts a source
  names for its storage (none: the same host alone, as the data sets keep it). A keyed download's failure is said in
  fixed words, its status and host alone (`_fixed`: the key refused, the storage host's signed address refused, the
  maker's limit), raised after the except block. `WorldView(sources=)` opens the chosen places and networks files
  (a choice whose file is missing, too old or of a source not offered falls back to the default's, said in words),
  lets a file too old to be read go at whichever ask finds it, and answers the "GeoIP sources" table, whose Use…,
  Download… (Update… once one is due) and Remove… take the place of the two install buttons. `get` downloads a month's
  file as `install` does, into the source's folder, or a fixed address's with its checksum asked first (the newest
  installed already: nothing downloaded), its SHA-256 compared, its notes beside it (never a key, a token or an
  address); `remove` takes a file and its notes, or leaves one Windows still holds unread and says so.
- **`hostbook.py` and `machines/netstat.py`.** A host is placed again whenever its stamp is not the one of the files
  in use (`placed <> ?`, kept to PLACE_STAMP, 64 characters): the default source's stamp is the places file's date, as
  before, so no row placed already is placed again; any other pair's is `#<places>:<date>+<networks>:<date>`. A new
  connection takes its host's place only from a row those files placed. `HostBook.clear_places` takes one source's
  places out of hosts and connections by role. The Netstat view's stamp is the WorldView's, and `replaced()` forgets
  it, so a switch places the hosts again at the next ask.
- **`machines/firewall.py`.** `GEOIP_SOURCES`, read when the view is made. `world_geoip_get` (a job, which Cancel
  stops), `world_geoip_use` and `world_geoip_remove` (asked twice: `geosources.RemovalRefused`, naming
  accept_removal) are in `PAGE_ONLY_HOOKS`, and each refuses itself any ask but a person's signed in at the page
  (the page asks it, and the asking login keeps settings): "sign in on the platform's page, then ask again". A
  download's acceptance is kept with `accept_licence(..., file=False)` in that person's store, or the download is
  refused with nothing fetched. `world_geoip` and `world_asn` now ask the default source's files: they record the
  acceptance only for such an ask, and for any other download as before and record nothing. The choice is kept per
  machine through the plugin's login (LIMINAL_GEOIP_SOURCES while it keeps no settings); on a Linux platform, whose
  login keeps a value only until it stops, another source is not used. The globe's credit is the places file's in use.
- **The user's 11b and 13a** (their answer of 2026-11-25: "the other decisions as recommended"). The base's
  `PAGE_ONLY_HOOKS` name `world_geoip`, `world_asn` and `world_layer_get` too, so every firewall plugin has them
  page-only (both plugins said so already). A data set's licence accepted through `world_layer_get` by a person
  signed in at the page is kept in their own store as `licence-<its id>`, as DB-IP's are, once the download's own
  refusals passed and before anything is fetched (`infrastructure.install(accepted=)`, `NetstatView.get(accepted=)`;
  a store that refuses ends it, nothing fetched); any other ask records nothing. `KEEPS` names each data set's pair.
- **`sources/keys.py`.** `KeyVar.personal`: a key kept in each person's own login store, typed on the login's page and
  read through the asking person's login, never through the app's (the platform's Settings leave it out: its own
  release). None is declared yet.
- **`apps/authorization.py`.** `accept_licence(..., file=False)`: kept in the person's own store or not at all
  (Unauthorized with a login that keeps none, or a store that refuses); the licences file is never read or written.
  The default is 1.88.0's.
- **The way back.** An older library asks `placed < ?`, and `#` sorts before every digit, so it places every row a
  new source placed again from DB-IP. Before an older library is put back, Remove… every file that is not DB-IP's: its
  folder is never read by an older library, and its places are cleared.
- **The plugins.** Their own releases name GEOIP_SOURCES (firewall-windows 0.9.0, firewall-linux 0.12.0). Their
  tests pin JOB_HOOKS, CANCEL_HOOKS and the page-only hooks as whole tuples, so they fail against this release until
  then: the three land together, the library first.
- Tests: `tests/test_geosources.py` (new), `tests/test_firewall_geoip.py` (new), and new cases in test_geo.py,
  test_world.py, test_hostbook.py, test_netstat.py, test_authorization.py and test_settings_through_login.py, every
  one on stand-ins (`no_outside`), canary keys holding a tab, a space, %, &, # and a non-ASCII character. Restated:
  the Firewall base's hook count (test_internal.py, 21 to 24 and 28 to 31), JOB_HOOKS and CANCEL_HOOKS
  (test_world.py), a stamp's 64 characters and an older file's stamp placing again (test_hostbook.py).

## 1.100.0 (2026-11-25)

A piped child's reader, its own run's alone; and the tests of a child, by their order. CI failed on windows-latest
with Python 3.15, that job's first run (earlier runs had cancelled it):
`test_on_linux_sigterm_then_sigkill_follow_its_grace`'s second stop said "had ended already (exit code 0)". A stop
returns once the child is seen ended, before its reader's thread has read its output to the end, and at its end that
thread closed the input the child held then: once the child had been started again, the next run's. The test's
stand-in ends at the end of its input, as an MCP server does, and it did so before the test had made it stubborn. A
line too long that an earlier run's reader read so late ended the next run as well: its input was closed, and it was
ended at once with what it started. Not 1.75.3's wait: a stop's grace is waited for by `_gone_within`, never by
`Child.wait`, and the test's children are stand-ins, not real ones. The fix was built on 1.75.3 as 1.75.4
(2026-11-23) and not landed then; it is brought onto 1.99.0 here, its tests made over since. Measured on 1.75.3
that day, with the tests of that day: with 1.75.2's wait the same order forced failed alike, and the test unforced
failed as often as with 1.75.3's when each pidfile written took 5 ms more (98 runs of 100 with each) or 30 threads
hashed on this PC's 24 cores (54 and 55 of 100), as on a busy runner; on this PC unloaded, up to 3 runs of 300
failed.

- **Each run's reader acts on its own run** (machines/children.py `Piped._hear`, `_close_input`, `_cut`): at its end
  it closes its own run's input, and lets the child's go only while that is still the same one, under the child's
  lock (a start sets it under that lock); a line it cannot hand on ends its run only while that run is still the
  child's. Its `ended` is told for its own run, as before: a line too long that it reads after the next start is
  still said to `ended`, while nothing is ended for it and `why`, of the child's run now, stays "" (`Piped`'s words
  say so).
- **The order forced** (tests/test_children.py `Late`, `LateTalker`): the first run's reader held at the end of its
  output until the child has been started again, then let go, every time; and a line too long read after the next
  start. Each part of the fix undone fails one of them.
- **No test of a child goes by this machine's time** (tests/test_children.py): two load tests of the fix
  (2026-11-23; 280 runs of the file in fresh processes each, under six and seven kinds of load) failed 7 runs and
  then 10, none at the race above and every one at a bound in seconds. A wait that a real child's end woke at once
  took 5.25 s where its test gave it 5; on two starved cores a stand-in's reader read the end of a held output
  later than the 0.03 s the test had made of LEFT_S; a thread given 10 s to end was not over; a stop given 2 s took
  longer. And a run of the whole suite failed the file once where it passed alone. A longer bound only moves such a
  failure, so the tests have none now: what each proves comes by the order it gives things.
  - The module's own time is a stand-in the test moves (`Time`, for every test). A streamed command's timeout, its
    cancel and what its output is given once it has ended pass on that clock, after the line that was to come
    first, and a command that has ended is read to the end of its output while no time passes. Its stand-in is
    ended only once its reader has read the end of its output (`Command`). One whose output something out of reach
    holds keeps it a minute on that clock (`Escaped`), and the test says the output was still open when it was
    given up.
  - A real child's wait is asked of its watcher's event through a stand-in that says what each wait was to last and
    whether the child's end woke it (`Gone`), on a clock of the test's own (`Clock`, `Ticks`): a wait nothing ends
    is over at once, and the child ends during the wait that is to see it. A stop behind a send that is not read
    asks for the send's lock through `Sending`: for SEND_WAIT_S, said and not waited out.
  - What a thread does is waited for by what it sets, and a stand-in's output wakes its reader (no look every 5 ms).
    One bound in seconds is left, a net under every wait (`LONG_S`, 60 s): reached, it fails the test, noted and
    said at the test's end, where a wait without one would hang it. A child's thread left after a test fails it
    too. The held-output test gives `stream` a minute on its clock, not `stream`'s own half hour.
  - Each of these undone in children.py, once, fails its test, and none hangs: a wait deaf to its watcher, one that
    polls, one that looks every 8 s (both wait tests); 1.75.3's loop (the ticks test); a failed watcher that does
    not wake the wait; a `stream` that waits for a held output (both held-output tests, in 3 s), and one that waits
    for it after the kill; the three parts of the reader's fix (the forced-order tests); a stop that waits its grace
    for the send, and one that waits for it without end (at the net, after 62 s); `since` not set; a cancel not
    looked at. The file runs in 1.5 s here (about 5 s before).
- **A test in the stand-in writes none of this user's environment** (tests/conftest.py `stand_in_environment`,
  `Environment`): when the held-output test failed, pytest wrote the arguments of the frame its error was raised in,
  as it does by default and with -vv (with -l its locals too), and `stream` given no environment holds this
  process's whole in its `env`: this user's API keys among it, which a public repository's CI log would make public.
  An assertion that looked at os.environ, or at a child's environment made of it, wrote it as well. A test that asks
  for the stand-in runs with a small mapping of its own for os.environ: its names told apart as this system tells
  them, nothing set in it reaching the real one or the system's, and `~` a folder of the test's own.
  - Who asks for it. Every test of 43 files. Eight whose code reads the environment as its work: test_children,
    test_launch, test_terminal, test_gpu, test_autostart, test_no_outside, test_plugin_classes and
    test_settings_classes. Fourteen more: test_fetch_cache, test_auditors, test_claims, test_claims_places,
    test_claims_process, test_claims_resets, test_symbol_claims, test_link, test_link_process, test_owners_layout,
    test_run_classes, test_planning_classes, test_firewall and test_scope (1.75.4's review forced a failure at each
    place where the library takes the whole environment, and tests of all of these but test_claims wrote it). And
    21 of the 23 test files added from 1.75.3 to 1.98.0, those with a test that reads the environment (1.99.0's
    test_who_asks_ai was run under the spy below: none of its 4 tests reads it, so it does not ask)
    (test_cache_live_publications,
    test_clean_shutdowns, test_contained_service, test_contracts_index, test_history_before_1970, test_lifecycle,
    test_login_plugins, test_network_196, test_platform_base, test_review_item26_p2, test_review_item26_p3,
    test_review_item4, test_service_197, test_service_containers, test_service_gaps, test_service_network,
    test_settings_through_login, test_shutdown, test_stop_event_scope, test_store_instances,
    test_symbol_list_reads). By name: one test each of test_codebase, test_download and test_host, two of
    test_binding. A fixture that reads or changes the environment for every test of its file asks for it first
    (test_settings_classes, test_fetch_cache, test_auditors, test_cache_live_publications).
  - What was checked. Each of these 47 files run alone under a spy over os.environ (names noted, never values): of
    their 920 tests one reads the real environment in its setup, its body or its teardown, the guard's own, which
    asks it whether a name set in the stand-in reached it. Before, 415 of the 683 tests of 40 of these files read
    it in their body. The four tests the review saw fail of their own accord and write it (no wsl.exe, a wrong
    flag, the guard's refusal, a file named wrong) wrote no canary set in this process's environment, with -q,
    -q -l, -vv or --tb=long -l. The stand-in broken four ways (its writes passed on to the real one, or to putenv;
    os.environ not replaced; made of the real one) fails the guard's own test each time, and that failure writes
    no canary either: the test asks what it asks outside its assertions, and the stand-in is no argument of it.
    test_imports reads the one value it asks of the real environment outside its assertion.
    And the whole suite once with every test made to fail after its body (a plugin of the check's own, three
    canaries set in the run's environment, --tb=long, with -l and without): of 2611 failures none wrote a canary.
    What that check saw: each test's captured output, and, of a test in the stand-in, whether its os.environ held
    a canary at its body's end. It did not see what the tests were given: the failure was raised in the check's
    own frame, and of a value there pytest's -l writes at most 240 characters.
  - Three tests left the stand-in midway (test_fetch_cache, test_review_item4, test_platform_base): each called
    `monkeypatch.undo()` to take back a stand-in of its own, which takes back every one, the environment's and the
    guards' among them, so what followed ran in this process's own. That check found them: asked what os.environ
    held after its body, each test in the stand-in but these three held no canary. The first two undo their own
    alone now (`monkeypatch.context()`), and the third leaves it to its end.
  - pytest's name for the test is in it from its start (`CURRENT`). pytest sets PYTEST_CURRENT_TEST in this
    process's own environment before a test's fixtures, and again for its call and for its teardown in whatever
    os.environ is then; and an app's stop event is named for the test only while it is set
    (`lifecycle.stop_event_name`, 1.88.2, after a suite run stopped the four running apps). The stand-in was made
    without it at first, so until the call it held none: a fixture set up after it would have named, and could
    have set, a running app's own stop event. The review of this entry found that before it landed. The stand-in
    is given the name when it is made, and none is made without one (tests/test_stop_event_scope.py: the name is
    the test's own in a fixture's setup, in the body and in the fixture's teardown; the first fails without it).
  - This user's saved variables are not read in it either (`no_saved_variables`). On Windows the library reads
    them from the registry, not through os.environ (`config.UserEnvironment.saved`, which `saved_user_keys` and the
    mail settings ask, and `apps.authorization.saved_variables`). For a test in the stand-in the user's Environment
    key is not there (winreg.OpenKey and OpenKeyEx, asked for it by that name under HKEY_CURRENT_USER): none saved
    is read, and none can be saved. The review of this entry found the gap. Its one check is its own test
    (tests/test_no_outside.py: both readers hold nothing, which fails with the stand-in undone); the 47 files pass
    with it (917 passed, 5 skipped). No canary was put among the saved variables and no spy over the registry, so
    which tests read them before was not counted, and the checks above were of os.environ alone.
  - What is not claimed. The other files of the suite were not looked at again. The review forced a failure at each
    of the 24 places where the library took the whole environment then, and the files it found are above; a place
    added since, or a single variable read, in a test that does not ask for the stand-in still writes what its
    failure holds. What a module reads when it is imported is read once, of whatever os.environ is then; a name
    bound at import, and what C code reads, are out of the stand-in's reach. A test that does not ask for the
    stand-in still reads this user's saved variables where its code does, and the registry opened another way (a
    handle, another root) is not stood in for.

## 1.99.0 (2026-11-25)

The AI bases' changes are asked only from the page (the sweep after the review's finding PLT-H1; the user, 2026-11-25:
"Plugin releases"). liminal-platform hands an ask from any program on this PC (`POST /api/machines/<name>/ask` or
`/job`, with a public header and a Host its client chooses, no sign-in) straight to the plugin's hook, and the seven AI
plugins take most of their hooks from two bases here. Each base now names its changes in `PAGE_ONLY_HOOKS` (1.66.0's
word): `App.ask` refuses another plugin's ask of one and an ask that names no asker (`asking.AskRefused`), and
liminal-platform 0.34.0 answers 401 over HTTP unless its login shows that you are at the page. Nothing else changes: no
hook is added, renamed or removed, and a platform that holds no login asks them as before. The 401 rests on the
login's word that your browser is signed in, and a local login signs `secret` and `default` in with no password, so a
program on this PC can sign itself in and ask them still: a proof that a program cannot make is the login's and the
platform's to give.
- **`Harness`** (Aider, Continue, goose, OpenCode): `install`, `uninstall`, `use` and `open`. Before, any program here
  could start the tool in a folder of its choosing, its server's key in the window's environment, or point it at
  another server and model. Asked by anyone, as before: `present`, `status`, `refresh`, `command` (the lines to paste,
  the key's placeholder among them: nothing is started) and `ask_models`.
- **`ModelServer`** (Ollama, llama.cpp, vLLM): `install`, `uninstall`, `add_instance`, `change_instance`,
  `remove_instance`, `set_key`, `forget_key`, `share`, `start`, `stop`, `boot` and `try_it`. Before, any program here
  could start or stop a server, share one beyond this machine (its second confirmation is an argument the asker sets),
  register its start at boot, point a keyed instance at another address, which was then sent its key with the next
  ask, or send a prompt of its own to an instance with your key. Asked by anyone, as before: `present`, `status`,
  `refresh`, `choose`, `log_of`, `models`, and its two services, `serving` and `models_of`, which a harness and the
  other model servers ask through the platform.
- `install` and `uninstall` are `AiPlugin`'s, named on each of the two bases: a protocol plugin (`ProtocolPlugin`)
  answers neither, and its own words are unchanged.
- **A plugin's own changes.** The names add up along the class line (`internal.declared`): a plugin names only what it
  adds (`PAGE_ONLY_HOOKS = ("pull", "delete_model")`), and cannot take back what its base says. Until a plugin's own
  release names them, the changes it adds are still asked by any program: Continue's `extension_install`,
  `extension_remove` and `editor_config`; Ollama's and llama.cpp's `pull`, `delete_model`, `load` and `unload`, and
  llama.cpp's `build`; vLLM's `pull` and `delete_model`. Aider, goose and OpenCode add no hook.
- What calls the code directly is no ask, and works as before: `launch serve` (a start at boot), the platform's stop
  (`app_stopping`), a plugin's command line and its tests.
- Tests: `tests/test_who_asks_ai.py`, through the library's own `App` over the bases' stand-ins. Each change of each
  base, asked by another plugin and by no one, is refused, and keeps, starts and sends nothing; the page's ask opens
  the stand-in window and starts the stand-in server; the reads and the two services are answered to a plugin; a
  harness asked by another plugin asks the model server as itself; a subclass's own word is read beside its base's.
  Each gated hook is named there, so taking one out of a base's tuple fails it.

## 1.98.0 (2026-11-25)

A request a front handed on, told from one a program on this machine sent: the library's half of LOG-C1 (the
independent review checked 2026-11-23, rated high; the user, 2026-11-23: "The two high ones"). liminal-login's Docker
recipe (its docker/) gave anyone who reached it a passwordless admin session. Its front, Caddy in the login's own
network, connects from 127.0.0.1 as a program here does and hands every request on as `Host: 127.0.0.1:8795` with no
Origin, so the login took everyone who reached the front for someone at the machine: `POST /api/sign-in/secret` signed
them in as secret (the admin) or default with no password, and `POST /api/users` made accounts without a session. A
front now marks what it hands on, and an app tells that from what a program here sends by the mark; under the mark, a
request that carries a front's word on where the browser was or how it came is not a program's here either. The
login's half is its next release, whose floor rises to this one: its front sets the mark, a sign-in without a password
and an account made without a session ask `from_this_machine`, its sign-in throttle counts by `peer`, and its session
cookie is Secure behind TLS (`forwarded_https`). Additive: nothing renamed or removed, an app that asks none of these
answers as before, and the plugin API stays 2.4.

- **The front's mark** (`web.FRONT_HEADER`, X-Liminal-Front): a front beside an app (liminal-login's docker/Caddyfile,
  `header_up X-Liminal-Front 1`) sets it on every request it hands on, over whatever a client sent.
  `web.handed_on(handler)`: the request carries it, whatever its value, empty too, its name in any case.
- **From this machine** (`web.from_this_machine(handler)`): sent from a loopback address and not handed on.
  `web.loopback(address)`: 127.0.0.0/8, ::1, or an IPv4 one written as IPv6 (::ffff:127.0.0.1), a zone id left off. A
  peer elsewhere, a peer that is no address, or no peer known (a stand-in handler) is not this machine. A login an app
  holds is asked with the browser's own request, its peer and headers as they came (`serve_object` copies them), so a
  page here is from this machine there too, and what a front handed on is not.
- **A net under the mark** (`web.FRONT_SAYS`: X-Forwarded-For, X-Forwarded-Proto): a request that carries either,
  whatever it says, empty too, is not from this machine, marked or not. The review of this change (2026-11-25): by the
  mark alone, an app that holds a local login (the platform, the charts, the integrator) behind a front set up without
  the mark let everyone who reached it in as its admin, as LOG-C1 found the Docker login. Caddy writes both unasked, and
  no page or program of Liminal's sends either, so such a front now hands nothing on as a program's here. Its word on
  the address is still believed only with the mark (`peer`), and `handed_on` is still the mark's. The mark stays what
  a front must set: nginx's plain `proxy_pass` and a TCP forward write neither. The README says so, for whatever hands
  requests on to an app's port, and that a mark does not by itself make an app fit to be reached from elsewhere (the
  frame's own `/api/` routes ask no session).
- **Where it came from** (`web.peer(handler)`): the address it was sent from; for a request a front handed on, the last
  of X-Forwarded-For, which the front writes itself, cut to 64 characters, else the front's own. The last of its last
  line when it comes on several (`web.header_lines(handler, name)`: every line of a header, in the order sent): Caddy
  writes one line, HAProxy's forwardfor adds the front's line under a client's, and `headers.get` gives one of
  several without promising which. A program here that names another address is not believed. The login's throttle
  counts by it.
- **Over https** (`web.forwarded_https(handler)`): the first of X-Forwarded-Proto says https, as Caddy writes it; a
  cookie set then may be Secure, sent over https alone. A program here reaches an app over http and says no such thing.
- **An app's front passes a mark on and adds none** (`apps.FORWARDED`, `forward`): web.FRONT_HEADER, X-Forwarded-For
  (every line of it, as one list in the order sent) and X-Forwarded-Proto go to the bound app as they came. What a TLS
  front handed one app's front is not from this machine at the app behind it either, marked or by its word alone; a
  page here still is (the charts' front passing the platform's login on, say).
- **An app's front passes a wait back** (`apps.PASSED_BACK` gains Retry-After): the login answers 429 with Retry-After
  once too many sign-ins or sign-up codes have failed, and passed back by an app's front (the charts' front, the
  platform's login behind it) the header was dropped: the wait was left in the answer's words alone. The last check of
  this change (2026-11-25) saw it. At an app's own port and behind Caddy the header arrived already.
- Tests: tests/test_web_front.py (9 tests, 39 cases): the helpers asked of stand-in handlers, then real servers on
  127.0.0.1 (port 0) answering a request from here, one a front marked and one that carries a front's word with no
  mark, X-Forwarded-For on one line and on two: directly, through `apps.forward`, and through a login an app holds. No
  process started and no network. tests/test_binding.py, one more: a bound app's 429 passed back through a front with
  its Retry-After.

Reviewed before landing, with the login's half: three lenses (security, what it breaks, whether the tests can fail),
each finding put to a second check. One was the library's, the net under the mark above. What it changes on a machine:
a browser whose requests to 127.0.0.1 pass through something that adds X-Forwarded-For or X-Forwarded-Proto (a
debugging proxy) is no longer at the machine, and the secret user's way in is refused to it. No such thing is known on
this one; what its browser sends was not looked at.

## 1.97.0 (2026-11-25)

The service interface's last library pass (INTERFACE-GAPS.md P1 to P5 and S1 to S5) and an image built here
(SERVICE-INTERFACE.md §10). Additive: every new hook has a default and every new word is left out of a spec unless
said, so a 1.96.0 plugin runs as it did and a 1.96.0 spec's sha is unchanged; nothing renamed or removed.
- **P1 (a bug):** an update's pull goes through `_pulled`, as an install's and an addition's do: `PULLED_BY_ENGINE` is
  said as such, any other digest still refused (1.95.0 compared the digest itself, so a cluster's update failed).
- **P2:** "shared" and "not the service's own" are two words. A network named for the service (a Docker bridge, a
  cluster's NetworkPolicy) is its own and dropped with it (Remove, an install's undo) even on a shared prefix; one its
  engine has under another name (Windows' nat) is never dropped.
- **P3:** `Want.found` may be a list (a multi-node cluster's pod range per node): the first is the segment's, the
  others `found_more`; each is reserved, checked against every other service's (theirs, `Allocation.prefixes`), and
  avoided by the pool. Left out of the Want unless said.
- **P4:** `unset_settings(target, sid, spec=None)`: a per-service size is not asked of a spec without volumes. A 1.95.0
  override taking (target, sid) is still asked as it was.
- **P5:** a Setting's `choices` may be a callable, read only when a value is checked (`choice_list()`); hosting's rows
  and the page do not read it (`as_dict(lazy=True)`).
- **S1:** `ContainedService.WEB_PORT` (a port's name) or `WEB_PART` (its first port): `address()` and `web_port()` name
  the web port instead of the first kept (the login keeps them sorted: GitLab's ssh before web). Neither: as before.
- **S2:** a fixed command in a running part. A recipe's part declares `commands` (`containers.Command`: its words,
  each `{arg}` an `Arg` parsed by its kind, name, number or choice, never free text; its program never an argument).
  The service plugin's page-only `service_run(name, command, confirm, *args)` (opted into: `ContainedService.RUN_HOOKS`
  spread into HOOKS and PAGE_ONLY_HOOKS) asks a second confirmation naming the words each time, then the container
  plugin's owner-only `hosted_run(sid, part, command, *args)` (opted into: `ContainerHost.RUN_HOOKS`), which checks the
  command and its arguments again against the spec its container is labelled with, refuses a part that is not running
  and any run while a work runs on that target, and masks the output. `Runtime.exec` refuses by default;
  DockerRuntime runs `docker exec <container> <words>`. The page draws a Commands table and a Run… form per command.
- **S3:** `ContainedService.READY_S` per plugin (GitLab's first start).
- **S4:** `after_expose(hosted)` / `after_close(hosted)` answer {part: {setting: value}}: the Expose's plan carries
  them (options `env`), says them as a step, and makes the containers with them inside its own approved work. Only
  settings the part has already, plain text, never a secret's name or one of Liminal's.
- **S5:** the makers' marks of git, github, gitlab, subversion and mercurial in ui/static/icons.js.
- **§10, an image built here** (the user, 2026-11-25: "Build one here"). A part says `build` (`containers.BuildPin`)
  in place of `image`: its base pinned by its platform's own manifest digest (one platform), up to four
  `PinnedFile`s (https, sha256, size; 256 MB in all), its Dockerfile (16 KB at most: exactly one FROM naming its base by
  digest; COPY and ADD of the pinned files alone, no address, no --from; no RUN naming curl, wget, git, a package
  manager or pip without --no-index; no RUN --mount or --network; no ARG, LABEL, ONBUILD or syntax directive) and its
  tag (liminal/<owner>-<part>:<version>). Its `image` is derived: the tag by the context's digest (`context()`), which
  a release's new pins change. An UNREAD base or a file of 64 zeros is refused before any plan (`unread_pins` too).
  The plan says the base pulled by digest, each file fetched (host, size, sha256, licence) and the Dockerfile whole, and
  asks `accept_build` every time an image is built (listed last in approve_args, after the plugin's own). Nothing is
  fetched or built before the approval. The work (`ContainerHost._built`, machines/builds.py) uses an image built
  before from the same pins as it is; otherwise pulls the base by digest, fetches each file into
  `<platform folder>/containers/build/<owner>-<part>/<context digest>/` (https, no redirect to another host, `size`
  bytes at most, its sha256 checked before it is kept; one found there checked again; one that differs deleted and the
  work fails; the last two contexts kept, 0700 off Windows), then asks `Runtime.build`. The built image's ID is kept
  on the containers' labels (`liminal.built`, `liminal.build-sha`) and in the placement (image[part], with
  build[part] the context's digest); a container running another image is drift, said on its row and refused at a
  start, restart or expose plan and again at a start's work. A release's new pins make Update… a rebuild (backup
  first, the previous container kept, Roll back… as for a pulled image); the same pins are never built twice.
  `Runtime.can_build()` is False by default, and a target that builds nothing is not offered such a recipe (`fit`:
  "not yet: this container plugin builds no image"). DockerRuntime (opted into: `builds=True`) runs `docker build
  --pull=false --network=default --tag ... --label liminal=build --label liminal.build-sha=... -f Dockerfile -`, its
  context a tar on standard input holding the pinned files and the Dockerfile alone. `Outside.fetch` is the transport
  (builds.https_fetch by default); `standins.FakeFetch`, FakeDocker's `build`, `exec` and `built`, and
  `ServiceWorld(files=...)` stand in for them; StandInHost builds and opts into hosted_run.

## 1.96.0 (2026-11-25)

The firewall side of the services' networking, and the WSL plugins' hold: the last piece before a service installs
(service-containers-networking-2026-11-23.md §5 to §9 and §14, decision 2 as (b) with (b1); SERVICE-INTERFACE.md §6
and §9). Additive: every new word has a default, so a 1.95.0 plugin runs as it did; nothing renamed or removed.
- **The network database** (`liminal_libs/netbook.py`, `NetBook`): one SQLite file per system, network/network.db in
  the data folder, beside hosts.db: `allocations` (each prefix handed out or found, its addresses, route and openings,
  marked freed, never deleted), `addresses` (the DHCP records) and `changes` (each change in words). A plan's hold is in
  memory alone; each call opens and closes the file; a read makes none; another system's drive is never written; 0700
  and 0600 off Windows. A firewall plugin hands one to `NetworkHost(book=...)` in place of MemoryBook.
- **The DHCP records** (N21): `leases` and the Networks tab read the granted container plugins' `segments` (never on a
  timer) and record every member, who gave its address, its MAC, since when and when last seen; one no longer read is
  marked gone, and only Forget… takes it away. `reverse_name` answers a found container with its engine's own name,
  `found: true`, never named in your domain (N15). MemoryBook gains the same `seen`, `members`, `forget_members`.
- **No domain until you set one:** `NetworkHost.DOMAIN_DEFAULT` (home.arpa, as before; a firewall plugin says None, the
  user's rule that Liminal picks none for you). With none set, an install's or an addition's network plan is refused,
  naming the Networks tab, so the container plugin's plan is refused too (N12: a firewall routes and names, or no plan).
- **An Expose's words from the firewall:** `lan_detail(sid, port, address)` lays the subclass's detail (firewall-windows:
  the port proxy's listen address and the reserved address it connects to) into each step and the plan; Conceal, Remove
  and Withdraw take away exactly what the allocation records as opened; an Expose of what is open already is `nothing`.
  ContainerHost's Want ports also carry the container's own port and its part.
- **The Networks tab** (`container_networks`, `NetworkHost.TABS`: a subclass with tabs spreads both): Segments by stack
  (route current or stale, proxies), Waiting for your answer (Approve…, Decline), Container plugins (Let it…, Stop
  letting it…), Domain (Change…), Names, DHCP records, Gone segments (Forget…), Leftovers (Remove…), and Re-point….
- **The page's own changes,** page-only and carried out at once through `run_steps` (UAC on Windows), refused while a
  network work runs on that stack: `repoint` (every stale route and proxy made again, one elevation), `withdraw` (a
  segment's route and proxies taken away, its records kept, marked gone), `remove_leftover` (what `made_here()` holds
  that no allocation accounts for: `leftovers`) and `forget_records`. `network_host` also says the segments it keeps and
  whether a domain is set.
- **The WSL base** (`machines/wsl.py`): `hold` and `let_go` (PLUGIN_ONLY: a container plugin's alone): one windowless
  session of its own holds a running distribution up for all its holders, ended with the last; a hold never starts a
  stopped distribution (the user's rule: an engine that is off is never started) and is refused, naming its page.
  `wsl_network` (a read): the mode .wslconfig sets, the distributions running, and, only while its own runs, the VM's
  eth0 address, the engines' bridges and whether its own Docker answers; nothing run in a stopped distribution or in
  yours. The one-engine check (N10): Start of its own distribution while another WSL plugin's runs an engine asks
  `accept_second_engine`, and the engine step refuses. Stop of a held distribution asks `accept_held`, naming the
  holders; Uninstall of Liminal's own distribution asks `accept_risk` when services, their networks or holds go with it
  (`goes_with`), and the user's own names them too. Every change of the WSL plugins is page-only (step 0, §8.1).
- `machines/asks.py`: another plugin asked through the app, for bases that are not a ContainerHost.
- Tests: tests/test_network_196.py (21), the conformance sequence among them with a firewall that has no default domain
  and gives its own Expose words, on the network database.

## 1.95.0 (2026-11-25)

The gaps the container-plugin builders found in the one "run a service" interface (Windows containers 0.3.0, LXD
0.4.0, Kubernetes 0.3.0; INTERFACE-GAPS.md), each closed by a hook with a default, so that every plugin built on
1.93.0/1.94.0 (Docker 0.4.0, Windows containers, LXD, Kubernetes, Jenkins, GoCD, Buildbot) runs unchanged; with the
user's words of 2026-11-25: Kubernetes services are bare Pods, never restarted, and "user has to define these things
before creating instances" (no default namespace, storage class or size). Nothing renamed or removed.
- **Fixed: the asker's own secret.** `ContainerHost._check_secrets` refused a secret whose pair the asking service
  plugin itself declares among its keys (`_others_declare` now leaves the asker out): Jenkins' agent secret, set in its
  own Settings, is handed over. Another plugin's pair is still refused.
- **Yours to define** (`containers.Setting`; `ContainerHost.TARGET_SETTINGS`, `target_settings(target)`,
  `setting_values`, `setting_value`, `unset_settings`, `check_target_setting`, and the page-only change
  `set_target_setting(target, setting, value, service="", confirm=False)`, kept through the login as
  `<NAME>_TARGET_SETTINGS`): a container plugin declares the places and sizes of yours a target needs (a namespace, a
  storage class, a per-service claim size, kinds text/number/size/choice); every plan on that target is refused in words
  until each is set; `hosting` says each target's `settings` and `unset`, and ContainedService offers no Install… there
  meanwhile; a "size" setting below a volume's `least` is refused; its page draws "Yours to define" and Set….
  Opted into: a plugin that declares settings spreads `ContainerHost.SETTING_HOOKS` into its HOOKS and PAGE_ONLY_HOOKS,
  so a plugin built on 1.93.0 declares, draws and runs exactly what it did.
- **A container plugin's own accepts**: `MORE_ACCEPTS` (accept_<word>) and `more_accepts(act, sid, target, runtime,
  spec, facts)`; `plan_words`' `approve_args` lists them after the base's, and `approve_plan` takes them after its six
  (positionally or by name); an accept it does not declare is refused.
- **An update that adds a part** (Jenkins' agent after its setup) is planned as that addition alone: "Add <part> to
  …", its images pulled, its volumes made, its containers created on the service's network with addresses and names
  from the firewall's new `add` network action, seeded, started; nothing it ran is stopped or backed up; its own accepts
  (kept secret, your network). An update that adds a part and changes another is refused (ContainedService's Update…
  then plans the change first and the addition at the next Update…); one that drops a part is refused; a rollback needs
  a previous container of every part. `containers.labelled_spec_of`: a service's spec is its current containers' newest
  whole one (DockerRuntime.hosted uses it).
- **The engine's own network** (`Runtime.network_want(spec, sid)`, default {}; `segments.Want` gains `found`,
  `assigns`, `shared`, `route`, `behind`; ports may carry `here`): Windows' one NAT network reserved as it is and
  shared, its addresses HNS's; a cluster's pod range with no route (N27 a); a nested segment (LXD's Docker inside
  liminal-oci) routed through the instance's address on its own stack; a network that is not the service's own is
  never dropped; the install's line names the network its containers join. An Expose's proxy points at the port's
  `here` (a NodePort). `segments.ASSIGNS` gains "kubernetes".
- **Words for the rest**: `ContainerHost.no_spec_fit(target, owner)` (a target's "not yet" for an owner without a spec
  of its system); `keep_targets(targets)` and `service_status(targets=...)` (targets its plugin read are not read
  again); `Runtime.data_root()` (DockerRuntime: `docker info`'s DockerRootDir, said on each plan, asked only with
  `read_root=True` so that a 1.93.0 plugin's API card still names every command it runs);
  `Runtime.kept_secret_words(spec)`; `Runtime.backup_kind(part)` ("tar", "snapshot": no tar needed, its words kept in
  <volume>.snapshot.json and handed to restore, or "none"); `Runtime.make_volume_for(name, labels, volume)` (the
  volume's owner and least); `containers.PULLED_BY_ENGINE` (a pull its engine makes by digest itself, said so; any other
  digest still refused); `Target.os_build`, `Target.isolation` and `containers.choose_pin(pins, target)` (a Windows pin
  by the host's build, so that no service plugin imports a container plugin); ContainedService hands `spec_for` the
  target's row at Install… (`options["target"]`); `ImagePin.shell` and `Volume.least` (left out of a spec's dict
  unless said, so a 1.93.0 spec's sha stays); `containers.size_bytes`, `same_part`, `stack_of`, `STACK_WORDS`.
- **WSL's one stack, decided**: every Linux inside WSL 2 (Docker in Liminal-Ubuntu, LXD or k3s in your Ubuntu, from
  either platform) names the stack "wsl"; "linux" is a Linux machine's own outside WSL. A firewall that owns "wsl" from
  the Linux platform inside it takes the Linux half of the pool (`NetworkHost._half` by its platform).
- **`standins.FakeWindowsDocker`**, taken from the Windows containers plugin's tests (docker.exe at a pipe, --isolation,
  C:\ paths, the nat network HNS addresses, OsVersion, PowerShell throwaways); FakeDocker answers `docker info`.
- Tests: `test_service_gaps.py` (33); each of its 26 new gates taken out once made a test fail.
  SERVICE-INTERFACE.md §9 says what each container plugin changes to use them.

## 1.94.0 (2026-11-25)

`ContainedService`, the base of a service plugin (Monday list item 34, and item 35's next; service-containers-design
§3.8, with the user's answers of 2026-11-25: "Containers only", "Containers too", a service starting and stopping with
its app with service mode provided for and not offered, never a restart after a crash, an engine that is off never
started, "Seeded, PC-only first"). Added beside 1.93.0's interface; nothing of it is changed.
- **`machines/containedservice.py`**: `ContainedService(MachinePlugin)`. A subclass gives `spec_for(system, name,
  options)` and, where its software says more, `ready`, `lan_ready`, `after` and `address`; the base answers `hosts`
  (a read: every attached container plugin asked `hosting` with one spec per system of its recipe, holding no lock,
  kept READ_S; each target offered for Install… only while here, ready, taking the recipe, granted to it, and, while
  `NEEDS_LOOPBACK` holds, reached at a loopback address; every container plugin the platform knows and has not attached
  listed with `plugin_state`'s words), and five changes that are the page's alone (declared PAGE_ONLY_HOOKS and checked
  again inside each): `service_install(plugin, target, name, lan, boot, memory_mb, *ports)`, `service_change(action,
  name, choice)`, `service_carry(plugin, plan, log)` (the job, cancellable: refused before its first line unless the
  plan is approved; its work followed, a Cancel passed on once, its software waited for READY_S at most, the placement
  kept through its login as `<NAME>_SERVICES`, `after` run), `service_log` and `service_forget` (deletes nothing).
  Install… and every change answer `containers.approval_answer` (the plans to approve and `service_carry` as `then`).
  `LAN_FIRST = False` installs on this PC alone and lets Expose… open it only once `lan_ready` says yes; `boot` and At
  boot are refused in the service-mode words; a pin whose digest is `UNREAD` (all zeros: not read from its registry yet)
  is refused before any plan; an update needs pins newer than the placement's. Turned off (its detach while the platform
  says it is disabled), it asks `release_owned` of each container plugin hosting its services; a detach for invalidity
  asks nothing. Its page: Run <it> in a container, Its services (each change's button), Waiting to be carried out, and
  their forms. Helpers a seed may hold: `pbkdf2_hash`/`pbkdf2_check` (salted PBKDF2-SHA256) and `sha1_b64` (GoCD's
  file sign-in); `loopback`, `unread_pins`.
- **`machines/servicestandins.py`**: a service plugin's tests' world: `Frame` (an App saying who is off, who is known and
  the platform's word), `JobLog` (a job's output with `cancelled`), `ServiceWorld` (the plugin under test beside the
  stand-in container plugin over a FakeDocker, the stand-in firewall and WSL plugin; `grant`, `approve`, `carry`,
  `through`, `install`).
- Tests: `test_contained_service.py` (36), through a real apps.App on the stand-ins; each of its 28 gates taken out once
  made a test fail.
- Found, not changed (1.93.0's `ContainerHost._check_secrets`): a secret whose pair the asker itself declares among its
  keys is refused as "another plugin's" (`_others_declare` does not leave the asker out), so a service plugin cannot
  hand a secret it lets you set in its own Settings (Jenkins' agent secret). The fix is one condition: skip `who`.

## 1.93.0 (2026-11-25)

The one "run a service" interface between service plugins and container plugins (Monday list items 34 and 35's
foundation; service-containers-design-2026-11-23.md §3 and service-containers-networking-2026-11-23.md §8, with the
user's answers of 2026-11-23 and 2026-11-25: containers only, agents in containers too, a service starting and stopping
with its app, service mode provided for and not offered yet, never a restart after a crash, an engine that is off never
started, the grant kept). Built beside 1.92.0 (a LoginPlugin kind), each rebased on the other when they land; nothing in
`apps/` or `sources/registry.py` is changed. SERVICE-INTERFACE.md, written with it, is the interface in one page.
- **`machines/containers.py`**: the words that cross (the hooks' names, the actions, the paths a port meets your network
  by, the accepts, the limits), the spec a service plugin hands over (`ServiceSpec` and its `Part`s, `ImagePin` by digest,
  `Port`, `Volume`, `Secret`, `Seed`, `Readable`, `Health`), refused in words before any plan (`ServiceSpec.of`: an
  unknown field is refused, so a privileged mode, a capability, a host path, the Docker socket or a host namespace cannot
  even be said), the names and labels every runtime gives what it makes, `Target` and `Fit`, and `approval_answer`.
- **`machines/plans.py`**: one plan holder for container plugins and firewalls (`Plans`: 16 at most, ten minutes each,
  bound to their owner, approved from the page with each accept exactly True, used once, the facts read again and
  compared when taken) and the works that carry them out (`Works`: one per target at a time, their lines masked and
  paged, cancelled and joined at the end).
- **`machines/containerhost.py`**: `ContainerHost`, the base every container plugin is built on, and `Runtime`, what it
  gives for each target. Hooks: hosting, hosted, hosted_logs, exposures, plan_words, service_work, service_plan,
  approve_plan (page alone), decline_plan, apply_plan, service_cancel, hosted_file, release_owned, grant_service and
  revoke_service (page alone), forget_volume (page alone, asked twice), segments. Every rule of the design's §3.7 is held
  here: who asks, grants, plans, works, secrets by environment alone, ports, data, the container's shape (`--restart no`),
  targets, lifecycle, failures undone in reverse, an unhealthy update undone, a backup before an update.
- **`machines/dockerruntime.py`**: `DockerRuntime`, the docker command's mapping, through a runner its plugin hands it.
- **`machines/segments.py`**: the networking words (`Want`, `Member`, `Segment`, `Route`, `NameRecord`, `Lease`), the
  pool (10.77.0.0/16 in two halves, a /24 a segment), the names (`names_for`, `ptr_of`), and `NetworkHost`, the firewall's
  network part: network_plan, plan_words, approve_plan (page alone), decline_plan, apply_network, network_work,
  network_cancel, the grants and the domain (page alone), name_records, resolve_name, reverse_name, leases, lan_open,
  resolver_for. Its allocations are kept in memory (`MemoryBook`) until a firewall's own network database comes with it.
- **`machines/netguard.py`**: `public_only`, `overlaps`, `routable_found`, `listener_refusal`, `wider_than_lan`.
- **`machines/standins.py`**: `FakeDocker`, `StandInHost`, `StandInNetworkHost`, `StandInWsl`, `ServiceOwner`, `login`
  and `conformance`, the sequence every container plugin's tests run; no plugin imports another's tests.
- Tests: `test_service_containers.py`, `test_service_network.py`, `test_docker_runtime.py` (99), through a real
  apps.App; each of 52 gates taken out once made a test fail.
## 1.92.0 (2026-11-25)

- The login's plugins (Monday list item 12; item 30, step 8; the user, 2026-11-15: "also create a plugin for the login
  app that is used to connect to or examine the datastore that has user credentials and other keys related to the
  user"): a new kind, `LoginPlugin` (sources/plugin.py, SYSTEM and KIND "login"), attached by the login app alone. Its
  page has the tabs it declares (`TABS`, each a `LoginTab`, `admin` where only the login's admin may change what it
  shows), each drawn from its `page(tab, viewer)`; a change on a tab is its `change(tab, viewer, body)`, whose `keep` the
  login keeps in its own settings for it; `place(kept)` says where the login keeps its users, asked as the login starts.
  The login hands it a `Viewer` for each request: the person's name, whether they are its admin, their own `Keystore`
  (where, how it is reached, its size, its pairs by name, kind, label and dates: a value handed in by mistake is
  dropped), where the login keeps its users (`UsersPlace`) and what the plugin keeps. A refusal is a `LoginRefusal`
  (its words, its status, and `accept`, the second question's argument).
- The registry files them (`LOGIN` or `LOGINS` in a module; `registry.logins()`, `login_plugin(name)`; a second of one
  name left out as any kind's is); the conformance checks them (the login's system, at least one tab, each a LoginTab
  of its own id, a `page`). `attach_registry` attaches them only when asked for the "login" system, so an app that
  attaches everything attaches none of them. The plugin API stays 2.4: a new kind only adds, and an older library
  leaves a package of this kind out in words (it cannot import the class).

## 1.91.0 (2026-11-25)

- A store's pick may name an instance (Monday list item 10; item 30, step 7): `engine:instance`, for example
  `postgres:main`, one of the database plugins' instances added on the platform's Databases section. A bare engine
  keeps meaning today's store, its plugin's own instance, so nothing changes for the picks kept (`sqlite:data` and
  `mongodb:local`, the own instances named, are kept as the bare engines). Documents alone go to an instance for now;
  bars and series after.
- The pick is kept where the Store picker keeps every pick (the main file's `store:pick:<plugin>:<type>`), and in
  effect at once (`store:effect:...`): nothing is moved. What the store left holds stays where it is, and only where
  new documents are written changes; they are read from the instance with the SQLite file's copy of the ones before
  (gov.py `items`, markets.py `news`, `latest_news_ms`), and an agency's items are read back from the instance for the
  publications' audit (`items_held`). The hourly `settle` copies nothing for such a plugin. The picker says so
  (`NAMED_MOVES`).
- Storage opens a named instance through its plugin's `open` (`registry.database(engine)`, the class loaded in this
  process, no hop): attached by the app here, with its login; in a process of no app's (the recorder, the sync's
  extras) a copy holding the login every plugin is lent. The instances are read through that login once and kept in
  memory (`NAMED_S`, 60 s; read again at once when the one asked for is not among them, and when a pick is set).
  Connections to a server's instance are kept, at most `POOL_MOST` (8), one call at a time each, a failed one closed.
- Refused in words, when picked and when written to, never replaced by another store (`PickRefused`, a ValueError):
  an instance not there, its plugin not installed here, one holding something else, a folder, its driver missing, a
  bare engine with no store of its own (`postgres`). A server that does not answer is raised as its driver said it:
  the read is tried again at its next due time, its pull kept in the fetch cache.
- A documents backend for PostgreSQL and MariaDB (`storage/documents.py` `SqlDocuments`, through `stores.backend` and
  `named_backend`), the same calls as SQLite's and MongoDB's (put, find, newest, count, every): a table for each kind
  (`liminal_gov_items`, `liminal_news`), its fields as columns, `doc_id` (the key's sha256) the primary key, made when
  first written; `every` reads a batch at a time by key. A SQLite file the user added keeps them the same way, a
  MongoDB instance in a collection. `TYPES["documents"]` lists both engines; the drivers are the plugins' own, imported
  by their `open` only when an instance is used. `Kind.numbers`: a kind's whole numbers (a headline's `published_ms`).
- The Store picker's rows (`plugin_stores`): the bare engines as before (`engines`), and `instances`, each instance
  that can hold the type as engine:instance with its title (`instance_choices`); a pick that cannot be used now says
  why (`refused`); the instance picked is counted with the others.

## 1.90.0 (2026-11-25)

- The platform's core, the base the apps inherit (Monday list item 30, step 1; the user, 2026-11-24: "through the rust
  interface", "inheritance bro"; 2026-11-25: the instance forms move to the platform's Databases section, the platform
  the only writer of instance settings). `apps/platform.py`: `Platform(App)` holds its plugins by section (`sections`:
  a plugin's SECTION, else its kind's), attaches the kinds a subclass declares in `PLATFORM_NEEDS` ("database",
  "machine", "assistant": `attach_needs`, with its own login; one another app holds is left to it) and includes the
  login as every App does. ChartsApp and IntegratorApp inherit it in their next releases (steps 4 and 5), and
  liminal-platform's app in step 2.
- The Databases section in the library (`apps/databases.py`): `overview`, `ask`, `elsewhere`, `plugins`, `suites`,
  `load_errors` and `Asked`, moved from liminal-integrator 1.12.0's instances.py with the same answers (a test asks
  both where the integrator is installed), so its module can become these names imported. A Platform needing
  "database" answers `GET /api/databases/plugins` (the integrator's shape, and `writer`) and
  `POST /api/databases/instances`. A plugin left out at loading is said under the renamed packages' names too
  (plugin-platform-sqlite).
- One writer: a Platform that is not the running platform (`PLATFORM_WRITER`, the flag liminal-platform's app sets, or
  `writer=`) reads the instances and tests them, offers no change (each plugin's `can` says where it is made), and its
  change routes answer 409, "change this on the platform's Databases section"; the platform makes them.
- Through liminal-net: the running platform serves its Databases section as a node (`serve_databases`:
  `platform-databases`, trait liminal.platform.Databases, the reads overview, elsewhere and test, and the change
  `change`; DatabasesHillock refuses a change, 409, once its app is not the platform). A part in another process
  reaches it from a node of its own, never served and never with a launcher (`change_on_platform`, `ask_platform`): a
  platform not running is a 503 in words, never started from here, and the platform's refusal comes back as it was said
  there (status, words, what accepts it). Opening a database stays in each app's own process.
- `DatabasePlugin` is a `PlatformPlugin` (SYSTEM "platform"; KIND "database" kept; SECTION "databases"). The registry
  finds the packages as before, their names and kept settings unchanged; `attach_registry(only="integrator")` still
  attaches them, and `only="platform"` does not, until the integrator inherits the platform (step 4).

## 1.88.4 (2026-11-24)

- Every shutdown is clean (the user, 2026-11-24: "all shutdowns need to be clean"). Nothing is forced by default:
  `lifecycle.end_trees` sends TERM and reports what has not ended in its time ("left"), where it sent KILL after it;
  KILL is sent only when asked for outright, and never to a data holder.
- Data holders: `Row.holds_data` in the process ledger, set by `lifecycle.spawn(holds_data=True)` for mongod and every
  host (`Host.start`: the recorder, the fetcher, the MongoDB keeper); mongod is one by what it runs too, and so is every
  row of `host:mongo` (`lifecycle.holds_data`). One is never sent KILL: it is asked to end in its own clean way
  (`OsKiller.shutdown`: mongod, MongoDB's `shutdown` command on its own port, sent only when the server there says it is
  that process) and reported when it has not ended, unless named by its id (`end_trees(force=)`).
- `liminal-stop` and `liminal-signal`: TERM, and nothing else without `--kill`. What is still running after the timeout
  is reported with its id, what it runs, its owner and how long it was asked, a line says to run again with --kill, and
  the exit code is 1. `--kill` forces what is left after the timeout if it holds no data (a row's job, too, never a
  data holder's); a data holder only when named, `--pid N --kill` (`--pid N` alone: that process asked, TERM; only one
  of Liminal's, never this command). `liminal-signal KILL` is refused without `--kill`.
- An app: a plugin that misses its stop deadline (`deliver(within=)`, `deliver_all`) is reported late and its trees
  are asked again (TERM) and left, their rows kept for liminal-stop; `App.detach`, `App.terminate` and a host's end
  give TERM its deadline and report the rest. An explicit KILL (App.terminate(KILL), a node's `kill`) still kills,
  but never a data holder. A plugin node's start past its deadline is asked to end, not killed. What each is given is
  read before its thread starts (a stand-in clock its own end moved left it none: the conformance's grok check failed
  now and then). The conformance's node check now asks that a child ignoring TERM be given its deadline and then left
  and reported, never killed.
- `mongo.stop()`: its shutdown, then up to 60 s (a look every 0.5 s) for the server's process to exit; still running,
  it is reported and False returned, never killed (1.87.0 killed its tree after 10 s). `keep()`'s end shuts the server
  down the same way and says when it is left.
- Jobs: a data holder is never in a job that ends it with its owner (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE): it gets a
  named job of its own, tied or not, and leaves its starter's jobs (CREATE_BREAKAWAY_FROM_JOB; a job that allows none
  is noted in its row); on Linux no PR_SET_PDEATHSIG. The boot keeper's job (`machines.keep`) allows the breakaway.
  Other children stay tied.
- The library's other forcing places ask and report: `proctree.run`'s timeout asks the tree (taskkill /T without /F,
  SIGTERM to its group) and raises `StillRunning` (a TimeoutExpired) when it is still running, not waited for;
  `proctree.ask_end` for one child; the AI plugins' short commands, zstd's unpacking, the terminal's close (its input
  closed first), the route tracer, the link's helper, the boot keeper's command, bpftrace (`_halt`: SIGTERM and no
  SIGKILL, the watch's error says it is left) and the recorder's strays (asked TERM, never TerminateProcess). Kept:
  a child that could not be resumed after its job (it never ran), and machines/children.py, endpoint.py,
  apps/binding.py and web.py, not changed here.

## 1.88.3 (2026-11-24)

- The closed months' copy to DuckDB is no longer refused for bars before 1970. Its check after the write compares the
  rows read from SQLite with those written, by count, the sum of `ts % 1000003` and the volume. Python's remainder is
  never negative, DuckDB's keeps the sign of `ts`, so a month with negative timestamps (before 1970) never matched
  though the rows were the same. Seen as `tiingo 1969-12 bars: wrote (177, -100842890, ...), read (177, 76157641,
  ...)`: the history host's work failed every hour from 2026-11-22, and no closed month after it was copied. DuckDB's
  side now takes Python's remainder. Found through 1.87.0's logging of a host's failed work.

## 1.88.2 (2026-11-24)

- A test can never reach a running app's stop event. While pytest runs a test (PYTEST_CURRENT_TEST is set), every
  stop event's name (`lifecycle.stop_event_name`) carries the test process's own suffix, so whatever a test makes, opens
  or sets is its own. At 21:36 a run of this suite on the machine the apps run on set the real
  `Local\\liminal-stop-<app>` events (the stop command's test helper set them through kernel32 for real) and stopped all
  four apps, cleanly but unasked. The helper now has its stand-in as well. Outside a test the names are as before.

## 1.88.1 (2026-11-24)

- `mongo.keep` reads `KEEP_SECONDS` when it runs, as it did before 1.87.0: its new `every` defaulted to the value
  at import, so the module's KEEP_SECONDS set afterwards went unheard (the charts' keeper test, which sets it to
  0.05 s, waited 5 s a look, 15 s in all). `every=` given still wins.

## 1.88.0 (2026-11-24)

- Preferences and licences through the login (Monday list item 21; the user, 2026-11-19: "preferences, keys,
  licenses all get stored in the individual's login db"). Two pair kinds beside the keys, `preference` and `licence`
  (`apps.PREFERENCE`, `LICENCE`), each holding a JSON value: `Login.keeps_settings`, `setting(name)` and
  `keep_setting(name, value, kind, label)`, refused (405) by a login that keeps none, an EnvironmentLogin among them;
  `LoginClient` keeps them as the login app's pairs and never reads a key as one (409); `RecordingLogin` passes them
  through, noted by name.
- `apps.recall` and `apps.keep` read and write one through a login and fall back to the file it was kept in before
  when the login keeps none, or refuses, or cannot be reached. A user's store holding none of that name yet is given
  the file's value the first time it is read, once; the file is left as it was.
- The UI's theme is the signed-in user's preference `ui-theme` (`ui.THEME_PAIR`): `ui.preferences(path, login)` and
  `save_preferences(path, login, theme=...)` take the login given, else the asking person's; ui.json as before
  without one; the answer says where it is kept (`store`: login or file).
- The asking person's login (`apps.as_user`, `asking_login`): every app's frame names it for a request's block, from
  the browser's session in the login it inherits (`App.user_login(handler)`: that login object's own `user_login`,
  else the app's login), in that thread alone. `GET /api/ui` answers each browser with its own user's theme, and a
  plugin's hook asked from a page (the Preferences plugin's theme) keeps it for that user.
- A licence accepted (`apps.accept_licence(login, name, title=, version=, url=, words=, by=, at=)`) is kept as the
  pair `licence-<name>` with what was accepted, its version and address, its words (the first 1,500 characters, all
  of them by SHA-256), when (UTC) and by whom; without a login that keeps them, in the data folder's licences.json
  (LIMINAL_LICENCES_FILE), copied into a user's store once as above. `apps.licence(login, name)` reads it back.

## 1.87.0 (2026-11-24)

- What ends promptly when asked (the shutdown audit of 2026-11-24: a stop took 61 s to 47+ min).
- Hosts: a last client that says "detach" ends its host at once (a feed host, the MongoDB keeper: 60 s each until
  now, one after another); one whose process ended without a word, after GONE_SECONDS (5 s); a page in touch keeps it
  its idle time (`Host.idle_for`, `check_idle`). A host's work that fails is logged with its traceback before it goes
  on up (the history host had died every hour since 2026-11-22 with nothing said).
- `RateLimiter.acquire(stop=)` sleeps in slices of at most a second and raises Paused at a stop (one sleep of up to
  an hour on Tiingo's window until now); `HttpClient` passes its `should_stop` (the day's place given back), and a
  streamed download into the cache ends at a stop between two pieces.
- `derive.run` / `Builder.run(stop=)` and `composite.refresh(stop=)` look before each symbol or asset; the
  publications' Reader before each feed (`Reader.stopping`, lent to each read as `Context.stopping`);
  `DatasetFetcher(stop=)` / `datasets.fetch(stop=)` before each dataset, file and commit, and git runs through
  proctree (its tree ended at its timeout); the auditors' `Sweep.run(stop=)` before each series.
- MongoDB: `mongo.stop()` waits up to 10 s for the server's own shutdown, then kills the ledger's mongod by its tree.
  `mongo.keep()` takes the server for gone only after 3 failed pings over 10 s and only when the process it started
  (its id and start time held) is gone too (one failed 500 ms ping at 100% CPU left mongod three hours with no keeper,
  2026-11-23); an orphan is adopted, never started twice; the server it holds is shut down when the keeper ends.
- Jobs: a child is started suspended and resumed once it is in its job, so the base interpreter the venv's pythonw.exe
  redirector starts is in it too. A child meant to outlive its starter (`Host.start`, mongod) gets a named job of its
  own, written in its ledger row; liminal-signal ends everything in it by its name.
- A graceful stop a console-less pythonw hears: each app's named stop event (Windows, `Local\liminal-stop-<app>`),
  waited on by `App.serve` and set by liminal-signal before anything is ended.
- An app's plugins are told TERM together, under one deadline (their own, 10 s at the most) and a grace of 2.5 s
  (`App.STOP_GRACE_S`); one still at it then is late and its trees are killed.

## 1.86.0 (2026-11-24)

- A reliable end for every app, plugin and process of Liminal's (Monday list item 38; the user, 2026-11-24: "there
  needs to be a reliable way to terminate all apps/plugins and related processes safely"). Seen the same day:
  `schtasks /End` on the four apps' tasks left the integrator's `liminal_charts sync --extras-only`, the charts'
  `host mongo` and its mongod running 10-20 minutes, since Windows ends the one process it is told to.
- `lifecycle.py`: `Signal` (TERM: finish, secure the data, give back, detach, end the children; KILL: every child
  tree now), the `signal(sig, deadline, sender)` every stoppable object answers, `deliver` (a deadline enforced: an
  object late past it is reported and its trees killed), `end_trees` (deepest first, TERM then KILL at the timeout,
  each process checked by its start time before every signal: a reused id is never touched), and the process ledger:
  every process `lifecycle.spawn` starts is written with its owner, id, start time, kind and command in
  processes/<installation>.json under the data folder (written whole, stale rows dropped). A tied child is put in its
  owner's job object on Windows (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) and gets PR_SET_PDEATHSIG on Linux when started
  on the main thread; what fails there is noted in its row, never fatal. Hosts (`Host.start`) and mongod are written
  in the ledger, untied (they outlive their starters by design).
- `App.terminate(sig, timeout)`, which `App.stop` now is: nothing new is taken (503), then the login it includes, its
  platform parts (`parts`), every plugin (each within its STOP_DEADLINE_S, then detached), the app objects it owns
  (`owned_apps`), what it started, its server. Safe twice and from any thread; a KILL during a TERM kills at once.
  An app's stop now lets its plugins go, where it left them attached before; an app whose class has a stop of its own
  (the platform's, which tells each machine plugin itself) has them neither told a second time nor let go there.
- Plugins: `MODE` "on_demand" (the only one allowed: "service" is refused by the conformance, "service mode is not
  yet allowed: on demand only"), START_DEADLINE_S 10 and STOP_DEADLINE_S 15 by default, and `Plugin.signal`, taken
  only from the plugin's own app or its login. Every plugin always has a login, `Plugin.held_login()`: attached, its
  app's; before an app attached it, or under an app given none, the user's environment's (`authorization.lent_login`,
  one EnvironmentLogin), said once in the log. `login` itself stays as its app set it, so a plugin answers as before.
  A plugin whose attach puts another login in its place is refused. A detach ends what was started for the plugin.
- `nodes.py`: a plugin served as a liminal-net node (`PluginHillock`: its hooks, and `term`, `kill` and `ask` any
  node may request; its `lifecycle` stream signal as it ends), on demand by a launcher written in the ledger, a start
  past its deadline ended; an app as a node too (`AppHillock`, opt-in `serve_app`).
- `liminal-signal TERM|KILL|ASK` and `liminal-stop` (console scripts; `python -m liminal_libs.stop`): a node of its
  own reaching app-<name> and plugin-<name> nodes, else the apps' new routes (`POST /api/app/signal`,
  `/api/app/stop`, `GET /api/app/processes`, `GET /api/plugins/<name>/<what>`, `POST /api/plugins/<name>/signal`,
  each with the proof of this user's key), then ending what is left of Liminal's by its tree; `--list` changes
  nothing. A host ends at once on a signal (and on SIGTERM), its data secured first.
- The conformance checks the mode, the deadlines, the signal and a login kept; `node_problems` and
  `assert_module_serves` serve a plugin as its node on stand-ins (ASK, TERM within its deadline with nothing left, a
  child ignoring TERM killed at the deadline), and the tests do so for every plugin the registry finds.

## 1.85.0 (2026-11-24)

- An index for a product's futures contracts, `futures_contracts_product (source, product, first_trade)`, made when
  the main file is opened (additive: `CREATE INDEX IF NOT EXISTS`). `Store.contracts(source, product)` had only the
  primary key `(source, ticker)` to go by, so each ask scanned every contract of the feed and sorted them. The charts'
  symbol list asks it once per watched future: on the real data, 1,536 asks over 21,903 contracts took 6.8 s of the
  list's 13 s (Monday list item 16, profiled reading only).

## 1.84.0 (2026-11-24)

- Set-based reads for the charts' symbol list (Monday list item 16). It read a symbol at a time, about seven
  statements each: some 230,000 for 33,145 symbols, 11 s on Windows and two minutes from Linux, where each statement
  crosses the link. `Store.bar_edges_many(source, tickers)`, `newest_many(tickers, timespan, holders)`,
  `probes(source)` and `rolls_of(source)` give what `bar_edges`, `newest_any`, `probe` and `rolls` give one at a time,
  in one statement each however many symbols are asked (one a feed for `newest_many`). Each ticker's ends are still
  index seeks: the tickers go as one JSON list (json_each), each end a MIN or MAX in a correlated subquery.
- The loose index scan behind `stored_series()` (`storage/common._distinct`) is one statement, a recursive CTE whose
  every step seeks past the last key, not a statement a step: one for each series of each bar table, tens of
  thousands once another process had written. The same rows in the same order.

## 1.83.0 (2026-11-24)

- The review of 2026-11-21 (item 26), the library's P3 findings. A feed's history triggers made by an older version
  are dropped and made again in one transaction (`storage/history.ensure`, each statement of SCHEMA run inside it):
  a write to an archived month between the two marked nothing stale.
- The collector's clock (`Collector.clock`) is the monotonic clock corrected against the wall clock: a step in which
  the wall clock went on a second or more past it counts the wall clock's. On Linux (WSL too) the monotonic clock
  stops while the machine sleeps, and a request made after waking was stamped synced before it was made.
- The IPC key file (`host.key`) is made owner-only from the start (O_EXCL, mode 0600) and put in place by a hard link,
  which never replaces a key there: it was written at the umask and chmodded after, and two first starts replaced
  each other's. The second start reads the first's.
- A plugin's own fetching (`runner.Runner`): the server's pause, the request cap or a 429 stops the plugin's pass, the
  jobs left not sent, and a 429 (any StopRun with a strike) strikes the plugin's fetching (killswitch, at least the
  server's Retry-After), as the bars path does; each was one job's failure and the next job went to the same server.
- No child the machines or docker start inherits a LIMINAL_* name (`machines/terminal.inherited`): PowerShell, the
  Linux shell, wsl (run, streamed and the keeping session), the terminal panel's process and docker; what a call adds
  (WSL_UTF8) is still added, and docker's DOCKER_* and WSL's own variables are kept.
- A docker command on Windows (`docker.split_command`: the command given or LIMINAL_DOCKER_COMMAND) is split as
  Windows splits one: a path that is there kept whole, else without POSIX's escapes and with the quotes taken off.
  `C:\Program Files\Docker\...\docker.exe` was split apart at every backslash.
- A WSL plugin's Start thaws a running distribution's services still frozen whatever the plugin remembers (what it
  paused is kept in memory only, and a pause from before a restart was left frozen); Start is never disabled.
- A WSL rename whose new name the login could not keep is renamed back, and the error says so; when the undo fails
  too, it says both and names the distribution as it now is.
- `proctree.run` says its window flags outright in its Popen call (creationflags CREATE_NO_WINDOW on Windows, 0
  elsewhere; start_new_session off Windows), and its docstring no longer reads as a subprocess call: the charts'
  test of every start (`test_no_console_windows`) took the docstring's text for a call with no window flags.

## 1.82.0 (2026-11-24)

- The live recorder and the publishers through the fetch cache (Monday list item 5; until now only the feeds'
  fetches went through it). The recorder's trades (`live.py`): each write of a flush goes to a trades file in its
  stream's pull first (kind `live`, new in `pulls.KINDS`) and the tick file is written from the file read back, as a
  feed's bars are. One pull a stream a minute (`live.PULL_MS`), not one a flush: closed and audited at the first flush
  of the next minute, and at the recorder's stop, then forgotten at once when it passes. A minute's trades are the
  most an audit holds in memory. The cache at its cap, or one that cannot be written, never stops the recorder: that
  minute's trades are written without it and the log says so. At its start the recorder recovers what an earlier
  one left open (a crash mid-minute: its trades files loaded without asking anything again) and audits its feeds'
  pulls (`Recorder.settle_cache`).
- Trades files (`storage/pulls.py` `TRADE_COLUMNS`, ledger kind `trades`; `Pull.rows(table="trades")`;
  `storage/feeds.py` `upsert_trades` through the open pull). The copy audit holds them against ticks.trades key by
  key and value by value with `IS`, in a table of the same types (`auditing.compare_trades`): a trade missing is put
  back from the file unless the exchange withdrew it since (it is in ticks.archived_trades); one stored with other
  values is a `copy-differs` finding (timespan `trades`: never asked of a feed again), nothing stored overwritten.
  A trade a later file of the same pull wrote again is that file's to judge. A file loaded late puts in only what
  is not stored. A pull with trades files is audited, and loaded late, only by a process that opens tick files (not
  in bars-only mode). The recorder's built bars stay out: they are built here from the audited trades, every flush.
- Pulls held open across calls: `auditing.held_open` and `auditing.end`.
- The publishers (`publications.py`): an agency's answer goes to a pull's folder (kind `publication`, by the
  publisher's name) and is parsed from the file read back; the items it stored are then read back
  (`GovDB.items_held`, `GovDB.items_unlike`): a new item must be stored with every field as parsed, one held
  already keeps its own. All as they should be: the pull closes and its file goes. Any other: a `document-differs`
  finding, and the pull is kept with its answer, audited as a mismatch (`Pull.unverified`). A vendor's headlines are
  read inside a pull, so its plugin's HTTP answers go to the folder and are parsed from there; what the plugin
  stores of them is not read back yet, nor are items kept in MongoDB.
- With LIMINAL_FETCH_CACHE=off, in a process that reads only or with no main store, nothing is cached and every
  write is made as before.

## 1.81.0 (2026-11-24)

- The review of 2026-11-21 (Monday list item 4), its five faults. The second-feed audit's queue (`queue_audit`)
  still keeps one entry per series and owner, but a span queued while another waits widens it to cover both (the
  lower start to the higher end): the newer replaced the older, and a span downloaded and not yet audited was never
  audited. `dequeue_audit(end_ms=)` takes off only the span audited, so one widened meanwhile waits on; the
  Auditor audits a queued span from its history floor up (a widened span may reach below it).
- An audit that could not run (`audit_span` returned None: the feed refused or did not answer) stays queued for the
  next pass, its try counted against the run's `queued`, until QUEUE_MAX_AGE expires it; it left the queue as if
  audited. One the second feed had nothing for is recorded as before (verdict no-data) and leaves it.
- An exchange feed's quality (`composite.feed_quality`) is the bar-weighted mean of every ticker's leave-one-out
  score, each ticker's stats and score kept in the details' `tickers`; the last ticker judged set it alone.
- `HttpClient` asks the daily cap (`take_day`) before the rate window: a request it refuses takes no place in the
  window. One counted for the day and paused in the window's wait is given back (`give_day`, set by the feeds'
  `machine_caps` and the assistants: `MachineLedger.charge_day(-1)`).
- A dataset file (`datasets._keep`) is written to a part file beside it, fsynced and renamed into its name
  (spool's `_part` and `_finish`), so it is never found cut off under its finished name; one of the wrong size
  (cut off before) is written again.

## 1.80.0 (2026-11-24)

- The review of 2026-11-21 (Monday list item 26), its findings 8 to 13. A cancel is never undone: `request_update`
  moves only an open request, in one statement, so the fetcher's or the auditors' write after the user's cancel
  leaves it cancelled. An ended request keeps its ending (done and failed too: no caller moves or rewrites one; a
  symbol asked again is a new request). The request it returns says `applied` (False: nothing was written); callers
  that ignore it go on as before.
- The rate window kept is never looser than the plugin's own (`sources/plugin.py` `within`): the server's limits
  only lower it, by rate and by burst. A server's 10 a second made a plugin's 200 a minute 9 a second (540 a
  minute). `HttpClient.tighten` refuses a window of a higher rate, and one of a lower rate in a larger burst keeps
  the burst it had, at the new rate.
- AI answers (`assistants/assistant.py`, `sources/http.py`): an assistant's POST waits 300 s for its answer
  (`ANSWER_TIMEOUT_S`, an Assistant's `answer_timeout`; `HttpClient(post_timeout=)`), not a GET's 30 s: a reasoning
  model's answer was cut off there and could still be billed. A POST is never sent again on a 5xx either: a
  gateway's 502 or 504 may come after the vendor ran it. A 429 is still waited out and sent again.
- Dynamic DNS (`machines/ddns.py`, the Keeper, every cloud plugin's): the record is read again just before the write,
  and written only if it still holds what was read first; else nothing is written and the host's result says the
  record changed during the pass (the next pass judges it as usual: a foreign address is left as it is).
- A timeout ends the whole tree (`proctree.py`, new): PowerShell, the Linux shell, wsl.exe and the docker command
  run through `proctree.run`. On Windows taskkill /T /F by pid (windowless); on Linux the child starts in its own
  session and its group is sent SIGTERM (which sudo passes on to the root command it may not be sent from here),
  then SIGKILL after 5 s. Not reachable from here, and said so: an elevated process (UAC) and the Linux side of
  wsl.exe. `machines/windows.py` `TimedOut` (a CommandError) names a timeout.
- `run_elevated` past its wait: the error says the change may still be applied and to look before trying again (it
  said the change failed). Its output file is no longer removed before the elevated script may write it; it is
  removed once the script has ended, and one left by a script that outlived its wait is swept by a later run once
  six hours old.
- `machines/linux.py` Shell's sudo prefix is `sudo -n --`, so a command beginning with a dash (-u, say) is never read
  as sudo's option (asked for by the session building the children supervisor). Plugins' tests that match
  `["sudo", "-n", <command>]` see `"--"` after `-n` now.

## 1.79.0 (2026-11-24)

- The review of 2026-11-21 on your desktop (Monday list item 26), checked against the checkout: a series' weeks, months and years outlived the daily bars they were built from. `Builder.chain`
  returned at once when its base frame held no bar, before reading the dirty mark, and `Builder.symbol` skipped
  such a frame altogether. So once a series' last base bars went (a composite dropped as one exchange's copy, a
  composite's stale bars removed), what was built from them stayed. Now a base frame that was built from before and
  holds nothing has its built frames above removed and its dirty mark cleared (`Builder._emptied`). Nothing is done
  for a frame never built, or when nothing changed since. `derive.chain_key` names a chain's kv key.

## 1.78.0 (2026-11-24)

- The fetch cache waits out a busy database (storage/pulls.py `_waited`). A write of its ledger that the main
  file's lock refuses past the connection's 30 s wait is tried again, up to three tries, two and then ten seconds
  apart. What a failed try left of its transaction is rolled back first. A pull that only went through after
  waiting says so in its note. A pull's close and its forgetting wait the same way.
- A ledger write still refused after every try stops the run as before (spool.CacheFailed, no strike), and now
  says which write it was (opening a pull, recording a file, marking one loaded), how many tries over how long,
  and what else said it was at work on the database then: each other process's claims (`pulls.at_work`). SQLite
  does not say who holds its lock; the claims are what the processes say of themselves.
- `storage.common.busy(e)`: whether an error is the database being busy (the auditors' `_busy` uses it).
- Monday list item 2: the stop at 08:22:27 on 2026-11-19 ("the fetch cache's ledger could not be written
  (database is locked)") would have been waited out, or said who else was at work.

## 1.77.0 (2026-11-24)

The sweep judges a missing day by that day's own witness. Its second run over the user's data (2026-11-19: 12,994
series, 931 findings) judged a run of missing days as a whole: one bar of another feed anywhere in the run made all
of it one finding (Massive's ABXL: 5,612 days, because Alpaca holds two years of it). Now:

- **A missing day is a hole only if that very day has a witness** (auditing.py `Sweep._witnessed`): its own daily
  bar shows it traded (or its own finer bars are there, for a missing daily bar), a pull cut off covers it, another
  feed of the same market or its own ticks hold bars that day. Witnessed days next to each other are one hole; the
  days between them without a witness are none. The run as a whole is asked first, so a run nothing speaks for is not
  asked day by day.
- **An empty span only if every day of it has a witness**; otherwise its witnessed runs are holes.
- **The findings kept before are judged again by the same rule** (`Sweep._judged_again`): one wider than its
  witnessed days is closed ("judged day by day: N of its M days have a witness of their own") and the runs that do
  have one are kept in its place, in its state (an asked one still empty becomes absent, as the whole would have),
  each naming the finding it came `from`; one of which no day has a witness is closed. Only witnessed days are asked
  of the feed again.
- Five tests (tests/test_auditors.py); each fails with the change undone.

## 1.76.0 (2026-11-23)

The Continuous Integration plugins' marks, and one deadline for the whole of each request through machines/endpoint.py.
The user, 2026-11-22: a Continuous Integration class of platform plugins, with Jenkins, GoCD and Buildbot
(plugin-platform-jenkins, plugin-platform-gocd and plugin-platform-buildbot 0.1.0). Their ICONs, "jenkins", "gocd" and
"buildbot", were names icons.js did not have, so the tray and their pages drew the plug for them. Their reviews found
that a request through machines/endpoint.py had no deadline for the whole of it: each socket operation waited its
timeout, so a TLS handshake or a head given a byte at a time, each byte within that wait, could go on without end. The
Jenkins and GoCD reviewers left that bound to the library, which sends both plugins' requests (Jenkins' client says
so), and the Buildbot plugin keeps one of its own (a threading.Timer over its own urllib requests). No plugin's code
has to change for either, and the plugin API stays 2.4.

- **The Continuous Integration plugins' marks** (`ui/static/icons.js`): `jenkins`, `gocd` and `buildbot`, each its
  maker's mark drawn anew in the set's line and colour from what the mark shows on its maker's own page, nothing
  downloaded or traced. Jenkins' butler: his bald head turned a little to the right, the grey hair behind it and an
  ear, his eyes closed and a smile, his bow tie and his shoulders. GoCD's play sign: one bold rounded stroke, left
  open where it began. Buildbot's nut, turned as its mark has it: the top face and its hole, the near sides below.
  Each was drawn at 15 to 24 px (the platform's lists and its tray) on the dark and the light themes, and by headless
  Edge beside the other marks. A static file: a page shows them once reloaded, with no app restarted. The plugins'
  own tests of their icons pass with it: Jenkins' and GoCD's were skipped until the marks came, and Buildbot's, a
  strict xfail until then, now fails as an unexpected pass until its marker goes.
- **One deadline for the whole of a request** (machines/endpoint.py): its connection (each address its name has, in
  turn), a TLS handshake, the status line and the headers, and the body. An Endpoint ask's is twice its wait, the
  bound its body already had (GoCD's looks 10 s in all, its changes 40 s); a stream's is its own `deadline`.
  `requests_transport` takes one too (`deadline=`, new): given none, twice its timeout for an answer read whole
  (Jenkins' requests, which wait 5 s a socket operation, 10 s in all) and none for a stream (a download, which looks
  at its own deadline after every receive).
- **A watchdog keeps it** (`_Watch`): a thread of the request's own ("endpoint-deadline"), stopped and waited for when
  the reply is let go or the request fails, so that none outlives its request. Once the time is up it shuts every
  socket the request holds: each one held from before it connects (the session's adapter dials as urllib3 does,
  address by address: `_dial`) and, over https, the TLS one from before its handshake (through a context that holds
  it, `_Held`, since ssl detaches the plain socket under it). Each is shut down both ways and, on Windows, a plain
  one is closed as well, by the C socket itself: a wait there ends only once its socket is closed, and socket.close()
  puts that off while http.client's file of the socket is open. A TLS socket is only ever shut down, on Windows too:
  OpenSSL reads and writes through the number it was given, which a close would free for the next socket the process
  makes (Windows gives a number out again at once), and a read or a write waiting in OpenSSL would then go on in that
  socket's connection. A call on it after that ends at once, and one already waiting on Windows ends at its peer's
  next byte or at its own timeout, one wait past the deadline at most. The plain socket is let go before ssl takes
  its number, and the TLS one held in its place.
- **Said as a read that waited too long** (`Overdue`, new: a TimeoutError that carries the deadline's `seconds`):
  `trouble()` says it as it says a slow read, in the deadline's seconds ("no answer from … within N s"). Endpoint says
  a body cut off in its bound's words ("its answer was not whole after N s: not read") and leaves a stream where it
  is, as at its deadline before; a stream whose head has not come by then is an EndpointError. Once the watchdog has
  fired, what a shut socket reads is the deadline's: the nothing it reads is never taken for the body's end, so an
  answer that says no length is not handed back cut short as if it were whole, and a read that fails on a socket it
  closed (Windows) is not said as a connection that broke off.
- **As before**: a name being looked up is not cut short (nothing cuts getaddrinfo short): the request ends once the
  name is found, and no address is tried after the deadline; a name not found is said as one ("… is no name this
  machine finds"), even when its lookup fails only once the deadline has passed (Windows' resolver gives up after some
  10 s), since no socket was shut for it. Only the library's own transport is given the deadline: a stand-in
  transport (the plugins' tests') is asked with the six arguments it takes. A stream given no deadline has no
  watchdog, and its connections are urllib3's own. A running app sends as before until it is restarted.
- **Tests**: test_endpoint (14 new) runs stand-in sockets under the whole real stack (requests, urllib3's
  connections, http.client; TLS through a stand-in context), hung at the connection or at the TLS handshake, or
  giving the head or the body a byte at a time, each byte within the socket's wait, and each shut both as Windows
  shuts a socket (a plain one closed: a call on it then fails) and as Linux does (shut down: a read gets nothing),
  whichever system runs them: the deadline holds, the errors' words are checked, a TLS socket is never closed under
  OpenSSL nor given a number closed under it, a name not found after the deadline is said as one, and no socket and
  no watchdog outlives a request (a fixture looks for watchdogs after every test of the file). Each part of the fix
  undone fails its tests, and the deadline's tests passed 25 runs of 25 in Ubuntu and 20 of 20 on Windows. test_icons
  (1 new) holds each mark to what makes it its maker's: found as a plugin's ICON is, in one colour, inside the box,
  and its shapes (GoCD's stroke bold and open, Jenkins' head an egg with the grey hair behind it and the bow tie below
  his chin, Buildbot's hexagon straight with the hole in it); each of 16 breaks of the marks fails it.

## 1.75.3 (2026-11-22)

A real child's wait, its watcher's on every Python. CI failed on windows-latest with Python 3.12 alone: during a wait
of 0.3 s for a real child (`test_a_real_childs_wait_is_its_watchers_and_looks_at_nothing_meanwhile`), its handle was
asked with a timeout 12,344 times. time.monotonic on Windows before Python 3.13 moves by 15.6 ms (GetTickCount64;
3.13 took QueryPerformanceCounter): the watcher's wait of 0.3 s was over before that clock said so, and the 4 ms it
said were left were looked for on the child's handle, asked with a timeout until the clock moved. The test's
stand-in answers at once, and so does a real handle asked for less than a millisecond (Popen.wait counts whole
milliseconds).

- **The whole wait through its watcher** (machines/children.py `Child.wait`): a real child this process started is
  waited for through its watcher alone until its own clock says the time is over, a coarse clock's rest included;
  only once the watcher has woken (its end seen, or its own wait failed) is what is left looked for every STEP_S, as
  before.
- **A clock that moves in ticks** (tests/test_children.py `Ticks`): half a second a tick, so that every Python and
  system sees what 3.12 on Windows saw, on both systems' waits; the fix undone fails it.

## 1.75.2 (2026-11-22)

JSON's nesting bounded alike on every Python. After the GitHub push of 2026-11-22, CI failed on ubuntu-latest with
Python 3.15 alone: two tests sent JSON 100,000 levels deep, which every other Python's reader refused by its
RecursionError, and 3.15 on Linux, whose guard measures the C stack itself, read whole.

- **`jsonread`** (a new module): `depth`, `too_deep` and `loads`, MAX_DEPTH (512) levels of arrays and objects counted
  outside strings with the bytes' own methods before anything is parsed (never counted for a text with fewer openings
  than the bound); a text past it is refused as no JSON (ValueError), and so is one the parser's stack cannot read.
- **Used by the readers of what comes from outside**: an app's request bodies (apps/app.py: still "the body is not
  JSON", 400), the classification lists and their manifest (classify.py), the infrastructure's downloads
  (machines/infrastructure.py). The infrastructure's kept files, its own and read at every layer the globe loads, are
  read as before.

## 1.75.1 (2026-11-22)

What the lookups found, kept across a restart. The user, 2026-11-22, asked whether the lookups should reload their
saved answers after a restart instead of asking the registries again: "Yes, build it". The routers' names (reverse
DNS) and networks (RDAP) were kept in memory alone, so after each restart the hop table had none of them and every
router was asked again, at the registries' limits, though the composite database held each answer as evidence.

- **Put back at the tab's first ask** (machines/composite.py, machines/lookups.py, machines/routes.py):
  `Composite.lookups(since)` hands back each router's newest ptr and rdap claims said within lookups.KEEP_S (a day),
  and `Lookups.seed` puts them back as of when they were said: not asked again before their day is out, their ranges
  answering the routers within them; a part never found (a name with no network) is still asked. Read once, never over
  what the running process found itself.

## 1.75.0 (2026-11-22)

Each network's number and operator, from an ASN file beside the GeoIP file. The user, 2026-11-22, asked whether to fill
the hop table's empty ASN and Operator columns from DB-IP's free ASN file: "Yes, do it". DB-IP's IP to City Lite (the
GeoIP file in use) holds no networks; its IP to ASN Lite does (485,292 ranges, 9.2 MB, CC BY 4.0, the same credit). The
plugins name its address; the library names no outside host. The platform's page shows it once the platform is
restarted, and the file is downloaded only on your click, its licence shown and accepted first.

- **The ASN file beside the GeoIP file** (geo.py): kept in the GeoIP folder's asn/ (`asn_folder`), its own folder, so
  neither install removes the other's file. `GeoIP.find` opens it too (`find_asn`), and a place the GeoIP file gives
  with no network of its own gets the ASN file's AS number and organisation; the ASN file places nothing by itself. A
  record's network is read under GeoLite2-ASN's names, GeoIP2's traits, or the shorter names (`_network`).
- **Its install** (machines/world.py, machines/firewall.py): `Firewall.GEOIP_ASN_URL` and `GEOIP_ASN_LICENCE`, the
  plugin's; the hook `world_asn` (a job, as `world_geoip`, refused until its licence is accepted); the World Wide Web
  tab offers "Install the ASN file…" once the GeoIP file is in, and "Update…" once a later month's is out.
  `WorldView.install(kind="asn")` downloads it as the GeoIP file is downloaded (one deadline, https on every hop from
  the plugin's host) and opens the GeoIP file again with it.
- **Operators by their names** (machines/routes.py): the hop table compares operators by their names, legal words left
  out (`_operator`: "Charter Communications, Inc." and "Charter Communications LLC" are one), the number alone where no
  name is known: one company runs several AS numbers, and the ASN file and the registries spell its name apart.

## 1.74.3 (2026-11-22)

A carrier link only where the times allow it. On this PC's real routes, 267 of the 335 links 1.74.0 called carrier
links (major hauls) joined hops whose round trips rule their distance out: GeoIP puts many routers at their network's
home, thousands of km from where they are (two Kennewick routers 0.3 ms apart were called a 3,805 km haul). The links
are kept for plotting the infrastructure on the map, so a false haul would draw a line that is not there.

- **The times bound the distance** (machines/routes.py `_link`): two hops of one network are joined by a carrier link
  where the round trip grows by over 10 ms (HAUL_MS), or where they are over 500 km apart (HAUL_KM) and the added
  time allows it (KM_PER_MS 100 km a ms, and SLACK_KM 300 km for the places' own error, as names.py bounds a router
  name's place). A distance the times rule out is not said.
- **The links' rule in their claims**: each link kept in the composite database now says `"rule": 2` (LINK_RULE); the
  claims kept before it (1.74.0 to 1.74.2, no rule) used the distance alone, and whatever plots the links can pass
  them over. Nothing kept is changed or removed.

## 1.74.2 (2026-11-22)

The hop table made on real routes. With 1.74.1's routes read back, the World Wide Web tab's "Routes, hop by hop" and
"Legs waiting for a line" tables were missing from the page: a link inside your ISP (two hops of the first network
met, near each other) is said as a word ("your ISP"), not a record like the others, and keeping it for the map read
it as a record, failing the whole table (the tab passes over a failing table in silence). 1.74.0's test had no link
inside the ISP.

- **Every kind of link kept** (machines/routes.py): your ISP's link kept for the map as the others are, the table
  made with it.

## 1.74.1 (2026-11-22)

The routes kept read back. After 1.74.0 landed and the platform restarted, the World Wide Web tab's Routes table, its
hop table and the globe's routes were empty though the hosts database kept 329 routes: 1.74.0 traces a host once,
never again after a restart (HostBook.routed), and read none of the kept routes back.

- **Read back, once each** (hostbook.py, machines/routes.py, machines/firewall.py): `HostBook.routes_of(remotes)` hands
  back each host's kept routes as its last check found them (the check's other routes from `traces`, the one drawn
  from `routes`, last; 256 hosts a read at most); the tab's routes read them back as the hosts are wanted, once each,
  so they are drawn and tabled again with their own age, never traced or saved again.
- **The Routes table** says so in its note (a host traced once, to its end; its routes kept and read back after a
  restart), and its Traced column says hours and days too (a route read back may be days old).

## 1.74.0 (2026-11-22)

The routes kept whole, checked once, told hop by hop; the traffic watched on a switch. The user, 2026-11-22: "all
routes need to be saved in a database for now"; "make sure all route checks only happen once, to conclusion, and not
every packet or connection, if there are multiple routes to a host, record all applicable routes"; "for each traceroute
show every hop in order with it's IP, round trip time, reverse DNS name, ASN, network operator, hostname, show RDAP
ownership keep missing hops visible. finally highlight where it crosses between network operators"; "for trace routes,
identify exchange IPs, where operators change, try to identify the operator backbone, if it can be proved"; "lets have
a selectable switch on firewall which allows it to run while not selected as far as monitoring traffic". The platform's
page shows it once the platform is restarted.

- **Every route saved** (hostbook.py): a new table `traces`, every trace its own row, however often a host is traced
  again (500,000 at most, the oldest let go first), beside `routes` (the newest a host); the routes of connections
  closed since the last ask saved too, once each.
- **Each check once, to its end** (machines/routes.py): a check traces a host 3 times (CHECKS), each run to its end
  (stopped only by a detach; the tab left, no other begins); every distinct route found is saved its own row, the one
  drawn last; a host traced to its end is not traced again, nor after a restart (HostBook.routed: the hosts the
  database has a route to); a check that failed is tried again after an hour.
- **Routes, hop by hop**: a table after the Routes table: every hop of each route in order (one that did not answer
  kept, as *), its address, its time, its name (reverse DNS), its network's number and operator (the GeoIP file's),
  its holder (RDAP), what it is (an exchange point, or an operator's backbone, only where its registry's words or its
  own name say so, and what says it shown beneath), and where the route crosses between operators (⇄, at an exchange
  point when it is one). The hosts themselves are looked up too, for their names.
- **Each link classified, for the map** (the user: "also for trace routes, with the local ISP, and how they
  connect to an exchange or private link (between routers), also identify the carrier links (major hauls)"): the
  hop table's Link column: your ISP's (inside the first network met), an exchange point's or a private link
  (where networks meet), a carrier link (inside one network, over 500 km or 10 ms between two hops); each link
  kept in the composite database (an entity "link", its "trace" claim) for plotting the infrastructure.
- **Watching the traffic all the time** (machines/firewall.py): LIMINAL_TRAFFIC_WATCHING, "shown" or "always", kept
  through the plugin's login and set from a "Watching the traffic" table and form on the World Wide Web tab (hook
  world_watching) or on the plugin's page, a key beside the hosts' recording (WATCH_KEY), followed at once either
  way. Always: the capture at this machine's adapter starts at once and never stops for want of an ask (only a
  detach or the platform's stop ends it); shown: as before. The routes are still traced only while the tab is shown.

## 1.73.0 (2026-11-22)

Routers' names read for their places. The user, 2026-11-22, asked whether to build it after a router GeoIP put in
Greenville turned out to be named lag-807-10.bbr01sttlwa.netops.charter.com (sttlwa: Seattle, Washington): "Yes, build
it". The platform's page shows it once the platform is restarted and the two lists are installed (each the user's
click; their addresses and licences are the plugins', none named here).

- **Two data sets, two layers** (machines/infrastructure.py): the formats `ourairports` (OurAirports' airports.csv:
  each large or medium airport with a three-letter code, a point of the new layer "airports", named by its code) and
  `geonames` (GeoNames' cities15000.zip, its one text file: each city a point of the new layer "cities", the most
  people first, 20,000 at most, its sub "country-division · people"). Both layers are off at first and drawn when
  switched on: the cities of the world named on the globe as it comes nearer. The globe lists ten layers at most now.
- **`machines/names.py`**: a router's name read with them, its domain left out: a three-letter airport code (words
  routers' names use for their parts left out) gives the airport's town; a six-letter city-and-state code (sttlwa)
  the largest city of that US state whose letters are in it, in order; a city's name in letters that city. A place is
  kept only where the trace's time to the router allows it (100 km a millisecond there and back, and 300 km); the
  router's country (its network's, else the GeoIP file's) first, then the surest way of reading, then the most people.
- **Wired in**: a name found by the lookups is read at once, and its place is a claim in the composite database
  ("name", weight 0.6 against the GeoIP file's 0.3); each router's best estimate is kept in memory (and read back once
  after a restart); a hop is drawn where its best estimate puts it when that is surer than the GeoIP file alone, its
  hover saying what placed it ("placed by its name (sttlwa)").
- A name looked up before the lists were installed is read with them as soon as they are (in memory, asking no one).

## 1.72.1 (2026-11-22)

No outside host named in the library again. 1.72.0's lookups named IANA's RDAP bootstrap files in
machines/lookups.py, which the charts app's boundary test (tests/test_plugin_boundary.py: no provider's host outside
the plugins) refuses. Their addresses are now the plugin's, as its GeoIP file's are: the Firewall base's new
`RDAP_BOOTSTRAP` (none: no registry is asked, and the routers' names are still looked up), handed through
`Routes(bootstrap=)` to `Lookups(bootstrap=)`. Checked with the charts app's own boundary test over this library. Until
both firewall plugins name them, the routers' networks are not looked up.

## 1.72.0 (2026-11-22)

Each router's name and network, looked up within each source's limits. The user, 2026-11-22: "it will take a lot of
looking over and using reverse lookups, and whois to figure out as much info as possible on the nodes. if there are
frequency limits on sources, please hold to those limits as not to get banned", and, asked whether to start them:
"Yes, start them". The platform's page shows it once the platform is restarted.

- **`machines/lookups.py`**: for every router on the routes kept, its name by reverse DNS (this machine's own
  resolver, 2 a second at most) and its network by RDAP, the registries' WHOIS over https: the registry from IANA's
  bootstrap files (read once a week), then one GET of it for the address. Each registry is asked 10 times a minute and
  1,000 an hour at most, the strictest limits any registry publishes (LACNIC's without a key) held for every one; after
  a 429 none is asked for its Retry-After (5 minutes without one, an hour at most), nor for 5 minutes after a 403. The
  answer's range is kept, so a router within one already known asks nothing. Only https, only the hosts the bootstrap
  files name, a redirect followed only to one of them. Nothing is asked twice within a day; a failure is tried again
  after it. One thread while the tab is shown, ended 20 s after its last ask and for good on detach. Only the routers'
  addresses go out, with a User-Agent naming the library alone.
- Each finding is kept in the composite database ("ptr", "rdap", with their sources' words); a claim with no point
  places nothing (it no longer takes a router out of the queue). Each hop on the page carries its `name` and its
  `network` (the network's name, its holder and its country), and its hover says them (liminal-globe.js).
- The suite's guard refuses the real resolver and the real https GET of the lookups, and starts no thread for them.
- Next: reading the city and airport codes in routers' names (with a public-domain list of airports, your download),
  so that a name places its router too.

## 1.71.0 (2026-11-22)

The composite database of the firewalls' World Wide Web tab, its first part. The user, 2026-11-22: "maybe we need to
create a composite database", "we need real world infrastructure to pair against real/virtual network maps", "so we
need both sides to build a composite database", and of the legs not known: "lets keep that in a queue of
places/segments to lookup". The platform's page shows it once the platform is restarted.

- **`machines/composite.py`**: one SQLite file, composite.db, beside the infrastructure layers (the data folder's
  infrastructure/; never written on another system's drive). `entities` (the routers, by address), `evidence` (every
  source's claim, row by row: its source, its licence, what it says, first and last seen), `estimates` (each
  router's best place: the claims within 50 km of one another make a cluster, the heaviest wins, its confidence one
  less the chance that every source in it is wrong, each source's own weight in `SOURCES`) and `queue` (what is not
  known yet: a router with no place, a leg with no way along the lines; with why, the sources left to try, and when
  it was first and last seen; done when found, kept for the record).
- Filled by the tab's asks (Routes.onto): each trace's routers once (their hop, the one before them and the time to
  them, measured here; and the GeoIP file's place, with its licence's words, which the firewall now passes), and the
  network's legs (network.Network.legs: on the lines, or waiting with why). Only what is new or changed is written,
  a row again at most every 5 minutes; the file is open only while a batch is written. The "Legs waiting for a line"
  table says what the database holds.
- Nothing is asked of anyone yet: the GeoIP file is the only source of places. Next: routers' names (reverse DNS) and
  their networks (RDAP, the registries' WHOIS), each within its source's published rate limits, as the user asked
  ("if there are frequency limits on sources, please hold to those limits as not to get banned").

## 1.70.0 (2026-11-22)

The routes on the firewalls' globe are drawn only along real lines, coloured violet to red by how often traffic goes
over them. The user, 2026-11-22: "this clearly shows vectors direct to different places, what i need is real maps of
infrastructure lines, etc, the straightlines are meaningless"; "the vector should literally follow a detailed route
based on geographic data, if it is unknown, any segment with in the route, then lets keep that in a queue of
places/segments to lookup"; "all known routes should have their temperature change (color) based on traffic
frequency"; "we will use the whole color wheel from violet to red (high frequency)", "for the routes". The platform's
page shows it once the platform is restarted (the globe's script keeps drawing an older server's page).

- **Never a straight line** (machines/network.py): a leg is drawn only along the installed lines (cables, lines on
  land, backbones). A leg not known on them is not drawn at all, and waits: `globe.waiting` lists each once, from and
  to by name, with why ("no line layer is installed", "no line within 150 km of …", "both ends are nearest the same
  junction of the lines", "no way along the lines within 2.5 times its distance") and its straight distance; the
  routes table is followed by "Legs waiting for a line". A leg within one city needs no line and does not wait. The
  stretch from a junction to a hop or a host is not drawn either: those are the named points of 1.69.1.
- **How often, not how much**: each edge a route uses gains its place's connections once (`heat_by` is always
  "connections").
- **Violet to red** (liminal-globe.js): the routes' colour runs round the whole wheel, violet (270°) for the least
  through blue, green, yellow and orange to red (0°) for the most, on a log scale, 24 steps; bright on a dark globe
  (90% saturation, 62% lightness) and deeper on a light one (80%, 40%), so every hue shows on both. The width rises
  with it, 1.5 to 4.5 px, and the hottest have a glow of their own colour: the scale reads without its colours too.
  The infrastructure layers keep their grey-blue and the coasts their grey-green. The legend says "Routes by how
  often: connections", with the least and the most, beside a violet-to-red key.
- **Lights into the hosts along the lines**: each place's `tail`, the last 250 km of its way along the lines from the
  junction nearest it (256 points at most), is where its light travels; none where its last leg waits. An older
  server's page keeps its straight last stretch until the platform is restarted.
- Checked in headless Edge over stand-ins: the hottest route drawn red (234/69/69 on the dark globe, 185/29/30 on the
  light one), a quiet one blue (69/115/231, 34/78/187), the legend's words, nothing thrown.
- Still to come: the composite database the plugin keeps, the lookup queue kept in it and worked through (each
  lookup that asks anyone outside your switch), and the data sets the routes can follow (the Monday list's 24, 27-29).

## 1.69.1 (2026-11-22)

The routers' places the routes bend at are drawn and named on the firewalls' globe. The user, 2026-11-22: "there
appears to be verticies without location names or cities, please address that". The globe's script only: a page shows
it once reloaded, with no app restarted.

- With the heat (1.69.0), each router's place a route passes (`via`: its GeoIP place, the router's address, its hop
  number and time) is drawn once, however many routes pass it, as a small white dot under the places' dots, and named
  as the places are: the busiest first, never over another name, 6 of them up to 2x, 16 up to 6x and 40 nearer
  (`HOP_NAMES`; 512 places at most, `MAX_HOPS`). Its name is the GeoIP file's city, else its country, else the
  router's address.
- On hover (a tap with a finger): its place, "a router on the way" with its hop numbers, the addresses seen there, the
  nearest time to it, the places whose routes pass it, and what placed it (the GeoIP file on this machine, often the
  network's home rather than the router). Kept through the page's next answer while a route still passes it.
- Still to come (the Monday list, items 27 and 28): names from more sources than the GeoIP file (the nearest town, the
  router's own name), and the hubs of the installed layers along each route.

## 1.69.0 (2026-11-20)

The routes on the firewalls' World Wide Web globe follow the physical network and are drawn as a heat map. The user,
2026-11-20: "so for the routes, they should try to mirror their physical routing on the map, ie undersea cables, fiber
runs, etc... also, they should look like a heat map, but the actual route between pt a and pt b, doesn't change so more
traffic over this and that, the brighter it gets, lets keep grey scale to white but don't use the current method of
dots flying over existing infrastructure, just use that to the end points/hosts". The platform's page shows it once the
platform is restarted; the globe's script keeps drawing an older server's page as before.

- **The network** (new `machines/network.py`): a graph of the installed line layers (submarine cables, backbones,
  telecom lines on land), built from their files when a page asks and their versions changed, held until they change
  or the plugin is detached. Points on one cell of the files' 0.02 degree grid are one vertex; a line's end is joined to
  the nearest point within 25 km (`JOIN_KM`) of a line not connected to it, and a loose end to any other line's point
  that near; runs with no branch are one edge each. Half a second for a layer's 400,000 points here (20,000 lines at
  random; the joins' pairs weighed a quarter of a million at a time, some 40 MB).
- **Each leg snapped onto it**: home, the route's placed hops and the host, leg by leg, each end to the nearest junction
  within 150 km (`SNAP_KM`), then the shortest way (A*, bounded by the limit and 50,000 junctions looked on from),
  taken when it is no longer than 2.5 times (`DETOUR`) the leg's great circle, the snaps included; else, under 30 km
  (`CITY_KM`, one city's) and where no layer is installed, the leg's great circle. A hop the network meets on both its
  legs is passed through at its junction (no spike out to the router's GeoIP place). Ways and snaps are cached with
  their graph.
- **The heat**: each stretch a route uses gains its place's traffic once, however often the route goes along it (the
  place's bytes where the capture counted any on the page, else its connections); shared stretches are summed. The
  page gets `globe.heat = [{points: [[lat, lon], ...], w}]` (runs of one weight, the heaviest kept first, 4,000 runs and
  200,000 points at most), `globe.heat_by` and each place's `last`: where its route leaves the network, else its last
  hop, else home. `Routes.onto(..., index=)` adds it (the firewall passes its layers' index); a heat that fails is left
  out and the routes are drawn as before. The routes table's note says so.
- **The drawing** (liminal-globe.js): the heat in a layer of its own over the infrastructure and under the places, on
  the globe's surface, from a mid grey to white (on a light page, grey to the text's colour) and 1 to 3 px by the
  traffic on a log scale, 16 shades, the brightest with a faint glow under them. No lights on the network: a light
  travels each place's last stretch alone, from `last` to it. A page without `heat` keeps the lifted routes and their
  lights. Checked in headless Edge over stand-ins: the heat, an older page, the heat again, none, a light page; nothing
  thrown.
- No layer is installed on this machine yet: until one is, every leg is its great circle, drawn as heat.

## 1.68.1 (2026-11-20)

The globe zooms to 1024x. The user, 2026-11-20: "i need zoom up to 1024x". Static files only: a page shows it once
reloaded, with no app restarted.

- `MAX_ZOOM` 1024 (it was 96): some 30 m a pixel on a globe 520 px high. The wheel and two fingers zoom smoothly; + and
  − step by 1.6, fifteen presses from the whole globe. GSHHG's coasts (about 200 m of detail) and the infrastructure
  layers' lines (a point kept every 0.02 degrees, about 2 km) show as straight runs that close; places and marks keep
  their 1e-5 degrees (about a metre). Checked in headless Edge: zoomed in to 1024x and out again, nothing thrown.

## 1.68.0 (2026-11-20)

Every connection in the hosts database. The user, 2026-11-20: "all connections need to be databased, basically who,
what, when, why,where", and, asked whether to record all the time the platform runs: "Yes, always" (their own
Recording setting, now Always). The connections are still found by the socket table's readings, every 5 s while
recording runs all the time; the subscription to the system's own connection events comes next (the user: "we
should be subscribed to the events instead of polling").

- **`connections`** (hostbook.py): each connection its own row, from the reading that first counts it to the first
  reading without it, where the hosts' rows fold a program's connections to a host and a port into one. Who: the
  program, its path, its process, its user, its service and the service's title. What: the protocol and family, both
  ends, the direction, the service's port, the host's name where the system knows one. When: its start where the
  system says one, first and last seen, when it was gone, the seconds connected (counted as the hosts' are: no sleep,
  only while established). Why (`why_of`): in words, from what this machine knows: which way it goes, the port and
  what this system's services file says it is for, the local network or the internet, the service behind it. Where:
  the place, the network and its owner the GeoIP file gives (a new connection takes its host's place when it is
  written; placing a host places its connections), and the route traced to the host. A connection that began and
  ended between two readings is kept too, under "?". Its id is its key and when it was first counted, so one open
  across a restart goes on in the same row.
- **`routes`**: the route traced to each host (machines/routes.py hands each one over once it is placed): when, whether
  it reached the host, how, every hop with its place, the places on its way. `connections()` hands each connection
  out with its host's route.
- **Bounds**: 500,000 connections at most (about 150 MB), the ones that ended longest ago let go first, none kept 90
  days after it ended; 20,000 routes, none past 30 days. `forget` forgets them with the hosts.
- **`sockets.judge`** says what each row's service port is for (`port_name`, `service_name`: this system's own services
  file, nothing asked of anyone).
- **The Netstat tab**: "Connections recorded", the newest 200, under the hosts database's own table (which counts
  them): began, lasted, gone, who, what, where, why. A tab with the GeoIP file open places the connections recorded
  with no place yet, with the file it has open.

## 1.67.0 (2026-11-20)

Every connection's route on the firewalls' World Wide Web globe. The user, 2026-11-19: "also use traceroute or find
the routes that the traffic is being used", then "no, trace all connections". The firewall plugins' tab draws it as it
is: no plugin and no app changes for it.

- **`netpath.trace`**: a whole route to a public address (`traceable`: never a name, never the local network). On
  Windows an IPv4 route goes through its ICMP API (iphlpapi's IcmpSendEcho: no administrator, no process started),
  every hop of a wave of 16 asked at once, about a second a wave, the next wave only when the address did not answer
  within this one; IPv6, and a Windows whose ICMP API cannot be used, through `tracert -d`; elsewhere through
  `traceroute -n`, else `tracepath -n`. Each hop's address and quickest round trip (`Hop`, `Trace`); `parse_trace`
  reads the three tracers' words.
- **`machines/routes.py`** (`Routes`): while a firewall's World Wide Web tab is shown, the remote address of every
  connection open to the internet waits to be traced, one at a time on one thread, a quarter of a second between two.
  A route is kept an hour in memory (1,024 at most), never on disk, and traced again after that while its connection
  is open. The thread ends once nothing waits or the tab has not been asked for 20 s, and for good on detach or when
  the platform stops.
- **The globe**: a place's line runs from home through the placed hops of the route traced to an address there (`via`
  on the place; the hops at home's place, at the place's own, at the place of the hop before and those the GeoIP file
  does not place are left out), each leg a great circle, a small grey-blue dot at each hop. The tab's new table
  **Routes**: each route's address and place, its hops answered, its way through the places, when it was traced. A
  router's place is where the GeoIP file puts its address, often its network's home rather than the router.
- **The firewall base**: `world()` hands the routes the connections' remote addresses at each ask and puts the routes
  on the page; `world_routes()` and `make_world_routes()` (a subclass's tests hand a stand-in); closed on detach and
  in `app_stopping`.
- **After two independent reviews**: an unreachable ends a route where it was said (a router that passes it no
  further, not reached; the target's own, reached), where it had padded the route to 30 hops; a tracer is killed
  once the tab is left or the routes are closed, and the ICMP path asks no further wave then; a tracer that lists no
  hop hands over to the next and says why; a tracer's silent hops past the last answer are left out, as the ICMP
  path's are; the retired site-local and the reserved ranges have no route; a thread that will not start is asked
  for again; the page gets copies of its places; a platform stopped and started traces anew. On the globe a hop
  within a few kilometres of the one before it makes no leg (it had been drawn round the far side), and a route is
  drawn with 128 points at most. The Routes table is the tab's last, so every table before it keeps its place.
- **Tests**: the suite's guard refuses a real trace (the ICMP probe, the tracers, the routes' thread): a test hands its
  own. The globe's script was loaded in headless Edge over stand-ins, routes through hops among them.

## 1.66.1 (2026-11-19)

The globe's look, as the user asked while looking at the firewalls' World Wide Web tab: "only end points of routes are
colored", "the land borders should be green", "lets use faint grey-green, (matrix green)", "use grey blue for the
routes, hubs, bones, underwater cables". Static files only: a page shows it once reloaded, with no app restarted.

- **Coasts and country borders** are drawn in a faint matrix grey-green (`--globe-land` in `liminal.css`: #3edb65
  on the dark themes, #2e8b57 on the light ones, laid on at 55 % and 30 %), in place of the muted grey.
- **Routes and every infrastructure layer** (data centres, exchange points, landing stations, backbones, submarine
  cables, lines on land) are drawn in grey-blue (`--globe-network`: #8fa3bf, light #5b6f8a), the lights moving along
  the routes too. A kind's colour (allowed in, unanswered in, out) now marks only a route's ends: its place's dot and
  the legend's kinds. The layers are told apart by their marks (circle, square, diamond; line, dashed line).
- A page without the variables draws the same colours (the globe's own fallbacks).

## 1.66.0 (2026-11-19)

The MCP plugin's base, and what the top four inference engines and harnesses stand on. The user, 2026-11-18: "now i
need an MCP plugin for platform, basically a protocol plugin that mediates MCP connections to resources by local AI
agents"; "top 4 inference engines, top 4 agentic harnesses (open source)"; "all platform"; "both linux and windows
compatibility". The plugins themselves are packages of their own, built on this release. liminal-platform 0.34.0
gives the protocol plugins their route and holds who may ask a hook. No plugin API number moves, and a plugin that
says none of the new words is asked as before.

- **Protocol plugins** (`machines/protocol.py`: `ProtocolPlugin`, under `AiPlugin`). The base of a plugin that speaks
  a protocol to the local AI agents on the platform's own port, MCP's first. Its group is "protocol": the platform
  draws it as Protocols, after the harnesses. Its software is its own code, so there is nothing to install. A
  subclass says three things: its protocol (`serve`), how an agent is wired to it (`offer`) and what its grants can
  name (`grantable`). The base gives the rest:
  - The route's hook (`RPC_HOOK`, `rpc`). The platform hands it a request whole; it is never asked by name. The agent
    is found by its bearer token: without a token it knows, the answer is 401. Each agent has a rate (60 a minute by
    default): past it, 429. The token is never handed on to the subclass. A fault in the subclass is a 500 in words.
  - Its agents: at most 16, each named by 1 to 24 lowercase letters and digits, kept through the login as one pair
    (`LIMINAL_AI_<NAME>_CLIENTS`). Each agent's grants are a pair of its own, and a new agent is granted nothing. The
    pairs are read once, when the plugin is attached, and used from memory. A pair changed outside the plugin is not
    used, and its page says so.
  - Tokens are never kept as text. A hand-wired token is shown once (`token_once`, asked twice): only its sha256 and
    its expiry are kept (30 days by default). A launch token is made for the asking plugin's own agent and held in
    memory alone (32 at most). It ends by `end_launch`, by a stop, or when newer ones push it out. Every digest is
    compared with `hmac.compare_digest`.
  - Calls held for your answer on its page (`hold`, `decide`): 4 for one agent and 16 in all. Each ends by your
    answer, by its hold running out (50 s by default), by its request gone, by the agent's cancel or by a stop. A call
    that ends unanswered never runs. A call to be asked twice is shown with its exact arguments, and is never allowed
    for a whole session.
  - The audit: the last 500 calls in memory, their arguments masked and cut; a line for each call in
    `home/logs/calls.log`, with no argument text (moved aside past 1 MB); and a row of the platform's traffic
    (`agent:<name>`). Every secret value the plugin knows is masked. Its Main tab has an Agents table and a Waiting
    for you table, with their forms.
- **Who may ask a hook** (`internal.py`, `apps/asking.py`, `App.present`). Two new words on a plugin's class:
  `PLUGIN_ONLY_HOOKS`, asked only by another plugin through its app, never by a page or a program; and
  `PAGE_ONLY_HOOKS`, asked only from its page, never by another plugin. `internal.plugin_only` and `page_only` read
  them along the class line, and refuse when a word cannot be read. `problems()` names a hook that is not among
  HOOKS, a hook in both words, a service only its page asks and a tab only other plugins ask. The Internal API tab
  tags them: "asked only by other plugins", "asked only from its page". Who asks is handed over in so many words and
  never taken from what a thread inherits: a route sets the page (`asking(PAGE)`), `App.ask` sets the plugin that
  asks, and a job takes its asker where it is started (`handed`). A gated hook asked with no asker is refused in
  words (`AskRefused`, a 403). `App.present(handler)` says whether the person at the browser is shown to be there:
  the login's own proof when it has one, else a signed-in browser; None when the app holds no login.
- **A piped child** (`machines/children.py`: `Piped`), for an MCP server over stdio. Its input and output are pipes,
  and each message is one line (at most 4 MiB: a longer one ends it). What it prints as errors goes into its log,
  the launch's secrets masked. It is started as a Child is: no window, a job object on Windows, a session of its own
  on Linux, its pidfile written. It is stopped in the order MCP's stdio transport gives: its input closed, its grace,
  then ended with what it started (its job on Windows; SIGTERM, then SIGKILL, to its group on Linux). One an earlier
  run left running is ended at its next start. `Child` itself is unchanged.
- **Harnesses** (`machines/harness.py`):
  - A window on Linux too, where the platform has a display (DISPLAY or WAYLAND_DISPLAY; under WSLg the window opens
    on Windows' desktop) and one of TERMINALS is found. They are looked for as files, in this system's own folders
    alone: nothing is started for a status. Each terminal is one whose flag hands the rest of the line over as
    separate words; x-terminal-emulator only when its link leads to one of them. Without them, Open… gives the lines
    to paste, as before.
  - Liminal's MCP, for a harness that offers it (`MCP_OPTION`, `MCP_WIRES`), off unless Use… turns it on. Then the
    MCP plugin is asked how it is reached and for this harness's agent. Each Open… that opens a window asks a token
    for that window alone, and ends it once the window is gone. The token reaches the tool in `LIMINAL_MCP_TOKEN`
    alone, a secret of its launch: never on its command line, in a file or in the lines to paste. Command… gives none.
  - Values a harness would read as more than text are refused: a model's id, an option's text and every value a
    plugin writes into its tool's configuration (`clean_value`) may hold none of `${`, `$(`, `{env:`, `{file:` and
    `${{`, and may not begin with `!`. A plugin adds its tool's own (`Harness.OPENERS`).
  - Two of these reach every harness, as the plan chose: on Linux with a display and a terminal, Open… opens a window
    where it gave lines to paste; and a value holding one of those openers is refused.
- **What a server speaks** (`machines/modelserver.py`). Each `serving` row says which families of OpenAI-compatible
  asks its server answers (`speaks`, of `FAMILIES`: chat, completions, responses, messages, embeddings), so a harness
  that asks one family alone can tell before it starts. It is the plugin's word (`SPEAKS`, chat by default;
  `speaks_of` narrows one instance), never asked of the server.
- **A private Node.js and npm** (`machines/node.py`, lifted from plugin-platform-continue 0.1.0), for Pi, Cline, the
  MCP catalogue's Node.js servers and Continue. Each plugin brings its own Node.js (its line, 24, from the archive it
  pins). npm is run by its whole path, always with `--ignore-scripts --no-audit --no-fund --no-update-notifier`, and
  with none of the user's npm or Node.js settings. The top package's sha512 is checked against the plugin's pin
  before anything is put in use; its dependencies are checked against the registry's own sums alone, and the page
  says so. The lock npm wrote is kept, so a repair installs the same tree again with `npm ci`.
- **Hugging Face's cache and its hf command** (`machines/hub.py`, lifted from plugin-platform-vllm 0.1.0), for vLLM and
  LMDeploy: the cache read from its folders, a download's progress, a delete inside the plugin's own folder, what the
  Hub says of a model (its licence, whether it is gated, its files and its size) and hf's dry run. The Hub's address
  is each plugin's.
- **The frame**:
  - `web.Server`, the apps' server, whose port is its own on every system. On Windows it sets SO_EXCLUSIVEADDRUSE
    before its bind, so a second server can no longer share a port an app serves; elsewhere it keeps SO_REUSEADDR,
    and it never sets SO_REUSEPORT. `App.start` uses it.
  - `web.send_json` sends a 202 or a 204 whose data is None with no body: MCP's "202 Accepted with no body".
  - Connections draws an AI agent that asks through the MCP plugin as a caller (`agent:<name>`).
  - `API_KINDS` gains "rpc": JSON-RPC over HTTP or a program's standard input and output.
  - Six makers' marks in `ui/static/icons.js`, drawn anew in the set's line: lmdeploy, codexcli (Codex's own mark,
    not the OpenAI knot), pi, cline, goose, mcp.
- `machines/ai.py`: `Installed.how` "part", said as "{title} {version}: part of this plugin, nothing to install";
  Install… and Uninstall… refuse it in words. `machines/plugin.py`: the group "protocol".
- Not in this release: the frame headers that stop another site framing a page (frame-ancestors, X-Frame-Options).
  They change every answer of every app, so they are put to you first.
- **Tests**: test_protocol, test_asking, test_internal_words, test_node, test_hub, test_web and test_ai_release (the
  real protocol base, a harness and the frame on one app, with no stand-in between them); new tests in
  test_children, test_harness, test_modelserver, test_traffic, test_source_apis and test_icons. All are on stand-ins
  under the shared `no_outside` guard. The one real socket is test_web's: a server on 127.0.0.1, port 0, on a thread.
  Each piece was reviewed, and then the whole: every finding was reproduced first and fixed with a test that fails
  without the fix.
- **A write nested too deep is answered** (every app's frame, `App`'s write handler): a body nested deeper than
  Python's JSON reader recurses (100,000 brackets each way, 200 KB) raised RecursionError, which the frame did not
  catch, so the write got no answer at all and its thread printed a traceback. It is answered 400, "the body is not
  JSON", like any body that is not JSON, and the next request is answered as before. Only a page or program on this
  machine with the app's write header could send one. Found by the platform's review of the MCP route; test_apps
  holds it, with the body made in the test.

## 1.65.1 (2026-11-19)

The globe zooms to 96x, and draws backbone networks. The user, 2026-11-19: "i need to zoom in a few more times maybe
96x"; "also on the firewall theres no real ibone or major hub s drawn on the map, data centers in the world (dataset)
and major network 'bones' need to be displayed on the map"; "also underwater lines". And, 2026-11-16: "the firewall
globe should instead of exchanges, have all the backbones,ibones, major internet infrastructure, (as many as possible)
datacenter locations." plugin-platform-firewall-windows 0.7.1 and plugin-platform-firewall-linux 0.9.1 name the new
data set and need this release. liminal-platform 0.33.0 draws the new layers as it is. The plugin API stays 2.4.

- **The globe zooms to 96x** (`ui/static/liminal-globe.js`: MAX_ZOOM 96, was 12). The wheel, a pinch, two fingers,
  + and − all stop there, and the words say "96×". Past 12x it draws Natural Earth's 1:10m map. Past 24x it draws
  GSHHG's coasts and borders, points some 200 m apart: about 300 m a pixel at 96x on a globe 520 px high. The land
  is still filled from the 1:10m map, since GSHHG's tiles are lines: the fill is within a few pixels of GSHHG's coast
  in most places, further off in fjords and skerries, and small islands and lakes are outlined only.
- **Only what is on the canvas is asked for and drawn.** GSHHG's coasts come in tiles of 10 degrees. Only the tiles
  on the canvas are asked for, the nearest the middle first, each once, four at a time, and none while the globe
  glides. A tile that fails is not asked again for a minute. At most 120 tiles and 1,000,000 points are kept (some
  12 MB), and never more are picked than are kept. The least lately drawn go first, and all go with the last globe.
  The map's own coasts and borders are drawn under the tiles until every tile on the canvas is in. Lines are kept in
  pieces of 128 points; a piece out of sight is skipped, and a run of points off the canvas is cut short. A drag
  costs some 5 ms a move at 96x and 3 ms at 10x, where 1.65.0's script took 49 ms at 10x (headless Edge, over
  Bergen). The view's key is kept to 1e-5 degrees, so a cached layer stays on its routes at 96x.
- **GSHHG is credited** over the map while its tiles are drawn: "Coasts and borders: GSHHG 2.3.7 (LGPL-3.0)".
- **Two maps ship with the library** (`ui/static/vendor/world/`). They are the charts app's own copies, as its
  repository holds them, copied from this PC's disk: nothing was downloaded. `VERSION` gives each file's size and
  sha256.
  - `countries-10m.json`: world-atlas 2.0.2's 1:10m map (ISC), Natural Earth's data (public domain), 3,661,071 bytes.
  - `coast-h/`: GSHHG 2.3.7's high resolution (Wessel and Smith), under the LGPL-3.0: 433 tiles (8,730,088 bytes)
    and `index.json` (25,542 bytes), built by the charts' `tools/build_coastlines.py`. GSHHG's `LICENSE.TXT` and
    `COPYING.LESSERv3` come with them, and `COPYINGv3`: the GPL-3.0's words, which the LGPL-3.0 builds on (the Free
    Software Foundation's text, from this PC's disk).
  - Together they add 12,460,853 bytes (about 12.5 MB) to the package. `pyproject.toml` takes
    `ui/static/vendor/world/coast-h/*` as package data. `.gitattributes` keeps `vendor/**` byte for byte and takes no
    blank of theirs for an error (`-text -whitespace`).
- **A fourth data-set format, `gml`** (`machines/infrastructure.py`): maps of networks in GML, in a tar archive,
  gzipped or not, or one alone. It is for the Internet Topology Zoo's maps. The answer is unpacked in memory only and
  never written out. Of each network, its newest map is drawn, from 2000 on. Its own points of presence with a place
  go to a new layer, `pops`. Each link between two of them goes to a new layer, `backbones`, drawn as the great circle
  between its ends. Both layers' titles say "about 2010-2011". The job's log says how many maps were read, how many
  networks drawn, and which maps were left out and why. `LAYERS` holds 8 now, the globe's MAX_LAYERS.
- **The gml format is bounded.** At most 32 MB unpacked (MAX_UNPACKED), 2,000 files in an archive (MAX_MAPS), 4 MB a
  map (MAX_MAP), 100,000 nodes or edges a map (GML_ITEMS), lists 16 deep (GML_DEPTH). A gzip member is fed to zlib in
  pieces, so many members cost no more than their size (320,000 members: 0.21 s). An archive's maps count against
  32 MB by the sizes they say, before each is read, so a sparse file's zeros count too. An archive whose headers chain
  too deep is refused in words. A map holding a number too long to read is left out and said; the others are drawn.
- The infrastructure table's note names backbones and their points of presence. Three new reasons count what a map
  leaves out: a point with no place, a point outside its network, a link between points not drawn.
- **The data sets the firewall plugins name** (this library names no outside host): the Internet Topology Zoo's
  261 maps of networks, about 2010-2011 (CC BY 4.0, 348,613 bytes), new. OpenStreetMap's submarine cables of all
  eight telecom categories (ODbL 1.0, about 3 MB), now in both plugins. OpenStreetMap's lines on land without those on
  power poles (ODbL 1.0, about 15 MB, was 20 MB). Wikidata's data centres with their subclasses (CC0, about 0.2 MB).
- Left out, and said. No free map of today's backbone fibre routes exists: operators keep them private or sell
  them, so the backbones are the Topology Zoo's logical links. No free world map of undersea cable routes is as
  complete as TeleGeography's, which is sold: OpenStreetMap's are mostly coastal pieces. Wikipedia's list of exchange
  points (CC BY-SA 4.0) and NOAA's cables in US waters (CC0) each need more than one request: not yet. PeeringDB, PCH,
  IXPDB, CAIDA, TeleGeography and the ITU are not free-licensed, and the World Bank's CC BY copies rest on PCH's and
  TeleGeography's data. If "underwater lines" meant sea depths, Natural Earth's bathymetry (public domain) could draw
  them: not done.
- **Tests**: test_ui_globe.py (40: the zoom to 96x, the 1:10m map past 12x, the tiles picked nearest first and no more
  than are kept, every tile read whole, pieces out of sight, the cut pen, precision at 96x, the GSHHG credit, the
  vendored files and their licences); test_infrastructure.py (41: maps of networks read into backbones and points of
  presence, the GML reader, answers refused in words, the bounds above); test_netstat.py follows the format's words.

## 1.65.0 (2026-11-19)

The firewalls' Netstat tab, the hosts database, and the globe's filters and internet infrastructure. The user,
2026-11-16: "the firewall app should have a 'netstat' like interface for looking at active ports and what apps they are
attached to, and the hosts that they connect to across the lan or wan. the firewall app should also have a globe that
can be zoomed and rotated and geoip'd hosts are databased for the apps they talk to, the time they are connected to
*this *computer"; "the globe-firewall should allow filtering, so i can view apps connected to hosts all across the
globe, or ports talking to all hosts. The globe should have the same kind of geography associated with the exchanges
globe, but the firewall globe should instead of exchanges, have all the backbones,ibones, major internet
infrastructure, (as many as possible) datacenter locations." All of it is the Firewall base's, so both firewall plugins
have it: plugin-platform-firewall-windows 0.7.0 and plugin-platform-firewall-linux 0.9.0 name the data sets the globe
draws, and liminal-platform 0.33.0 gives the globe its way to load them. The plugin API stays 2.4.

- **The socket table** (`sockets.py`). `read` is this system's own socket table with the program behind each socket,
  asked of the system itself: no capture, no administrator and no password, no process started, no window, no name
  looked up, nothing sent anywhere. On Windows, IP Helper's TCP and UDP tables in their OWNER_MODULE class, one
  snapshot of the processes and the list of services, by documented calls alone (`WINDOWS_CALLS`); on Linux,
  /proc/net/tcp, tcp6, udp and udp6, and /proc/<pid>/fd for the account's own processes (`LINUX_FILES`). What a row
  could not read is said in it, in words (`unread`), never guessed. `judge` says where each remote host is (this
  machine, the local network or the internet), which way the connection goes, which port is the service's, an
  internet host's place (from a lookup the caller gives) and its name in the system's own hosts file; `under_wsl` what
  running inside a WSL distribution changes. A reading says which tables it read whole and whether it was cut
  (MAX_ROWS, 20,000 rows), carries a clock that leaves sleep out (`awake`), and is shared by every ask for 2.5 s.
- **The hosts database** (`hostbook.py`): one small SQLite file for each system on its own disk (the data folder's
  `hosts/hosts.db`; nothing is made, read or written on another system's drive), at most 50,000 rows (about 13 MB
  with ordinary values), the hosts longest unseen pruned first. For each program and remote host, with the protocol,
  the service's port and the direction: the program's path and service, whether the host is on the local network or
  the internet, its name where the system knows one, the first and the last time seen, the time connected to this
  machine, how many connections, and its GeoIP place. Time is counted only while a connection is established and the
  system awake (a night asleep is no time connected, a restart adds nothing), the open connections are kept in the
  file so that a restart goes on where it stopped, and a connection that began and ended between two readings is
  counted once under the program not named. This machine's own connections are never kept, and a local host is never
  placed. `book` hands out one database for a path in a process, so two views never count twice. A file SQLite finds
  damaged is set aside and recording starts anew; `forget` leaves nothing of what it removed in the file. Off Windows
  the folder is made 0700 and the file 0600.
- **The Netstat tab** (`machines/netstat.py`, `NetstatView`): the connections, each with its program, pid and service,
  the remote host and port, whether that host is this machine's, the local network's or the internet's, its name or
  its GeoIP place, its state, since when and how long it has been up where the system says; the listening ports, the
  four Liminal apps' pages named; the hosts database with its two forms, Recording and Forget (asked twice). Recording
  is a setting kept through the login (`LIMINAL_HOSTS_RECORDING`): `shown`, the default, records only while this
  plugin's Netstat or World Wide Web tab is shown, at their asks, the file let go after each; `always` records all the
  time the platform runs, a reading every 5 s on a thread of its own (`<name>-hosts`), never in a one-shot app, on a
  machine the plugin is not for or on another system's drive, and ended when the plugin is detached, when the platform
  stops and when the setting is set back. The page says that a program run by an interpreter shows as the
  interpreter.
- **The globe's filters**: the World Wide Web tab's globe shows the traffic watched now or the hosts recorded, the
  hosts filtered by program (its hosts across the globe), by port (every host on it), by direction and by when they
  were last seen (the last hour, 24 hours, 7 days or 30 days). The eight programs and the eight ports with the most
  hosts are offered right under the globe, with Every program and Every port; Programs, Ports and Hosts tables
  below. The hosts are grouped by point in the database's own query, and the page is made again at most every 10 s
  unless a choice changed; the GeoIP file is opened for them only while a host needs a place.
- **Internet infrastructure** (`machines/infrastructure.py`). A firewall plugin names its data sets
  (`INFRASTRUCTURE`: plain dicts read by `DataSet.of`, so the address, the query, the licence and the credit are the
  plugin's, and no outside host is named here). Three formats are read: an Overpass answer (OpenStreetMap's features by
  their tags), a SPARQL answer (Wikidata's items by their kind) and a GeoJSON FeatureCollection of lines (a WFS's cable
  routes, asked for longitude first). Only free-licensed data: its licence's words are shown whole first and accepted
  in a second confirmation, and its credit is drawn wherever its features are. A download is a job on the user's word
  that Cancel stops: one https request, whose User-Agent is the plugin's name and version and nothing of the user's or
  the machine's, on a thread of its own under one deadline of 10 minutes, a busy server asked once more a minute
  later; at most 32 MB is read, 20,000 points and 400,000 line vertices kept a layer. Each data set is kept in the
  data folder's `infrastructure/`, packed, and read back by layer (exchange points, data centres, cable landing
  stations, ground stations and teleports, submarine cables, telecom lines on land); a download that fails leaves the
  older file as it was.
- **The Firewall base** (`machines/firewall.py`): the Netstat tab after World Wide Web, asked every 3 s while it is
  shown; ten hooks (`netstat`, a read; `hosts_recording` and `hosts_forget`; `world_show`, `world_direction`,
  `world_within` and `world_pick`; `world_layer`, a read; `world_layer_get`, a job that can be cancelled;
  `world_layer_remove`); `INFRASTRUCTURE`; the key `LIMINAL_HOSTS_RECORDING`; and for a subclass `netstat_view`,
  `make_netstat_view` and `netstat_listeners`. Each ask of the World Wide Web tab reads the socket table for the hosts
  database too. On a machine the plugin is not for, every one of these hooks refuses in words before any view is
  made: nothing is read, recorded, kept, forgotten or removed there.
- **The globe** (`ui/static/liminal-globe.js`): `load`, the page's way to a layer's geometry, and `key`, under which
  the layers' switches are remembered in this browser. The layers are drawn where the exchanges globe draws its
  exchanges, with its marks, clusters and name boxes, the equator stressed; each layer is a button in the legend and
  its credit stands beside the places' attribution. A place of the hosts recorded says its hosts, the programs that
  talked to them and the time connected; `showing` says the filter in words.
- `machines/world.py`: the GeoIP file's waiting loop lifted into `run_download`, which a data set's download shares
  (the GeoIP file's install is as it was); `fetch_url` takes the request's `agent`; `WorldView.rest`. `apps/tabs.py`
  names the globe's new keys and the flows' (`since`, `state`, `unread`, the direction `local`; Flagged only only
  where a page's filters name it).
- Left out of this version, and said: day and night on the globe and the sun's mark; PeeringDB, root-server sites and
  cloud regions (not free-licensed, or no licence stated); a Netstat row setting the globe's filter.
- **Tests**: test_sockets_windows, test_sockets_linux and test_sockets_judge (the ctypes layouts' sizes and offsets
  held on both systems), test_hostbook, test_infrastructure, test_netstat, and the globe's in test_ui_globe, on
  stand-ins. tests/conftest.py's autouse `no_real_hosts` beside `no_outside`: in every test the recording setting is
  `shown`, the socket table's reader refuses, and the hosts database and the layers are in the test's own folder. A
  firewall plugin's suite from before plugin-platform-firewall-windows 0.7.0 and plugin-platform-firewall-linux 0.9.0
  has no such guard: run against this library it reads the machine's real socket table, so it is not run on it.
- **A port checked twice in a minute on Linux** (`ports.Listener`): the listener closes each connection it accepts
  before the other side does, so this machine's side of it lingers on the port for about a minute (TIME_WAIT). Linux
  refused to listen on that port again meanwhile ("Address already in use"), so a second "listen on the port" check
  said the port was taken. The listener now sets SO_REUSEADDR on Linux alone, where it never lets two listeners share
  a port; Windows keeps SO_EXCLUSIVEADDRUSE. Found as a test failing now and then in Ubuntu (the other session's
  report); a new test forces the order and failed 3 runs of 3 there without the fix, 20 of 20 passing with it.

## 1.64.1 (2026-11-19)

An empty span is a finding only with evidence, like a hole (the user, 2026-11-19, asked whether the sweep should stop
flagging spans that are empty only because the ticker did not exist yet: "Yes, fix it"). The first sweep of the real
data, the morning 1.64.0 landed, went over 3,148 series and kept 56 findings, every one of the same kind: a span the
coverage ledger holds that has no bar in it, on Alpaca, each the time before a company took its ticker (companies
that came to market through a merger). 1.64.0 took the ledger's word for evidence and would have asked the feed for
each again. The plan's rule is that a feed is asked again only with evidence.

- **The sweep** (`auditing.Sweep._days`): a held span with no bar at all is kept as an empty span only when something
  says bars should be there: the series' own daily bars with volume (its finer bars, for a missing daily span),
  another feed of the same market holding bars there, its ticks, or a pull that was cut off over it. Without that it
  is no finding: the ledger holds the time before a ticker existed, and rightly nothing is there.
- **What 1.64.0 kept on the ledger's word** (`Sweep._ledger_only`, at the start of every run): judged again by that
  rule. One that something speaks for stays, now saying what; the others are closed, with why.
- **Never asked on that word** (`auditing.repulls`): a feed's run does not ask again for an empty span whose only
  evidence is the ledger's, from its next run on, before any sweep has judged it.
- Nothing stored is touched by any of this, and no coverage: findings only.

## 1.64.0 (2026-11-18)

The fetch cache, the auditors, and the auditors' plugin (plugin API 2.4). The user, 2026-11-15: "when the integrator
goes to a source and pulls the data, make sure that the data is stored in a temporary cache (not on ram), until it can
be read in to the symbol database. leave the data in cache until an auditor goes over the symbol and checks the data
bit by bit to ensure it was copied successfully, auditors should run if a symbol is updated, or periodically"; "make
sure that auditing goes over all symbols to look for consistency issues or broken connections that fragmented data";
"For the integrator, there needs to be a plugin called auditor and it will manage the configuration of auditing data";
and 2026-11-18: "an auditor plugin, for auditing sources and maintaining the integrity of the feeds; for the
integrator". liminal-integrator 1.13.0 runs the auditors and answers their page, plugin-integrator-auditor 0.1.0 holds
their options, and the charts' Plugins view draws the page.

- **What a feed is asked for is on disk before the database has it** (`spool.py`, `storage/pulls.py`). One thing asked
  of a feed is a pull (its kinds: bars, future, market_day, grouped_day, download, recheck), with a folder of its own
  beside the main file, `cache/<feed>/<pull>/`. While one is open, every good answer of the feed's HTTP client goes
  into it as it arrives (gzip, with the sha256 of the body as received; a real `requests` session is read in pieces,
  never whole in memory first) and is read back from there; and every bar write (`upsert_bars`, `save_grouped_day`,
  `save_market_day`) writes its rows to a rows file first and loads the database from that file read back. What
  reaches the database is what the cache holds. Only 2xx bodies are kept, and an answer is recorded by its path, never
  its query (a key can be a query parameter). A pull knows whether its pages ended or were cut off (a stop, an error,
  a crash). Its ledger is three new tables of the main file, made when it is opened: `pulls`, `pull_files`,
  `audit_findings`. A pull that asked and got nothing to store leaves nothing behind.
- **Where nothing changes**: outside a pull (the live recorder's writes), in a store in memory, in a process that
  reads only, and with `LIMINAL_FETCH_CACHE=off`, everything is written as before; with the switch off a feed's run
  neither settles nor audits what an earlier one left (the auditors' own process takes it).
- **The copy audit, bit by bit** (`auditing.audit_pull`, `audit_pulls`). A closed pull's rows files are read back, each
  held against the sha256 kept when it was written, and their rows compared with the feed's `bars` inside SQLite,
  every key and every value, by the comparison the write itself uses (`IS`). A bar stored as the file has it passes.
  One a later write replaced passes only when the version the file holds is the one kept as replaced
  (`bar_revisions`, replaced at or after the file was stored). A bar of the file that is not stored is put in from
  the file (never one moved out as another instrument's: `archived_bars`), unless the policy says to flag only. A bar
  stored with other values is a finding: nothing stored is overwritten, coverage is never withdrawn, and the feed is
  asked for it again. A pull that passes has its files removed, or kept the days the policy says; one with a finding
  keeps them as its evidence. What it proves is that the load from the cache was exact, not that the feed's data is
  right: the second-feed audit (`audit.py`) and the sweep look at that.
- **The ledger is no history.** A pull that passed and of which nothing is kept is counted (`cache_verified`: pulls,
  files, bars and bytes verified, today and in all) and forgotten at once: a feed updated all day makes tens of
  thousands of pulls a day, and the main file holds only what is on disk and what is still to be judged. One that was
  cut off stays until the sweep has seen its span held, or a week; its finding is then judged by the span kept with
  the finding itself.
- **One thread of one process at a time audits or recovers a feed's cache** (the claim `cache:<feed>`, and among a
  process's own threads its place in `auditing._held_here`): a feed's run auditing the pull it just closed, the
  auditors' process and a run at the cap never read and remove the same files at once. A pull whose feed is being
  audited elsewhere is left to that process, and one audited meanwhile is not audited twice. A claim the database
  would not take back just then is owed and given back at the next chance; what the audit found stands either way.
- **When**: as each pull closes and after a symbol's fetch, the symbol still claimed (`Audit when a symbol is
  updated`); before a run asks anything, for what earlier runs left (`Collector._settle_cache`, a minute at most); and
  in the sweep.
- **What a crash left** (`auditing.recover`): a pull left open by a process that is gone is closed as cut; a rows file
  written and never loaded is loaded then, without asking the feed again, and its span recorded as held. A file
  loaded late is the answer of the moment it was written: it puts in what is not stored and replaces only what was
  stored before it; a bar stored since (the live recorder's, a later run's) stays, a bar moved out as another
  instrument's is not brought back, and its audit takes a bar stored since for the newer word, not for a difference.
  A pull open in this process, on whatever thread, is never taken for a dead run's (`pulls.live`): it is live until
  its ledger says how it ended.
- **The cap** (`auditing.room`, `Pull.room`): unverified cache at its cap makes a new pull wait: what waits is audited
  at once, and if that frees too little the run stops without a strike against the feed (`spool.CacheFull`). It is
  looked at inside a pull too, each time the pull has written 64 MB more, before a page is written and before the
  HTTP client asks for the next: a long gap ends at the cap as a cut pull, what it loaded is audited and its files
  go, and the next run goes on from there. Unverified data is never deleted; files kept as a finding's evidence do
  not count toward the cap. A process that caches nothing keeps no cap, whatever an earlier run left on disk.
- **When the cache itself fails** (`spool.CacheFailed`: the disk, a path, or its ledger in a database busy past its
  wait): the run stops without a strike, this machine's fault and not the feed's; nothing is stored that the cache
  does not know of, and an answer still on the wire is let go. What ended a pull is what its caller hears: a rate
  limit's strike is never replaced by the ledger's own trouble. Why a pull was cut is kept without the query of any
  address (the HTTP library's errors repeat the whole address, and a key may be in a query).
- **Files that cannot be removed** (on Windows, one another program holds open) are not said to be: the pull stays in
  the ledger with them, and `auditing.tidy` tries again. A feed's run tidies the cache before it asks anything, so
  kept files go when their days are over with the sweep off, too. A pull whose audit fails holds up no other,
  however many fail; a database that is busy ends the pass at once.
- **The sweep** (`auditing.Sweep`): every watched series of every feed in turn, from where the last run stopped, for
  the minutes the policy gives a run, each under its symbol's claim. A series' visit audits what waits of it in the
  cache; keeps a cut-off pull as a finding until the span it asked is held; and, for each frame the feed sends
  (second, minute, day), looks for every session day older than three days inside the spans the coverage ledger says
  were downloaded. A day without bars is a hole only with evidence that bars should be there: the series' own daily
  bar with volume, its own finer bars, another feed of the same market, its ticks, or a cut-off pull over it. A held
  span with no bars at all is an empty span. Each round also reads one month of each series whole and puts it to
  `sources/data.py`'s rules (`integrity`, `assess`: called from here for the first time); what a storage rule catches
  (duplicate, malformed, missing, out of session) is a finding. A finding's life: open, asked, then closed (the bars
  came) or absent (asked for and confirmed not there: remembered, not asked again).
- **Re-pulls** (`auditing.repulls`, `Collector._repull`): a feed's run asks again for what the auditors found missing
  or differing of the symbol it is on, a few spans a run (the policy's `Re-pulls per sweep`), inside its request
  budget like any other ask.
- **An audit asked for** (`storage/requests.py`): a request of the new kind `audit` (`AUDIT`), for a symbol, for every
  series in turn (`EVERYTHING`, "*") or for what waits in the cache (`WAITING`). It never merges with a symbol's fetch
  request.
- **The auditors' plugin** (`auditing.AuditorPlugin`, an `IntegratorPlugin`; `AUDITOR` in its module;
  `registry.auditors()` and `auditor()`, one for an app; plugin API 2.4). It holds the options and nothing else:
  audit when a symbol is updated (on, off), sweep every (24h, 6h, 7d, off), minutes per sweep run (10, 5, 30, 60), on
  a mismatch (repair, flag), keep verified payloads (0, 1, 7, 30 days), cache cap (20, 5, 50, 100 GB), re-pulls per
  sweep (5, 0, 20). Its `settings` are the auditors' `Policy` (`Settings.plugin("auditor")`); a value that is none of
  an option's choices is a `ConfigError` naming them. The auditors are the library's and run without the plugin, on
  the same defaults, so auditing is never off because a package is missing. A command sets its process's policy once
  it knows its settings (`auditing.set_policy(auditing.policy_of(settings))`).
- **For the page** (`auditing.overview`): the policy, the cache by state and size against its cap, the last sweep and
  where the round stands, and the findings.
- **For a plugin, nothing has to change.** A plugin written for 2.0 to 2.3 loads unchanged and no plugin's floor
  moves. A feed's source is unchanged too: the cache sits in the HTTP client and in the store's write functions.
- The open pull is each thread's own (`spool.current`, a `threading.local`): a feed's run on another thread does not
  write into it.
- What "a later write" is rests on the moment each write was stored under, this machine's clock: a clock set back
  between a write and the one that rightly replaced it can make the replacement look like a difference. The cost is
  a finding and one more ask of the feed, never a change to what is stored.
- An independent review of the write path (2026-11-18, in two passes) found the late load replacing newer bars, two
  processes, then two threads of one, able to audit one pull at once, the cap kept with the cache off and not kept
  inside a pull, a ledger's failure taken for a crash, and files said removed that were not: each is fixed above,
  with a test that fails without its fix.
- 102 new tests (`tests/test_fetch_cache.py`, `tests/test_auditors.py`): no process started and no network.

## 1.63.0 (2026-11-18)

An External API tab and an Internal API tab for every plugin and every app. The user, 2026-11-16: "for all apps, and
all plugins, there should be an external api tab, and an internal api tab, the internal api is for interfaces the
plugin shares with the rest of the app, the external should be all the SDKs/APIs the plugin associates with"; and
2026-11-17: "a second tab for all plugins which describe the internal API like structure that the app code can work
with", "all plugins all apps", "all plugins are middleware", "even for other plugins", "and then the app object code".
The External API tab is the API tab's cards, as they were: the SDKs, APIs, commands and data a plugin or an app
associates with. The Internal API tab is what it shares with the rest of the app, made from the object itself so that
it cannot go stale: for a plugin, the middleware it is (its base, and so the standard interface it implements, then
its own hooks, and who uses each); for an app, what its code calls on its plugins and what it offers them. The library
gives both to every app and every plugin; liminal-platform 0.32.0 draws them for its plugins and for itself, and the
charts, the integrator and the login take them up in releases of their own.

- **For a plugin, nothing has to change.** The plugin API stays 2.3 and no plugin's floor moves. A plugin that says
  nothing new has both tabs all the same, each hook of its own listed as a change until it says it only reads. What
  it may say, all optional, are plain tuples of words on its class, read by name (`sources/plugin.py`, on `Plugin`):
  `READ_HOOKS` (its hooks that only read, beside its bases'), `SERVICE_HOOKS` (those other plugins ask through the
  app), `ASKS` (`(plugin, hook[, why])`, the plugin `""` for whichever offers the hook), `KEEPS` (`(variable, about)`:
  what it keeps through its login beside its keys; a property where the variable is named after the plugin) and
  `INTERNAL_NOTES` (a few lines of at most 400 characters). The rule a read is held to: it changes nothing here, at a
  provider or in what is kept through the login; it may run a command that reads and ends, ask a provider without
  spending its requests or quota, or change only what its page shows until the app restarts. A hook that spends them
  (a scan, a publisher's `read`), costs money, starts a program that keeps running, opens a listener, takes an
  `accept_*` argument or is one of its JOB_HOOKS is not one. liminal-platform 0.32.0 asks a read as one (`reads_of`):
  noted so in who talks to whom and kept out of its log. A package's own test holds it to its words:
  `pytest.importorskip("liminal_libs.internal")`, then `assert internal.problems(PLUGIN) == []`.
- **What the bases say**, for every plugin built on them. READ_HOOKS on `FeedPlugin` (every hook but its scan),
  `PublisherPlugin` (`moments`, `calendar`), `AssistantPlugin` (`build`), `MachinePlugin` (`present`, `status`,
  `instances`), `Firewall` (`wanted`), `Admin` (`processes`), `WslDistribution` (`check`, `services`),
  `DatabasePlugin` (`builtin`, `probe`, as agreed with the session of that file), `AiPlugin` (`refresh`), `ModelServer`
  (`choose`, `log_of`, `models`, `serving` and `models_of`, the last two its SERVICE_HOOKS) and `Harness` (`command`,
  `ask_models`). A harness asks every model server's `serving` and an instance's `models_of`, a model server the
  others' `serving` (for a port). `KEEPS`: a firewall's groups, a model server's instances, what a harness's Use...
  keeps. `INTERNAL_NOTES`: a WSL plugin's rename of its install kept as its DISTRIBUTION_VAR, a model server's keys
  each a secret pair of its own, the server's key a harness reads to open a window. Docstrings of their own for
  `Firewall.rename_label` and `status`, and for `WslDistribution`'s `present`, `status`, `run` and `instances`: base
  hooks every firewall and WSL plugin shows.
- **The cards without the registry** (`liminal_libs/apis.py`): the External API's module (`Api`, `Area`, `Call`,
  `Link`, `as_dicts`, `facts_of`, `problems`, `dead_links` and the rest) lifted out of `sources/apis.py` unchanged, into
  a module of the standard library alone, so an app that holds no plugin (the login, the charts' front) says what it
  associates with without loading the registry, pandas or numpy. `sources/apis.py` imports every name back, the same
  objects: no plugin changes an import.
- **A plugin's Internal API** (`liminal_libs/internal.py`, the standard library alone). `internal_of(plugin, ...)`
  reads it as middleware: what it sits on (its `apis`), the library class it is built on and that class's line up to
  `Plugin` (`builtOn`, `chain`), and so the standard interface it implements, each base's HOOKS a layer, nearest first
  (`standard`). Then each hook, the standard ones first and its own after them: its arguments, its docstring's first
  sentence and the whole of it, the layer naming it, whose code answers it (its own, a library class's or the
  contract's default), whether it only reads, is a job (and can be cancelled), a tab's page or asked twice (its
  `accept_*` arguments), and who uses it here: the app's code (in the app's words), other plugins (its SERVICE_HOOKS,
  with the plugins whose ASKS name it), both, or whoever asks it by name. Then how the app is asked for it, what it
  asks of the others (with what each finds here), the settings it reads and keeps through the login, what the app
  reads of it by name, its tabs, its steps and its notes. Nothing of a plugin is called or evaluated: its hooks are
  looked up as they are declared (a property is never read), only its declared words, `keys`, `plan_vars`, `options`
  and `apis` are read, each in its own try, and the answer is plain JSON. Beside it: `problems(plugin)`; `reads_of`
  (what an app asks as reads: never a job, never a read that takes an `accept_*` argument); `answered_by`, the
  contract's rule of whose code answers a hook, which `Plugin.gives` now asks, so that `interface()`, the frame's
  `ask`, the tab and `App.askable` follow one rule; `answers`, `declared`, `kind_of`, `tabs_key`, `line_of`, `doc_of`
  and `args_of`.
- **An app's Internal API** (`app_internal`), its object code's side: what it calls and reads on its plugins of each
  kind (`App.CALLS`, `App.ATTRIBUTES`) and the words it is asked in; what it offers them and other apps (`interface()`'s
  eight methods, the login it lends, and for code `plugin_internal`, `internal` and `own_apis`); its routes (its own,
  then the frame's: `FRAME_ROUTES`, and `LOGIN_ROUTES` while it inherits a login); the login it includes, with the
  switch that turns it off; the apps it links and its plugins. `literals_in` and `route_problems` hold a table of
  routes to the code that answers them (a test's).
- **The frame** (`apps/app.py`): `GET /api/app/apis` answers an app's own two views (`app`, `internal`, `apis`,
  `apiFacts`), and with `?plugin=NAME` an attached plugin's (404 for any other name), so that every app gives its
  plugins' structure to code with no code of its own. New on `App`: `apis`, `ROUTES`, `LINKED`, `CALLS`, `ATTRIBUTES`
  and `INTERNAL_NOTES`; `api_facts`, `routes`, `askable` (read as declared: nothing evaluated), `known_plugins`,
  `call_words`, `plugin_internal` (kept per object and per tabs asked, `KEPT_INTERNAL` at the most), `internal` and
  `own_apis`. `interface()` and `GET /api/plugins` are unchanged.
- **The drawing** (`ui/static/internal.js`): `LiminalInternal.html(d, opts)` for a plugin, a list of them (a plugin of
  several feeds) or an app; `tabs(list, shown, label)` for a page with no tabs of its own; `style()`, its own styles on
  the themes' variables, so that a page without liminal.css or apis.js draws it alike; `KINDS`. A plugin's tab leads
  with what kind of middleware it is and how it is called, then its base's standard interface layer by layer, then its
  own hooks, each saying who uses it. It asks nothing of any server, and what was opened is kept in this browser under
  `liminal:internal:folds` (600 at the most). `apps/tabs.py`: a plugin's page has Main, External API and Internal API,
  and the page's own ids, whatever their case, are main, external, internal and api (an old `#name/api` opens External
  API).
- **Tests**: test_apis_lift, test_contract_words (the whole library imported, every base with HOOKS held to the
  words), test_internal, test_internal_app, test_ui_internal and test_ai_internal (a harness's asks find the model
  servers, a model server's `serving` and `models_of` name who asks them, and what each keeps), on stand-ins, under
  1.62.0's `no_outside` guard.

## 1.62.0 (2026-11-18)

The base under six AI plugins, and root access for the Linux plugins. The user, 2026-11-16: "claude i need 3 plugins
for inference serving local models on the platform, :: lama.cpp, ollama and vLLM, i also need 3 harness plugins for the
platform :: OpenCode, Aider, and Continue"; "they will be classified as AI plugins"; "the plugins manage the services,
the app can be started @ boot like a service, ports can be configured via the plugin, the plugin should report
conflicts". And 2026-11-17, of the Linux firewall that could not be read inside WSL: "the plugin needs to be able to
handle permissions if required"; asked how a password is typed, "A field on its page"; "(enable / disable)", "but
only if required". The six plugins themselves are packages of their own, built on this release.

- **What every kind of instance shares** (`liminal_libs/instances.py`, plain: the standard library and `layout`):
  the names lifted out of `storage/instances.py` (`NAME`, `Refusal`, `variable_of`, `credential_variables`,
  `clean_name`, `clean_title`, `is_local`, `listening`, ...), the same objects from either place, and `Store`, one
  value kept through a login, which the databases' `Instances` now is. `secret_variable` names one secret of an
  instance as a pair of its own.
- **AI plugins** (`machines/ai.py`): `AiPlugin` under `MachinePlugin`, `SECTION = "ai"` and a `GROUP`
  ("inference", "harness"). Valid without its software. Install, update and uninstall from the page as confirmed jobs
  that can be cancelled, with the size and the licence said first, every archive pinned by size and sha256 (or said
  as not checked), into the plugin's own folder: `app/<pin>/` and `app/CURRENT`, the install in use never rebuilt over
  itself. A start and an install exclude each other. Its status never raises. No pair of Liminal's reaches a child it
  starts (`dropped()`: every declared variable, and `LIMINAL_*`). `Setting`, `Package`, `Installed`, `Outside`.
- **Model servers** (`machines/modelserver.py`): `ModelServer` and its instances (run here, found here, remote),
  kept through the login as one value (`LIMINAL_AI_<NAME>_INSTANCES`), a key as its own pair. Start and stop as a
  windowless child the plugin owns; start at boot (a logon task on Windows, a systemd user unit on Linux); a port for
  each instance with its conflicts said (another program by name and pid, WSL's relay, another instance, a Liminal
  app's port); this machine only by default, shared only when asked twice and with a key; plain http to another
  machine asked twice. `serving` and `models_of`, services other plugins ask through the platform; the Models tab, Try
  it. **`python -m liminal_libs.machines.launch serve`**: what a task or a unit runs, supervising itself, ending 0
  with its words in the log when there is nothing it can ever start.
- **Harnesses** (`machines/harness.py`): `Harness`: Use... an instance of an inference plugin (asked through the
  platform), Open... in a folder (a terminal window on Windows, else the lines to paste), Command...; a stopped
  instance or a folder on another system's drive refused.
- **What they stand on**: `machines/children.py` (a child a plugin owns: no window, a job object on Windows that ends
  it with the platform, Ctrl+C then the end, its log rotated and cleaned of secrets; `stream` for an installer's
  lines, its timeout and cancel ending what it started; `shown` for lines to paste, a secret's value never among
  them), `console.py` (the window holder and the Ctrl+C helper, the standard library only), `machines/endpoint.py` (a
  model server asked over http, bounded by bytes and time), `machines/download.py` (https only, redirects to listed
  hosts only, resumed, checked, cancelled; unpacking that refuses a way out), `machines/gpu.py` (nvidia-smi read,
  never for a status), `machines/autostart.py`, `machines/uv.py`. `Output.cancel()`, `.cancelled`,
  `.wait_cancelled()` and `Cancelled` (`machines/terminal.py`): a job's Cancel. `windows.quote` doubles all five of
  PowerShell's single-quote characters. Six makers' marks in `ui/static/icons.js`: llamacpp, ollama, vllm, opencode,
  aider, continuedev (llama.cpp's and OpenCode's drawn anew, not traced from their brand files).
- **Root access for the Linux plugins** (`machines/linux.py`): `Shell.run(..., password=)` hands the user's typed
  password to `sudo -S -k -p ""` on standard input, once, never in an argument, the environment, a log, an answer or
  an error's words; `PasswordRefused`. `needs_password` reads sudo's own listing for a rule that runs the command as
  root without a password (sudoers' `listpw` makes `sudo -n -l <command>`'s exit code say nothing of that).
  `grant`, `revoke`, `granted`: a narrow grant for the group `liminal`, helpers root:liminal 0750 under
  `/usr/local/libexec/liminal/<name>/` and one sudoers rule naming exactly them with no arguments, checked with
  `visudo -cf` before it is put in place, with a take-back helper so that turning it off needs no password. Never
  `NOPASSWD: ALL`.
- **Tests**: a shared guard, `no_outside` (`tests/conftest.py`), that fails a test which starts a process, opens,
  binds or listens on a socket, or looks a name up for real, and that the code's own `except Exception` cannot
  silence. Every new test file asks for it. The release was reviewed area by area; every finding was reproduced
  before it was fixed, with a test that fails without the fix.

## 1.61.2 (2026-11-16)

A request is in the picture before it is answered. Found in Ubuntu: the platform's test of who talks to whom failed
once with a `KeyError` for the request it had just made.

- The frame noted a request (`traffic.record`) after its answer was written. Whoever asked `/api/traffic` on the
  heels of that answer (a page's next request, a test's next line) could be answered first, by another thread, and
  not find it. `_answer` works the answer out, notes the request, then writes the answer. The time noted is the
  app's own work; the writing of the answer is no longer in it.
- An `api()` that returns something else than `(status, data)` or `(status, data, headers)` is the app's fault like
  any other: logged and answered 500. Before, the connection was dropped without an answer.
- The test slows the note, so that the order decides and not the timing: with the answer written first the request
  is missing every run, with the note first never.

## 1.61.1 (2026-11-16)

A refused write is answered, not lost with its connection. Found while the suites were run on a busy machine: one
test of the platform's and one of the login's read a `ConnectionAbortedError` where a 403 had been sent.

- **`web.drain(handler)`**, and `web.refuse(handler, status, body)`: a request's body is read and dropped before an
  answer that does not use it. The frame answered a write it refuses (another site's page, another host's name, no
  write header, no such route) without reading its body. Closed with that body unread, or still arriving, a
  connection is reset on Windows, and the client reads no answer at all. `local_only`, `from_this_app` and the
  frame's own refusals read it first, at most `MAX_BODY` of it; a body larger than that is still refused unread.
- Every app of the frame has it: the platform and the login whole, the charts' data API and its front (the
  integrator's page is the data API) for what the two guards refuse. Their own refusal of a write without the app's
  header is the charts' to read first, in its commit beside this one. What a page of an app's own sends was never
  refused, so nothing a page does changes.
- The one place in the frame that already dropped a body by hand (a login that could not be made here) calls
  `web.drain`.
- The test sends a refused write in two parts and sees nothing come back before all of it is there: without the
  body-drop it fails every run, on any system. Sixty large refused writes follow, none of whose answers is lost
  (left unread, some are and most still arrive: that alone passes more often than not).

## 1.61.0 (2026-11-16)

Database plugins: a plugin for each engine, each holding its instances (plugin API 2.3; the user, 2026-11-15: "for
the integrator i need plugins for each type of database and in each plugin can setup either new databases or
connections to existing databases using many different types of IP or IPC methods. each instance in the plugin has
it's own configuration how it's shared, ports, permissions etc"). The contract, and what keeps to it; the engines'
plugins are packages of their own (SQLite's, DuckDB's and MongoDB's first, then PostgreSQL's and MariaDB's).

- **`storage/databases.py`, `DatabasePlugin`**: the integrator's fifth kind of plugin (`DATABASE` in its module;
  `registry.databases()`, `database(name)`, `database_menu()`; attached by the integrator's frame with its other
  plugins; one plugin an engine). It names its engine, the methods its instances are reached by and what they can
  hold, and answers its hooks: `builtin` (its own instances), `open` (a connection to one), `probe` (one opened for
  reading and asked what it is), `make` (a new database made) and `own_port` (the port of one of its own changed).
- **An instance** (`storage/instances.py`, `Instance`) is a database the plugin made or a connection to one that
  exists, with its own configuration: what it holds, where it is, the method it is reached by (`file`, `helper`,
  `socket`, `tcp`), its port, who else may attach and how far (`Share`: a suite by its name on a database, reading
  only or writing too), and on a server the role used there, its grants and whether it signs in.
- **With nothing set, nothing changes.** A plugin's own instances are today's databases, opened as today. What the
  user adds is kept through the plugin's login as one value under the plugin's variable (`SQLITE_INSTANCES`), never in
  a file of this software's. A sign-in is two more pairs through the login (`<PLUGIN>_<INSTANCE>_USER`,
  `_PASSWORD`): never in the value kept, never in what a page is given.
- **What an app asks of a plugin** is the same for every engine: `instances`, `state` (how each is, nothing opened,
  nothing started; another machine is never asked by a status, and whether a port of this machine listens is
  remembered three seconds, since a port that does not takes the whole wait to say so), `test`, `new_database` (a file in the data folder's
  `instances/`, or at a whole path, never over a file that is there; on a server a database with a role of its own, the
  administrator asked once and not kept), `connect_to` (kept only when it answers; its sign-in given with it, and
  forgotten again when it does not answer), `share`, `set_port` (a port is the instance's own: changed only to one
  that answers), `forget` (what it holds stays), `set_credentials`, `status` (all of it, for a page). The port an
  instance has when none is given is the plugin's to say (`default_port`: the engine's usual one, or the one its own
  server is kept on).
- **Off this machine only when asked twice**: an address that is not this machine's is refused with the argument that
  accepts it (`Refusal.accept`: `accept_remote`, a page's second confirmation), and is then kept only with TLS and a
  sign-in.
- **A change is the owning system's alone** (`mounts.owner_only`). The suite inside WSL reads what Windows keeps
  (asked of it through the link) and changes nothing of it; a path kept on Windows is named where its drive is
  mounted (`mounts.here_path`), or said to be elsewhere.
- **The link's helper keeps to the shares** (`storage/link.py`, `instances.SharePolicy`). The process at the other end
  says who it is with its hello (its suite's name on a database: `linux::Ubuntu`). A file is then opened as the share
  on its instance says: for reading and writing, for reading alone whatever was asked (an attached file too), or not
  at all; an instance the user added and shared, outside the data folder, becomes one of the folders the helper
  opens, and one shared with nobody stays closed to it. With no share set on an instance it is opened as before, so
  nothing changes until one is set. A library from before this one does not say who it is: let in where no share is
  set, refused where one is.
- **Conformance**: a database plugin is written for 2.3, names one of the engines, methods of one family (a server's
  are addresses, a file's are not), what it holds, its variable among its `options`, and gives `open` and `probe`
  (`make` when it offers New database). A plugin written for 2.0 to 2.2 loads unchanged.

The helper loads the plain half alone (`storage/instances.py`): it starts in 0.42 s as before, where the plugin
contract with it would have made it 0.52 s.

## 1.60.0 (2026-11-16)

What building the eBPF plugin found in the library's eBPF layer (plugin-platform-ebpf 0.1.0; the user, 2026-11-14:
"we need an ebpf api plugin, that shows the difference between windows and linux capabilities as well as basic
functionality"), and eBPF's mark.

- **A net watch on Linux starts.** `ebpf/scripts/net.bt` probed `kprobe:udp_v6_sendmsg`, a name no kernel has (the
  kernel's is `udpv6_sendmsg`, net/ipv6/udp.c), and bpftrace refuses a probe it cannot attach: every watch with net
  ended at its start, in bpftrace's words. It probes `udpv6_sendmsg` now, and a test pins the scripts' kprobes to the
  kernel's own functions.
- **Test signing is read, not guessed.** Without an administrator `bcdedit /enum {current}` prints its refusal where
  the entry goes and exits 1, and `WindowsRuntime.why_not_here` read that as test signing off. Test signing comes
  first from this boot's own start options (the registry's `SystemStartOptions`, which any user may read, carries
  `TESTSIGNING` while Windows runs in test-signing mode): what is in effect now, which is what decides whether a
  test-signed driver loads. bcdedit only where that value cannot be read, and its words only when it answered (exit
  0, the `{current}` entry printed). The facts gain `test_signing_source` ("boot options", "bcdedit" or "unknown") and
  the words say where it was read; a read naming no source says nothing of test signing, and where Secure Boot alone
  settles the verdict its head says so ("Secure Boot is on, which keeps test-signing mode off"). Where the registry
  answers, bcdedit is not run at all. The key, the value and both patterns are named constants
  (`BOOT_OPTIONS_KEY`, `BOOT_OPTIONS_VALUE`, `TESTSIGNING_OPTION`, `BCD_TESTSIGNING`), so the tests pin the script's
  lines whole and try the patterns on what Windows gives. The comparison's points say the same: this boot's start
  options need no administrator, bcdedit's setting does.
- **A Windows watch says a source lost under it.** `NpcapEtwWatch` read on after Npcap's capture ended (an adapter
  removed, a read failing) or its ETW session ended (stopped from outside, the consumer failing), and answered reads
  with nothing new, as a quiet machine would. It now says which in `error`, in the source's own words, and stops, as
  `BpftraceWatch` does when bpftrace ends, so its caller can start another. `EtwConsumer.running` (the session up and
  its consumer still reading) and `EtwConsumer.error` (why it ended while still wanted: stopped from outside, or the
  consumer failing, by ProcessTrace's own status or an exception) are new. A stop of the watch's own is never said as
  a loss: the sources are read before the stop flag, which a stop sets before it closes anything, and tests pin both
  the guard and that order.
- `icons.js`: `ebpf`, eBPF's bee (its makers' mark), for the eBPF plugin.

## 1.59.0 (2026-11-16)

Codebase: the repositories an app is made of, the code in them, and how much of it is which language (the user: "i
want to add another functional class called codebase, which has the associated repositories (git/svn/,,,) if there
are, also the code base, and stats like how much is rust %, javascript %, etc..."; "this class will be added to all
the 'apps' just like connections"; "it will also say how far it is behind the remote").

- **`apps/codebase.py`, `Codebase`.** Every app of the frame holds one (`App.codebase`, as it holds its `Traffic`) and
  answers it at `GET /api/codebase`. Nothing is read until a page asks. Then it is read in a thread of its own, kept
  ten minutes, and read again with `?fresh=1`.
- **The repositories**: every working copy in the workspace (git, Subversion, Mercurial), and the folders the app's
  own code runs from when they are in none. Each says its branch, the commit checked out, its remote, what is changed
  and not committed, how far it is ahead of and behind the branch it follows there, and when that remote was last
  asked. A remote's address is shown without the name or token someone put in it, in a tool's own error words too. A
  tool that is not installed is said, and the code is counted all the same.
- **The code**: a git repository's tracked files, any other folder's files, their lines and bytes by language.
  Vendored and generated files, binary files and very large ones are counted apart, in no language.
- **The shares** are of the bytes of code and markup. Prose (Markdown) and data (JSON, TOML, YAML) are listed with
  their lines and have no share.
- **Nothing reaches a remote by itself.** How far behind is what each working copy knew when it last asked.
  `Codebase.fetch()` (`POST /api/codebase/fetch`, a write: the app's own page alone) runs `git fetch` in every
  repository that has a remote and reads everything again; the page asks for it only on the user's click.
- **`ui/static/codebase.js`**, `LiminalCodebase.mount(dataEl, sideEl, {get, send, confirm})`: the same picture in
  every app. One bar by language for the workspace and one for what the app itself runs from (a language keeps its
  colour whatever its rank; slivers under half a percent are drawn together and still named in the table), the
  repositories with filters (behind, changed, this app's), every language, and a picked repository's details. It asks
  again only while a reading or an asking of the remotes is under way.
- `icons.js`: `branch`, Codebase's entry in an app's list.

Measured with Python's profiler on a workspace of 49 repositories (1,327 files, 317,172 lines): 4.0 s of a 4.25 s
reading was waiting for its 196 git commands one after another, 0.2 s reading the files. The repositories are now
read six at a time: 0.9 s.

## 1.58.1 (2026-11-16)

On Windows a path is judged as it really is (`mounts.foreign`, `mounts.foreign_on_windows`). Found by the review of
1.58.0's GeoIP guard, in the check that claims, the link and the stores stand on:

- **A link into a share is the share's.** Windows judged a path by its spelling, so a junction or a link from this
  machine's disk into `\\server\share`, or into WSL's `\\wsl.localhost`, passed for this machine's own. Its links are
  followed first now, as Linux's judgement always did.
- **A local path spelled the long way is local.** Every path beginning `\\` counted as a share's, a local folder
  written `\\?\C:\...` or `\\.\C:\...` too, so work on this machine's own files so spelled was refused
  (`owner_only`), and such a database was not opened. `mounts.plain_windows` reads those spellings as the plain paths
  they are; `\\?\UNC\server\share` is still a share, and a volume named by itself is asked of Windows.

## 1.58.0 (2026-11-16)

GeoIP files on another system's drive are that system's. For the suite run a second time inside WSL, each system's
platform keeps its own state on its own disk, its GeoIP files among them: inside WSL, `layout.data_dir()` is Ubuntu's
own, so the Linux platform installs a copy of its own there. This guards the day a data folder does sit on another
system's drive, through 1.56.0's `mounts`.

- **`geo.foreign(path, what)`.** Why `what` is not done from here with the GeoIP files at `path`, a file or their folder,
  in `mounts.owner_only`'s words; "" when they are this machine's. The path is another system's when `mounts.foreign`
  says so: WSL's /mnt/c, a share, a network drive. On a library without `mounts`, and when the check cannot say, ""
  (as before).
  - It asks about the path as it really is, its links followed. On Windows `mounts` judges a path by its spelling, so a
    link from this machine's disk into a share would have passed for this machine's own.
  - On Windows, an extended-length spelling (`\\?\C:\...`, `\\?\UNC\server\share`) is judged as its plain one: `mounts`
    takes any path that starts with `\\` for a share's.
- **Never read from here.** `GeoIP.find` passes over such a folder without listing it, and `GeoIP(path)` refuses a file
  there (`GeoError`). A reader an install let go never reopens such a copy either (`GeoIP._reopen`). A file mapped from
  here would keep that system's own update from replacing it, so the files there count as none installed.
- **Never installed there.** `install_mmdb` refuses before anything is read or written, and the folder is not even made.
- **The World Wide Web tab** (`WorldView.elsewhere`).
  - It looks nothing up and offers no install. The globe's note says why, and says an install is offered with a data
    folder on this machine's disk only when the plugin names a download.
  - An install asked anyway, its licence accepted, is refused in words before anything is fetched.

Reviewed before landing: three lenses (correctness, the agreed rule, whether the tests can fail), each finding put to a
skeptic. The ten that held (six distinct, all minor) are put right here, and the Windows firewall's API card in its
0.6.1. Two lie in `mounts` itself: its Windows branch judges a path by its spelling, and takes any `\\` for a share's.
This release follows links and plain spellings itself, and leaves `mounts` to its owner.

Tests: `tests/test_geo.py` and `tests/test_world.py`, with `mounts.foreign` stood in for and with a library without
`mounts`; the data folder a firewall's view judges; a reader reopened after a failed install; a link into another
system's drive (a symbolic link, or a junction on Windows).

## 1.57.0 (2026-11-16)

The link: a SQLite file on another system's drive is opened by that system alone (the user: "keep the databases
(sql/duck/etc) in the same place find a way to link linux to windows using an SSHFS or networking arrangement that is
safe and secure"). The suite is to run a second time inside WSL on Windows' own databases. A mount cannot be made safe
for that: SQLite's locks and its write-ahead log's shared memory do not cross from Windows to Linux over /mnt/c, SSHFS
or a share, so two writers, one on each side, would corrupt a file. On a system with its own files nothing changes.

- **`storage/link.py`.** `connect(path, ...)` is now the one way a SQLite file is opened. A file on this system's own
  disk is opened as always. A file on another system's drive (`mounts.foreign`) is opened by a **helper** on that
  system, a process of this library started there (`python -m liminal_libs.storage.link`, through WSL's interop) and
  spoken to over its standard input and output: no port, nothing listening, nothing installed, and it ends with the
  process that started it. There is no falling back to opening such a file directly, and on Linux an audit hook
  refuses a direct `sqlite3.connect` there from any code in the process, a plugin's included.
- **The connection** it gives is shaped like sqlite3's for what this software uses: execute, executemany,
  executescript, cursors read in batches, transactions, `with conn:`, rows by name, ATTACH with the file named as its
  own system names it, `set_trace_callback`, `interrupt`. `frame(sql, conn, params)` reads a query into a DataFrame
  on either kind; `time_limit(conn, seconds)` ends a read that runs too long on either kind.
- **What crosses the pipe** is plain data and nothing else (numbers, text, bytes, tuples, lists, dicts): neither end
  rebuilds a class from it, and what is not plain is refused by the one who gave it before a byte is sent. Each
  request has an id and each connection its own thread in the helper, so one long query does not hold up another.
- **What the helper opens**: files inside the data folder and the ledger folder it was started for, an ATTACH
  included. It makes no file with VACUUM INTO and no backup: those are the work of the system that holds the files.
- **A helper that ends is never started again** by the process that lost it. Its temporary tables, attached files and
  open transactions ended with it; the process says so and is started again by whoever keeps it running.
  A helper that never answers is said with its own last words (a library there from before the link has no such
  module), not as a link that "is gone".
- **A file's layout is its own system's** (`storage.common.owners_layout`, `Behind`). A store brings a file's tables
  up to its software when it opens it, and a process that reads only (LIMINAL_READONLY) did so too before it was
  sealed. From another system that would add a column under the software running where the file is, which writes its
  rows by position. So there the layout part of an open runs query-only: a file that is up to date opens untouched, one
  that is behind is said to be (what it lacks, and that its own system brings it up to date), and no database is made
  on another system's drive. A process that reads only opens such a file read-only as well as sealed, and a file it
  attaches (a feed's ticks) is opened the same way. This covers the main file, the feeds' files and their ticks, the
  datasets' files, the agencies' file and the claims' tables.
- **One clock.** Every answer of the helper carries its clock. What a linked process stamps into a file is stamped by
  the clock of the system that owns it (`storage.common.utc_now`), and `link.clock_off(path)` says in words when the
  two clocks are more than a second apart, so nothing is fetched then. (On the PC this was built on, Windows' clock
  ran 9.1 s fast: its time service had never synchronized, while Ubuntu kept time by NTP. WSL's clock was pulled
  between the two, which is the ten-second jumping seen while the suites ran there.)
- **The user's saved settings**, the keys among them, are read from the system that holds the database
  (`config.UserEnvironment.linked`): asked of the helper by name, kept nowhere on the other side.
- **A log of its own.** Beside a database on another system's drive a process writes `liminal-<system>.log`
  (`liminal-linux.log`), never the file the other system appends to.
- **The Linux plugins work on any Linux**, a WSL distribution included (the user: "wsl and firewall linux should always
  work under linux, if wsl prevents or misses some capability this should reflect in the plugin").
  `machines.linux.why_not_native` refuses only a machine that is not Linux; `wsl()`, `wsl_generation()`,
  `systemd_runs()` and `wsl_table(kind)` say what a distribution under WSL is and lacks, shown as an "Under WSL" table
  (`Admin.machine_tables`). What stays ruled out is a platform on Windows reaching into a distribution from outside.
- **For the tests** the same protocol runs inside one process (`Link.loopback`), and `LIMINAL_LINK=loopback` sends
  every file through it, so a whole suite can be run over the link.

Found by running the charts app's suite over the link, and fixed:
- A price read out of a table (a numpy.float64, which sqlite3 binds as the number it is) went onto the pipe as
  numpy's own class; the helper reads plain data only, so the link ended for the whole process. A value of a class
  built on a number, text or bytes now crosses as what it holds. A numpy integer, which sqlite3 would store as eight
  raw bytes, is refused in sqlite3's words.
- `close()` came back before the helper had closed the file, so the caller found it still open, its last writes
  still in its log.
- The helper was started without the flag that keeps a console window away on Windows (`proc.no_window`).
- A request made on a link that was just ending could wait for ever.

## 1.56.0 (2026-11-16)

Claims: who is working on what, for every process on one database, whichever system it runs on (the user: "If i run
integrator on both sides, there cannot be any conflicts, so if one symbol is being operated on, the other integrator
would have to operate on another symbol"). The suite is to run a second time inside WSL on Windows' own databases.
Until now a run was kept to itself by a lock file naming a process id, which only that process's own system can look
up: from the other system a held lock named a process that "did not exist", so it was taken over and both sides
fetched the same feed. Nothing was claimed by symbol at all. With one installation on a database nothing changes
but the fixes at the end.

- **`claims.py`.** A claim is a row in the main file's `claims` table, taken in one write transaction, naming its key,
  the instance (`windows::NEPTUNE`, `linux::Ubuntu`; `LIMINAL_INSTANCE` to say it outright) and the process holding it.
  A holder of the same instance is judged by its process, as a lock file's was. One of another instance is judged by
  its heartbeat (every 20 s): silent for 90 s it is challenged, and taken over only when still silent 45 s after that.
  A computer asleep wakes both sides with old heartbeats at once; a single check would have let each take the other
  over. Every take has a token one higher than the last, so a holder taken over while it slept finds out before it
  writes on. Every time is the database's own clock, read in SQL (WSL's clock jumped ten seconds, back and forth,
  while the tests ran there). A claim taken `shared` is held by every process of its instance that asks shared.
- **This process's claims** by the database's path: `take`, `release`, `holds`, `held`, `mine`, `lost`, `present`,
  `hold`/`try_hold`/`let_go`, `exclusive`, `feed_runs`. One connection and one heartbeat thread, there only while the
  process holds something; everything is given back at exit. A process that reads only (LIMINAL_READONLY) takes none.
- **Keys.** `feed:<name>` (one run per feed), `symbol:<asset>:<ticker>` (shared inside an installation, held against
  the others), `plugin:<name>` (a plugin's own fetching), `publications`, `live`, `history`, `post`, and
  `process:<instance>:<pid>` (a process at work that holds nothing else says so).
- **The switch-over.** A hold takes the lock file that kept its key until now as well, because processes started
  before this release look at lock files alone. On another system's drive (`mounts.py`: Windows' drive seen from WSL,
  a share) a lock file cannot be judged: none is written there, and one that is there without a claim is held.
  `proc.run_holders` stays the lock files'; `claims.feed_runs` says the runs of every system.
- **A symbol being fetched is claimed** (`Collector._step`, after the skips, so a symbol left alone costs no write;
  the daily-first sweep and `download_bars` too). One another installation is working on goes back to the end of the
  run's line and is taken again after a wait that doubles from 15 s to two minutes; still held ten minutes on, it is
  left for the next run. A symbol opened in the chart waits the same way.
- **A run taken over stores nothing more**: before each page is stored the run asks whether its feed is still its own.
- **A reset takes back only what a process that is gone left** (`claims.gone`). `fetch_requests` and `fetch_queue` rows
  name the installation that took them (`instance`). `request_reset` and `queue_reset` used to reset every row being
  worked on, whoever was at it; `queue_reset(mine_alone=True)` is for the caller whose claim makes the rows its own
  (a feed's run and its bars). `queue_gone(rows)` is the same judgement for a page.
- **One pass per plugin at a time** (`Runner.plugin`): a second is stopped, saying who is at it.
- **The publications' reader, the live recorder and a series' build of derived frames** are held against every
  installation: `publications.take_reader`, `live.take_locks` (its `Locks` carry the hold; `holds_locks` asks the
  claim), `derive.take_lease` (the lease names its installation).
- **Work that is the files' own system's** is refused from another, in words (`mounts.owner_only`, `NotHere`):
  starting MongoDB, moving a plugin's documents between engines (`stores.settle`), the closed months' copy
  (`stores.history_due`). Two systems doing these would undo each other's work on files the other has open.

Fixed on the way:
- Two asks at once each found no open request for a symbol and each made one (`request_put` now takes the write lock
  from its start).
- A plugin's pass starting reset the rows a feed's run of the same plugin was fetching (shown as waiting while they
  were being fetched).

## 1.55.0 (2026-11-16)

The firewalls' World Wide Web tab (`machines/world.py`), the second phase of what the user asked for on 2026-11-14: "so
for the firewall's both are going to get a 'world wide web view' that shows the globe and the routes incoming all
traffic, as well as monitoring port traffic stats". The Firewall base has the tab, so plugin-platform-firewall-windows
0.6.0 and plugin-platform-firewall-linux 0.8.0 carry it. liminal-platform 0.27.0 draws it, and 0.28.0 offers the GeoIP
licence as a second confirmation.

### The tab

- **Watching only while you look.** Each ask (`WorldView.touch`) starts a `traffic.Watcher` around the capture at the
  adapter of this machine's way out, or keeps it going (`default_capture`: TCP and UDP, IPv4 and IPv6, the headers
  alone). It stops 20 s after the last ask (`TIMEOUT_S`), on `stop()`, and for good on `close()`, the plugin's detach. A
  capture that cannot start is tried again `RETRY_S` (15 s) later at the soonest.
- **The page.**
  - The globe: each public network a place, with its kind (allowed in, unanswered in, out), its count, bytes and ports,
    and its route to home. The local network's peers are summed apart. At most `MAX_DRAWN` (300) places are drawn, the
    rest summed as "more".
  - The busiest ports here, charted over ten minutes on the view's own monotonic clock, so a wall clock set back does
    not freeze them.
  - Tables of the busiest ports here, the places and the ports elsewhere.
- **What counts as allowed in.** An inbound attempt not answered yet, or never judged, is drawn unanswered, never
  allowed in.
- **Places stay on this machine.** The GeoIP file is mapped only while the tab is watched or asked. Once watching stops
  it is let go, and opened again at the next ask; `describe()['geoip']` keeps what it was, with `open: False`.
- **Home.**
  - The place the user set (`LIMINAL_HOME_PLACE`, `lat,lon[,label]`, read through the plugin's login).
  - Else where the GeoIP file puts this network's public address, asked of the name servers the plugin names
    (`dns.public_address`). Their names are made absolute, so no search suffix is sent.
  - A value that is no place is shown back cut short (`SHOWN`), and decimal commas are refused in words.
  - Without nslookup, the page says which package to install.
- **Inside WSL** (`under_wsl`). The page ends with what WSL changes for the tab:
  - the distribution's own adapter is watched, and Windows' own traffic is the Windows firewall's tab's;
  - under WSL's NAT networking nothing comes in from the internet but through Windows (mirrored networking aside);
  - under WSL 1 nothing can be watched at all.

  It reads `machines.linux.wsl`, so it says nothing until the library's check stops refusing a WSL kernel. That is
  the next release.

### The GeoIP file's install

- **Only on the user's word.** `Firewall.world_geoip(accept_licence=False, log=None)` refuses (`LicenceRefused`, naming
  `accept_licence`) unless its argument is exactly True. The platform asks that as a second confirmation, with the
  licence's words (`geoip_form`).
- **As a job.** `Firewall.JOB_HOOKS = ("world_geoip",)`. Its progress goes to the platform's panel (`log`), with the
  bytes and the percent at most every `PROGRESS_S`.
- **One deadline for all of it.** `geo.INSTALL_S` covers both months' fetches, with their connections, TLS, headers and
  redirects, and the body.
  - The download runs on a thread of its own. When the time is up, or on detach, its sockets are shut, its reads
    refused, and nothing is put in place.
  - A connection still being made ends at its own timeout (`READ_S` at most).
  - A file read to its end is checked and put in place on this machine, and waited for `LOCAL_S`. Past that the install
    says so, and the file still goes in place if it passes.
- **https on every hop, from the plugin's own host.** `fetch_url` follows a redirect only to the same host over https,
  at most `MAX_REDIRECTS` times. Any other redirect is refused (`RedirectRefused`) before the new address is asked
  anything, and the address the answer came from is checked again.
- **Which file.** This month's file, else last month's on a 404. A month's file is never downloaded twice.
- **Readable later.** `geo.install_mmdb` makes its temporary file with the mode every file of the process gets (0644
  less the umask), not 0600, so a file installed while the platform ran as root is read by its user later. A refusal
  by another account's folder says whose it is (POSIX).

### The right to capture

- **On Linux.** `capture_help` advises the right only when libpcap's own words say it is missing, and only to a
  platform that is not root. The right is CAP_NET_RAW alone, for the platform alone, in one of two ways:
  - under systemd, `AmbientCapabilities=CAP_NET_RAW` in its system unit (`liminal-platform-boot.service`);
  - `setcap cap_net_raw=ep` on a copy of Python that is its own (`python3 -m venv --copies`, `chmod 0750`). Under OpenRC
    or another init, this is the only way.

  It is never given to the system's Python: a venv's `python` links to it, and a hard link to it is the same file. It
  is never CAP_NET_ADMIN, and never a password. As root, a container or a security module is named. Any other failure
  is said in libpcap's own words, without the library's hint.
- **On Windows.** Npcap installed for administrators only is never opened by a platform that is not an administrator
  (`capture.npcap_admin_only`, `capture.administrator`, `ADMIN_ONLY`): opening it would raise a UAC prompt at every
  retry. The page names the installer's option to untick, or running the platform as an administrator.
- **"No adapter holds"** is said as such: Npcap not bound to that adapter, or libpcap's adapter gone or in another
  network namespace. It is no longer said as "connect to a network".

### The Firewall base

- `TABS = (Tab("world", "World Wide Web", "world", 2.0),)`. `HOOKS` gains `world` and `world_geoip`, and `keys` the
  home setting.
- A plugin names its own `GEOIP_URL`, `GEOIP_LICENCE`, `ATTRIBUTION` and `PUBLIC_DNS`. The library names no outside
  host.
- `world_view(make=True)` is the tab's view. `make=False` gives the view there is, or None, and never makes one; the
  plugins' API cards read it that way. A subclass makes its own capture in `make_world_view()`.
- `settings_changed()` reads the home anew. `detach()` ends the watching for good.

### The Linux plugins and WSL

The eBPF runtime's words follow the user's rule of 2026-11-15: "wsl and firewall linux should always work under linux,
if wsl prevents or misses some capability this should reflect in the plugin". The Linux runtime is for the Linux the
platform runs on, a WSL distribution it runs inside included. `machines.linux.why_not_native` decides; the next release
changes it, and this one still refuses a WSL kernel.

### Tests

- `tests/test_world.py` (45 tests): the page from the traffic counted; watching started by an ask and stopped by the
  timeout and the detach; the install's licence, deadline, redirects, progress and fall-back month; the GeoIP file let
  go; the home; the right to capture on each system and init; the platform's own Python told from the system's; WSL's
  table.
- `tests/test_capture_world.py`: Npcap's administrators-only option, read from a stand-in registry.
- `tests/test_geo.py`: the installed file's mode (POSIX only).

No test captures, downloads, asks a name server or starts a process.

## 1.54.0 (2026-11-15)

The pieces that the firewalls' World Wide Web and Filter tabs, the eBPF API plugin and trapdoor are built on. The user,
2026-11-14:
- "so for the firewall's both are going to get a 'world wide web view' that shows the globe and the routes incoming all
  traffic, as well as monitoring port traffic stats";
- "there needs to be a way to 'filter' (another tab) that allows you to monitor send and receive traffic, especially
  traffic that is out of the ordinary";
- "the filter allows (uses ebpf) tracking one off connections";
- "classifying traffic as potential advert/monitoring sites that track users, etc";
- "we need an ebpf api plugin, that shows the difference between windows and linux capabilities as well as basic
  functionality";
- "trapdoor will monitor all processes".

Nothing here runs until a plugin asks: every watch stops itself after its viewing timeout. The tests start no capture,
session or process. The design is the shared notes' firewall-world-filter-DESIGN.md.

### Tabs and the globe

- **A plugin's own tabs (`apps/tabs.py`).** `Tab(id, title, hook, every)`, and `MachinePlugin.TABS`, none by default.
  liminal-platform 0.27.0 shows them after Main and API, and asks the hook, a read, every `every` seconds while the tab
  is shown.
- **The globe (`ui/static/liminal-globe.js`).** It uses world-atlas 2.0.2's countries in `ui/static/vendor/world/`: ISC,
  with Natural Earth's public-domain data. `LiminalGlobe.draw(el, spec)` returns `{update, destroy}`.
  - It is the charts app's orthographic globe, with great-circle arcs from each origin to this machine: allowed,
    unanswered (dashed) and outbound.
  - It draws a legend, a parallel table, and the DB-IP attribution link when given.
  - It updates in place, takes the theme's colours, and stays still under reduced motion.
  - Origins with no usable place are counted and tabled, never dropped.
- **Letting charts go (`charts.js`).** `LiminalCharts.forget(prefix)` lets go of charts a page no longer draws.

### Places and packets

- **GeoIP (`geo.py`).** `GeoIP` reads a local .mmdb (DB-IP Lite City, the user's choice) through maxminddb,
  memory-mapped.
  - Its answer cache is bounded in entries and in size, with each place's text cut short.
  - Local and private addresses are never looked up, including IPv4-compatible and NAT64 forms.
  - `install_mmdb` unpacks a download atomically, within byte, member and time bounds. It checks the file is a sound
    GeoIP file and keeps one copy.
  - maxminddb is the `geo` extra, and part of `dev`.
- **Capture (`capture.py`).** UDP and IPv6 as well as TCP/IPv4.
  - Each packet carries its wire length, its direction (this machine's addresses are read again every 30 s) and its TCP
    flags.
  - It keeps the payloads names need: a DNS message up to 512 bytes, and a TLS ClientHello up to 2,560 bytes, joined
    across segments.
  - The DLL folder is added once per process.
  - On Linux, a read waits on the capture's socket, so a stop is seen within its timeout.
- **Traffic (`traffic.py`).**
  - `TrafficBook` is bounded per port and per remote group: bytes, packets, new connections and unanswered inbound
    attempts.
  - `Watcher` is one thread that stops after its viewing timeout.
- **Names (`names.py`).** `NameBook` ties DNS answers and the TLS server name to the address they name. An answer is
  believed only after its own question was seen, and a server name only on the way out.

### Classification and the baseline

- **Classification (`classify.py`).** It reads the free lists the user chose: EasyList and EasyPrivacy with their
  sections, hosts and domain lists such as hagezi's, and AdGuard's companies.
  - The labels: ads, tracking, analytics, telemetry, cryptomining, email, cname-tracker, social, cdn and hosting.
  - Lists are read in linear time and bounded memory, and a name's length is measured before and after IDNA mapping.
- **The baseline (`baseline.py`).** `Baseline` is one small SQLite file per plugin.
  - After 30 minutes of learning it flags what is "unusual for this machine while Liminal was watching": a new peer,
    port, program, country or network; a one-off; a spike.
  - It never says "malicious".

### eBPF

- **`Runtime`.**
  - `LinuxRuntime` uses bpftool through sudo -n, on native Linux only, never Windows or WSL. It reads, and builds the
    load, attach, detach and unload commands a plugin confirms first. Liminal's pins go under /sys/fs/bpf/liminal_.
  - `WindowsRuntime` is read-only: eBPF for Windows' services and programs, and why it cannot run here. Every build is
    test-signed pre-release, and Secure Boot and memory integrity refuse it.
- **`CAPABILITIES`.** The Linux-against-Windows comparison.
- **`Watch` and `make_watch`.**
  - `BpftraceWatch` on Linux runs the scripts in `ebpf/scripts/`: net, process and file. They are low-rate, and the file
    watch can be narrowed to one process tree. The process stops with the watch.
  - A stop during a start waits for it, so a source that was opened is always closed.

### Windows

- **`EtwConsumer` (`machines/etw.py`).** A real-time ETW session through advapi32 and tdh, covering Kernel-Process,
  -File, -Network and -Registry.
  - It runs unelevated through Performance Log Users.
  - Its queue is bounded, and the session is stopped on every path and at exit.
  - Sessions are named after the process that owns them, with its start time. `reclaim_stale_sessions()`, or the next
    start, stops one that a killed platform left behind.
- **`NpcapEtwWatch` (`ebpf/windows_watch.py`).** The user's choice for Windows until eBPF for Windows is signed. Npcap
  covers the network (UDP and payloads included), joined with ETW for the program, as per-flow events.

### Housekeeping

- `MachinePlugin.SECTION` now names "virtualization" and "os" too, after liminal-platform 0.26.0.
- Package data includes `ui/static/vendor/world/*` and `ebpf/scripts/*.bt`. `.gitattributes` keeps the map files byte
  for byte.

## 1.53.1 (2026-11-15)

What running every suite on Linux found (the user: "check for bugs in the linux environment"), the suite being cloned
into WSL's Ubuntu. Nothing changes on Windows.
- **A socket file left behind no longer stops a host.** A host that ended without closing its socket (killed, a crash)
  left the file, the next host's bind failed on it, and that read as "another host answers": no fetcher came up until
  the file was removed by hand. `host.py` now removes a socket nothing listens on before binding, under a lock so two
  hosts starting at once cannot take each other's. A live host's socket is left alone.
- **A host started off Windows gets a session of its own** (`Host.start`): a terminal closing, or a Ctrl+C there, ended
  the host with no chance to secure its data. On Windows it was already detached from its console.
- **A database is named as its system compares paths** (`host._digest`): the case was folded everywhere, so on Linux
  two databases whose paths differ only in case shared one host. Windows' names are as they were.
- **A unit file's words are written as systemd reads them**: new `systemd.py` (`word`, `command`, `assignment`). The
  integrator's unit wrote its paths bare, so a data folder with a space in its name split `Environment=LIMINAL_DB=` in
  two (liminal-integrator 1.9.1 uses it).
- **A plugin of a kind the registry does not file is left out and said so**, where it used to end discovery for every
  plugin: a bare `IntegratorPlugin` was read as a provider and had no `live`.

## 1.53.0 (2026-11-15)

A linked app is reached at its own address (the user, 2026-11-14: "linking vs including the objects, is so that parts
of the code can be executed remotely, and connected through the icon bridge"): `Binding.reachable()` asks this
machine's port for a loopback address as before, and another machine's over the network (a TCP connection, at most
`REACH_SECONDS`); `Binding.host`, and the port of an address without one is its scheme's (443, 80). Nothing is started
from a link (`module` kept for the callers of 1.9-1.51, unused). `forward(keep_cookies=)`: only the cookies a
linked app owns travel to it (nothing else of the browser's reaches an app that may be on another machine); an https
address is reached over TLS, its certificate checked; the connection is waited for `CONNECT_SECONDS` at the most
(another machine that never answers no longer holds a request for good), the answer as long as it takes.
liminal-charts links the platform with them.

## 1.52.0 (2026-11-14)

Four ports, nothing started in the background, the login an object of the app that inherits it (the user: "i only want
ports for liminal-login ; liminal-platform ; liminal-charts ; liminal-integrator"; "never provide ports for anything
else"; "don't start any of the applications in the background"; "the platform and integrator inherit the login function,
they are separate login instances, class vs object"; "login doesn't point to anything except the app that inherited it";
"linking vs including the objects, is so that parts of the code can be executed remotely, and connected through the icon
bridge").

- The login an app inherits is included, not linked: `App.LOGIN = True` (and `LOGIN_VAR`, "none"/"off" turning it off)
  makes one object of the login class for that app when first asked (`login_object()`, `make_login()`; `LOGIN_CLASS`,
  liminal-login's `LoginApp` by default, made with `superclass=` the app itself: the one thing it points to). Its page
  and API answer under /login/ at the app's own port (`serve_object(handler, obj, method, path)`: the request answered
  by an object held in this process, its checks and cookies its own), its tray at /api/trays, the sign-in until the
  browser is signed in (`signed_in` asks the object). `App.stop()` closes it. A class that still says `LOGIN_URL`
  (1.46-1.51) inherits the login all the same, its address unused.
- Gone: `bound_login`, `start_login`, `login_url` and `binding.start_app` (nothing in the library starts an app any
  more; an app linked is reached at its address, one that does not answer is not running). `Binding`, `forward`,
  `tray_of`, `wait_for` stay for links.
- `App.start` refuses a port another program holds (`PortTaken`, an OSError naming the port and the app) instead of
  taking a free one; 0 (any free one) is still a test's.
- The firewall's list of the framework's ports (`machines.firewall.APP_PORTS`) is the four apps' alone: the integrator's
  login at 8796 is gone.

## 1.51.0 (2026-11-14)

A machine plugin says which section of the platform's list it is drawn under (the user: "classify the cloud plugins under the 'cloud plugins' section which should be on the far left"): `MachinePlugin.SECTION`, "machine"
by default (this machine's own software and hardware) or "cloud" (a cloud provider's account). liminal-platform 0.25.0
draws the Cloud plugins section from it, and the six cloud plugins set it.

## 1.50.0 (2026-11-11)

The API cards fold (the user: "on the APIs organize each API description so that they can expand and contract so they
take up less space, kind of like the firewall"). `LiminalApis.html(apis, facts, {fold: true})` draws each API as one
line: a round (+) as the firewall's groups have, its maker, name, form and version, and how much of it is used here
("11 of 17 parts, 17 of 27 calls used here"). Opened, the line shows what the card showed (the maker's pages, what the
API is about, its facts), and its parts and its calls are two more such lines inside it. Every line is closed at first,
but a plugin's only API, which is open; what was opened or closed is kept across a redraw and in this browser
(`liminal:apis:folds`). They are `<details>`, so a keyboard opens them as a mouse or a finger does. Without the option
the cards are as they were (the charts app's Plugins view asks for none); `LiminalApis.folded` is one API's line.

## 1.49.9 (2026-11-11)

A take-over's consent is bound to the addresses it was given for (Azure's builder: a take-over whose own write
failed kept its consent, and a later pass wrote over whatever the record held by then). `take_over` keeps the addresses
`holds` names (`addresses_in`; refused when it names none), and a pass writes a taken host only while its record holds
exactly those (or already this network's); anything else voids the consent and the host is asked about again. The
state file keeps each take-over's addresses; a list from before carries no consent over.

## 1.49.8 (2026-11-11)

A take-over is single-use (the third round of checks): used up once its write lands, the host then the keeper's own
by its own rule. A host taken out of the setting where no settle saw it (the plugin disabled, the platform stopped, its
domains unread, its key unset) and put back later holding another address is asked about again, never overwritten on
the old consent. settle's docstring says what it covers.

## 1.49.7 (2026-11-11)

What the re-verification of the audit's fixes found in the Dynamic DNS keeper:
- Take over… is asked twice: `Keeper.take_over(fqdn, accept, holds)` refuses (`TakeOverRefused`, its `accept` the argument
  `accept_take_over`) unless accepted exactly true, saying what is dropped; `take_form()` carries that second
  confirmation. A take-over sets the record at once and drops every address it held, so it is never made on one yes.
- `Keeper.settle(hosts)` lets go of every host it holds that is not among the plugin's whole setting (called by the
  serving platform's plugin once the account's domains are read): a host taken out of the setting where a settle sees it
  comes back as not its own (a removal no settle saw: 1.49.8).

## 1.49.6 (2026-11-11)

`machines.rest`'s HTTPS takes nothing from the environment (the audit's note): no `~/.netrc` credentials added to a
request, no proxy or CA bundle from its variables. A request goes as the plugin made it, straight to the API's host.

## 1.49.5 (2026-11-11)

`RestClient.pages`: a next page on the same host with its port named (Azure's price list writes
`prices.azure.com:443`) is the same host, followed as before; only another host is refused. A pass stopped just
before a write says so as the host's result ("not updated: the plugin was detached: nothing written").

## 1.49.4 (2026-11-11)

What the DigitalOcean plugin's builder asked of the Dynamic DNS keeper: the stop is checked again just before a write
(after the address is asked again), and `known()` lists every host it holds as its own or was let take over, so a
plugin lets go of hosts no longer in its settings, a change made while it was not running too.

## 1.49.3 (2026-11-11)

The audit's three small findings in `machines.rest.RestClient`: a vendor's "slow down" reader is never asked of a 5xx (a
write that may have been done is not sent again); a list's next page given whole on another host is not followed, so
it is never sent the client's token; an error's raw words are cut after the secrets are taken out, so a secret across
the cut never shows.

## 1.49.2 (2026-11-11)

What an audit of the cloud plugins found before any key went in (session 87405e6a: eight reviewers, a skeptic per
finding):
- `machines.ddns.Keeper` changes only what is its own: a host with no A record (made), one already pointing at this
  network or at the address it set last (kept current, after a restart too: `state`, a JSON file the plugin names), and
  one the user let it take over (`take_over`, after the page's confirmation). A host holding another address, or several,
  is left as it is and said so (`foreign`, its `holds`), never cut to one address unasked; the page's Take over…
  (`table(take=True)`, `take_form()`) and a confirmed Update DNS now (`now_form()`). Just before a write the address is
  asked again: a stale one is never written back. `run_pass(stop=)` ends before its next write once the plugin detached;
  `let_go` forgets a host.
- `machines.rest`: `scrub` takes out a secret without its surrounding spaces and line breaks and each of its lines (a
  token pasted with its line break, said back in an error's quoting of a header); `bearer` sends a token stripped and
  refuses one holding a space or a line break.

## 1.49.1 (2026-11-11)

What the cloud plugins' builders asked of 1.49.0's helpers:
- `RestClient`: a 403 (a right missing) no longer drops a token, only a 401 does; `throttled(answer)`, a vendor's own
  "slow down" that is no 429 (Route 53's 400 Throttling), waited out like one; `request(data=...)`, a body sent as it is
  (Route 53's XML); `pages(headers=...)` (Linode's X-Filter); the rate limits of reads and of writes kept both (Azure's
  two headers), `clock_of` to say a reset's epoch as this machine's clock time; a vendor's own `...-retry-after` header honored
  (Azure Cost Management's).
- `ddns.Keeper`: `on_pass`, called at the start of each pass (a provider's cache of zones cleared); `table(empty=)`.
- `sources.apis.dead_links`: each page asked once (the addresses of its parts share its answer: Vultr's one-page
  reference was asked 110 times); a page that sends its reader on to an error page (a 200 at .../404 or .../errors/)
  is dead; the docstring says what no status can tell (a site answering every script alike).

## 1.49.0 (2026-11-11)

Plugin API 2.2: what a plugin attaches to (the user: "each plugin should reflect the the API its attached to, and present
links that provide documentation, the plugin interface should more or less contain what it already has, BUT, it should
also expose more of what the API is about"; "please revisit all plugins and the two new ones, and ensure this is true").
- `sources/apis.py`: `Api` (its maker, what it is about, its form, where it is reached, its version, how a caller proves
  who it is, its limits, what costs money, the day its facts were read from the maker's pages), `Link` (the maker's
  pages by kind: documentation, reference, guide, limits, pricing, status, changes, specification, console ...), `Area`
  (every part of the API, covered by the plugin or not) and `Call` (the calls it makes and the others the API offers,
  each saying whether it changes something or costs money); `problems`, `urls`, `facts_of` and `dead_links` (each
  address asked once: the plugins' page check, the only part that sends anything).
- `Plugin.apis` and `Plugin.api_facts()` (what it learned of its APIs while it ran: the server's version, the requests
  left, the last answer, asking nothing to answer it); `interface()` names its APIs.
- `registry.PLUGIN_API` is 2.2. Conformance: a plugin written for 2.2 declares at least one Api, each with a
  documentation link and https addresses only; a plugin declaring apis is written for 2.2; a 2.0 or 2.1 plugin loads
  unchanged.
- `ui/static/apis.js`: `LiminalApis.html(apis, facts)` draws a plugin's APIs on its page (the maker's pages as links
  opening in a tab of their own; the parts and calls it uses first, the rest behind "more of the API", kept open
  across a redraw), its styles on the themes' variables, so the charts app's page draws it alike.

For the cloud plugins (the user: "ALSO i would like to add two new plugins, Digital Ocean and LINODE"; "lets roll
plugins for EC2, vultr, azure and google cloud"):
- `machines/rest.py`: `RestClient`, a JSON REST API over HTTPS for a platform plugin (the plugin names the host and how
  a request proves who sends it: `bearer`, a signer, a `TokenSource` for a token that expires); a rate limit waited out
  (Retry-After), a read tried again, a write never sent twice; errors in words with the secrets taken out; what the
  answers said of the API's limits kept for api_facts (`facts()`); `pages()` for a list across its pages.
- `machines/ddns.py`: `Keeper`, hosts kept at this network's public IPv4 address through the provider's own DNS (the
  plugin reads and sets a host's A record; the name servers asked for the address are the plugin's), `hosts_of`,
  `split_host`, `minutes_of`, and the page's Dynamic DNS table.
- icons.js: the clouds' marks (digitalocean, linode, ec2, vultr, azure, googlecloud).

## 1.48.0 (2026-11-11)

The admin plugins' pages (the user: "the administration plugins don't seem to work right especially linux which doesn't
say anything about startup"). In `machines.admin`:
- An admin plugin is valid whenever it can read what it reads (on Liminal's own): not being elevated (root) no longer
  makes it invalid, so the platform keeps it enabled and in the tray. The rights are a fact beside it (`elevated`,
  `elevation`), and each change asks for them (Windows' prompt, sudo without a password) or says it needs them
  (`rights_words(kind)`, for a service's, a startup's at logon and a boot service's changes).
- Its page is its own tables and their confirmed forms (the platform's status contract): Services the framework relies
  on (Start…, Stop…, Restart…: the form `service`), Startups at your logon (Register… for each app without one, Run… or
  End…, Remove…: `logon-register:<app>`, `logon-startup` with run, end, enable, disable, `logon-remove`; an integrator
  of its own shown only), At boot, before anyone signs in, and The framework's processes. The raw lists move to
  `frameworkServices`, `logonStartups`, `bootServices` and `frameworkProcesses` (the status no longer carries
  `services`, `startups`, `processes` or `boot`, which the platform's page drew as its older admin tables, their buttons
  asking at once).
- A service changed from the page goes through `_service_change` (a subclass asks for the rights there: Windows' prompt
  once Windows wants an administrator); the setup's own starts keep `_service_action`.
- Where a plugin is not for this machine (`not_for_here`), `elsewhere()` says what it does on one it is for: words after
  the reason (the page shows them) and tables describing its sections, sent with no forms.
- `boot_rights()` is `rights_words("boot")`.

## 1.47.0 (2026-11-11)

Boot services for the platform's admin plugins (the user: "also windows and linux admin, need sections for starting
the platform, or an app that inherits the platform object as a service, headless"; "on boot"). In `machines.admin`:
- The apps a boot service may start (`boot_apps`, `BootApp`): the platform (`PLATFORM_APP`,
  liminal_platform.app.PlatformApp, known by its name: found among the classes of the app a plugin is attached to, else
  imported by that name when installed), then each app whose App class inherits it: the app a plugin is attached to,
  and those installed distributions name under the `liminal.apps` entry points (`APP_ENTRY_POINTS`:
  `lab = "liminal_lab.app:LabApp"`), each once by its NAME, its port by its PORT_VAR, else its PORT. `boot_command`:
  `python -m <module> serve --no-browser --port N` (pythonw on Windows; never --until-quiet).
- The startups' own hooks take `at="boot"`: `register(app, "boot", port)` (an app known, a port from 1024 to 65535 no
  other boot service has; made, not run), `startup(app, "start" | "stop", "boot")` and `unregister(app, "boot",
  accept_removal)`, refused until accepted a second time (`RemovalRefused`, its accept `accept_removal`). Their
  refusals are `BootRefused`, an AdminError and a ValueError, so the platform says them as refusals and offers the form
  again. `register`'s second argument is now `at` (`python` the fourth: every caller gave it by name).
- `Startup` carries `at`, `account`, `log` and `port`; the status carries `boot` and, for a plugin making boot services
  (`BOOT_SERVICES`), a table under `tables` (At boot, before anyone signs in: an app a row, the platform first, its
  boot service, the command, its state, who it runs as, its log, its buttons) and its forms under `forms` (Register…
  with the port, Start…, Stop…, Remove… asked twice), each confirmed with the exact change; what else wants a port is
  said beside it, and a clash in a confirmation only when it is the same port. A subclass gives `boot_how`,
  `boot_details`, `boot_rights`, `boot_stopping`, `boot_startups`, `_boot_register`, `_boot_action` and
  `_boot_unregister`. The setup reports the boot services and makes none.
- An admin plugin is valid when the rights can be had as a change asks for them (`may_elevate`: Windows' prompt on a
  desktop, sudo without a password), not only when the platform has them: a non-elevated platform's admin page offers
  its changes, each asking. Without either it is not valid, as before.
- `machines.keep` (new): a command kept running, for a boot task on Windows (Task Scheduler starts a task again only
  when it could not start it, never when its program ends with an error): `python -m liminal_libs.machines.keep --log
  PATH -- COMMAND`, started windowless, again 10 s after a failure, the wait doubling to 10 min while it keeps failing
  and back once a run has lasted 10 min, ended when the command ends well; the command held in a job object that ends
  it with the keeper (ending the task ends the app); its starts, ends and error output in its log, moved aside past 1 MB.
- `machines.windows`: `interactive()` (whether this process has a desktop Windows can ask on) and
  `PowerShell.can_ask()`; `run_elevated` refuses at once, denied, where Windows cannot ask (a boot service's platform,
  on no desktop) rather than waiting for a prompt no one sees.
- `interpreter()`: a Python named as it was given (a POSIX path stays one on Windows).

## 1.46.1 (2026-11-10)

An app's page by its file's own name is the page "/" serves (found by a review of the platform's page asking its login
every minute whether you are still signed in): `/index.html`, or another spelling this machine's file system finds the
same file by (on Windows `/Index.html`, `/index.html.`), was served whatever the sign-in said, so a page opened there
while signed out, told so, reloaded into itself and never showed the sign-in; and `/signin.html` signed in reloaded into
itself, the login saying signed in. Both are now the sign-in until the browser is signed in, then the app's page. An app
that inherits no login serves its page as before. `web.static_target`: the file `static_file` serves for a path.

## 1.46.0 (2026-11-10)

An app that inherits a login app (the user: "we need to shift over to platform, but make sure that the platform inherits
the login app so we can login to platform"; "using secret user"). An `App` naming `LOGIN_URL_VAR` and `LOGIN_URL` (the
platform's: LIMINAL_PLATFORM_LOGIN_URL, 8796; "none" or "off": none):
- `bound_login()`: its login app at that address, or started for it as its superclass when nothing answers
  (`start_login`: `inherited_by` its name, its title and its own address, so the login asks it for its plugins' pairs,
  and the login's file it finds), waited for.
- Its page is `ui/static/signin.html` (+ signin.js) until the browser is signed in there (`signed_in`, asked with that
  browser's login cookies): the login app's page in a frame, its way in the secret user by default; once it says you
  are signed in, the app's page opens. Without a login app answering, the app's page as before.
- `/login/...` passed on to the login app (its answers and its cookies back, the page's origin checked here first),
  writes included; `/api/trays` its tray, for the foot of the app's rail (`trays()`).
- liminal.css: the sign-in page.

## 1.45.0 (2026-11-10)

Where the logins of other domains answer (the user: "make sure every login instance has a database, it's location can
be remote"; "login apps can connect to remote login apps"; "and shift context to the remote execution"; "remote users
are like email format user@remote.domain.tld"; "IPC turns in to encrypted internet comms"): in `apps.scope`,
`remote_url(value)` (a domain alone is its https address; a URL kept as given; over https, http only to this machine),
`remotes_from("host=url;...")` (LIMINAL_LOGIN_REMOTES, `REMOTES_VAR`), and the login file's `[remotes]` section as
`Scope.remotes`, with `Scope.remote_url(host)`: a domain named there answers at its address (assigned here), any other
at https://its.domain (assigned there). `text()` writes the section.

## 1.44.0 (2026-11-10)

Liminal's sign: the `lambda` icon in `ui/static/icons.js` (the user: "the liminal icon is the italic lambda"; "replace
all user icons (login app) with the lambda sign"; then, of the drafts, "M looks good" (the mathematical italic lambda),
"in japanese calligraphy", "with a thick brush, should see hair lines at end of stroke", "now have horse hair brush
strokes"). The mathematical italic lambda's shape written with a simulated horse-hair brush (bristles in a teardrop
held at 45 degrees, the pressure along each stroke, every bristle running dry at its own rate) and traced into one
filled outline with its dry-brush streaks cut out (evenodd), about 4 KB, no font needed. It is the login app's icon
in the connections picture (`apps.traffic.APP_ICONS`, `App.connections`); `user` stays in the set.

## 1.43.0 (2026-11-10)

The login app on its own knows no other app; the app that inherits it says so (the user: "the log-in app should not
point to platform, integrator or charts, it should be standalone"; "when its inherited it can point to it's superclass,
charts, platform, or integrator"). In `apps.login`: `inherited_by(name, title, url)`, the environment an app gives the
login it starts (`LIMINAL_LOGIN_FOR`, `LIMINAL_LOGIN_FOR_TITLE`, `LIMINAL_LOGIN_FOR_URL`: `SUPER_VAR`,
`SUPER_TITLE_VAR`, `SUPER_URL_VAR`); `pairs_wanted(plugins)`, the pairs plugins ask for named by their variables (one
row a pair, a plugin's parts sharing the plugin's row; what the login computed from the registry itself until now);
`PAIRS_PATH`, `/api/login/pairs`. Every `App` answers `GET /api/login/pairs` from the plugins attached to it
(`App.login_pairs`), so charts, the platform or the integrator can each be a login's superclass. `Scope` drops `serves`:
a login's file names no app it serves (an old file's `serves` line is read past, `text()` writes none).

## 1.42.1 (2026-11-10)

Every field typed into looks alike in `ui/static/liminal.css`: email, url, tel and number fields take the border and the
background text, password and search fields have (and the light themes' field color). An email field had neither and
looked missing: the login's first-user form, where a look at the page found it (the user: "Yes, fix them").

## 1.42.0 (2026-11-10)

Touch screens and the on-screen keyboard on every app's page (the user: "let's do an update. I want to support touch as
well as mouse clicking on the interface ... We'll make sure it works across all apps"; "Support for virtual keyboard on
tablets and phones"). A new `ui/static/touch.js` (`LiminalTouch`), which every page loads right after theme.js: whether
the device has a touch screen (`(any-pointer: coarse)`, the class `touch` on `<html>`, kept current); `onLongPress(root,
selector, callback)`, a finger or a pen held still about 500 ms (more than 8 px of movement, a scroll or the lift cancel
it), the click after it swallowed and the browser's own menu and callout stopped there (on a picture inside it too), on
every device (Safari never makes a contextmenu of a long press; Chrome's and Edge's becomes the same long press, once).
While the finger is still down another finger's tap goes through (on the menu it opened, say), and a new tap of the same
kind ends a press whose lift was never seen (what it pressed drawn again under it). The bubble: a long press on anything
with a title (or `data-tip`) shows its words near the finger until the next tap, a scroll or a while, found as a mouse's
hover finds them (a logo or an icon inside a button shows the button's words; a link to nowhere, `href="#"`, has
words), never in an area marked `data-touch-own` (one with gestures of its own: a chart, the globe, a terminal), in a
field, or on a link to an address or a player (their own menus stay); where a long press is served, its words show when
its callback declines it. `.touch-only` and `.mouse-only` words. The keyboard: one name for each kind of field (ticker,
search, number, decimal, signed, secret or key, plain, name, username, email, url, password, code, text, terminal) and
the attributes it sets (`keyboard(kind, more)` for markup, `setKeyboard(el, kind, more)` in place of a kind set before,
`data-keyboard="kind"` filling in only what the field does not say); an API key or a secret is kept out of password
managers (autocomplete off, no capitals, no corrections). A redraw never interrupts typing: `typing(root)` and
`whenIdle(root, fn)` follow the focus and the words a keyboard is composing. No keyboard pops up unasked on a touch
screen: `autofocus(el)` focuses only when the user's last move was not a finger's (typing on the keyboard a finger called
up, its Go or Send included, is still the finger's; a hardware keyboard's keys and a mouse are not), and
`raiseKeyboard(el)` brings the keyboard back from a tap even when the field kept the focus. Room for the keyboard where
it lies over the page (Safari ignores the viewport's interactive-widget): the class `keyboard` on `<html>`, `--vvh` (the
height left above it) and `--vv-top` on `:root`; the field typed in brought into view there, when Chrome shrinks the page
above its keyboard (after a finger's tap only), and for each next field while the keyboard is up. A field in a frame of
the page's own origin (the charts page's bound login) counts as the page's.

`menu.js`: the menus a right click opens on a rail icon open by a long press too, with no wiring in the apps (the
platform's tray, the charts page's rail through panels.js): a contextmenu at the finger (pointerType touch or pen), and
`LiminalMenu.longPress(root, selector)` for other elements. A menu opened so stands beside the finger, its head gives the
pressed icon's own words (its data-tip, else its title), and a scroll closes it only while no finger holds it, a resize
only when the width changes. A page that loads touch.js after menu.js still gets the long press (found once the page is
read), and a page without it a word in the console. A mouse's right click is as it was. `charts.js`: a finger held on a
plot, or a tap, shows the crosshair and the tooltip at its time, the tooltip above the finger; a sideways move scrubs, an
upward or downward swipe still scrolls the page and shows nothing, and the tooltip stays after the lift until a tap
elsewhere or a scroll. `icons.js`: `dataLabel(d)`, a data-state icon's words, and `dataIcon(d, size, {text: true})`
showing them beside it.

`liminal.css`: targets of about 40 px whenever the device has a touch screen (buttons, selects, fields, the switch at
48 by 28, menu items, the charts' ranges and tables, list items, checkboxes at 22 px, room between a row's buttons), the
fields' words at 16 px at least (an iPhone zooms the page into a smaller one), no double-tap zoom on controls, hover
highlights for a mouse only, the bubble, the frame fitted above the keyboard, and below 700 px wide the list, the data
and the specifics in one column, the page scrolling as one and the rail held in view. Larger screens keep their layout.
Two fingers pinch the page over a chart's plot, except on Safari (it knows no `touch-action: pinch-zoom`; a pinch begun
beside the plot zooms there). The charts page's style.css carries the switch's and the menu's rules word for word, as
before (its test compares them): the touch sizes and the menu's hover split from its focus are to be copied there.

## 1.41.0 (2026-11-09)

A firewall's System and Application rules grouped again, by name (the user: "for the windows and linux firewall, lets
have the same system and application and other, but lets group by application under apps or system, try best to
organize under system and applications. Like system has 'core networking' or WSD or UPnP or RA Server or Remote
Assistance or network discovery or ... applications has like starcraft or edge"; "try to group the system by
'services'"). A plugin names the service a System rule belongs to and the application an Application rule belongs to
(`Sorted.name`), and the grouped table gives System and Application a heading per name (`children`, in the order of their
titles; each row's `sub`), which the platform draws with (+) and (−) under its group. A name in any case is one heading.
A rule moved into System or Application keeps its own name there; Other and the user's labels stay single lists. Each
name lists its first rules up to the plugin's limit, so every service and application is listed, where a whole group
listed only its first 100 before.

A rule turned off is listed too, and passed as `(key, Sorted, cells, {"off": True})` so the page shows it dimmed (the
user: "also rules that are turned off should be shown as well").

## 1.40.0 (2026-11-09)

Cursor's mark for its AI assistant (the user: "lets add an AI plugin for cursor"): `cursor` in icons.js among the makers'
marks, drawn in the set's own line and colour from the 2D logomark on Cursor's brand page: the cube's hexagon and the
arrow cut out of it, its top edge level, its tip at the cube's foot, its notch at the cube's centre. The plugin
(plugin-platform-cursor) names it in its `ICON`.

## 1.39.0 (2026-11-09)

Update packages among an install's tasks (the user: "move the update packages on to the TASK"): `update_packages` brings
the install chosen up to date by its family's manager (apt, dnf, emerge) as root, Liminal's own unless the user chose
another, one of the user's own when they did; the Task bar's `{job: "update", title: "Update packages"}` after Stop….

## 1.38.0 (2026-11-09)

An install renamed (the user: "lets allow renaming the o/s on all three plugins"): the Task bar's Rename… (`rename_install`,
its form `rename`, confirmed). WSL 3.0.3 has no command for it (`wsl --manage` moves, resizes, compacts and sets the
user), so the distribution, stopped first when it runs, has its name changed in WSL's own record: its Lxss key's
DistributionName, this Windows user's (`rename_registered`, `Wsl.rename`, `Wsl(rename=)` for a stand-in; each install's
key now in `Installed.key`), then is listed again to be sure. A name WSL takes (letters, digits, dots, dashes,
underscores, 64 at most), not another's. Liminal's own keeps Liminal- in front and the plugin follows it: its
DISTRIBUTION_VAR kept through its login, and `distribution_name` read through the login first. Windows Terminal's
profile and the Start menu's shortcut open a distribution by its id: they keep working, under its old title.

## 1.37.0 (2026-11-09)

The installs' tasks (the user: "instead of chosen, put task and for the tasks lets do terminal, start, pause, stop, allow
selection of the linux install by clicking on the list"; "tasks also include uninstall"). The "<System> installs" table
is chosen from by a click on a row (`select`: {hook pick_install, value}; each row {cells, key}), the selector above it
gone; above it `tasks` for the one chosen: Terminal, Start (`start_install`: a windowless session holds it up until Stop,
WSL stopping one with none: `Wsl.keep_running`, `Wsl(spawn=)` for a stand-in; a paused one's services resumed), Pause
(`pause_install`: each running service but the system's plumbing frozen by systemd's cgroup freezer, `FREEZE_SCRIPT`;
WSL itself cannot pause a distribution; refused where systemd is not the init), Stop… (`stop_install`: `wsl --terminate`,
confirmed) and Uninstall…, each `disabled` where it does not apply now; a paused install says Paused and how many of its
services are frozen (`paused`; `THAW_SCRIPT` thaws them and any other still frozen). `task_forms`: Stop and Uninstall.

## 1.36.0 (2026-11-08)

Every install of a WSL plugin's system, and a selector for them (the user: "for the WSL plugins, they need to list all the
'operating systems' that are installed under the plugin's regime, like ubuntu shows all ubuntu installs, fedora --
installs, gentoo -- installs"; "also the ability to uninstall and select which one to terminal in to"; "basically a
selector for different installs"). `machines.wsl`: `lxss_registry()` reads WSL's own record of each distribution
installed for this Windows user (HKCU's Lxss keys: the flavor and OS version WSL read from its os-release at install, its
Store package, its folder and disk), starting none; `Wsl.installed()` joins it with `wsl --list --verbose` (`Installed`:
name, state, WSL version, default, flavor, OS version, package, folder, disk, size); `Wsl(registry=)` for a stand-in (a
stand-in runner reads none unless given one); `Wsl.unregister`. `WslDistribution`: `owns` (the flavor, else the name or
the Store package: FLAVORS, NAMES, PACKAGES, the system's own name by default), `installs`, the status's table
"<System> installs" first (state, system and version, WSL, default, disk, whose: Liminal's own or the user's),
`installs` in words, one `wsl --list` for both; a selector (`pick_install`, `chosen`: the one picked, else Liminal's own,
never one of the user's chosen for them) whose install the terminal opens into (`terminal`, `terminal_title`, as its
default user; `terminalInto` in the status) and `uninstall` names (`wsl --unregister`, its disk deleted for good; one of
the user's own refused with `UninstallRefused`, `accept = "accept_risk"`, until accepted a second time; its form in
`install_forms`). Nothing else of the user's own installs is asked or changed.

## 1.35.0 (2026-11-08)

A firewall's rules in groups (the user: "for both firewalls, i need to have groups, like system or application and then
unassociated rules not tied to a specific application or system process can be in an other, i can create labels, like
system or application, as well and move the rules in to that"; "just use basic expansion like a (+) to open and close
labels"): `machines/rulegroups.py`. `Sorted(group, why)`: a rule's own group as its plugin finds it (system,
application or other) and why; `key_of(...)`: a rule's key, ten hex digits of what names it; `Grouping`: the user's
labels and the rules moved by hand, kept as one JSON value (`{"v": 1, "labels": [...], "moved": {group: [keys]}}`, under
30,000 characters: an environment variable's room); `RuleGroups(variable, login_of)`: read and kept through the plugin's
login (`Login.save`; nothing kept without a login), `new_label`, `rename_label` (its rules follow it), `remove_label`
(its rules back in their own groups), `move(keys, group, own)` (to a label, to another of the three, or `own`; a rule
moved to its own group is simply back there), `table(base, rows, per_group=, notes=)` (a status table with `groups`,
rows `{cells, key, group, own, why, moved}`, `move` and New label…: what liminal-platform 0.11.0 draws with (+) and (−))
and `forms()` (New label, Rename, Remove). The `Firewall` base offers the hooks `move_rules`, `new_label`,
`rename_label`, `remove_label` over `sorted_rules()` (a subclass's) and keeps them under `<NAME>_GROUPS`
(`GROUPS_VARIABLE`). Nothing of a label or a move changes the firewall.

## 1.34.0 (2026-11-08)

The firewalls' icons the user picked, and libvirt's own: `wallfire` (a brick wall with a flame before it: the user, "use
this icon for linux firewall") and `wallglobe` (a brick wall in three dimensions with the globe behind it: "this one for
windows firewall") take the place of `tuxbricks` and `windowsbricks`, which are gone; `libvirt` (its logo's open tin,
turned, penguins packed head to toe, the lid rolled back on its key: "the platform icon matches libvirt's ... libvirt
has a can of tuna as an icon"), so the libvirt plugin no longer borrows the platform's chip. Each in the set's own line
and colour.

## 1.33.0 (2026-11-08)

The platform's plugins by their makers' marks (the user: "for the icons, WSL, use the distribution's mascot or icon";
"for the firewalls, lets use an icon of TUX penguin or Windows and then convert it to a patchwork of bricks"; "for name
cheap, use it's icon"; "for the AI icons, lets use the respective mascot/icon from the business, logo, etc.."; "for the
docker and kubernetes plugins, use their respective logos"; "same with LXD and hyperv for windows"): fourteen icons in
icons.js, each drawn in the set's own line and colour (currentColor: the theme's) from the mark it stands for:
`ubuntu` (the circle of friends), `fedora` (the bubble and its f), `gentoo` (the g with its hole), `tuxbricks` (Tux, his
body a wall of bricks: the Linux firewall), `windowsbricks` (the four panes of Windows as brick walls: the Windows
firewall), `namecheap` (its N), `claude` (the spark), `openai` (the knot: the Codex plugin's), `grok`, `copilot`
(GitHub Copilot's pilot), `docker` (the whale and its containers), `kubernetes` (the helm), `lxd` (a cube of cubes),
`hyperv` (a machine within a machine). `icon()` draws a name the set lacks as the plug rather than an empty square.

## 1.32.0 (2026-11-08)

Who talks to whom, for an app's connections picture (the user: "the root plugin (platform) will need to visually
illustrate how plugins are connected to each other or to the main app/plugin/icon via IPC, all requests and
interactions should be classified and give the user a way to understand how the app and it's plugins communicate,
visually"):

- `apps/traffic.py`: `Traffic` notes each interaction (from, to, its class, what, how long, whether it went through):
  the latest 400 rows (the same thing said again within 30 s is one row, counted), a count per link (from, to, class:
  how many, how many failed, the mean time, the last), at most 300 links. `CLASSES`: read, change, ask, stream,
  attach, login, process, network. Never a value: a setting by its name, no hook's arguments, a program by its name
  alone, a host by its name or address and port.
- `Traffic.watch()`: the programs started and the hosts reached by an app's code and its plugins' noted, through one
  audit hook per process (`sys.addaudithook`: subprocess.Popen, os.system and the spawns, socket.connect and sendto;
  the name looked up just before a connect names its host). Who reached it is read off the calling code: the innermost
  frame whose `self` is owned (`Traffic.own`: a plugin, the app) or whose module is an owned plugin's package; code of
  no owner (the library alone, a test) is not noted. A link to this machine at a port of the framework's apps is drawn
  as that app.
- `RecordingLogin`: the login as one plugin (or the app itself) is lent it, its reads, listings, policy questions and
  saves noted by name.
- `App`: `traffic`; every request of its page noted (`classify`: a GET reads, anything else changes; a page in a
  browser apart from a program), the plugins attached, detached and asked by name (by whoever asks: a plugin asking
  another through its app names itself); `GET /api/traffic` = `connections()` (nodes: the app, its page, its login,
  its plugins, what they reached; the links; the latest rows); `login_for(name)`; opt-ins `TRACE_LOGIN` (a plugin
  attached is lent a RecordingLogin), `WATCH_OUTSIDE` (watched once served), `READ_HOOKS`, `known_ports()`,
  `plugin_node()`. `interface()` lists `connections`.

## 1.31.0 (2026-11-08)

A setting kept through the login (the user: "i need a way to put my credentials in to the namecheap plugin and allow it
to function"; earlier, "all plugin states/keys will be stored with the associated user", "but we will add login
later"):

- `Login.save(variable, value)`: the setting kept for the signed-in user, its pair named by the variable (None forgets
  it); where, in words. The base refuses (Unauthorized); `EnvironmentLogin` keeps it among the user's environment
  variables (Windows' user Environment key and this process, so it holds at once and after a restart; elsewhere this
  process only); `LoginClient` as a pair of the login app (PUT or DELETE /api/pairs/<pair>).
- `EnvironmentLogin(saved=...)`: an app's choice (the platform's) to read the variables saved after its process
  started too, under the process's own: `saved_variables()` (Windows' user Environment key). Off by default, so a
  plugin's own login and a test read the process's environment alone.

## 1.30.0 (2026-11-08)

A port's way in, checked hop by hop, for the hw-stats plugin's path check (the user: "i have this computer as DMZ host
so, basically the check needs to validate the computer, the router/gateway to the computer, then the internet to the
computer"; "i don't think the plugin is able to check if there is a listener or to listen on the port in order to
validate the traffic"; "if there is a python-tcpdump that would be good ... as a listener"):

- `capture.py`: a tcpdump in Python. Packets on a port watched through libpcap by ctypes, no package: Npcap's
  wpcap.dll on Windows (non-administrators too, unless Npcap was installed for administrators only), libpcap on Linux
  (root or CAP_NET_RAW). `Capture(address, ports)` opens the adapter holding the address (not promiscuous), filters TCP
  on the ports, keeps each packet's addresses, ports and flags (`Packet`; no payload) until `stop()`; `parse` reads
  Ethernet (VLAN tags too), loopback, raw IP and Linux cooked frames, IPv4 and IPv6; `available()`. Packets are seen at
  the adapter, before the firewall decides.
- `netpath.py`: `local_route()` (this machine's address and gateway: GetBestRoute on Windows, /proc/net/route on
  Linux), `ping`, `hops(target, count)` (tracert, else traceroute or tracepath), `kind` (public, private, shared:
  a carrier's NAT, loopback, link-local).
- `ports.Listener`: a port listened on for a while, each connection accepted, noted (`Arrival`) and closed.

## 1.29.0 (2026-11-08)

This network's public address and its ports checked, for the platform's hw-stats plugin (the user: "lets make sure
platform hw stats is able to get the current public IP, and verify that 'selected' ports are available or blocked";
"there should be a way to check ports"):

- `dns.public_address(version, servers)`: the IPv4 or IPv6 address the internet sees, asked directly of the name
  servers the caller names that answer with the asker's own address (an A or AAAA record, or a text record holding
  it); a global address of that version only; (the address, whose answer it was) or (None, why). `dns.query` takes
  the server to ask and nslookup's wait.
- `ports.py`: `parse_ports` ("25, 80 443; 8765-8768", at most 12 at once); `here` (what listens on each port here,
  from a probe's sockets: each program, on every address or this machine's own only); `reach_out` (a connection out
  to a host the caller names, a server answering on every TCP port, its port 80 tried first); `Outcome` (open, closed
  when refused, blocked when nothing answered, failed; listening, free), `tally`, `listening_pids`. The services
  asked (the servers, the port testers) are the plugin's to name, as every outside host is a plugin's.
- `WindowsProbe.program_names` and `LinuxProbe.program_names`: a process's program by pid (a port's listener named).

## 1.28.1 (2026-11-08)

Docker inside a stopped WSL distribution never seen running is said as not asked (`{"asked": false}`): the
platform's page had read "installed: no" for an engine nobody asked about, since asking would start the
distribution; once seen, its version is kept and said with the distribution stopped.

## 1.28.0 (2026-11-08)

The services of a WSL distribution (the user: "lets have, in the WSL plugins, a breakdown of the major services running, the 'scanning function' should be capable of using openrc or systemd to look for init type and differentiate between somewhat trivial processes and major services that are online"): `machines/services.py`, one script run as root (the init
system found and PID 1; systemd's units with the memory of those running, OpenRC's `rc-status --all`, SysV's
`service --status-all`; the processes), `parse`, `classify` (major: Docker, databases, web, mail and DNS servers, SSH,
VPNs, the firewall, Liminal's apps; other: shown with its own description; the system's own: counted and named in a
note) and `Scan.table` for the platform's page; `WslDistribution.services` (a hook; the status carries the breakdown
and its table). Scanned only while the distribution runs, kept 30 s. A status, the Docker check or the instance list
no longer starts a stopped distribution (the plugin lifecycle: nothing runs that nobody uses); Docker inside is said
as last seen.

## 1.27.0 (2026-11-08)

The Linux plugins are for a native Linux machine only (the user: "the scope of linux administration is only on
native linux O/S"; "it's not for administrating WSL instances"; "Yes, firewall too"): `machines.linux.why_not_native(what)`
says why the machine the platform runs on is not one (Windows, macOS, a WSL distribution by its kernel's release or
WSL's variables), "" on a native Linux machine. `MachinePlugin.not_for_here()` ("" by default) is honored first by
the base status and by the Admin and Firewall bases' status and setup: the status says `applies` False with the
reason (`not_here_status`; the key documented since 24a07f6), the setup changes nothing, the platform offers no setup.
plugin-platform-admin-linux 0.4.0 and plugin-platform-firewall-linux 0.3.0 use them.

## 1.26.1 (2026-11-08)

A WSL plugin's setup says each step before it runs (the user: "Yes, do it" to a line when each step starts, so quiet
steps do not look stuck): `wsl --update` streams what it prints, a root file system's download shows how far it has got
on one line rewritten (saved as a part file, renamed once whole), the packages' update says it is starting. The
platform's terminal: a read held until there is output (`Output.wait`, `finish`; `Terminal.read(since, wait)`), so a
page keeps one read open and shows its echo at once (the user: "in the terminal, characters repeat": two reads at once
drew the same output twice).

## 1.26.0 (2026-11-07)

The WSL distribution plugins check this PC before installing their system (the user: "each plugin should have a scheme
for checking the environment to see if it supports installing the operating system it has in its name, if the criteria
are met according to the O/S, then the install method should be not locked out"): `WslDistribution.check()` (Windows
that runs WSL 2, WSL installed, its kernel, WSL 2.4.4 or later for a named install, the system on offer, the processor,
the free space; `ready` and `installed`, why not). Their long commands stream what they print to a setup's log that
has a `write` ("after the install is run a terminal pops up in the plugin and shows the install progress": `Wsl` runs
with `out`, wsl's words in UTF-8 through WSL_UTF8). `update_packages` brings the system's packages up to date by
apt, dnf or emerge ("after the install is complete, the user can use the plugin to update the environment's packages");
`terminal()` gives the command of a login shell into it, with a terminal of its own inside Linux ("the plugin also
allows for a user to login through a terminal in to the environment"); `machines.terminal`: `Terminal` (a process's
output read from an offset, the keys written to it) and `Output`. The resources monitor reads the disks' I/O, hardware
only ("lets get disk io ... in hwstats"; "the platform only cares about hardware"): `Disk`, `WindowsProbe.disks()`
(each fixed drive's counters, no rights needed), `LinuxProbe.disks()` (/proc/diskstats, whole disks), each disk's and
all disks' bytes read and written a second in the view (`disk`) and over time (`diskRead`, `diskWrite`).

## 1.25.0 (2026-11-07)

A Linux target defaults to Liminal's own WSL distribution on Windows (the user: "Yes, do it" to the Linux admin and
firewall plugins targeting Liminal's WSL distribution by default): `linux.Shell` without a target takes the installed
Liminal-Ubuntu, then Liminal-Fedora, Liminal-Gentoo (`wsl_distributions`, `liminal_distribution`), and says when there
is none (`liminal_missing`, `scope_note`). A firewall or admin plugin on a target that is not Liminal's runs no command
there: its status says why (`MachinePlugin.scope_note`) and its setup changes nothing. The user's own distribution is
never taken.

## 1.24.0 (2026-11-07)

A machine plugin says whether it is valid: set up for Liminal, on something of Liminal's own (the user: "if a plugin
is not in a valid state it has to be disabled"; "there are no WSL-liminally scoped installs, so all three WSL
plugins are invalid"; "only hardware stats and preferences seem valid atm"): `valid` and `why` in its status. A WSL
distribution plugin is valid with its own distribution installed, named `LIMINAL_PREFIX` + the distribution
(Liminal-Ubuntu): the user's own is never taken, and the setup installs Liminal's beside it (`wsl --install <source>
--name <name> --location <folder>`, WSL 2.4.4 or later). A firewall is valid on, guarding Liminal's, with Liminal's rules
and none of the framework's missing; an admin with the rights on Liminal's. `MachinePlugin.scope()`, `linux.Shell.scoped`
(this Linux machine, or a WSL distribution of Liminal's own: WSL's default distribution is the user's), `liminal_scoped`.

## 1.23.0 (2026-11-07)

The apps' charts and two controls in `ui/static`, for every app's page (the user: "allow me to right click on
the icons to disable them on the right icon menu, also allow for enable disable switch (left to right) on the
plugin description"): `charts.js` (`LiminalCharts.cards/draw/update`: line charts of series over time by the
data-viz rules, a crosshair and one tooltip for every line, the keyboard's arrows, the samples as a table,
redrawn in place on new samples), `menu.js` (`LiminalMenu.open`: a context menu at the pointer), and in
`liminal.css` the switch, the menu, the charts and the categorical slots `--series-1..7` for the dark and
light themes, validated against the page. The UI's preferences (the user: "add a preferences plugin for the
'UI' and add the different themes"): `ui.THEMES` (Dark, Midnight, Graphite, Light, Paper: liminal.css's),
`ui.preferences()`/`save_preferences()` over one file for every app on the machine (the data folder's
`ui.json`, LIMINAL_UI_FILE), `GET /api/ui` on every app's frame, and `theme.js`, which paints a page in it.
`resources.role_of`: the charts app's host processes are named by what they host ("Host: fetcher", "Host:
feed-massive") rather than "host command".

## 1.22.1 (2026-11-07)

Docker's repository is the distribution plugin's (`WslDistribution.docker_repository`), filled into the
family's recipe by `install_script()`: the library's code names no outside host (the charts app's boundary
rule), as the Gentoo plugin already names its own. A recipe needing a repository the plugin does not name
fails the docker step in those words.

## 1.22.0 (2026-11-07)

The resources monitor on Linux as on Windows (the user: "i need the hardware monitoring that was in charts,
it needs to be windows and linux agnostic, ie it runs on both ... hw-stats platform plugin"): `resources.
LinuxProbe` reads /proc and /sys (the processes' CPU time, memory, I/O, threads and open files; the machine's
CPU and memory; the adapters' bytes and link speed; every TCP connection, each with its process when it is
one reported), the figures `WindowsProbe` gives, so the `Monitor` reads both alike; `default_probe(match)` picks
it on Linux. The processes reported and their roles are parameters: `WindowsProbe(match)`, `LinuxProbe(match)`,
`Monitor(roles=, own=)` (the charts app's by default: `is_app`, `role_of`); `is_framework` and `framework_role`
take every Liminal app (the integrator, the login, the platform with their ports). `view()` says the `system`.
`icons.js`: `gauge`.

## 1.21.1 (2026-11-07)

`liminal.css`: a list item's icon keeps its size beside a long line; a chip stays on one line.

## 1.21.0 (2026-11-07)

The apps' layout as the user gave it: "the specifics are on the right hand side before the icons on the very
right, and the larger window from the left to right is used to describe or display data"; "plugins are
better described as a list of details w/ the specifics in the right hand column, just like the charts had a
right hand column". `liminal.css`: `.app-main.cols` holding `.app-list` (what there is), `.app-data` (the
selected item's data) and `.app-side` (its specifics, before the tray), list items, `.chip`. `icons.js`:
`shield`, `wrench`, `terminal`. Every machine plugin has an `ICON` for the platform's tray ("active plugins,
will be part of the tray on the very right side"): a firewall's the shield, an admin's the wrench, a WSL
distribution's the terminal, the chip otherwise.

## 1.20.2 (2026-11-07)

Commands in a WSL distribution go through `wsl --exec` (machines.linux.Shell, machines.wsl.Wsl, the engine's
instance `wsl -d <distribution> --exec docker`): with `wsl --`, WSL hands the command line to the
distribution's default shell, which expanded `$variables` and split words before the command ran (found on
this PC: a script's `$PRETTY_NAME` came back empty). Scripts and arguments now reach the command as they are.

## 1.20.1 (2026-11-07)

The firewall plugins offer `allow`, `remove` and `wanted`, the admin plugins `service`, `startup`, `register`,
`unregister` and `processes`, by name (`Plugin.ask`, `interface()`): what the platform's page asks of them.

## 1.20.0 (2026-11-07)

The firewall and admin bases of the platform's plugins (the user: "i also need a windows and linux firewall
plugin for the platform"; "and a windows and linux admin plugin for platform"):

- `machines/firewall.py`: `Rule` (one of Liminal's own, or another's read as it is), `app_ports` (the framework's
  pages), `host_port` (what a `docker run -p` entry publishes on every address), `service_rules` (a domain login's
  mail server container on this machine), `Firewall(MachinePlugin)`: the backend a plugin implements (`state`,
  `list_rules`, `add_rule`, `delete_rule`, `enable`, `can_enable`, `exposing`), `allow`/`remove` (Liminal's rules
  only, group "Liminal"), the status and the setup (`enable`, `exposure`: a finding, never a change, `rules`).
- `machines/admin.py`: `SystemService`, `Startup`, `APPS` and `start_command`, `app_of`, `Admin(MachinePlugin)`:
  the rights and how they are had, the framework's services (started when stopped, never an SSH server), the
  apps' startups (read, run, ended, made or removed when asked; the setup makes none), the framework's processes.
- `machines/windows.py`: `PowerShell` (an encoded, wrapped script; failures in their own words, `denied` for an
  administrator's; `json`; `run_elevated` through UAC; `run_admin`: elevated only with LIMINAL_ELEVATE=prompt),
  `is_elevated`, `quote`. `machines/linux.py`: `Shell` (root here through `sudo -n`, or in a WSL distribution
  through `wsl -u root`; targets local, wsl, wsl:<distribution>).
- `machines.CommandError` (`denied`); `MachinePlugin.STEPS` and a `summary` in every status (the WSL base's too).

## 1.19.2 (2026-11-07)

`WslDistribution` is a plugin base, not a contract class: the hooks it gives count as the plugin's own
(`interface()` names them; `ask()` calls them).

## 1.19.1 (2026-11-07)

`machines.wsl.wsl_path` collapses doubled separators.

## 1.19.0 (2026-11-07)

The machine kind of platform plugin, and named Docker instances (the user: "the platform is the interface
for the software/hardware which facilitates the liminal framework"; "the ubuntu plugin needs to be able to
install docker (do everything manually) and allow different docker instances to support the liminal
framework"): `machines.MachinePlugin(PlatformPlugin)` (KIND machine; hooks present, status, setup, run,
instances, scan, settings), found by the registry as `MACHINE`/`MACHINES` and listed by
`registry.machines()`, conforming (`MACHINE_HOOKS`), attached by `attach_registry`, its variables among
the plugins'. `docker.Instance` and `docker.instances()` (this machine's `local`, its contexts
`context:<name>`, a `host`, and what the machine plugins run), `docker.instance(name)`,
`Docker.for_instance`; `Docker(command="wsl -d Ubuntu docker")`, a command with a prefix; `translate`: a
volume's host path as the engine sees it (a Windows path under WSL). A login file's `[server] instance =
name` picks the engine.

## 1.18.2 (2026-11-07)

`docker.wsl()`: on Windows, whether WSL 2 is there (what a local engine runs its Linux VM in); `describe()`
carries it when no engine is installed and no context or host names another machine. INTEGRATION.md says what
containers need: WSL 2 for a local engine on a Windows PC, nothing for a context, native on Linux; every app
runs without containers.

## 1.18.1 (2026-11-07)

The container command is a setting (the user: Rancher): `Docker(command=)` or LIMINAL_DOCKER_COMMAND, `docker`
by default (Docker Desktop, Rancher Desktop's dockerd engine), `nerdctl` for Rancher Desktop's containerd
engine, `podman` likewise; `describe()` names it, and a missing command says what gives it.

## 1.18.0 (2026-11-07)

Docker in the framework (the user: "i want to integrate docker with the liminal framework"; "the container
or email server, would be responsible for services rendered outside the local domain"): `docker.py`, a
driver over the docker command alone, windowless (`Docker(context=, host=)`: this machine's Docker or
another's through a context or a host, LIMINAL_DOCKER_CONTEXT/LIMINAL_DOCKER_HOST; `available`, `version`,
`containers`, `container`, `pull`, `run`, `ensure` (made, started or left running), `start`, `stop`, `remove`,
`logs`, `exec`, `inspect`, `health`, `compose`, `describe`; `Service` as `docker run` would make it; `Container`
as `docker ps` lists it; `DockerError`; a runner stands in for the command in tests). A login's file declares
its mail server container under `[server]` (`Scope.service()`, `Scope.docker()`: image, name, context or
host, hostname (the admin host), ports, volumes (`./x:/y` under the login's data), `env_NAME` with the case
kept, restart, command).

## 1.17.0 (2026-11-06)

A domain's login has an account of its own, and the pieces to check its mail server with it (the user:
"the login-app would need it's own admin account ie. admin@liminal.domain.tld it would need to be valid in
the DNS record ... and the admin account could be used to test the server so that it can send and
receive with the user email and also see if emails can be sent to other servers, without error"):
`Scope.admin` ([login] admin = admin@<a host under the domain>; `admin_address`, `admin_host`; the codes
come from it unless [mail] from says otherwise), `Scope.imap` ([imap]: the admin mailbox; `imap_variables`);
`dns.py` (`addresses`, `mx_records`, `txt_records`, `spf_record`: what the machine's resolver says, now);
`mailbox.py` (`MailboxSettings` from LIMINAL_IMAP_*, a file's [imap] and the secret store; `Mailbox.find`:
whether a message with a subject is in the admin inbox, over IMAP). `mail.mx_records` reads through dns.py.

## 1.16.0 (2026-11-06)

What a login is tied to (the user: "have like a setup.cfg for the login, and then like other web apps
use that cfg file to decide the domain/scope of the login"; "login apps tied to domains (with email
server) or local (file://project/folder)"; "use a url regardless, file if local, domain w/ email server
in mail record (lookup) or specified if none in the domain lookup"): `apps.scope.Scope`, read from
`liminal-login.cfg` (`Scope.find`: LIMINAL_LOGIN_CFG, the workspace, the working folder or one above,
the data folder's login/), whose [login] scope is a URL: `file:///...` a project folder (a local login:
no email, no sign-up; its users in the folder's store/data/login or .liminal/login), `https://domain` the
domain's users (their codes through the domain's own mail record, or the [mail] server named;
`members` domain or any). `MailSettings.from_env(cfg=)` and `Mailer(cfg=)` take the file's [mail]
between the saved variables and the environment; `MailSettings.through_server` (an account at a host, not
direct: what a sign-up needs); `mail.mx_records(domain)` (the mail record alone, [] when none).

## 1.15.0 (2026-11-06)

The app as the mail server of the user's own domain (the user: "it looks like i need a domain/email
server for this to work"): `dkim.py` signs what the mailer sends for the domain (RFC 6376, RSA-SHA256,
relaxed/relaxed; From, To, Subject, Date, Message-ID), given a key (`generate_key`, kept by the login app)
and one DNS record at the domain (`dns_record`: `<selector>._domainkey.<domain> TXT v=DKIM1; k=rsa; p=...`;
`published` reads it back through the machine's resolver); `verify` does what the receiving server does.
`LIMINAL_SMTP_DKIM_KEY` (the private key's file), `LIMINAL_SMTP_DKIM_SELECTOR`, `LIMINAL_SMTP_DKIM_DOMAIN`
(the sender's domain unless said); `MailSettings.signing`, `signing_domain`, `dkim_record`, `describe()['dkim']`;
`Sent.signed`. With it a message from an address at the domain passes DMARC wherever it lands, home
connection or not; a receiver may still want a reverse name for the address.

## 1.14.0 (2026-11-06)

A mail account kept safely, used at once (the user: "is there a way to add something secure to the python
env?"; "so it looks like i need a domain/email server"): `secrets.py` keeps a secret of the user's in
Windows' Credential Manager under `liminal:<VARIABLE>` (`get`, `put`, `remove`; a stand-in backend
elsewhere). `MailSettings.from_env()` reads the process's environment over the user's saved variables and
takes the password from the secret store when it is in neither, and a `Mailer` built without settings reads
them anew each time, so `liminal-login mail setup` counts for a login app already running. TLS to a mail
server on this machine (Proton Bridge at 127.0.0.1) goes without its self-signed certificate verified.

## 1.13.0 (2026-11-06)

Direct delivery, no mail account (the user: "i am pretty sure you can use a terminal to send email if to
the correct port with right protocol"; Proton's exchangers took a message from this machine on port 25):
`LIMINAL_SMTP_HOST=direct` with `LIMINAL_SMTP_FROM` (your address) sends each message straight to the
recipient's own mail exchangers (`mail.exchangers(domain)`: the MX records through the machine's resolver,
by preference, the domain itself when it has none), port 25, STARTTLS when offered (a code never goes in the
clear unless `LIMINAL_SMTP_SECURITY=none`), the next exchanger when one is not reached. The machine calls
itself `LIMINAL_SMTP_HELO`, else its full name, else `liminal.local` (`MailSettings.helo_name`);
`MailSettings.direct`; `describe()` says `direct`; `Mailer(resolve=)` for a test's stand-in.

## 1.12.0 (2026-11-06)

`Mailer.send` returns the mail server's word that it took the message (the user: "i will need a way to
check the server response to see if it received the email and only if it did, does it wait for the
response"): `mail.Sent` (the address, the server, its reply to the message's data with the code, when,
the message id). The envelope goes step by step (MAIL, RCPT, DATA) so a refusal of the sender, the
address or the message is a `MailError` in the server's own words, and the log line carries the reply.
Every message gets a Message-ID (the sender's domain) and a Date.

## 1.11.0 (2026-11-06)

The pairs are named by the variables (the user: "By the variables"): a plugin's key variable
`MASSIVE_API_KEY` is the login app's pair `massive-api-key`, `ALPACA_API_KEY_ID` is `alpaca-api-key-id`
(`apps.pair_name`, `apps.variable_name`, `KeyVar.pair`), so the login app's pairs, the user environment
variables and the Plugins view name the same thing.

- `Login.names()` (the pairs there are, when a realization can list them; `LoginClient` and
  `EnvironmentLogin` do) and `Login.variables(wanted)`: the variables among `wanted` the login furnishes
  from its pairs, nothing asked twice; a login not signed in furnishes none.
- `Settings.load(env, env_file, login=None)` and `load_settings(login=)`: with the app's `Login`, the
  plugins' variables it furnishes win over the `.env` file, the saved variables and the environment
  (the login is the root authorization); without one, as before.
- `apps.attach_registry(app, only=None)`: every plugin the registry loaded attached to `app` with the
  app's login (one system with `only`; a plugin another app holds is left alone), the names attached
  returned.
- `EnvironmentLogin.vector(name)` reads the variable of the pair's name (`massive-api-key` ->
  `MASSIVE_API_KEY`), or the `pairs` mapping given; `names()` lists the pairs of the variables set.

## 1.10.0 (2026-11-06)

The authorization interface and the plugins' IPC surface (the user: "the app plugins need to use the
Abstract Base Class login as the only way to present an interface for IPC, between plugins and login
and the app as far as AUTHORIZATION"; "the plugins use an ABC plugin to communicate IPC between
themselves and the APP for functionality"; "the app itself (either chart or integrator) has plugin ABC
as well"; "the plugin ABC will enumerate attached plugins and their API").

- `apps/authorization.py`: `Login`, the abstract base every plugin and app holds a realization of
  (`user`, `vector`; `key(plugin)`, `account`, `password` by the pairs' names; `has`, `may`, `signed_in`,
  `describe`); `Unauthorized`; `EnvironmentLogin` reading the user environment variables (the keys'
  store until every plugin is attached through an app). `LoginClient` realizes `Login` over HTTP to the
  login app of a namespace (`LoginRefused` and `LoginUnreachable` are `Unauthorized`).
- The plugin contract: `Plugin.HOOKS` by kind (feed, publisher, assistant), `Plugin.login` and `Plugin.app`
  set by `attach(app, login)` (a record too), `interface()` (its name, kind, system, versions and the hooks
  it answers itself with their signatures), `ask(hook, ...)` (a hook by name; across the pipe once the
  plugin is resident), `detach()`.
- `App.login`, `App.attach(plugin)`, `detach`, `plugin`, `plugins()` (the plugins attached and their API),
  `ask(name, hook, ...)`, `interface()` (the app's own surface, the same shape); `GET /api/plugins`,
  `GET /api/interface`. Tests: tests/test_authorization.py.

## 1.9.1 (2026-11-06)

`forward(..., drop_cookies=(prefixes,))`: the browser's cookies that are not the bound app's business stay
with the front (the charts front keeps the login app's session from the integrator). The bound app's
own cookies keep their path unless `cookie_path` says otherwise, so the main page's request carries
the login's session and the front can ask who is signed in.

## 1.9.0 (2026-11-06)

The apps bound together, `apps/binding.py` (the user: "objects that I can bind together, like the login
app and the integrator app ... I can still link to an existing integrator and get its functions tied
into the chart app ... seamlessly like it is local"): `Binding(name, url, module)` (reachable, its tray,
the prefix a super app serves it under), `tray_of(url)`, `start_app(module, port, env)` (the app's
`serve --no-browser --port N --until-quiet`, detached and windowless), `wait_for(port, seconds)`, and
`forward(handler, method, url, path, cookie_path=...)`: a front passes a page's request on to the bound
app and its answer back as it comes (an event stream chunk by chunk), the bound app's cookies with their
path narrowed to the prefix. `App.serve(until_quiet=seconds)` ends the server once no request has come
for that long (`App.touch`, every request). Tests: tests/test_binding.py.

## 1.8.0 (2026-11-06)

Outgoing mail, `mail.py` (the user: "send an email out, to an email server with correct credentials so
that its not blocked, like proton or gmail"; "this operation can be part lib, and part login app"):
`MailSettings.from_env()` reads one SMTP account of the user's from LIMINAL_SMTP_HOST, _PORT (587),
_SECURITY (starttls, ssl, none), _USER, _PASSWORD and _FROM (Gmail with an app password, Proton Business
with an SMTP token, or Proton Bridge on the machine with no login); `Mailer.send(to, subject, text)` sends
through it (`MailError` names what went wrong without the password; the log names the address masked);
`mask(address)`. The reserved names (`sources/keys.APP`) take the SMTP and login variables, so no plugin
claims them. Tests: tests/test_mail.py, on stand-in servers.

## 1.7.0 (2026-11-05)

The apps' frame (the user, 2026-11-04: "define all this stuff in liminal libs ... the library basically
facilitates the interprocess communication, the way the apps can bind to each other, or interoperate,
or seamlessly connect ... As well as the framework for the graphics. The common themes and drawing
methods"; what is particular to one app stays in that app's repo), built for the first app on it,
liminal-login.

- `web.py`, moved here from the charts app's gui/web.py: what every app's server shares (`listening`,
  `send`, `send_json`, `local_only`, `from_this_app`, `cookie`, `profile_cookie`, `static_file(handler,
  rel, dirs)` reading the first of the folders given, `MAX_BODY`, `WRITE_HEADER`).
- `ui/static/`: `icons.js` (moved from the charts app; the `user`, `key`, `eye`, `eyeoff`, `trash` and
  `logout` icons added) and `liminal.css` (the themes' variables, the base controls, the rail, a small
  app's page); `ui.STATIC` is served beside every app's own files.
- `apps/`: `App` (an app's NAME, TITLE, master ICON, PORT and PORT_VAR, its STATIC folder; `tray()`,
  `items()`, `api(handler, method, path, query, body)` for its routes, `page()`, `start()`/`stop()`/
  `serve()` at its port on 127.0.0.1 alone, a taken port replaced by a free one; `GET /api/tray` and
  `GET /api/app` answered by the frame; every write needs the write header and a JSON object), `Refused`,
  `Tray` and `TrayItem` (the master icon first, then the app's view plugins; the dividers between
  bound apps' trays come with the binding), and `LoginClient` (`sign_in`, `sign_out`, `user`, `pairs`,
  `vector`, `put`, `remove`; `key(plugin)`, `account(plugin)`, `password(plugin)` for the pairs named
  `<plugin>-account-api-key` and the like; the session token in `X-Liminal-Session`; `LoginRefused`,
  `LoginUnreachable`; LIMINAL_LOGIN_URL, 8795 by default).
- Tests: tests/test_apps.py.

## 1.6.0 (2026-11-04)

The data specs, plugin API 2.1 (`sources/data.py`; the user, 2026-11-03: "every plugin needs to furnish
the correct mechanisms for assessing data, data integrity, provide a 'spec' for the data, different
source plugins like massive and Tingo can inherit 'stock_symbol_data'. obviously the api for each
source provider is different so the calls are inherent (external calls to source) of the plugin
itself"). A class per kind of data a plugin delivers, three methods each: `spec()` (the fields and
dtypes of a bar or tick row, the resolutions, the sessions and calendar, the adjustments, the symbol
form; a document's parts; the products and the store each goes to), `assess(frame, since, until)`
(what is held and what is missing, as the coverage ledger's spans; completeness against the calendar's
slots; latency; with a plan, freshness's state: what the coverage planner and the integrator's
assessor read) and `integrity(frame)` (the bad-data rules behind one method, `baddata.malformed` and
`baddata.spikes` called, not copied; duplicates, rows outside the sessions, gaps inside them, a
required field missing; `compare` for two feeds' copies of a span, `audit.compare`; `scan` for the
rules that need the store, `baddata.scan_series`). The fetching stays in each plugin's DataSource.

- `TimeSeriesData`, the feeds' bars and ticks: `StockSymbolData` (the user's stock_symbol_data: the
  consolidated tape's hours, split-adjusted prices, TICKER or TICKER.SUFFIX), `IndexData` (regular
  hours, no volume), `FxData` (Sunday 17:00 to Friday 17:00 ET, day bars UTC days), `CryptoSymbolData`
  (around the clock, UTC days, a market per exchange so two copies' volumes are not judged, trades
  without sale conditions) and `FutureData` (CME sessions, settlement dates, no adjustment at a roll);
  `slots` (the bar starts the calendar expects), `rows` and `wire` (a frame in either shape, the feeds'
  or the store's). A feed plugin declares its own where the vendor's data differs
  (`FeedPlugin.data = {"stock": MassiveStockData}`, a subclass of the asset class's) and the contract
  gives the asset class's otherwise (`FeedPlugin.data_for(asset)`), so every plugin conforms unchanged.
- `DocumentData`, the publishers' documents, with the parts `Paragraph`, `Page` and `Statement` and
  `Document` (the original as the stores hold it, with its pages and the statements parsed from it):
  `ReleaseData` (an agency's items, GOV_ITEMS), `HeadlineData` (a vendor's headlines, NEWS) and
  `FilingData` (a filing's pages and statements: the `FILINGS` kind, to be registered in
  storage/documents.KINDS when filings are fetched); a document's completeness is its required
  fields, every page in its run and every statement parsed through; a publisher declares its class
  (`PublisherPlugin.data`) or takes its kind's (`PublisherPlugin.document_data()`: a vendor's
  headlines, every other's releases).
- Storage, in the classes (the user: "mongo is used to store the original source document, while a
  different database is used to evaluate or derive information from the original document"): each
  class's `products` (`Product`: the Store picker's type, the engines, where) name the original (a
  document to MongoDB, or SQLite until it moves; a feed's bars to its file, its closed months to
  DuckDB, its ticks) and what is evaluated or derived from it (parsed statements, the AI evaluations,
  the bars built here, the pruned list), kept apart in SQLite or DuckDB, keyed to the original
  (`keyed_to`) and never written back; `check()` holds a class to it. Nothing moves today.
- The contract: `registry.PLUGIN_API` 2.1; a 2.0 plugin loads unchanged (`api_refusal`); a plugin
  declaring `data` says `api = "2.1"`; `Plugin.api`'s default stays 2.0. The conformance check reads
  the declarations: a feed's `data` maps its asset classes to subclasses of theirs, a publisher's is
  a DocumentData subclass or None, each class a plugin answers with gives its spec and passes its own
  `check()`, a declaration needs 2.1 or later.
- Tests: tests/test_data_specs.py (each class's spec and slots, an assessment with known gaps and
  latency, an integrity report on malformed, duplicate, out-of-session and spiky rows, a document's
  parts and completeness, the contract's defaults and a plugin's own, the conformance rule, a 2.0
  plugin loading under 2.1). The charts app pins the contract's version in two tests of its own
  (tests/test_plugins.py: `PLUGIN_API == "2.0"`, and a plugin for 2.1 expected to be left out): they
  move with the app's pin of the library.

## 1.5.1 (2026-11-04)

`collector.sync` is a plain wrapper of `Collector(...).run(...)` again: the charts app's test reads the
run's first stage (`Collector._before_symbols`) since the app moved to the classes, so the copied
signature and `sync.__wrapped__` go.

## 1.5.0 (2026-11-03)

The library's core classes (Phase 5 of the object-oriented rewrite; the user: the plugins and apps
"follow inheritance/oop paradigm"). The rule: a class owns a run's or a view's state and the
decisions; the hot loops and the pure functions stay functions; every module keeps a function under
each name a caller or a test used, so nothing that imports the library changes (the charts app and
the integrator move to the classes in their own commits); a class calls the module's functions
through the module (a test's stand-in is the one used) and reads the module's constants when a
stage runs, never when it is made.

- The runs (5a). `collector.Collector(source, store, tier, *, now, log, refresh_hours, feeds, audits,
  futures_per_run, proxies)`: a feed's scheduled run, stage by stage (`_before_symbols`, `_plan_run`,
  `_step(item, urgent)`, `_after_symbols`; `run(only, published_only, on_item, directory_allowance) ->
  SyncResult`); `sync(...)` is `Collector(...).run(...)`, its source the class's (inspect.getsource; the
  signature its own). `RunQueue` (the run's rows on the fetch queue; `_Queue` kept); `SYMBOLS_PER_MONTH`
  a mapping that reads the plugins' monthly caps when asked, not when the module loads, so
  `monthly_cap` is lazy. `audit.Auditor(source, store, me, feeds, now, log, rng)` (`run`, `span`,
  `random_span`, `window`; its watch rows read once). `initializer.Initializer(store, feeds,
  futures_feeds, source, now).run(exchanges, by, dry_run)`. Stay functions: sync_bars, _fill, _plan,
  verify_fetched, sync_future, check_listing, daily_first, market_days, refresh_directory,
  fill_directory_icons, scan, history_floor; audit.compare, box, spot, allowance, audit_span.
- The planning (5b). `coverage.Planner(store, feeds, now).plan(me, ticker, asset, timespan, floor,
  listed_from, exchange)`: the audit scores and the standing scheme read once when first needed, a
  ticker's watch rows and a feed's quality the first time they are asked for (`forget(ticker)` reads
  the rows again), the coverage ledger for every plan; the collector makes one planner per symbol
  step, per daily-first sweep and per scan. `sourcing.Scheme.build`, `Scheme.standing` (the cache the
  class's, by store), `Scheme.reports`, `Scheme.offered` (the field `offers` is the offers a scheme
  was built from) and `scheme.text(reports)`; `sourcing.Scans` (`keep`, `last`, `read`, `at`,
  `plans`, `apply`): the providers' capability scans (kv SCAN_KEY) in one place. `derive.Builder(store,
  log)` (`chain`, `symbol`, `run`) and `derive.Lease(store, source, ticker)`, a context manager over
  the build leases; `baddata.Scanner(store, log)` (`symbol`, `repair_from_ticks`, `entries`). Stay
  functions: frontier_ms, subtract, intersect, eras_ahead, has_open_time, latency, rank, same_market;
  derive.aggregate (vectorised), the marks and leases; malformed, spikes, inconsistent, scan_series.
- The settings and the services (5c). `config.Settings.load(env, env_file)` and
  `settings.with_detected(plans)`; `config.UserEnvironment(registry, names)` (`saved`, `save`): the
  user's saved environment variables, the winreg code (a stand-in registry works on any OS).
  `datasets.DatasetFetcher(store, today, session, log)` (`fetch`, `files`, `git`) and `FileQueue`
  (`_FileQueue` kept). `publications.Reader.for_view`, `Reader.view`, `Reader.run_due`,
  `Reader.recheck_now`. `killswitch.KillSwitch(store)` (`killed`, `strike`, `release`, `kills`).
  `runner.Runner(store_factory, settings, log)` (`run`, `plugin`). `live.Recorder.for_settings(settings,
  locks, stop, log)`: the charts app's `make_recorder`. `host.Attachment.to(name, db_path, start, wait,
  log)` and `host.Host.start(name, db_path)` (a host's wait for its first client is `start_wait` now);
  `attach`, `start_host` and `attach_or_start` kept (the integrator imports them by name).
- Stays functional, deliberately: `sessions.py` (the calendar masks), `freshness.expected` and the
  publication rules, `storage/*` (the queries), `stores.py`, `memory.py`, `resources.py`, `proc.py`,
  `ratelimit.py` (classes already), `gov.view`, `gov.parameters`, `gov.upcoming`.
- Tests: tests/test_run_classes.py, tests/test_planning_classes.py, tests/test_settings_classes.py (each
  class's state across calls, the wrappers, a stand-in set on the module used by the class, a constant
  read when the run runs). With another checkout of the library installed editable, the suite needs
  this checkout's `src` first on PYTHONPATH.

## 1.4.2 (2026-11-03)

The recorder's command pattern (`live.RECORDER_COMMAND`: a stray recorder ended by the one holding the
machine lock) reads the new names, `-m liminal_charts live` and `liminal-charts live`, and the old ones
still (a process started before the rename).

## 1.4.1 (2026-11-03)

The class contract's conformance check, `sources/conformance.py` (the user: "evaluate each functional
piece of software or plugin and verify correctness and valid functionality through unit tests created to
address new class scheme"): `problems(plugin)` lists every way a plugin falls short of the contract, read
from the plugin alone (its name, title, contract version, system and kind, keys and variables, hooks,
`with_()`, and what its kind declares: a feed's assets, resolutions, delays and hours; a publisher's feeds
and datasets; an assistant's plans, models, prices, sources and caps); `assert_conforms`,
`assert_module_conforms` and `plugins_of` for the tests: every plugin package's tests/test_contract.py,
and the charts app's test over every plugin found.

## 1.4.0 (2026-11-03)

Renamed `liminal-libs` (the package `liminal_libs`): the naming by system (the user, 2026-11-03: apps are
`liminal-<app>`, the one library `liminal-libs`, plugins `plugin-<app>-<name>`). The charts app is
`liminal-charts` (`liminal_charts`, the command `liminal-charts`; `host.APP_MODULE`), the stock-data
plugins `plugin-integrator-<name>`, the AI plugins `plugin-platform-<name>`; `resources.role_of` reads
the new names and the old (a task registered before). INTEGRATION.md: how the repositories fit
together. Every import of `liminal_lib` becomes `liminal_libs`; nothing else changes.

## 1.3.1 (2026-11-03)

Which plugins a process loads is a selection (`registry.Selection`, LIMINAL_PLUGINS_LOADED; `select`,
`selection`, `plugins_loaded`): every plugin found by default, the ones named (each with its parts: boats
keeps Alpaca, sec keeps Federal), or none at all (the user: "the default case is to load all plugins,
however the integrator can be loaded with select plugins or none"; the integrator's `--plugins`). The
plugins found but not named are left out quietly (`Selection.left_out`, not `errors()`), a name no plugin
answers to is noted (`unknown`), and a process started by this one inherits the selection. LIMINAL_PLUGINS_LOADED
and LIMINAL_INTEGRATOR_NAME (an integrator of its own, liminal-integrator 1.4.0) are the app's variables
(`keys.APP`), no plugin's.

## 1.3.0 (2026-11-03)

The class contract, plugin API 2.0 (the user: "all the plugins under liminal should basically follow
inheritance/oop paradigm"). `sources/plugin.py`: a plugin is an instance of a `FeedPlugin` or
`PublisherPlugin` subclass, what it declares class attributes, what it does methods overriding the
contract's defaults (`build`, `view`, `rate`, `has_keys`, `serves`, `markets`, `carries`,
`plan_resolutions`, `reporter`, `scan`, `settings`; a publisher's `moments`, `calendar`, `read`); the
registry loads an instance, a class (instantiated) or a module's `PLUGIN(S)`, `PUBLISHER(S)`,
`ASSISTANT(S)`. The record form (`Provider`, `Publisher`: the hooks as callback fields) is a subclass of
the same classes (`is_record`), still plugin API 1.x (`RECORD_API` 1.12; `api_refusal(..., record=True)`),
so every plugin loads as before. `Plugin.gives`, `has_scan`, `has_settings`, `settings_of`, `with_`,
`refusal`; `PublisherPlugin.has_moments`, `has_calendar`, `reads_itself` (the reader, the stores and the
views test these instead of the fields). A feed declares its publication delays and market hours
(`FeedPlugin.delays`, `hours`: `freshness.Delays`, `DELAYS.declare` when it loads; the rows of
`PLAN_DELAYS` and `FEED_HOURS` stay until every plugin carries its own). `config.load_settings` builds a
plugin's own settings for every kind (`Settings.plugin` for a publisher too). `sources/archive.py`:
`PublicFeedPlugin` (its source on the contract's public client) and `CryptoVenuePlugin` (a crypto
exchange's plan and caps, `CRYPTO_VENUE_DAYS`). `Scanned`, `Report`, `Limits`, `Capability`,
`minute_window`, `within`, `server_limits`, `server_per_minute` moved to `sources/plugin.py`, still
imported from the registry.

The AI assistant kind, `liminal_libs.assistants` (the user: three AI plugins "that have a vanilla API, are
compliant with the rest of the plugin structure ... but allow interfacing with Claude, Grock and ChatGPT
Codex via API key, an email / account name", "used to evaluate certain standardized arguments from other
plugins or apps", "extensible, and allow for higher order evaluation"). `AssistantPlugin` (`assistants/plugin.py`:
a vendor's plans, models, prices and source pages written in and dated; its keys `<NAME>_API_KEY` and
`<NAME>_ACCOUNT`, its plan variables and caps derived; its settings an `AssistantSettings`); `Assistant`
(`assistants/assistant.py`: `models()`, `evaluate(argument)`, `connect()`, the vendor hooks; `ResponsesAssistant`
for the OpenAI-shaped Responses API; `AssistantClient` on the contract's client, every error scrubbed of the key
and the account); the arguments (`assistants/arguments.py`: `Question`, `Judge`, `ContextItem`, `Answer`, a kind
registry for a plugin's own); `Evaluation` and `Usage` (`assistants/evaluation.py`), kept in the main file's
`evaluations` table (`storage/evaluations.py`); `assistants.evaluate`, `evaluate_all`, `judge`,
`default_assistant` (`LIMINAL_ASSISTANT`); `assistants/context.py` (context items from headlines, assessments,
reports, evaluations); `assistants/verify.py` (the vendor pages read again: a plugin's weekly CI test). The
registry's third kind (`assistants()`, `assistant_menu`, `ASSISTANT(S)` in a module), `config.load_settings` for
it, `sourcing.detected_plans` with its scans. `HttpClient.post` (no transport retry: an answer may have been
billed), a subclass's `_refusal` and `_final`, `limit_prefixes`; `MachineLedger.take_day(n)` and `charge_day`.
Nothing is sent from an offline copy; the caps are per machine (50 requests, 200,000 tokens a day, 1,024
output tokens, the cheapest model), raised on the Plugins view.

## 1.2.4 (2026-11-03)

1.2.3's `same_market` undone: two feeds naming no market for an asset class count as one market again (the
collector's tests run fakes that name none, and a real feed names one for every class it serves); the app's
one-feed-per-span check asks with the asset class the ticker belongs to instead.

## 1.2.3 (2026-11-03)

`coverage.same_market` says no for two feeds neither of which has a market for an asset class (it said yes, two
blanks being equal): the app's one-feed-per-span check counted Bitstamp's and Coinbase's trades of a pair no
longer watched as one market's double download.

## 1.2.2 (2026-11-03)

Found going through the fetcher's page plugin by plugin (the user: "go through the UI and look for discrepancies"):
a feed of daily bars alone (TWSE's, B3's, J-Quants', Alpha Vantage's, Cboe's) no longer lists a trades database it
can never have (`plugin_databases`: the -ticks.db file only where a feed provides 1-second bars or streams trades);
Cboe's VIX futures feed publishes a contract's day with its settlement after the session (`PLAN_DELAYS["cboe-futures"]`,
end of day; `expected` and `assess` take an end-of-day plan's futures like its stocks), where the Plugins view said
"480 min delayed", the free futures plans' rule.

## 1.2.1 (2026-11-02)

A listing outside the US whose source names another exchange keeps its exchange and still takes the record's
identity (listing date, FIGI, name, details): 1.2.0 returned before recording it, so the listing was never dated
and its daily history waited for a date that would not come.

## 1.2.0 (2026-11-02)

Stocks listed outside the US (the user: "update existing plugins, add exchanges where applicable and symbols").
One stored name per listing, `TICKER.SUFFIX` with Reuters-style suffixes of the MIC (`7203.T` Tokyo, `2330.TW`
Taiwan, `PETR4.SA` B3, `600519.SS` Shanghai, `000001.SZ` Shenzhen, `VOD.L` London, ...: `models.VENUES`); `TSE:7203`
and `7203::XTKS` normalise to it (`symbols.stock_spec`); US tickers and pins are as before. Plugin API 1.12:
`Provider.exchanges` names the MICs a feed carries ("US" for every US listing; without it a stock feed carries US
listings alone) and `can_carry` refuses the rest. A listing abroad keeps its exchange's days: every weekday is a
trading day covering the local calendar day (`MarketCalendar.local_day_session`, the seam for exchange_calendars'
holidays later), through `freshness`, `coverage` and the collector (the watch row's `exchange`), so a Tokyo trading
day on a US holiday is asked for; day bars stay stamped at midnight ET of the local date (`derive.aggregate` bins
by the local day, with no regular-session filter). Publication delays by tier name: `twse`, `tpex`, `b3`,
`alphavantage-free`, `jquants-*` (end of day; `jquants-free` twelve weeks late), `twelvedata-free` (UTC day).
`refresh_directory` asks each feed for its own exchanges' listings (stored in the suffix form), `Store.directory()`
spans every source, `Store.watch_exchanges()`, `mic_names` seeded from `VENUES`; the initializer gives a listing to
the feeds carrying it; audits, bad-data scans and the live recorder leave listings abroad alone;
`sessions.world_calendar` moved in from the app's Markets globe.

## 1.1.1 (2026-11-02)

The Resources sampler reads the app's processes under their new names: `python -m liminal_charts ...` and the
console script (`liminal ...`, `liminal.exe` on Windows), the old module name still (`resources.APP_WORDS`).

## 1.1.0 (2026-11-02)

The app is liminal-charts (the user: "lets rename the app to liminal-charts", "not liminal", "refactor"): hosts start as
`python -m liminal_charts host NAME` (`host.APP_MODULE`), messages name the `liminal` command (the app's console
script) instead of `python -m liminal`, and the library's import test refuses the app and the integrator under
their new names. Plugins import the library as `liminal_libs` from their next releases.

## 1.0.1 (2026-11-02)

The workspace (`layout.py`: `home`, `data_dir`, `plugins_dir`): `common/` the library, `app/` the chart app,
`store/` the integrator with the databases in `store/data/` (the default main file), `plugins/` a checkout per
plugin, loaded from there by the registry (`plugin_checkouts`, origin `plugins/<checkout>`; the same plugin
installed as a package besides is not loaded twice).

## 1.0.0 (2026-11-01)

The library, out of the app ([liminal](https://github.com/pcxmac-dev/liminal-charts), now liminal-charts, feature/collector at d21b4b8):
every module but the app's own, their names kept, as the package `liminal_libs`. The regular session's filter,
masks and close moved in from the chart's bars module (`sessions.py`); the market proxies became a parameter of
`collector.sync`. New: `logs.py`, the fetcher's host name and its clients' side in `host.py`, `stores.history_due`,
`sources.feed_closed`, `proc.hold_until_interrupted`, the fetcher's requests in `storage/requests.py`.
