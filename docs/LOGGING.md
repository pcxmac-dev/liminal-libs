# Logging (D23, from 1.116.0)

Every process of Liminal writes its own file of records. This page is how to use it from code; the design is D23
(Desktop/planning/logs/2026-12-03/net-logging/design-v2-final.md). The user's rules it keeps: every record carries
local time with its UTC offset and a monotonic time; nothing deletes, overwrites or cuts a log file; logging never
blocks or raises into its caller.

## In code

```python
from liminal_libs.terminal import Terminal


class MyPlugin(Plugin):          # sources.Plugin is a Terminal: never define your own `log`
    def fetch(self, symbol):
        self.log("fetching")                        # info
        self.log.warn("slow answer", ms=812, symbol=symbol)  # keyword arguments are the record's fields
        with self.log.span("fetch"):                # a trace id for what runs inside
            ...
        try:
            ...
        except OSError:
            self.log.exception("the fetch failed")  # error, with the traceback in `exc`
```

- `log` is a `logbook.Emitter`: callable (`log("text")` is `info`), with `trace`, `debug`, `info`, `warn`, `error`,
  `fatal`, `exception`, `log(level, msg)`, `bind(**fields)` (a child emitter adding fields), `span()` and `timed()`.
- An App (`apps.App`), a Host (`host.Host`) and a Plugin (`sources.Plugin`) are Terminals (App and Host since
  1.116.2): `terminal_identity()` says who it is (source, kind, app, system, instance, pid, the process's start).
- A function that took `log=print` now takes `log=logbook.CURRENT`: the emitter of the innermost Terminal at work
  (an App's `ask` and `attach` make it the plugin's; `logbook.use(emitter)` for your own).
- Python's `logging`, warnings, uncaught exceptions and, in a windowless process, stdout and stderr become records
  too (the bridges). A library's own logger reaches the file at warn and above.
- The old `logs.Logger`, `log_to`, `logs.install` and `logs.timed` still work: they are shims writing records
  (`Logger.source` is D23's name, `Logger.short` the one given).

## The files

- `log/<source>/<source>.<start, UTC>-<pid>.jsonl` in LIMINAL_LOG_DIR, by default the `log` folder of the project
  folder (beside the repositories; ~/LiminalData/log when there is none). One file per process (its `.1`, `.2`, ...
  past 8 MiB), made so that a taken name is never written, 0700/0600 on Linux, owner-only on Windows (you, SYSTEM,
  Administrators; a folder others may read is said once in a `warn` record); never renamed, cut or removed, and on
  Windows not movable while it is written. `FORMAT.json` in the folder is made once, never replaced. A source's name
  is made file-safe for its folder and file (`files.safe_name`), the record keeps it as it is.
- Line one is the header (`v`, `format`, `t`, `at`, `tz`, `proc`, `sources`, `ships`, `folder`, `scope`, `sink`,
  `legacy`), written again at the head of each continuation file; then one record per line, keys in this order: `t`
  (ns since 1970, UTC), `at`, `tz` (the writer's offset), `mono` (monotonic ns), `source`, `level`, `msg`, `target`,
  `seq` (no gaps: a gap record says how many were dropped), `app`, `fields`, `trace`, `user`, `src`, `exc`. A
  graceful end writes `{"end": {"t", "at", "tz", "seq", "dropped"}}`. Every line carries its time (`t`, `at`, `tz`):
  the header, the `{"t", "at", "tz", "sources": [...]}` and `{"t", "at", "tz", "legacy": [...]}` lines and the end
  line too. A record from a thread of its own carries `fields.thread`. Text UTF-8 cannot hold (a non-UTF-8 Linux file
  name) is kept as backslash-u text.
- `at` (1.116.3, the user's decision of 2026-12-04) makes a raw line readable as it is: `t` as ISO 8601 local time
  with microseconds and the offset `tz`, as the text form shows it (`2026-12-04T11:06:36.861111-08:00`), made from
  that same `t` and `tz` on the log thread as the line is written (never the caller's), so the two never disagree.
  Files written before 1.116.3 have lines without `at` (and, before 1.116.1, header, `sources` and `legacy` lines
  without `t`): `logs.tail`, `logbook.recent`, `logs.parse` and the text form read both, by `t` and `tz`.
  `FORMAT.json` says the line format in words (`lines`, from 1.116.3; one made earlier is never rewritten).
- Sources: `app-<name>` (an app and its commands, the command in `fields.command`), `host-<name>`,
  `plugin-<name>`, `launch`, `link`, `keep`, `xiu*`. `logbook.source_of` maps 1.115.0's short names.
- The old text logs (liminal.log, platform.log, login.log) are no longer written and stay where they are. `logs.tail`
  (the apps' log panels) shows their last lines merged with the newest records of the process files that name them
  (their header's `legacy`).
- Linux appends to no file on another system's drive (1.118.3, T47b): over WSL's `/mnt/c` O_APPEND is not atomic
  across processes and does not see a Windows writer's appends (the O17 probe lost 73.6% of four Linux writers' bytes,
  and every line of a Windows writer). Off Windows, `logs.append_only` and `logs.move_aside`, and through them keep's
  and serve's notes, a child's log, the calls log and the link's error file, write a log named there as this system's
  own copy, `<log folder>/foreign/<the file's whole path>` (`logs.own_path`; then `~/.liminal/logs/foreign`; when
  neither is this system's own disk, the name itself, as before). Every reader of the name reads the copy, then the
  name itself (`logs.newest_first`, `logs.files_of`, so `logs.tail` and `children.last_lines`); `logs.rotated` takes
  the name as given. Processes that share such a log need the same log folder (LIMINAL_LOG_DIR). The process files
  have one writer each and need none of it; Linux's log folder is its own disk (D23 §5.5).

## Settings

Saved in your user environment (Windows' Environment key; on Linux ~/.liminal/environment, 0600), changed by the admin
only; a running process reads them again within a minute, your saved value winning over the copy it inherited.

| variable | example | default |
|---|---|---|
| LIMINAL_LOG_DIR | `D:\liminal\log` | the project's `log` folder |
| LIMINAL_LOG_LEVELS | `*=info,plugin-ollama=debug@2026-12-04T13:00Z` | `*=info` |
| LIMINAL_LOG_FLOOR | `floor=50GiB,margin=5GiB,stop=10GiB,drive=C:` | as the example |
| LIMINAL_LOG_SIZES | `file=8MiB,queue=2048,batch_ms=250,sync_s=5,fold_s=60` | as the example |
| LIMINAL_LOG_NET, LIMINAL_LOG_COMPRESS | the shipper's and the store's (from T39, T40) | on, zstd:3 |

Below the floor only warn and above are written and repeats within 60 s fold into one; below the stop floor only
fatal; back to normal above floor + margin. Inside WSL the lower free space of ext4 and the Windows drive counts.

## Secrets

Masked on the log thread before a line is written: the secrets a Login hands out (pairs named like a key, password,
secret or token: never plan variables, options, account names or hosts), a login client's session token,
`secrets.get`, key-like variables, a service's generated passwords (at least 8 characters; one under 16 only where it
stands alone, never inside a longer number or word; a cut head of a long one too); known shapes (Authorization,
Cookie and key-like headers anywhere in a line, `apikey=`, `*_password=`, `sig=`, `X-Amz-Signature=` and the like,
quoted values under those names as Python's dict and keyword reprs and JSON print them, webhook URLs, PEM blocks,
Bearer tokens, `user:password@`) and fields named like keys (`api-key`, `accessToken`, `cookie` ...; a dict's or a
dataclass's values under such names too). A cut never keeps half a token. Still: never log a secret on purpose. The
cases are in `logbook/corpus/redaction.json`.

## Tests

The `liminal-log-guard` pytest plugin (installed with the package; `-p liminal_libs.logbook.pytest_plugin` before a
reinstall) points a run's logs at its own temporary folder, pins it, empties the redaction register before each test,
stands in an ample free-disk reading, and ends the Terminal after each test. A test that reads records sets
LIMINAL_LOG_DIR to its `tmp_path` and LIMINAL_LOG_PINNED=1, and calls `logbook.flush()`. Under pytest an unpinned
process never writes the folder its environment names (Windows copies your saved one into every process): it writes a
temporary folder of its own; your saved values are never read.
