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
- A function that took `log=print` now takes `log=logbook.CURRENT`: the emitter of the innermost Terminal at work
  (an App's `ask` and `attach` make it the plugin's; `logbook.use(emitter)` for your own).
- Python's `logging`, warnings, uncaught exceptions and, in a windowless process, stdout and stderr become records
  too (the bridges). A library's own logger reaches the file at warn and above.
- The old `logs.Logger`, `log_to`, `logs.install` and `logs.timed` still work: they are shims writing records
  (`Logger.source` is D23's name, `Logger.short` the one given).

## The files

- `log/<source>/<source>.<start, UTC>-<pid>.jsonl` in LIMINAL_LOG_DIR, by default the `log` folder of the project
  folder (beside the repositories; ~/LiminalData/log when there is none). One file per process (its `.1`, `.2`, ...
  past 8 MiB), made so that a taken name is never written, 0700/0600 on Linux; never renamed, cut or removed.
- Line one is the header (`v`, `format`, `proc`, `sources`, `ships`, `folder`, `scope`, `sink`, `legacy`); then one
  record per line, keys in this order: `t` (ns since 1970, UTC), `tz` (the writer's offset), `mono` (monotonic ns),
  `source`, `level`, `msg`, `target`, `seq` (no gaps: a gap record says how many were dropped), `app`, `fields`,
  `trace`, `user`, `src`, `exc`. A graceful end writes `{"end": {...}}`.
- Sources: `app-<name>` (an app and its commands, the command in `fields.command`), `host-<name>`,
  `plugin-<name>`, `launch`, `link`, `keep`, `xiu*`. `logbook.source_of` maps 1.115.0's short names.
- The old text logs (liminal.log, platform.log, login.log) are no longer written and stay where they are. `logs.tail`
  (the apps' log panels) shows their last lines merged with the newest records of the process files that name them
  (their header's `legacy`).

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

Masked on the log thread before a line is written: every value a Login, `secrets.get` or a key-like variable handed
out (at least 4 characters), known shapes (Authorization and key-like headers, `apikey=` and the like in URLs and
forms, JSON names, PEM blocks, Bearer tokens, `user:password@`) and fields named like keys. Still: never log a
secret on purpose. The cases are in `logbook/corpus/redaction.json`.

## Tests

The `liminal-log-guard` pytest plugin (installed with the package; `-p liminal_libs.logbook.pytest_plugin` before a
reinstall) points a run's logs at its own temporary folder, pins it, and ends the Terminal after each test. A test that
reads records sets LIMINAL_LOG_DIR to its `tmp_path` and calls `logbook.flush()`.
