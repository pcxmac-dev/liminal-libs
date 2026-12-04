"""Windows for the machine plugins (the firewall and admin plugins of the platform): Windows PowerShell run
windowless, its script given as -EncodedCommand (UTF-16 base64: no quoting to go wrong), wrapped so a failure
comes back as one line of its own words, objects back as JSON; whether this process is elevated; a script run
elevated, through Windows' own prompt (UAC), when the user says so (LIMINAL_ELEVATE=prompt). A runner stands
in for powershell.exe in tests. Windows' prompt needs a desktop to ask on (1.47.0): a platform without one (a boot
service, run before anyone signs in, on no desktop) is refused at once rather than left waiting (`interactive`)."""
from __future__ import annotations

import base64
import ctypes
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from .. import proctree
from .plugin import CommandError
from .terminal import inherited

TIMEOUT_S = 120.0
ELEVATE_VAR = "LIMINAL_ELEVATE"  # prompt: a step needing an administrator asks through UAC; else it fails saying so
ERROR_MARK = "LIMINAL-ERROR: "
PRELUDE = ("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
           "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n")
DENIED = ("access is denied", "access denied", "0x80070005", "requires elevation", "run as administrator",
          "administrator privileges", "permission denied", "not have permission")
SINGLE_QUOTES = "'‘’‚‛"  # what PowerShell takes for a single quote: ' and the typographic four
ELEVATED_PREFIX = "liminal-elevated-"  # an elevated script's output file in the temporary folder (run_elevated)
ELEVATED_SWEEP_S = 6 * 3600.0  # one left this long by an elevated script that outlived its wait is removed by the next


class TimedOut(CommandError):
    """PowerShell ran past its timeout (1.80.0): it was asked to end with what it started (proctree), never forced
    (1.88.4): one still running is left, as is what runs elevated, which this process may not end."""


def quote(text) -> str:
    """`text` as a PowerShell single-quoted string. PowerShell ends such a string at any of five characters, the
    apostrophe and the typographic ‘ ’ ‚ ‛ (a folder named Ciara’s project, a title typed on a keyboard that curls
    its quotes), and reads one doubled as itself: each is doubled, as PowerShell's own escaper does
    (CodeGeneration.EscapeSingleQuotedStringContent), so the string holds `text` exactly and nothing after it is
    read as a command."""
    return "'" + "".join(c + c if c in SINGLE_QUOTES else c for c in str(text)) + "'"


def is_elevated() -> bool:
    """Whether this process runs with an administrator's rights (Windows only; False elsewhere)."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 - not known: not elevated
        return False


class _ObjectFlags(ctypes.Structure):  # USEROBJECTFLAGS
    _fields_ = [("fInherit", ctypes.c_int), ("fReserved", ctypes.c_int), ("dwFlags", ctypes.c_uint32)]


def interactive() -> bool:
    """Whether this process has a desktop Windows can ask on (its window station visible, WSF_VISIBLE: not a service's,
    nor that of a task run whether or not anyone is signed in); False off Windows; True where it cannot tell."""
    if os.name != "nt":
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetProcessWindowStation.restype = ctypes.c_void_p
        user32.GetUserObjectInformationW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                                                     ctypes.POINTER(ctypes.c_uint32)]
        user32.GetUserObjectInformationW.restype = ctypes.c_int
        station = user32.GetProcessWindowStation()
        flags, needed = _ObjectFlags(), ctypes.c_uint32()
        if not station or not user32.GetUserObjectInformationW(station, 1, ctypes.byref(flags), ctypes.sizeof(flags),  # UOI_FLAGS
                                                               ctypes.byref(needed)):
            return True
        return bool(flags.dwFlags & 0x0001)  # WSF_VISIBLE
    except (AttributeError, OSError):
        return True


def wrapped(script: str) -> str:
    """The script with the prelude and a catch that prints one ERROR_MARK line and exits 1."""
    return PRELUDE + "try {\n" + script + "\n} catch { [Console]::Out.WriteLine('" + ERROR_MARK + "' + $_.Exception.Message); exit 1 }"


def encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def decoded(value: str) -> str:
    """An -EncodedCommand's script (for tests and logs)."""
    return base64.b64decode(value).decode("utf-16-le")


class PowerShell:
    """powershell.exe, windowless. `runner(args, timeout) -> (code, stdout text, stderr text)` stands in for it;
    `interactive`: a test's word for whether Windows can ask on a desktop here (a runner's: yes unless said)."""

    def __init__(self, runner=None, env=None, interactive=None):
        self._runner = runner
        self._env = env
        self._interactive = interactive

    @property
    def here(self) -> bool:
        return self._runner is not None or (os.name == "nt" and shutil.which("powershell") is not None)

    def can_ask(self) -> bool:
        """Whether Windows can ask the user here (UAC) when a script needs an administrator: on a desktop."""
        if self._interactive is not None:
            return bool(self._interactive)
        return self._runner is not None or (self.here and interactive())

    def args(self, script: str) -> list[str]:
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded(wrapped(script))]

    def run(self, script: str, timeout: float = TIMEOUT_S) -> str:
        """The script's output; CommandError with its own words (denied when it needed an administrator)."""
        args = self.args(script)
        if self._runner is not None:
            try:
                code, out, err = self._runner(args, timeout)
            except subprocess.TimeoutExpired:  # a stand-in's timeout, said as a real one is
                raise TimedOut(f"PowerShell took more than {timeout:g} s (asked to end, with what it had started; never forced)") from None
        else:
            if not self.here:
                raise CommandError("Windows PowerShell is not here (this is not Windows)")
            try:  # a timeout ends powershell.exe with what it started (a Hyper-V job's, an installer): 1.80.0
                done = proctree.run(args, timeout, env=inherited())  # no LIMINAL_* name (the review of 2026-11-21, item 26)
            except subprocess.TimeoutExpired:
                raise TimedOut(f"PowerShell took more than {timeout:g} s (asked to end, with what it had started; never forced)") from None
            except OSError as e:
                raise CommandError(f"PowerShell could not run: {e}") from None
            code, out, err = done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")
        if code != 0:
            words = next((line[len(ERROR_MARK):].strip() for line in out.splitlines() if line.startswith(ERROR_MARK)), "")
            words = words or _clean(err) or out.strip() or f"PowerShell failed ({code})"
            raise CommandError(words, denied=any(d in words.lower() for d in DENIED))
        return out

    def json(self, script: str, timeout: float = TIMEOUT_S) -> list[dict]:
        """The objects a script emits, as dicts (none: [])."""
        out = self.run("@(" + script + ") | ConvertTo-Json -Compress -Depth 5", timeout).strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]

    def run_elevated(self, script: str, timeout: float = 600.0) -> str:
        """The script run with an administrator's rights: Windows asks the user once (UAC); its output comes
        back through a file in the temporary folder. CommandError when the user declines or the script fails, and at
        once, denied, where Windows cannot ask (no desktop: a boot service's platform).

        Past `timeout` (1.80.0; the review of 2026-11-21, item 26, its 8th) the elevated script is not this process's
        to end (UAC's: an unelevated taskkill is refused), so it may still make the change: TimedOut says so, and to
        look before trying again. Its output file is then left to it (removed earlier, it was made again when the
        script wrote) and swept by a later run once old (ELEVATED_SWEEP_S)."""
        if not self.can_ask():
            raise CommandError("Windows cannot ask you (UAC) here: this platform runs on no desktop (a boot service, before "
                               "anyone signs in); make the change from the platform at your logon, or run this one as "
                               "administrator", denied=True)
        _sweep_elevated(Path(tempfile.gettempdir()))
        out_file = Path(tempfile.gettempdir()) / f"{ELEVATED_PREFIX}{uuid.uuid4().hex}.txt"
        inner = (PRELUDE + "try {\n& {\n" + script + "\n} *>&1 | Out-File -FilePath " + quote(out_file) + " -Encoding utf8\n"
                 "} catch { ('" + ERROR_MARK + "' + $_.Exception.Message) | Out-File -FilePath " + quote(out_file) + " -Encoding utf8; exit 1 }")
        outer = ("$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList "
                 "'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','" + encoded(inner) + "'; "
                 "[Console]::Out.WriteLine('exit ' + $p.ExitCode)")
        try:
            status = self.run(outer, timeout)
        except TimedOut:
            raise TimedOut(f"the elevated script took more than {timeout:g} s and may not have been ended (it runs as administrator, "
                           "out of this platform's reach): the change may still be applied. Look at what it changes before "
                           "trying again.") from None
        except CommandError:
            _unlink(out_file)  # it ended (declined, or failed to start): nothing writes the file any more
            raise
        try:  # Start-Process -Wait returned: the elevated script has ended, so its file is complete and no more written
            text = out_file.read_text(encoding="utf-8-sig") if out_file.exists() else ""
        finally:
            _unlink(out_file)
        failed = next((line[len(ERROR_MARK):].strip() for line in text.splitlines() if line.startswith(ERROR_MARK)), "")
        if failed or "exit 0" not in status:
            raise CommandError(failed or f"the elevated script ended with {status.strip() or 'no answer'}")
        return text

    def run_admin(self, script: str, timeout: float = TIMEOUT_S) -> str:
        """A script that needs an administrator: run as it is; when denied, run elevated if the user said so
        (LIMINAL_ELEVATE=prompt), else CommandError saying how to give it the rights."""
        try:
            return self.run(script, timeout)
        except CommandError as e:
            if not e.denied:
                raise
            env = os.environ if self._env is None else self._env
            if (env.get(ELEVATE_VAR) or "").strip().lower() == "prompt":
                return self.run_elevated(script, max(timeout, 600.0))
            raise CommandError(f"this needs an administrator: run the platform as administrator, or set {ELEVATE_VAR}=prompt "
                               f"to be asked (UAC) when a step needs it ({e})", denied=True) from None


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _kept_folder() -> Path:
    """Where an elevated script's output that nobody read is kept: the data folder's logs/elevated/."""
    from .. import layout

    return layout.data_dir() / "logs" / "elevated"


def _sweep_elevated(folder: Path, now: float | None = None) -> None:
    """Output files of elevated scripts that outlived their wait (TimedOut), moved once ELEVATED_SWEEP_S old (by then
    the script has long ended: one still writing holds its file open, and Windows refuses the move) to
    `_kept_folder()` under a new name, never removed (T47 review L5: nobody read them, and they are the one record of
    what an administrator script printed; the user: "Keep all logs until an agent analyzes them"). One that cannot be
    moved there is left where it is."""
    from .. import logs

    now = time.time() if now is None else now
    try:
        found = list(folder.glob(ELEVATED_PREFIX + "*.txt"))
    except OSError:
        return
    for f in found:
        try:
            if now - f.stat().st_mtime >= ELEVATED_SWEEP_S:
                kept = _kept_folder()
                kept.mkdir(parents=True, exist_ok=True)
                for n in range(100):
                    try:
                        os.rename(f, kept / logs.moved_name(f, n=n).name)  # <name>.<UTC stamp>.txt
                        break
                    except FileExistsError:
                        continue
        except OSError:
            pass


def _clean(err: str) -> str:
    """stderr without PowerShell's CLIXML wrapping: its first readable line."""
    for line in (err or "").splitlines():
        line = line.strip()
        if line and not line.startswith(("#< CLIXML", "<Objs", "<S ", "</Objs")):
            return line
    return ""


def _no_window() -> dict:
    return {"creationflags": 0x08000000} if os.name == "nt" else {}  # CREATE_NO_WINDOW
