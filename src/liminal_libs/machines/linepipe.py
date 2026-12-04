"""`LinePipe`: a pipe a runner writes a command's output into by its path, read here a line at a time as it comes
(1.116.4, T37c; the T37b review's m3). A container's log is kept before the container is removed: `docker logs` is
streamed to the kept file through one, each line masked as it comes, instead of being read whole into memory, and
never written unmasked anywhere.

The runners every container plugin hands `DockerRuntime` already write a command's output to the file named by `out=`
(`open(out, "wb")`, as for a backup). Here that name is a pipe's, so nothing of the output lands on a disk:
- on Windows a named pipe (`\\\\.\\pipe\\liminal-log-<32 random hex characters>`, made first-instance, one instance,
  inbound alone, remote clients refused, 1.116.5 its access list this user's alone: the runner's command writes, this
  process reads);
- elsewhere a FIFO in a folder of its own that only this user can enter (mode 0700), taken away once it is read.

Each line (bytes, with its line feed where it had one) is handed to `line` on a thread of its own. Should `line` raise
(no room left for the kept file), the rest is still read to its end and dropped, so that the command is never left
waiting on a full pipe, and the first failure is kept in `failed`. `finish()` is called once the runner has returned:
where the runner never opened the pipe (a stand-in that gives its output back instead, or a runner that failed first),
it is opened and closed here so that the reader ends. Nothing here starts a process."""
from __future__ import annotations

import contextlib
import errno
import os
import secrets
import shutil
import tempfile
import threading
import time
from typing import Callable

END_S = 60.0  # how long finish() waits for the reader once the runner has returned (what is left is in the pipe)
_PIPE_REJECT_REMOTE_CLIENTS = 0x8  # (the T37c review's n1: this machine's own clients alone)
_ERROR_PIPE_CONNECTED = 535
_ERROR_NO_DATA = 232  # a writer that connected and closed already: what it wrote is still there to read


def owner_only_sddl() -> str:
    """1.116.5 (T37d, the T37c review's n1): the named pipe's access list: protected (nothing inherited), this process's
    user alone, all access. Microsoft's default for a named pipe also lets Everyone and the anonymous account read it,
    so another user's process could connect first and hold its one instance."""
    from ..logbook import winacl

    return f"D:P(A;;GA;;;{winacl.user_sid()})"


@contextlib.contextmanager
def _owner_only():
    """The address of a SECURITY_ATTRIBUTES holding owner_only_sddl(), for CreateNamedPipe, while it is made."""
    import ctypes

    from ..logbook import winacl

    k32, adv = winacl._dlls()
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(owner_only_sddl(), winacl.SDDL_REVISION_1,
                                                                    ctypes.byref(sd), None):
        raise winacl._fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    try:
        sa = winacl._SecurityAttributes(ctypes.sizeof(winacl._SecurityAttributes), sd, False)
        yield ctypes.addressof(sa)
    finally:
        k32.LocalFree(sd)


class LinePipe:
    def __init__(self, line: Callable[[bytes], None], name: str = "out"):
        self._line = line
        self.failed: BaseException | None = None  # the first failure of `line`
        self.error: BaseException | None = None  # the pipe's own (it could not be opened or read)
        self.size = 0  # the bytes read, every one (those dropped after a failure too)
        self._handle = None
        self._dir: str | None = None
        if os.name == "nt":
            import _winapi

            self.path = r"\\.\pipe\liminal-log-" + secrets.token_hex(16)
            with _owner_only() as attributes:  # (the T37c review's n1: this user's alone, not the default's Everyone)
                self._handle = _winapi.CreateNamedPipe(
                    self.path, _winapi.PIPE_ACCESS_INBOUND | _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE,
                    _winapi.PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS, 1, 1 << 16, 1 << 16, 0,
                    attributes)  # (byte type, read as bytes: both 0)
        else:
            self._dir = tempfile.mkdtemp(prefix="liminal-log-")
            self.path = os.path.join(self._dir, name)
            try:
                os.mkfifo(self.path, 0o600)
            except BaseException:  # (the T37c review's n3: its folder is not left behind)
                shutil.rmtree(self._dir, ignore_errors=True)
                raise
        self._thread = threading.Thread(target=self._read, name="liminal-log-pipe", daemon=True)
        self._thread.start()

    def _open(self):
        if os.name == "nt":
            import msvcrt

            import _winapi

            try:
                _winapi.ConnectNamedPipe(self._handle, False)
            except OSError as e:
                if getattr(e, "winerror", None) not in (_ERROR_PIPE_CONNECTED, _ERROR_NO_DATA):
                    raise
            fd = msvcrt.open_osfhandle(self._handle, os.O_RDONLY)
            self._handle = None  # the file below owns it now
            return os.fdopen(fd, "rb")
        return open(self.path, "rb")

    def _read(self) -> None:
        try:
            f = self._open()
        except BaseException as e:  # noqa: BLE001 - kept, said by the caller
            self.error = e
            return
        try:
            with f:
                for raw in iter(f.readline, b""):
                    self.size += len(raw)
                    if self.failed is None:
                        try:
                            self._line(raw)
                        except BaseException as e:  # noqa: BLE001 - kept; the rest is read and dropped
                            self.failed = e
        except BaseException as e:  # noqa: BLE001 - kept, said by the caller
            self.error = e

    def _poke(self) -> None:
        """Ends a reader still waiting for a writer: opened for writing and closed at once. Where the runner's own
        command opened it, this finds it taken (Windows: busy) or already read and gone, and does nothing."""
        if os.name == "nt":
            try:
                open(self.path, "wb").close()
            except OSError:
                pass
            return
        deadline = time.monotonic() + END_S
        while self._thread.is_alive() and time.monotonic() < deadline:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as e:
                if e.errno != errno.ENXIO:  # ENXIO: no reader has it open yet (or any more)
                    return
                time.sleep(0.01)
                continue
            os.close(fd)
            return

    def finish(self, wait: float = END_S) -> None:
        """Once the runner has returned: the reader ended (poked where nothing opened the pipe) and waited for,
        `wait` seconds at most; then the pipe is taken away. One still reading then is an `error`."""
        try:
            self._poke()
            self._thread.join(wait)
            if self._thread.is_alive() and self.error is None:
                self.error = TimeoutError(f"its output did not end within {wait:g} s of the command's end")
        finally:
            if self._handle is not None and not self._thread.is_alive():
                import _winapi

                try:
                    _winapi.CloseHandle(self._handle)
                except OSError:
                    pass
                self._handle = None
            if self._dir is not None:
                shutil.rmtree(self._dir, ignore_errors=True)
