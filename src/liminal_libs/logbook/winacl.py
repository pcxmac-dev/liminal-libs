"""Owner-only log folders on Windows (the T37 review's security M2; your Q7 "admin only", N3 (a)).

A plain `mkdir` inherits its parent's access list: under the project folder that grants, on this PC, the Codex sandbox
group read access to every record. So each log folder this library makes is made with its own protected list: you
(the process token's user, named explicitly, so a folder an elevated process made first stays yours), SYSTEM and
Administrators, full control, inherited by what is made inside; nothing inherited from above. `others(folder)` names
the principals an existing folder grants besides those (said once in a `warn` record). ctypes only, no dependency;
never raises past OSError, which the caller counts."""
from __future__ import annotations

import ctypes
import re
from ctypes import wintypes
from pathlib import Path

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x4
SDDL_REVISION_1 = 1
ERROR_ALREADY_EXISTS = 183
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
KEPT = {"SY", "BA", "S-1-5-18", "S-1-5-32-544", "OW", "S-1-3-4", "CO", "S-1-3-0"}  # SYSTEM, Administrators, OWNER
# RIGHTS, CREATOR OWNER


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


def _dlls():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
    k32.CreateDirectoryW.restype = wintypes.BOOL
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    adv.ConvertSidToStringSidW.restype = wintypes.BOOL
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    return k32, adv


def _fail(what: str) -> OSError:
    code = ctypes.get_last_error()
    return OSError(0, f"{what}: {ctypes.FormatError(code)}", None, code)


_SID: list[str] = []
QUERY_LIMITED = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION


def user_sid() -> str:
    """The process token's user, as a SID string (S-1-5-21-...)."""
    if _SID:
        return _SID[0]
    k32, adv = _dlls()
    _SID.append(_token_sid(k32, adv, k32.GetCurrentProcess()))
    return _SID[0]


def process_sid(pid: int) -> str:
    """1.119.0 (G1): the user of process `pid`'s token, as a SID string. OSError when the process is gone or its token
    cannot be read from here (another account's elevated process, a protected one)."""
    k32, adv = _dlls()
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    handle = k32.OpenProcess(QUERY_LIMITED, False, int(pid))
    if not handle:
        raise _fail("OpenProcess")
    try:
        return _token_sid(k32, adv, handle)
    finally:
        k32.CloseHandle(handle)


def _token_sid(k32, adv, process) -> str:
    """The user of a process's token (a handle with PROCESS_QUERY_LIMITED_INFORMATION), as a SID string."""
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)):
        raise _fail("OpenProcessToken")
    try:
        size = wintypes.DWORD()
        adv.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(max(size.value, 64))
        if not adv.GetTokenInformation(token, TOKEN_USER, buf, len(buf), ctypes.byref(size)):
            raise _fail("GetTokenInformation")
        sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not adv.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise _fail("ConvertSidToStringSidW")
        try:
            return text.value
        finally:
            k32.LocalFree(text)
    finally:
        k32.CloseHandle(token)


def sddl_names(sid: str) -> set[str]:
    """1.118.1: the names SDDL writes for the account `sid`: the SID, and its alias when it has one (a machine's
    built-in Administrator, RID 500, is written `LA`; its Guest, 501, `LG`), as a list read back names them. The CI
    runners' user is the built-in Administrator."""
    alias = {"500": "LA", "501": "LG"}.get(sid.rsplit("-", 1)[-1]) if sid.startswith("S-1-5-21-") else None
    return {sid, alias} if alias else {sid}


def user_names() -> set[str]:
    """The names a list read back may give the process token's user (sddl_names of user_sid)."""
    return sddl_names(user_sid())


def private_sddl() -> str:
    """The folder's list: protected (nothing inherited), you, SYSTEM and Administrators, full control, inherited by
    the files and folders made inside."""
    return f"D:P(A;OICI;FA;;;{user_sid()})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def make_private(path: Path) -> None:
    """`path` made as a folder with the private list (its parent must be there). FileExistsError when it is there."""
    make_with(path, private_sddl())


def make_with(path: Path, sddl: str) -> None:
    """`path` made as a folder with the access list `sddl`. FileExistsError when it is there."""
    k32, adv = _dlls()
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                                     ctypes.byref(sd), None):
        raise _fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    try:
        sa = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), sd, False)
        if not k32.CreateDirectoryW(str(path), ctypes.byref(sa)):
            code = ctypes.get_last_error()
            if code == ERROR_ALREADY_EXISTS:
                raise FileExistsError(17, "already there", str(path))
            raise OSError(0, f"CreateDirectoryW: {ctypes.FormatError(code)}", str(path), code)
    finally:
        k32.LocalFree(sd)


def sddl_of(path: Path) -> str:
    """`path`'s access list, as SDDL (`D:P(A;OICI;FA;;;SY)...`)."""
    k32, adv = _dlls()
    sd = ctypes.c_void_p()
    code = adv.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, None, None,
                                     ctypes.byref(sd))
    if code:
        raise OSError(0, f"GetNamedSecurityInfoW: {ctypes.FormatError(code)}", str(path), code)
    try:
        text = wintypes.LPWSTR()
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
                                                                        DACL_SECURITY_INFORMATION,
                                                                        ctypes.byref(text), None):
            raise _fail("ConvertSecurityDescriptorToStringSecurityDescriptorW")
        try:
            return text.value or ""
        finally:
            k32.LocalFree(text)
    finally:
        k32.LocalFree(sd)


_ACE = re.compile(r"\((A|OA|XA);[^;]*;[^;]*;[^;]*;[^;]*;([^;)]+)(?:;[^)]*)?\)")


def others(path: Path) -> list[str]:
    """The principals `path`'s list allows besides you, SYSTEM, Administrators and OWNER RIGHTS (SDDL names or SIDs:
    BU users, AU authenticated users, a group's SID ...); [] when none, or the list cannot be read."""
    try:
        text, me = sddl_of(path), user_names()
    except OSError:
        return []
    found = []
    for _kind, sid in _ACE.findall(text.split("S:", 1)[0]):
        if sid not in KEPT and sid not in me and sid not in found:
            found.append(sid)
    return found
