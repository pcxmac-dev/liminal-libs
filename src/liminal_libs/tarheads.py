"""A tar's extended headers bounded before tarfile reads them (1.113.0): what geo.py's `_untar` (a GeoIP .tar.gz) and
machines/download.py's `unpack` share.

tarfile reads an extended header (PAX records, a global one among them, a GNU long name or link) whole into memory, in
whole blocks of 512 bytes (`read_of`: a header that says it holds 1 byte is read, and its records parsed, as 512), and
reads the next header by calling itself, so every extended header in a row before one member is held at once until
that member is reached. After that it keeps a global header's records for the rest of the tar (copied onto every later
member) and, unless let go (`next_member`), every member it has read with its own records and that copy.

`Bounded` (a subclass gives its bounds and its words) stops tarfile, before it reads the bytes, at: an extended header
read as more than `header` bytes; a row of them before one member read as more than `header` bytes together (what
tarfile holds at once) or longer than `in_row` headers (an endless chain of empty ones would end only at Python's
recursion limit); all of a tar's read as more than `headers` bytes; global ones read as more than `global_` bytes in
all; a sparse file of either kind (GNU's S type, or PAX records' 0.0, 0.1 and 1.0), whose map tarfile reads whole."""
from __future__ import annotations

import tarfile

LONG = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK)  # the headers tarfile reads whole into memory before the member they describe
HEADER = 1 << 20  # bytes of one extended header, and of a row of them before one member, as tarfile reads them
HEADERS = 16 << 20  # bytes of all of a tar's extended headers together, as tarfile reads them
GLOBAL = 4 << 10  # bytes of all of a tar's global PAX headers together (git archive writes one, read as 512 bytes)
IN_ROW = 8  # extended headers in a row before one member: a maker's tar has at most a global one, a GNU long name and
# a long link, and a PAX header
_SEEN = "_liminal_tar_heads"  # kept on a TarFile as it is read: what its extended headers have cost so far
# the ways a header is stopped, for a subclass's words: (what, the bytes or headers it came to)
SPARSE, ONE, ROW, CHAIN, ALL, GLOBALS = "sparse", "one", "row", "chain", "all", "globals"


def read_of(size) -> int:
    """The bytes tarfile reads for an extended header that says it holds `size`: whole blocks of 512 (none for none or
    less, as tarfile reads none)."""
    size = max(0, int(size))
    return -(-size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE


class Bounded(tarfile.TarInfo):
    """A tar member as tarfile reads it, stopped as the module says. A subclass gives `bounds()` (header, headers,
    global_, in_row: read when each header is, so a test may change them) and `stop(what, n)`, the exception for one
    of SPARSE, ONE, ROW, CHAIN, ALL or GLOBALS, `n` the bytes (or, for CHAIN, the headers) it came to."""

    def bounds(self) -> tuple[int, int, int, int]:
        return HEADER, HEADERS, GLOBAL, IN_ROW

    def stop(self, what: str, n: int) -> Exception:
        return tarfile.HeaderError(f"tar header refused: {what} ({n:,})")

    def _proc_member(self, archive):  # tarfile's own way for a subclass to take a member's header first
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise self.stop(SPARSE, 0)
        if self.type not in LONG:
            return super()._proc_member(archive)
        header, headers, global_, in_row = self.bounds()
        seen = getattr(archive, _SEEN, None)
        if seen is None:
            seen = {"all": 0, "globals": 0, "row": 0, "row_bytes": 0}
            setattr(archive, _SEEN, seen)
        read = read_of(self.size)
        row, row_bytes = seen["row"] + 1, seen["row_bytes"] + read
        if row > in_row:
            raise self.stop(CHAIN, row)
        if read > header:
            raise self.stop(ONE, read)
        if row_bytes > header:
            raise self.stop(ROW, row_bytes)
        if seen["all"] + read > headers:
            raise self.stop(ALL, seen["all"] + read)
        seen["all"] += read
        if self.type == tarfile.XGLTYPE:
            if seen["globals"] + read > global_:
                raise self.stop(GLOBALS, seen["globals"] + read)
            seen["globals"] += read
        seen["row"], seen["row_bytes"] = row, row_bytes
        try:  # tarfile reads this header, then the next by calling itself: this one is held until a member ends the row
            return super()._proc_member(archive)
        finally:
            seen["row"], seen["row_bytes"] = row - 1, row_bytes - read

    def _proc_gnusparse_00(self, *args):  # a sparse file as PAX records say it (GNU's 0.0, 0.1 and 1.0): its map unread
        raise self.stop(SPARSE, 0)

    _proc_gnusparse_01 = _proc_gnusparse_10 = _proc_gnusparse_00


def next_member(packed: tarfile.TarFile) -> tarfile.TarInfo | None:
    """The next member of `packed` (None at its end), tarfile let go of every member it read: it keeps each in
    `members`, with its own records and its copy of the global ones, for as long as the TarFile is open. A member
    handed on is the caller's to keep; nothing that looks one up by name in `packed` (getmember, a hard link's target
    through extractfile) finds it."""
    member = packed.next()
    del packed.members[:]
    return member
