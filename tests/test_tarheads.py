"""liminal_libs.tarheads, which geo.py's .tar.gz reading and machines/download.py's unpacking share: a header is
charged the whole 512-byte blocks tarfile reads of it, and both take the same bounds. Each bound's refusal is tested
through its users (tests/test_geo.py, tests/test_download.py)."""
from __future__ import annotations

from liminal_libs import geo, tarheads
from liminal_libs.machines import download


def test_a_header_is_charged_the_blocks_tarfile_reads_of_it():
    assert [tarheads.read_of(n) for n in (-5, 0, 1, 52, 511, 512, 513, 1 << 20)] == [0, 0, 512, 512, 512, 512, 1024,
                                                                                    1 << 20]


def test_geo_and_download_take_the_same_bounds():
    assert (geo.TAR_HEADER, geo.TAR_HEADERS, geo.TAR_GLOBAL, geo.TAR_IN_ROW) == (1 << 20, 16 << 20, 4 << 10, 8)
    assert (download.HEADER_MOST, download.HEADERS_MOST, download.GLOBAL_MOST, download.IN_ROW_MOST) == (
        geo.TAR_HEADER, geo.TAR_HEADERS, geo.TAR_GLOBAL, geo.TAR_IN_ROW)
    assert issubclass(geo._TarMember, tarheads.Bounded) and issubclass(download._Bounded, tarheads.Bounded)
