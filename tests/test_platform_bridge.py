"""The platform's Databases node on liminal-net's real bridge (1.112.7), where the bridge is installed.

The one test in the library that runs liminal-net's bridge itself (test_platform_base.py stands it in: nothing listens
there). It listens, for under a second, on a pipe (Windows) or a socket in this test's tmp_path (elsewhere), named for
a scope in tmp_path and made by this process alone: no process is started and nothing leaves the machine. The shared
guard (no_outside) is not asked for: what the bridge does is Rust's, out of its reach, so it would pass while not
guarding anything. CI skips it (liminal-net is not in the dev extra); a machine with the bridge runs it.
"""

import pytest

from liminal_libs.apps import platform as core


class _Quiet:
    """The node's code: it answers nothing (no peer reaches it here)."""

    node = None

    def request(self, peer, method, args, kwargs):
        raise LookupError(method)

    def shutdown(self):
        pass


def test_the_databases_nodes_times_are_taken_by_the_real_bridge_and_it_serves_until_stopped(tmp_path):
    liminal_net = pytest.importorskip("liminal_net")
    (tmp_path / "ipc").mkdir()
    node = liminal_net.Node("resident-check", "platform", str(tmp_path / "scope"), _Quiet(), core.DATABASES_INTERFACE,
                            str(tmp_path / "ipc"), dict(core.DATABASES_TIMING))
    node.start()
    try:
        assert node.join(0.3) is None  # the times taken (a bad one is a ValueError above) and still serving
    finally:
        node.stop("the test is over")
    assert node.join(10.0) == "the test is over"  # ended by its stop, not by a bind or a time of its own
