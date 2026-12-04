"""The node's code as a class (D23 §1.3): `Hillock`, the base every Python node's code inherits, and `Peer`, who is at the
other end. liminal-net's bridge calls a hillock's `request(peer, method, args, kwargs)` and, when it has them,
`integrate`, `admits`, `attach`, `detach` and `shutdown` (liminal-net-py's PyHillock); here each has a default that
does what the bridge does when the method is missing, so a hillock written before 1.116.0 behaves as it did.
`nodes.make_node` refuses anything that is not a Hillock.

`process_node()` is the node a process sends its logs from (§3.4, from T39): the node it already serves, if any, else
one made once that only reaches. T37 ships nothing, so nothing here reaches or imports liminal_net."""
from __future__ import annotations

import abc
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Peer:
    """Who is at the other end of a synapse, as the bridge describes it: its node's name, kind and scope, the pid it
    said, its identity key's id, the operating system's word on its process (`os_pid`, `os_start`), whether a
    certificate verified it (T18) and that certificate."""

    name: str = ""
    kind: str = ""
    scope: str = ""
    pid: int = 0
    key_id: str = ""
    os_pid: int | None = None
    os_start: str | None = None
    verified: bool = False
    cert: dict | None = field(default=None)

    @classmethod
    def of(cls, peer) -> "Peer":
        """A peer dict from the bridge (or a test's) as a Peer; unknown keys left out."""
        if isinstance(peer, Peer):
            return peer
        d = dict(peer or {})
        names = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in names})


class Hillock(abc.ABC):
    """A node's code. `interface` (its trait, methods and signals: NETWORK.md §6) is declared by each subclass, at
    class level or set for each object before the node is made; `request` answers a method of it."""

    interface: dict | None = None  # (a subclass declares its own)
    node = None  # the liminal_net.Node serving it, once made (nodes.make_node)

    def request(self, peer, method: str, args, kwargs):
        """A method of the interface, called as `method(*args, **kwargs)` on this object (what the bridge does for a
        hillock without its own `request`). Only the interface's methods reach here."""
        methods = (self.interface or {}).get("methods") or {}
        if method not in methods:
            raise LookupError(f"{type(self).__name__} offers no {method!r}")
        return getattr(self, method)(*list(args or ()), **dict(kwargs or {}))

    def integrate(self, peer, signal: str, data) -> None:  # noqa: ARG002
        """A signal from a node this one is linked to: nothing by default."""
        return None

    def admits(self, peer):  # noqa: ARG002
        """Whether a peer may attach: None admits (the bridge's default); text refuses with those words."""
        return None

    def attach(self, peer) -> None:  # noqa: ARG002
        return None

    def detach(self, peer) -> None:  # noqa: ARG002
        return None

    def shutdown(self) -> None:
        return None


_PROCESS_NODE: list = []


def serving(node) -> None:
    """The node this process serves (nodes.serve, an app's node): the one its logs will be sent from (T39)."""
    _PROCESS_NODE[:] = [node]


def process_node():
    """The node a process sends its logs from: the node it serves, None when it serves none (T39 makes one that only
    reaches)."""
    return _PROCESS_NODE[0] if _PROCESS_NODE else None
