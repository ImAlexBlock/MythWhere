"""Session layer: transaction table, packet-handler table, communication layer.

Mirrors ``LibComLayer.dll``:

* ``CCommunicationLayer`` (vtable @0x100092bc) owns two UDP sockets, a
  ``CTimeoutHeap`` (1024 slots, 20 ms tick) and two registries.
* ``sub_10002180`` @0x10002180 validates an inbound datagram and dispatches it:
  first by transaction GUID (``CTransactionManager``, keyed on the 16 header
  bytes at +12), then by magic (``CPacketHandlerManager``, keyed on the u32 at
  +0). A frame needs ``len >= 0x1C``, ``version == 0x10000`` and
  ``len >= length + 28``.
* ``sub_10002230`` @0x10002230 is the send path; the payload length it hands to
  the socket is ``header.length + 28``.

The receive path additionally drops datagrams whose source address equals the
local address or is zero (``sub_10002980`` @0x10002980), which is why the
emulation below rejects self-sourced frames by default.
"""

from __future__ import annotations

import heapq
import itertools
import socket
import struct
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Protocol

from .constants import DEFAULT_PORT, HEADER_SIZE, MAGIC_FILTER
from .framing import Packet, build_packet, parse_packet


# ---------------------------------------------------------------------------
# handlers
# ---------------------------------------------------------------------------

class TransactionHandler(Protocol):
    """``CTransactionHandler``: bound to one GUID, sees every frame for it."""

    transaction: uuid.UUID

    def on_receive(self, packet: Packet, source: tuple[str, int]) -> None: ...
    def on_timeout(self, token: int) -> None: ...


class PacketHandler(Protocol):
    """``CPacketHandler``: bound to one magic, sees frames with no live tx."""

    magic: int

    def process(self, packet: Packet, source: tuple[str, int]) -> None: ...


class TransactionTable:
    """``CTransactionManager``: GUID -> handler (``sub_10006B80`` lookup)."""

    __slots__ = ("_by_guid",)

    def __init__(self) -> None:
        self._by_guid: dict[uuid.UUID, TransactionHandler] = {}

    def register(self, handler: TransactionHandler) -> None:
        self._by_guid[handler.transaction] = handler

    def unregister(self, transaction: uuid.UUID) -> None:
        self._by_guid.pop(transaction, None)

    def lookup(self, transaction: uuid.UUID) -> TransactionHandler | None:
        return self._by_guid.get(transaction)

    def __len__(self) -> int:
        return len(self._by_guid)

    def __contains__(self, transaction: object) -> bool:
        return transaction in self._by_guid


class PacketHandlerTable:
    """``CPacketHandlerManager``: magic -> handler (``sub_10004BC0`` lookup)."""

    __slots__ = ("_by_magic",)

    def __init__(self) -> None:
        self._by_magic: dict[int, PacketHandler] = {}

    def register(self, handler: PacketHandler) -> None:
        self._by_magic[int(handler.magic)] = handler

    def unregister(self, magic: int) -> None:
        self._by_magic.pop(int(magic), None)

    def lookup(self, magic: int) -> PacketHandler | None:
        return self._by_magic.get(int(magic))

    def __len__(self) -> int:
        return len(self._by_magic)


# ---------------------------------------------------------------------------
# timers
# ---------------------------------------------------------------------------

@dataclass(order=True, slots=True)
class _Timer:
    deadline: float
    sequence: int
    token: int = field(compare=False)
    handler: TransactionHandler = field(compare=False)
    kind: int = field(compare=False, default=0)
    #: Set by :meth:`TimeoutHeap.cancel`; the entry is skipped on pop and
    #: reclaimed by the next compaction.
    cancelled: bool = field(compare=False, default=False)


class TimeoutHeap:
    """``CTimeoutHeap``: min-heap of scheduled callbacks keyed on tick count."""

    __slots__ = ("_heap", "_counter")

    def __init__(self) -> None:
        self._heap: list[_Timer] = []
        self._counter = itertools.count()

    def schedule(self, delay_s: float, handler: TransactionHandler,
                 token: int = 0, kind: int = 0) -> int:
        heapq.heappush(
            self._heap,
            _Timer(time.monotonic() + delay_s, next(self._counter), token, handler, kind))
        return token

    def cancel(self, handler: TransactionHandler, token: int | None = None) -> None:
        """Mark matching timers dead.

        Cancelling used to rebuild and re-heapify the whole heap, which the
        find-teacher fight path calls every 50 ms. Marking is a scan with no
        reallocation; dead entries are skipped on pop and dropped in bulk once
        they outnumber the live ones.
        """
        for timer in self._heap:
            if timer.handler is handler and (token is None or timer.token == token):
                timer.cancelled = True

    def pop_due(self, now: float | None = None) -> list[_Timer]:
        now = time.monotonic() if now is None else now
        due = []
        while self._heap and self._heap[0].deadline <= now:
            timer = heapq.heappop(self._heap)
            if not timer.cancelled:
                due.append(timer)
        return due

    def _compact(self) -> None:
        live = [t for t in self._heap if not t.cancelled]
        if len(live) * 2 <= len(self._heap):
            self._heap = live
            heapq.heapify(self._heap)

    def next_deadline(self) -> float | None:
        return self._heap[0].deadline if self._heap else None

    def __len__(self) -> int:
        """Number of live timers (dead entries are not counted)."""
        live = sum(1 for t in self._heap if not t.cancelled)
        if live * 2 <= len(self._heap):
            self._compact()
        return live


# ---------------------------------------------------------------------------
# communication layer
# ---------------------------------------------------------------------------

class CommunicationLayer:
    """``CCommunicationLayer``: framing, dispatch and the two registries.

    Datagrams are handed in via :meth:`feed`; a socket-backed transport is in
    :class:`UdpTransport`.
    """

    __slots__ = ("_transactions", "_handlers", "_timers", "_local_ip",
                 "_local_port", "_drop_self", "_stats", "_sink", "peer_ports")

    def __init__(self, local_ip: str = "0.0.0.0", local_port: int = DEFAULT_PORT,
                 drop_self_sourced: bool = True) -> None:
        self._transactions = TransactionTable()
        self._handlers = PacketHandlerTable()
        self._timers = TimeoutHeap()
        self._local_ip = local_ip
        self._local_port = local_port
        self._drop_self = drop_self_sourced
        self._sink: Callable[[bytes, tuple[str, int]], None] | None = None
        #: Optional per-peer port override; the native stack uses one port for
        #: every peer, but two processes on one host need distinct ports.
        self.peer_ports: dict[str, int] = {}
        self._stats = {"received": 0, "dropped": 0, "dispatched": 0,
                       "transaction": 0, "handler": 0, "unmatched": 0,
                       "sent": 0}

    # -- registries -------------------------------------------------------
    @property
    def transactions(self) -> TransactionTable:
        return self._transactions

    @property
    def handlers(self) -> PacketHandlerTable:
        return self._handlers

    @property
    def timers(self) -> TimeoutHeap:
        return self._timers

    @property
    def stats(self) -> dict[str, int]:
        return self._stats

    @property
    def port(self) -> int:
        return self._local_port

    @property
    def local_ip(self) -> str:
        return self._local_ip

    def target(self, ip: str) -> tuple[str, int]:
        """Destination for a unicast reply: the peer's port if configured."""
        return (ip, self.peer_ports.get(ip, self._local_port))

    # -- receive path -----------------------------------------------------
    def feed(self, datagram: bytes, source: tuple[str, int] = ("0.0.0.0", 0)) -> bool:
        """Validate and dispatch one datagram; returns True if dispatched.

        Reproduces ``sub_10002180`` exactly: the length check is
        ``len >= length + 28`` (trailing bytes are ignored, not rejected), and
        only the first 28+length bytes are handed to the handler.
        """
        self._stats["received"] += 1
        if len(datagram) < HEADER_SIZE:
            self._stats["dropped"] += 1
            return False
        # The native receive buffer is 1440 bytes, so a longer datagram is
        # truncated by recvfrom rather than rejected. A real socket already
        # hands us the truncated view; only the simulated path needs this.
        if len(datagram) > MAGIC_FILTER:
            datagram = datagram[:MAGIC_FILTER]
        magic, version, length, _ = struct.unpack_from("<III16s", datagram, 0)
        if version != 0x00010000 or len(datagram) < length + HEADER_SIZE:
            self._stats["dropped"] += 1
            return False
        # 0x10002980 drops only srcIp == localIp and srcIp == 0.
        if self._drop_self and source[0] in (self._local_ip, "0.0.0.0"):
            self._stats["dropped"] += 1
            return False
        packet = parse_packet(datagram[:HEADER_SIZE + length])
        self._stats["dispatched"] += 1
        transaction = self._transactions.lookup(packet.transaction)
        if transaction is not None:
            self._stats["transaction"] += 1
            transaction.on_receive(packet, source)
            return True
        handler = self._handlers.lookup(packet.magic)
        if handler is not None:
            self._stats["handler"] += 1
            handler.process(packet, source)
            return True
        self._stats["unmatched"] += 1
        return False

    # -- send path --------------------------------------------------------
    def attach_sink(self, sink: "Callable[[bytes, tuple[str, int]], None] | None") -> None:
        """Wire the layer to a transport (``ICommunicationLayer::Send``)."""
        self._sink = sink

    def send(self, packet: Packet | bytes, target: tuple[str, int]) -> int:
        """Serialise and hand one frame to the sink; returns bytes sent."""
        datagram = packet if isinstance(packet, bytes) else self.encode(packet)
        if self._sink is not None:
            self._sink(datagram, target)
        self._stats["sent"] += 1
        return len(datagram)

    @staticmethod
    def encode(packet: Packet) -> bytes:
        """Serialise a frame exactly as the transport would put it on the wire."""
        return build_packet(packet.magic, packet.transaction, packet.payload,
                            packet.version)

    # -- timers -----------------------------------------------------------
    def tick(self, now: float | None = None) -> int:
        """Fire every expired timer; returns how many ran."""
        due = self._timers.pop_due(now)
        for timer in due:
            timer.handler.on_timeout(timer.token)
        return len(due)


# ---------------------------------------------------------------------------
# UDP transport
# ---------------------------------------------------------------------------

class UdpTransport:
    """Real UDP socket wrapper matching the native socket configuration.

    Send socket: bound to ``(local_ip, 0)``, ``SO_SNDBUF = 0x10000``, TTL 64,
    loopback disabled. Receive socket: bound to ``(local_ip, port)``,
    ``SO_RCVBUF = 0x10000``, optionally joined to a multicast group.
    """

    def __init__(self, local_ip: str, port: int, group: str | None = None) -> None:
        self._tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self._tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 0x10000)
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 64)
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        self._tx.bind((local_ip, 0))

        self._rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 0x10000)
        self._rx.bind((local_ip, port))
        if group:
            if group == "broadcast":
                self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            else:
                mreq = struct.pack("4s4s", socket.inet_aton(group),
                                   socket.inet_aton(local_ip))
                self._rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        self._rx.settimeout(0.02)  # the 20 ms WSAWaitForMultipleEvents timeout

    def send(self, datagram: bytes, target: tuple[str, int]) -> None:
        self._tx.sendto(datagram, target)

    def recv(self) -> tuple[bytes, tuple[str, int]] | None:
        try:
            return self._rx.recvfrom(MAGIC_FILTER)
        except socket.timeout:
            return None

    def close(self) -> None:
        self._tx.close()
        self._rx.close()

    def __enter__(self) -> "UdpTransport":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ---------------------------------------------------------------------------
# session
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class Session:
    """Bundle of a layer plus its registry, for scripted peers."""

    layer: CommunicationLayer
    local_ip: str = "0.0.0.0"
    port: int = DEFAULT_PORT

    @classmethod
    def create(cls, local_ip: str = "0.0.0.0", port: int = DEFAULT_PORT) -> "Session":
        return cls(CommunicationLayer(local_ip, port), local_ip, port)

    def send(self, transport: UdpTransport, packet: Packet,
             target: tuple[str, int]) -> None:
        transport.send(CommunicationLayer.encode(packet), target)

    def attach(self, transport: UdpTransport) -> None:
        """Route layer sends through `transport` and feed its receives back."""
        self.layer.attach_sink(transport.send)

    def pump(self, transport: UdpTransport, iterations: int = 1) -> int:
        """Receive up to `iterations` datagrams and fire due timers."""
        handled = 0
        for _ in range(iterations):
            got = transport.recv()
            if got is None:
                break
            datagram, source = got
            self.layer.feed(datagram, source)
            handled += 1
        self.layer.tick()
        return handled
