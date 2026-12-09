"""Run a teacher and a student on real loopback UDP sockets.

    python -m mythware_proto.demo            # both roles, 3 seconds
    python -m mythware_proto.demo teacher    # teacher only
    python -m mythware_proto.demo student    # student only

The teacher binds 4705 on 127.0.0.1 and broadcasts to 127.255.255.255, which
loopback delivers to every socket bound on that port — the same path the native
transport uses (``SO_BROADCAST`` on, TTL 64, loopback disabled for multicast but
not for broadcast).
"""

from __future__ import annotations

import sys
import threading
import time

from .endpoints import BROADCAST, StudentEndpoint, TeacherEndpoint
from .session import CommunicationLayer, UdpTransport

#: The native discovery target is the multicast group 224.50.50.42:4705. This
#: demo substitutes unicast fan-out for that target because a bare loopback
#: test cannot rely on multicast delivery; everything else goes through a real
#: UDP socket with the native buffer and TTL settings.
PEERS: list[tuple[str, int]] = []

#: 127.0.0.0/8 is not bindable on macOS beyond 127.0.0.1, so both roles share
#: one loopback address and are told apart by port.
HOST = "127.0.0.1"


def _wire(layer: CommunicationLayer, transport: UdpTransport,
          peers: list[tuple[str, int]]) -> None:
    def sink(datagram: bytes, target: tuple[str, int]) -> None:
        targets = peers if target == BROADCAST else (target,)
        for peer in targets:
            try:
                transport.send(datagram, peer)
            except OSError:
                # Socket already closed during shutdown; the timer that fired
                # late is not an error.
                return

    layer.attach_sink(sink)


def _pump(layer: CommunicationLayer, transport: UdpTransport,
          stop: threading.Event) -> None:
    while not stop.is_set():
        got = transport.recv()
        if got is not None:
            datagram, source = got
            layer.feed(datagram, source)
        layer.tick()


def main(argv: list[str]) -> int:
    role = argv[1] if len(argv) > 1 else "both"
    seconds = float(argv[2]) if len(argv) > 2 else 3.0
    stop = threading.Event()
    threads: list[threading.Thread] = []
    transports: list[UdpTransport] = []
    roles: list[tuple[str, CommunicationLayer, object]] = []

    def spawn(ip: str, name: str, port: int, *, teacher: bool) -> None:
        transport = UdpTransport(ip, port)
        transports.append(transport)
        # Both roles share 127.0.0.1, and the native receive path drops
        # datagrams whose source equals the local address. Disable that check
        # for the demo only.
        layer = CommunicationLayer(local_ip=ip, local_port=port,
                                   drop_self_sourced=False)
        for peer_ip, peer_port in PEERS:
            layer.peer_ports[peer_ip] = peer_port
        _wire(layer, transport, PEERS)
        if teacher:
            endpoint = TeacherEndpoint(layer, ip, "Mythware Teacher",
                                       members=[(0x11223344, 0x5566)])
            endpoint.start()
        else:
            endpoint = StudentEndpoint(layer, ip, client_id=(0x11223344, 0x5566))
        thread = threading.Thread(target=_pump, args=(layer, transport, stop),
                                  daemon=True)
        thread.start()
        threads.append(thread)
        roles.append((name, layer, endpoint))
        print(f"[{name}] listening on {ip}:{port}")

    teacher_port, student_port = 4705, 4706
    if role in ("teacher", "both"):
        PEERS.append((HOST, student_port))
        spawn(HOST, "teacher", teacher_port, teacher=True)
    if role in ("student", "both"):
        PEERS.append((HOST, teacher_port))
        spawn(HOST, "student", student_port, teacher=False)

    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(0.1)

    stop.set()
    for thread in threads:
        thread.join(timeout=1.0)
    for transport in transports:
        transport.close()

    for name, layer, endpoint in roles:
        if isinstance(endpoint, StudentEndpoint):
            print(f"[{name}] channels={sorted(endpoint.channels)} "
                  f"arrived={endpoint.arrived}")
        else:
            print(f"[{name}] channel={endpoint.channel}")
        print(f"[{name}] stats={layer.stats}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
