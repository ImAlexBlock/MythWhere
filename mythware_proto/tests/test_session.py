"""End-to-end session test: a teacher and a student discover each other.

Wires two `CommunicationLayer` instances through an in-memory link and drives
the FindTeacher exchange the way the native transactions do:

    student -> broadcast  PANC{channel, value}
    teacher -> broadcast  NANC{flags, channel, name, members}
    student -> teacher    KACA{studentIp}
    teacher -> student    WACA{channel, value}

The transaction GUIDs are the ones `StudentMain.exe` loads from `.data`.
"""

from __future__ import annotations

import os
import uuid

import pytest

from mythware_proto import (
    CommunicationLayer,
    Magic,
    Packet,
    TimeoutHeap,
    TransactionGuid,
    build_packet,
    decode,
    encode,
)


class Link:
    """A minimal UDP-like bus: every layer sees every frame but its own."""

    def __init__(self) -> None:
        self.nodes: list[tuple[str, CommunicationLayer]] = []

    def attach(self, ip: str, layer: CommunicationLayer) -> None:
        self.nodes.append((ip, layer))

    def broadcast(self, sender: str, frame: bytes) -> int:
        delivered = 0
        for ip, layer in self.nodes:
            if ip == sender:
                continue
            delivered += int(layer.feed(frame, (sender, 4705)))
        return delivered


def _announce_channel(teacher_ip: str, channel: int, name: str,
                      members: list[tuple[int, int]]) -> bytes:
    return build_packet(
        Magic.NANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.NANC, locked=0, channel=channel, teacherIp=0x0A000001,
               teacherName=name, members=members))


def test_find_teacher_handshake():
    """Teacher drives discovery; the student only answers KACA.

    CFindTeacherTransaction (teacher) sends PANC, then NANC.
    CPassiveFindTeacherTransaction (student) sees NANC, inserts the channel and
    unicasts KACA to the teacher address carried in NANC payload+4.
    The teacher answers KACA with WACA.
    """
    link = Link()
    teacher = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    student = CommunicationLayer(local_ip="10.0.0.2", drop_self_sourced=False)
    link.attach("10.0.0.1", teacher)
    link.attach("10.0.0.2", student)

    student_id = (0x11223344, 0x5566)
    seen: list[tuple[str, dict]] = []

    class StudentFindTeacher:
        transaction = TransactionGuid.FIND_TEACHER

        def on_receive(self, packet: Packet, source) -> None:
            # Mirrors CPassiveFindTeacherTransaction::OnReceiveComplete: only
            # NANC/CANC/WACA/TQNC/JRTC are handled; PANC is ignored.
            if packet.magic == Magic.NANC:
                body = decode(Magic.NANC, packet.payload)
                seen.append((packet.name, body))
                assert body["channel"] == 7
                # Unicast to the teacher address in payload+4.
                link.broadcast("10.0.0.2", build_packet(
                    Magic.KACA, self.transaction,
                    encode(Magic.KACA, studentIp=0x0A000002)))
            elif packet.magic == Magic.WACA:
                seen.append((packet.name, decode(Magic.WACA, packet.payload)))

        def on_timeout(self, token: int) -> None:
            pass

    class TeacherFindTeacher:
        transaction = TransactionGuid.FIND_TEACHER

        def on_receive(self, packet: Packet, source) -> None:
            if packet.magic != Magic.KACA:
                return
            # KACA carries the student's own IP, not a channel; the teacher
            # answers with the channel it owns (this+11).
            assert decode(Magic.KACA, packet.payload)["studentIp"] == 0x0A000002
            link.broadcast("10.0.0.1", build_packet(
                Magic.WACA, self.transaction,
                encode(Magic.WACA, teacherIp=0x0A000001, channel=7)))

        def on_timeout(self, token: int) -> None:
            pass

    student.transactions.register(StudentFindTeacher())
    teacher.transactions.register(TeacherFindTeacher())

    # 1. Teacher applies for a channel (broadcast). The student's passive
    #    transaction ignores PANC, so nothing is dispatched there.
    assert link.broadcast("10.0.0.1", build_packet(
        Magic.PANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.PANC, channel=7, teacherIp=0x0A000001))) == 1
    assert student.stats["unmatched"] == 0  # it did hit the transaction table
    assert seen == []

    # 2. Teacher announces the channel with its member list.
    announced = _announce_channel("10.0.0.1", 7, "Mr. T", [student_id])
    assert link.broadcast("10.0.0.1", announced) == 1

    # 3. The student asked (KACA) and the teacher answered (WACA).
    assert [n for n, _ in seen] == ["NANC", "WACA"]
    announce = seen[0][1]
    assert announce["channel"] == 7
    assert announce["teacherName"] == "Mr. T"
    assert [(c.value, c.sub) for c in announce["members"]] == [student_id]
    assert seen[1][1] == {"teacherIp": 0x0A000001, "channel": 7}

    assert teacher.stats["transaction"] == 1   # KACA only
    assert student.stats["transaction"] == 3   # PANC, NANC, WACA


def test_teacher_exit_reaches_only_the_listed_client():
    layer = CommunicationLayer(local_ip="10.0.0.2", drop_self_sourced=False)
    own_id = (0xDEADBEEF, 0x0001)
    exits: list[int] = []

    class ExitHandler:
        magic = Magic.FNXT

        def process(self, packet: Packet, source) -> None:
            body = decode(Magic.FNXT, packet.payload)
            if own_id in [(c.value, c.sub) for c in body["clientIds"]]:
                exits.append(body["teacherIp"])

    layer.handlers.register(ExitHandler())

    # A batch that does not contain this client: ignored.
    layer.feed(build_packet(Magic.FNXT, TransactionGuid.EXTRA,
                            encode(Magic.FNXT, teacherIp=0x0A000001, count=1,
                                   clientIds=[(1, 2)])), ("10.0.0.1", 4705))
    assert exits == []

    # The batch that lists this client triggers the exit.
    layer.feed(build_packet(Magic.FNXT, TransactionGuid.EXTRA,
                            encode(Magic.FNXT, teacherIp=0x0A000001, count=2,
                                   clientIds=[(1, 2), own_id])), ("10.0.0.1", 4705))
    assert exits == [0x0A000001]


#: GUID addresses inside StudentMain.exe's .data, from sub_4434A0's arguments.
GUID_SITES = {
    "APPLICATION": 0x56CE58,
    "WEBSITE": 0x56CE68,
    "FIND_TEACHER": 0x56CDF8,
    "NAME": 0x56CE08,
    "THUMBNAIL": 0x56CDE8,
    "EXTRA": 0x56CE78,
}
STUDENTMAIN = "work/extracted/StudentMain.exe"


@pytest.mark.skipif(not os.path.exists(STUDENTMAIN),
                    reason=f"vendor binary {STUDENTMAIN} not present")
def test_session_guid_table_matches_studentmain_data():
    # Compare against the bytes actually stored in the binary, not against
    # another copy of the same literal.
    with open(STUDENTMAIN, "rb") as fh:
        image = fh.read()
    for name, rva in GUID_SITES.items():
        offset = rva - 0x400000  # .data maps 1:1 for this file
        expected = uuid.UUID(bytes_le=image[offset:offset + 16])
        assert getattr(TransactionGuid, name) == expected, name


def test_both_serialisation_paths_agree_on_the_version_field():
    # Packet.to_bytes used self.version while build_packet forced VERSION, so a
    # non-default packet encoded to different bytes on the two paths.
    packet = Packet(Magic.PANC, uuid.UUID(int=1), b"\x01\x02", version=0x00020000)
    assert packet.to_bytes() == CommunicationLayer.encode(packet)
    assert packet.to_bytes()[4:8] == b"\x00\x00\x02\x00"


def test_oversized_datagrams_are_truncated_not_dropped():
    # recvfrom into a 1440-byte buffer truncates; the frame is then validated
    # against its declared length, so a small payload in a huge datagram still
    # dispatches. The layer used to drop anything over MAGIC_FILTER outright.
    from mythware_proto import MAGIC_FILTER

    layer = CommunicationLayer(drop_self_sourced=False)
    seen: list[int] = []

    class Handler:
        transaction = uuid.UUID(int=3)

        def on_receive(self, packet, source) -> None:
            seen.append(len(packet.payload))

        def on_timeout(self, token: int) -> None:
            pass

    layer.transactions.register(Handler())
    frame = build_packet(Magic.DMCL, uuid.UUID(int=3), bytes(100)) + bytes(1500)
    assert len(frame) > MAGIC_FILTER
    assert layer.feed(frame, ("10.0.0.9", 4705)) is True
    assert seen == [100]


def test_cancelled_timers_are_skipped_and_not_counted():
    # cancel() marks entries instead of rebuilding the heap; a cancelled timer
    # must never fire and must not inflate len().
    class Handler:
        def __init__(self) -> None:
            self.fired: list[int] = []

        def on_timeout(self, token: int) -> None:
            self.fired.append(token)

    handler = Handler()
    heap = TimeoutHeap()
    heap.schedule(-1.0, handler, 1)
    heap.schedule(-1.0, handler, 2)
    heap.schedule(100.0, handler, 3)
    assert len(heap) == 3

    heap.cancel(handler, 1)
    assert len(heap) == 2
    assert [t.token for t in heap.pop_due()] == [2]
    assert handler.fired == []
