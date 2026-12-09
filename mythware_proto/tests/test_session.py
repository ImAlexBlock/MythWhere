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

import uuid

from mythware_proto import (
    CommunicationLayer,
    Magic,
    Packet,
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


def test_session_guid_table_matches_studentmain_data():
    assert TransactionGuid.FIND_TEACHER == uuid.UUID(
        "F96A6D19-5B29-46B9-AB95-8A143ECDDC26")
    assert TransactionGuid.NAME == uuid.UUID(
        "92E4B166-9A3F-4A36-943A-3DA3BD976041")
    assert TransactionGuid.THUMBNAIL == uuid.UUID(
        "BE8D3AAA-902B-4566-908E-A29526218540")
    assert TransactionGuid.APPLICATION == uuid.UUID(
        "8B9A0E84-D5C6-455C-8219-A2124E933DE8")
    assert TransactionGuid.WEBSITE == uuid.UUID(
        "6C887804-DA45-4B8A-BBE8-3E1DFF3803EE")
    assert TransactionGuid.EXTRA == uuid.UUID(
        "7304FE70-97FA-4187-A98E-7BEEBE6475E0")


def test_both_serialisation_paths_agree_on_the_version_field():
    # Packet.to_bytes used self.version while build_packet forced VERSION, so a
    # non-default packet encoded to different bytes on the two paths.
    packet = Packet(Magic.PANC, uuid.UUID(int=1), b"\x01\x02", version=0x00020000)
    assert packet.to_bytes() == CommunicationLayer.encode(packet)
    assert packet.to_bytes()[4:8] == b"\x00\x00\x02\x00"
