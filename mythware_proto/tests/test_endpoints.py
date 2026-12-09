"""End-to-end test: the ported teacher/student endpoints discover each other."""

from __future__ import annotations

import struct

from mythware_proto import Magic, TransactionGuid, build_packet, decode, encode
from mythware_proto.endpoints import StudentEndpoint, TeacherEndpoint
from mythware_proto.session import CommunicationLayer


def _u32(ip: str) -> int:
    return struct.unpack("<I", bytes(int(p) for p in ip.split(".")))[0]


class Bus:
    """Delivers frames between endpoints; loopback is what the native
    transport suppresses, so self-sends are dropped here too."""

    def __init__(self) -> None:
        self.nodes: list[tuple[str, CommunicationLayer]] = []

    def attach(self, ip: str, layer: CommunicationLayer) -> None:
        self.nodes.append((ip, layer))
        layer.attach_sink(lambda frame, target: self.deliver(ip, frame, target))

    def deliver(self, sender: str, frame: bytes, target: tuple[str, int]) -> None:
        for ip, layer in self.nodes:
            if ip == sender:
                continue
            layer.feed(frame, (sender, 4705))

def test_teacher_discovers_then_answers_the_student():
    bus = Bus()
    teacher_layer = CommunicationLayer(local_ip="10.0.0.1")
    student_layer = CommunicationLayer(local_ip="10.0.0.2")
    bus.attach("10.0.0.1", teacher_layer)
    bus.attach("10.0.0.2", student_layer)

    teacher = TeacherEndpoint(teacher_layer, "10.0.0.1", "Mr. T",
                              members=[(0x11223344, 0x5566)])
    student = StudentEndpoint(student_layer, "10.0.0.2",
                              client_id=(0x11223344, 0x5566))

    # Startup broadcasts PANC (broadcast address is 255.255.255.255 in the
    # native code; the bus fans it out to every peer).
    teacher.start(now=0.0)
    assert teacher_layer.stats["sent"] == 1

    # Nothing is announced yet, so the student has no channel.
    assert student.channels == {}

    # After the 2000 ms apply deadline the teacher switches to NANC.
    teacher.on_timeout(0, now=2.5)

    # PANC, NANC, then the WACA answering the student's KACA.
    assert teacher_layer.stats["sent"] == 3
    assert list(student.channels) == [teacher.channel]
    record = student.channels[teacher.channel]
    assert record.teacher_ip == _u32("10.0.0.1")
    assert record.name == "Mr. T"

    # The student's KACA made the teacher answer with WACA, which raises the
    # arrive event exactly once.
    assert student.arrived == [(_u32("10.0.0.1"), teacher.channel)]
    assert student_layer.stats["sent"] == 1  # KACA
    assert teacher_layer.stats["sent"] == 3  # PANC, NANC, WACA

    # A repeat NANC for a known channel does not re-ask.
    teacher.send_announce_channel()
    assert student_layer.stats["sent"] == 1
    assert len(student.arrived) == 1


def test_teacher_chases_a_rival_off_its_channel():
    bus = Bus()
    teacher_layer = CommunicationLayer(local_ip="10.0.0.1")
    rival_layer = CommunicationLayer(local_ip="10.0.0.9")
    bus.attach("10.0.0.1", teacher_layer)
    bus.attach("10.0.0.9", rival_layer)

    teacher = TeacherEndpoint(teacher_layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)
    my_channel = teacher.channel

    # A rival announces the same channel from another address.
    rival_layer.send(build_packet(
        Magic.PANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.PANC, channel=my_channel, teacherIp=_u32("10.0.0.9"))),
        ("10.0.0.1", 4705))

    # TFNC went out, the channel moved, and PANC was re-broadcast.
    assert teacher.channel != my_channel
    assert teacher_layer.stats["sent"] == 3  # initial PANC, TFNC, new PANC


def test_auto_connect_mode_uses_o_o_n_c_and_c_a_n_c():
    bus = Bus()
    layer = CommunicationLayer(local_ip="10.0.0.1")
    bus.attach("10.0.0.1", layer)
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T", auto_connect=True)
    teacher.start(now=0.0)

    assert layer.stats["sent"] == 2  # OONC then CANC

    teacher.on_timeout(2, now=1.0)   # re-send OONC
    teacher.on_timeout(1, now=1.0)   # re-send CANC
    assert layer.stats["sent"] == 4


def test_student_ignores_canc_when_not_in_auto_connect_mode():
    bus = Bus()
    student_layer = CommunicationLayer(local_ip="10.0.0.2")
    bus.attach("10.0.0.2", student_layer)
    student = StudentEndpoint(student_layer, "10.0.0.2")

    student_layer.feed(build_packet(
        Magic.CANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.CANC, channel=3, teacherIp=_u32("10.0.0.1"),
               interval=5, teacherName="Mr. T")), ("10.0.0.1", 4705))

    assert student.channels == {}
    assert student_layer.stats["sent"] == 0


def test_student_answers_canc_in_auto_connect_mode():
    bus = Bus()
    student_layer = CommunicationLayer(local_ip="10.0.0.2")
    bus.attach("10.0.0.2", student_layer)
    student = StudentEndpoint(student_layer, "10.0.0.2", auto_connect=True)

    student_layer.feed(build_packet(
        Magic.CANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.CANC, channel=3, teacherIp=_u32("10.0.0.1"),
               interval=5, teacherName="Mr. T")), ("10.0.0.1", 4705))

    assert list(student.channels) == [3]
    assert student_layer.stats["sent"] == 1  # KACA
    kaca = decode(Magic.KACA, encode(Magic.KACA, studentIp=_u32("10.0.0.2")))
    assert kaca["studentIp"] == _u32("10.0.0.2")


def test_student_expires_silent_channels():
    bus = Bus()
    student_layer = CommunicationLayer(local_ip="10.0.0.2")
    bus.attach("10.0.0.2", student_layer)
    student = StudentEndpoint(student_layer, "10.0.0.2")

    student_layer.feed(build_packet(
        Magic.NANC, TransactionGuid.FIND_TEACHER,
        encode(Magic.NANC, channel=4, teacherIp=_u32("10.0.0.1"),
               teacherName="Mr. T", members=[])), ("10.0.0.1", 4705))
    assert list(student.channels) == [4]

    assert student.expire(timeout_s=0.0) == [4]
    assert student.channels == {}


def _sent_names(layer: CommunicationLayer, sink: list) -> list[str]:
    return [Magic(struct.unpack_from("<I", frame, 0)[0]).name for frame, _ in sink]


def test_teacher_ignores_its_own_panc_echo_and_other_channels():
    # 0x10005766: the PANC branch acts only when the channel matches AND the
    # address is not ours.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)
    channel = teacher.channel

    sink.clear()
    layer.feed(build_packet(Magic.PANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.PANC, channel=channel,
                                   teacherIp=_u32("10.0.0.1"))),
               ("10.0.0.1", 4705))
    assert sink == []  # our own broadcast echoed back

    layer.feed(build_packet(Magic.PANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.PANC, channel=(channel + 5) % 100,
                                   teacherIp=_u32("10.0.0.9"))),
               ("10.0.0.9", 4705))
    assert sink == []  # a different channel is none of our business


def test_teacher_fights_a_rival_then_reapplies():
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)
    channel = teacher.channel

    sink.clear()
    layer.feed(build_packet(Magic.PANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.PANC, channel=channel,
                                   teacherIp=_u32("10.0.0.9"))),
               ("10.0.0.9", 4705))
    # TFNC at the rival, then a fresh PANC on a new channel.
    assert _sent_names(layer, sink) == ["TFNC", "PANC"]
    assert teacher.channel != channel


def test_teacher_yields_to_tfnc_until_it_has_decided():
    # 0x10005876: a TFNC makes an undecided teacher re-apply; once this+12 is
    # set it ignores the fight.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)

    sink.clear()
    layer.feed(build_packet(Magic.TFNC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.TFNC, teacherIp=_u32("10.0.0.9"))),
               ("10.0.0.9", 4705))
    assert _sent_names(layer, sink) == ["PANC"]

    teacher._decided = True
    sink.clear()
    layer.feed(build_packet(Magic.TFNC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.TFNC, teacherIp=_u32("10.0.0.9"))),
               ("10.0.0.9", 4705))
    assert sink == []


def test_student_records_a_rejection_without_dropping_the_channel():
    # 0x10006682: JRTC only reports (payload+0, +4, +8); the channel entry is
    # left alone so a later announce can still update it.
    layer = CommunicationLayer(local_ip="10.0.0.2", drop_self_sourced=False)
    layer.attach_sink(lambda frame, target: None)
    student = StudentEndpoint(layer, "10.0.0.2")

    layer.feed(build_packet(Magic.NANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.NANC, channel=6,
                                   teacherIp=_u32("10.0.0.1"),
                                   teacherName="Mr. T", members=[])),
               ("10.0.0.1", 4705))
    assert list(student.channels) == [6]

    layer.feed(build_packet(Magic.JRTC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.JRTC, teacherIp=_u32("10.0.0.1"),
                                   reason=3, value=9)),
               ("10.0.0.1", 4705))
    assert student.rejected == [(_u32("10.0.0.1"), 3, 9)]
    assert list(student.channels) == [6]


def test_teacher_answers_kaca_only_after_settling_on_a_channel():
    # 0x1000585C: `cmp dword ptr [esi+30h], 0` gates the WACA reply on this+12.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)

    ask = build_packet(Magic.KACA, TransactionGuid.FIND_TEACHER,
                       encode(Magic.KACA, studentIp=_u32("10.0.0.2")))
    sink.clear()
    layer.feed(ask, ("10.0.0.2", 4705))
    assert sink == []  # still applying for a channel

    teacher._decided = True
    layer.feed(ask, ("10.0.0.2", 4705))
    assert _sent_names(layer, sink) == ["WACA"]


def test_teacher_reports_oonc_only_for_a_fresh_conflict():
    # 0x10005905: require auto-connect mode, a foreign address, a non-zero
    # interval mask, and a sequence that is not stale.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    layer.attach_sink(lambda frame, target: None)
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T",
                              auto_connect=True, interval=5)
    teacher.start(now=0.0)
    teacher._sequence = 10

    def send(sequence: int, interval: int = 5, ip: str = "10.0.0.9") -> None:
        layer.feed(build_packet(Magic.OONC, TransactionGuid.FIND_TEACHER,
                                encode(Magic.OONC, teacherIp=_u32(ip),
                                       channel=3, interval=interval,
                                       sequence=sequence)),
                   (ip, 4705))

    send(5)   # stale
    assert teacher.only_one_failed == []
    send(20, interval=2)   # mask misses
    assert teacher.only_one_failed == []
    send(20, ip="10.0.0.1")   # our own echo
    assert teacher.only_one_failed == []
    send(20)   # a real conflict
    assert teacher.only_one_failed == [(_u32("10.0.0.9"), 20)]


def test_teacher_reports_nctc_without_dropping_the_channel():
    # 0x100058EE: ReportConnectCanceledEvent(payload+0, payload+6).
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    layer.attach_sink(lambda frame, target: None)
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T")
    teacher.start(now=0.0)
    channel = teacher.channel

    layer.feed(build_packet(Magic.NCTC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.NCTC, clientId=(7, 9),
                                   studentIp=_u32("10.0.0.2"))),
               ("10.0.0.2", 4705))
    assert len(teacher.cancelled) == 1
    assert teacher.cancelled[0][1] == _u32("10.0.0.2")
    assert teacher.channel == channel


def test_auto_connect_teacher_answers_kaca_immediately():
    # 0x10004f80 sets this+12 = 1 in the auto-connect branch before the first
    # announce, so the KACA gate is open from the start.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    teacher = TeacherEndpoint(layer, "10.0.0.1", "Mr. T", auto_connect=True)
    teacher.start(now=0.0)
    assert teacher._decided is True

    sink.clear()
    layer.feed(build_packet(Magic.KACA, TransactionGuid.FIND_TEACHER,
                            encode(Magic.KACA, studentIp=_u32("10.0.0.2"))),
               ("10.0.0.2", 4705))
    assert _sent_names(layer, sink) == ["WACA"]


def test_student_arms_a_repeating_expiry_scan():
    # 0x10006180 registers a 1000 ms timer whose handler re-arms itself.
    layer = CommunicationLayer(local_ip="10.0.0.2", drop_self_sourced=False)
    layer.attach_sink(lambda frame, target: None)
    student = StudentEndpoint(layer, "10.0.0.2")
    assert len(layer.timers) == 1

    layer.feed(build_packet(Magic.NANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.NANC, channel=4,
                                   teacherIp=_u32("10.0.0.1"),
                                   teacherName="Mr. T", members=[])),
               ("10.0.0.1", 4705))
    assert list(student.channels) == [4]

    # A scan 11 s later drops the channel, and re-arms itself.
    student.expire(timeout_s=0.0)
    assert student.channels == {}
    before = len(layer.timers)
    student.on_timeout(0)
    assert len(layer.timers) == before + 1  # the scan re-armed itself


def test_student_reasks_while_a_channel_is_unanswered():
    # 0x10006bb0: a repeat announce for a not-yet-granted channel re-sends KACA.
    layer = CommunicationLayer(local_ip="10.0.0.2", drop_self_sourced=False)
    sink: list = []
    layer.attach_sink(lambda frame, target: sink.append((frame, target)))
    student = StudentEndpoint(layer, "10.0.0.2")

    announce = build_packet(Magic.NANC, TransactionGuid.FIND_TEACHER,
                            encode(Magic.NANC, channel=4,
                                   teacherIp=_u32("10.0.0.1"),
                                   teacherName="Mr. T", members=[]))
    layer.feed(announce, ("10.0.0.1", 4705))
    assert _sent_names(layer, sink) == ["KACA"]

    layer.feed(announce, ("10.0.0.1", 4705))
    assert _sent_names(layer, sink) == ["KACA", "KACA"]  # asked again

    # Once granted, repeats stay quiet.
    layer.feed(build_packet(Magic.WACA, TransactionGuid.FIND_TEACHER,
                            encode(Magic.WACA, teacherIp=_u32("10.0.0.1"),
                                   channel=4)), ("10.0.0.1", 4705))
    sink.clear()
    layer.feed(announce, ("10.0.0.1", 4705))
    assert sink == []
