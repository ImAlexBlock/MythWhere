"""Runnable teacher / student endpoints for the FindTeacher exchange.

These are faithful ports of the two native transactions:

``CFindTeacherTransaction`` (teacher, LibBaseTrans 0x10004f80/0x100056f0)
    - picks ``channel = GetTickCount() % 100`` and broadcasts PANC every 50 ms
      for at most 2000 ms, then broadcasts NANC every 1000 ms;
    - answers KACA with WACA;
    - on a PANC for its own channel it broadcasts TFNC at the rival teacher and
      starts over with a new channel;
    - in auto-connect mode it broadcasts OONC + CANC every 1000 ms instead.

``CPassiveFindTeacherTransaction`` (student, 0x10006180/0x10006520)
    - keeps a channel map keyed on the low byte of the NANC/CANC flags;
    - on an unknown channel it unicasts KACA to the teacher address from
      payload+4;
    - on WACA it reports the channel as arrived;
    - on TQNC it drops the channel.
"""

from __future__ import annotations

import random
import struct
import time
from dataclasses import dataclass, field

from .constants import (DEFAULT_GROUP, DEFAULT_PORT, GLOBAL_BROADCAST, Magic,
                        TransactionGuid)
from .framing import Packet, build_packet
from .messages import decode, encode
from .session import CommunicationLayer

FIND_TEACHER = TransactionGuid.FIND_TEACHER

#: Default discovery destination: the multicast group from Feature.dat, not the
#: global broadcast address. ``StudentMain!sub_438E70`` only falls back to
#: ``GLOBAL_BROADCAST`` when the registry sets ``BroadcastMode = 1``.
BROADCAST = (DEFAULT_GROUP, DEFAULT_PORT)

#: Native constants from CFindTeacherTransaction.
APPLY_REPEAT_MS = 50
APPLY_DEADLINE_MS = 2000
ANNOUNCE_REPEAT_MS = 1000
CHANNEL_MODULUS = 100

#: Timeout tokens, matching the native OnTimeout switch.
TOKEN_APPLY = 0
TOKEN_ANNOUNCE = 1
TOKEN_ONLY_ONE = 2
TOKEN_SCAN = 0  # the passive side reuses token 0 for its 1 s scan

#: ``0x10006980``: hard-coded 10 s staleness threshold, scanned once a second.
CHANNEL_EXPIRY_MS = 10_000
CHANNEL_SCAN_MS = 1_000


def _ip_to_u32(ip: str) -> int:
    return struct.unpack("<I", bytes(int(p) for p in ip.split(".")))[0]


def _u32_to_ip(value: int) -> str:
    return ".".join(str((value >> (8 * i)) & 0xFF) for i in range(4))


@dataclass(slots=True)
class ChannelRecord:
    """One entry of the student's channel map (native struct is 0x58 bytes)."""

    teacher_ip: int
    locked: bool
    name: str
    first_seen: float
    last_announce: float
    arrived: bool = False


@dataclass
class StudentEndpoint:
    """``CPassiveFindTeacherTransaction``."""

    layer: CommunicationLayer
    local_ip: str
    client_id: tuple[int, int] = (0, 0)
    auto_connect: bool = False
    channels: dict[int, ChannelRecord] = field(default_factory=dict)
    arrived: list[tuple[int, int]] = field(default_factory=list)
    rejected: list[tuple[int, int, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.layer.transactions.register(self)
        # 0x10006180: RegisterTimeout(1000, 0) drives the channel-expiry scan.
        self.layer.timers.schedule(CHANNEL_SCAN_MS / 1000, self, TOKEN_SCAN)

    # -- TransactionHandler -------------------------------------------------
    transaction = FIND_TEACHER

    def on_receive(self, packet: Packet, source: tuple[str, int]) -> None:
        if packet.magic == Magic.NANC:
            self._announce(packet.payload, is_auto_connect=False)
        elif packet.magic == Magic.CANC:
            self._announce(packet.payload, is_auto_connect=True)
        elif packet.magic == Magic.WACA:
            body = decode(Magic.WACA, packet.payload)
            record = self.channels.get(body["channel"])
            if record is None:
                return
            # Native: the first WACA for a channel raises the arrive event.
            if not record.arrived:
                record.arrived = True
                self.arrived.append((record.teacher_ip, body["channel"]))
        elif packet.magic == Magic.TQNC:
            channel = decode(Magic.TQNC, packet.payload)["channel"]
            self.channels.pop(channel, None)
        elif packet.magic == Magic.JRTC:
            # 0x10006682: a rejection is reported, not acted on; the channel
            # entry stays so a later NANC can still match it.
            body = decode(Magic.JRTC, packet.payload)
            self.rejected.append((body["teacherIp"], body["reason"], body["value"]))

    def on_timeout(self, token: int) -> None:
        # 0x10006980 re-arms itself: the scan runs every second, forever.
        self.expire()
        self.layer.timers.schedule(CHANNEL_SCAN_MS / 1000, self, TOKEN_SCAN)

    def _teacher_target(self, teacher_ip: int) -> tuple[str, int]:
        return self.layer.target(_u32_to_ip(teacher_ip))

    # -- internals ----------------------------------------------------------
    def _announce(self, payload: bytes, *, is_auto_connect: bool) -> None:
        if is_auto_connect != self.auto_connect:
            return
        body = decode(Magic.NANC if not is_auto_connect else Magic.CANC, payload)
        channel = body["channel"]
        now = time.monotonic()
        record = self.channels.get(channel)
        if record is None:
            record = ChannelRecord(
                teacher_ip=body["teacherIp"], locked=bool(body["locked"]),
                name=body["teacherName"], first_seen=now, last_announce=now)
            self.channels[channel] = record
            # Unknown channel: ask the teacher that announced it.
            self.layer.send(build_packet(
                Magic.KACA, FIND_TEACHER,
                encode(Magic.KACA, studentIp=_ip_to_u32(self.local_ip))),
                self._teacher_target(record.teacher_ip))
        else:
            record.last_announce = now
            # 0x10006bb0: a repeat announce for a channel that has not been
            # granted yet makes the student ask again.
            if not record.arrived:
                self.layer.send(build_packet(
                    Magic.KACA, FIND_TEACHER,
                    encode(Magic.KACA, studentIp=_ip_to_u32(self.local_ip))),
                    self._teacher_target(record.teacher_ip))

    def expire(self, timeout_s: float | None = None) -> list[int]:
        """Drop channels that stopped announcing; returns their numbers.

        ``0x10006980`` compares ``GetTickCount() - record+8 > 0x2710``, i.e. a
        hard-coded 10 s threshold -- not the ``this+15`` announce interval.
        """
        limit = timeout_s if timeout_s is not None else CHANNEL_EXPIRY_MS / 1000
        now = time.monotonic()
        stale = [ch for ch, rec in self.channels.items()
                 if now - rec.last_announce > limit]
        for ch in stale:
            del self.channels[ch]
        return stale


@dataclass
class TeacherEndpoint:
    """``CFindTeacherTransaction``."""

    layer: CommunicationLayer
    local_ip: str
    name: str
    client_id: tuple[int, int] = (0, 0)
    members: list[tuple[int, int]] = field(default_factory=list)
    auto_connect: bool = False
    interval: int = 5
    channel: int = 0
    _apply_started: float = 0.0
    _sequence: int = 0
    #: Native ``this+12``: set once the teacher has settled on a channel, which
    #: makes it ignore further PANC/TFNC fights.
    _decided: bool = False
    #: Reported OONC conflicts and NCTC cancellations (native event callbacks).
    only_one_failed: list[tuple[int, int]] = field(default_factory=list)
    cancelled: list[tuple[tuple[int, int], int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.layer.transactions.register(self)
        self._ip = _ip_to_u32(self.local_ip)

    transaction = FIND_TEACHER

    # -- startup ------------------------------------------------------------
    def start(self, now: float | None = None) -> None:
        """``CFindTeacherTransaction::Startup``."""
        now = time.monotonic() if now is None else now
        self._apply_started = now
        if self.auto_connect:
            # 0x10004f80 sets this+12 = 1 before the first announce, so an
            # auto-connect teacher answers KACA from the start.
            self._decided = True
            self.send_announce_only_one()
            self.layer.timers.schedule(ANNOUNCE_REPEAT_MS / 1000, self, TOKEN_ONLY_ONE)
            self.send_announce_auto_connect()
            self.layer.timers.schedule(ANNOUNCE_REPEAT_MS / 1000, self, TOKEN_ANNOUNCE)
        else:
            self.channel = (random.randrange(CHANNEL_MODULUS)
                            + int(now * 1000)) % CHANNEL_MODULUS
            self.send_apply_channel()
            self.layer.timers.schedule(APPLY_REPEAT_MS / 1000, self, TOKEN_APPLY)

    # -- senders ------------------------------------------------------------
    def send_apply_channel(self) -> None:
        self.layer.send(build_packet(
            Magic.PANC, FIND_TEACHER,
            encode(Magic.PANC, channel=self.channel, teacherIp=self._ip)),
            BROADCAST)

    def send_announce_channel(self) -> None:
        self.layer.send(build_packet(
            Magic.NANC, FIND_TEACHER,
            encode(Magic.NANC, channel=self.channel, teacherIp=self._ip,
                   teacherName=self.name, members=self.members)),
            BROADCAST)

    def send_announce_auto_connect(self) -> None:
        self.layer.send(build_packet(
            Magic.CANC, FIND_TEACHER,
            encode(Magic.CANC, channel=self.channel, teacherIp=self._ip,
                   interval=self.interval, teacherName=self.name)),
            BROADCAST)

    def send_announce_only_one(self) -> None:
        self._sequence += 1
        self.layer.send(build_packet(
            Magic.OONC, FIND_TEACHER,
            encode(Magic.OONC, teacherIp=self._ip, channel=self.channel,
                   interval=self.interval, sequence=self._sequence)),
            BROADCAST)

    def _peer_target(self, ip: int) -> tuple[str, int]:
        return self.layer.target(_u32_to_ip(ip))

    def send_answer_accessible(self, student_ip: int) -> None:
        self.layer.send(build_packet(
            Magic.WACA, FIND_TEACHER,
            encode(Magic.WACA, teacherIp=self._ip, channel=self.channel)),
            self._peer_target(student_ip))

    def send_fight_channel(self, rival_ip: int) -> None:
        self.layer.send(build_packet(
            Magic.TFNC, FIND_TEACHER, encode(Magic.TFNC, teacherIp=self._ip)),
            self._peer_target(rival_ip))

    # -- TransactionHandler -------------------------------------------------
    def on_receive(self, packet: Packet, source: tuple[str, int]) -> None:
        if packet.magic == Magic.KACA:
            # 0x1000585C: answer only after a channel has been settled on
            # (this+12 != 0).
            if not self._decided:
                return
            body = decode(Magic.KACA, packet.payload)
            self.send_answer_accessible(body["studentIp"])
        elif packet.magic == Magic.PANC:
            # 0x10005766: act only when the rival picked OUR channel and is not
            # us (the stack echoes our own broadcast back).
            body = decode(Magic.PANC, packet.payload)
            if body["channel"] != self.channel or body["teacherIp"] == self._ip:
                return
            self.send_fight_channel(body["teacherIp"])
            if self._decided:
                return
            self._restart_apply()
        elif packet.magic == Magic.OONC:
            # 0x10005905: ignore unless we are in auto-connect mode, the
            # sender is not us, the interval flag intersects, and the peer's
            # sequence is not stale.
            if not self.auto_connect:
                return
            body = decode(Magic.OONC, packet.payload)
            if body["teacherIp"] == self._ip:
                return
            if (body["interval"] & self.interval) == 0:
                return
            if body["sequence"] < self._sequence:
                return
            self.only_one_failed.append((body["teacherIp"], body["sequence"]))
        elif packet.magic == Magic.NCTC:
            # 0x100058EE: report only; the client id and channel are passed on.
            body = decode(Magic.NCTC, packet.payload)
            self.cancelled.append((body["clientId"], body["studentIp"]))
        elif packet.magic == Magic.TFNC:
            # 0x10005876: the rival fought us. Yield by re-applying unless we
            # already settled on a channel or this is our own echo.
            body = decode(Magic.TFNC, packet.payload)
            if self._decided or body["teacherIp"] == self._ip:
                return
            self._restart_apply()

    def _restart_apply(self) -> None:
        """Cancel the apply timer, pick a new channel and re-broadcast PANC."""
        self.layer.timers.cancel(self, TOKEN_APPLY)
        # 0x100056f0 uses (rand() + GetTickCount()) % 100, not an increment, so
        # two teachers do not lock-step onto the same channel sequence. The
        # native code may draw the same channel again; skip that one draw so a
        # fight always actually moves us.
        for _ in range(CHANNEL_MODULUS):
            candidate = (random.randrange(CHANNEL_MODULUS)
                         + int(time.monotonic() * 1000)) % CHANNEL_MODULUS
            if candidate != self.channel:
                self.channel = candidate
                break
        self._apply_started = time.monotonic()
        self.send_apply_channel()
        self.layer.timers.schedule(APPLY_REPEAT_MS / 1000, self, TOKEN_APPLY)

    def on_timeout(self, token: int, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if token == TOKEN_APPLY:
            if (now - self._apply_started) * 1000 > APPLY_DEADLINE_MS:
                self._decided = True
                self.send_announce_channel()
                self.layer.timers.schedule(ANNOUNCE_REPEAT_MS / 1000, self,
                                           TOKEN_ANNOUNCE)
                return
            self.send_apply_channel()
            self.layer.timers.schedule(APPLY_REPEAT_MS / 1000, self, TOKEN_APPLY)
        elif token == TOKEN_ANNOUNCE:
            if self.auto_connect:
                self.send_announce_auto_connect()
            else:
                self.send_announce_channel()
            self.layer.timers.schedule(ANNOUNCE_REPEAT_MS / 1000, self, TOKEN_ANNOUNCE)
        elif token == TOKEN_ONLY_ONE:
            self.send_announce_only_one()
            self.layer.timers.schedule(ANNOUNCE_REPEAT_MS / 1000, self, TOKEN_ONLY_ONE)


# ---------------------------------------------------------------------------
# thumbnail upload (CPassiveThumbnailTransaction)
# ---------------------------------------------------------------------------

#: ``0x100046c0`` refuses a frame larger than 0x4B000 bytes.
THUMBNAIL_MAX_BYTES = 0x4B000

#: ``0x100046c0`` slices the image into 1024-byte fragments.
THUMBNAIL_FRAGMENT = 1024

THUMBNAIL = TransactionGuid.THUMBNAIL

#: Timeout tokens of CPassiveThumbnailTransaction::OnTimeout.
TOKEN_THUMBNAIL_END = 0
TOKEN_THUMBNAIL_REFRESH = 1

#: ``0x10004900`` re-arms 3000 ms after a fragment burst.
THUMBNAIL_END_MS = 3000


@dataclass
class ThumbnailUploader:
    """``CPassiveThumbnailTransaction``: push one frame to the teacher.

    The teacher sends ``LPNT`` with a policy context; the student answers
    ``TRNT{sequence, policy}`` and, whenever a new sequence arrives, uploads
    the current frame as ``LANT`` fragments followed by ``DENT``. The teacher
    then asks for the missing fragments with ``SRNT`` and the student re-sends
    them.

    ``frame_provider`` is called on every refresh and must return the raw
    bytes to upload; returning ``None`` means "no frame yet", which makes the
    transaction schedule the policy-interval retry instead.
    """

    layer: CommunicationLayer
    local_ip: str
    frame_provider: "Callable[[], bytes | None]"
    policy: int = 0
    sequence: int = 0
    _frame: bytes = b""
    _sent_sequence: int = -1
    _policy_sequence: int = -1
    _refresh_ms: int = 1000
    #: Address of the teacher that sent the first LPNT; replies go there.
    _teacher_ip: int = 0
    #: LANT bursts sent (one per uploaded frame), for the demo log.
    uploaded: int = 0
    resends: int = 0

    def __post_init__(self) -> None:
        self._ip = _ip_to_u32(self.local_ip)
        self.layer.transactions.register(self)

    transaction = THUMBNAIL

    # -- TransactionHandler -------------------------------------------------
    def on_receive(self, packet: Packet, source: tuple[str, int]) -> None:
        if packet.magic == Magic.LPNT:
            # The native code reads the peer from its own member record; a
            # standalone client learns it from the request's source.
            if not self._teacher_ip:
                self._teacher_ip = _ip_to_u32(source[0])
            body = decode(Magic.LPNT, packet.payload)
            self._on_policy(body)
        elif packet.magic == Magic.SRNT:
            self._on_ack(decode(Magic.SRNT, packet.payload))

    def on_timeout(self, token: int) -> None:
        if token == TOKEN_THUMBNAIL_END:
            self.send_end()
            self.layer.timers.schedule(THUMBNAIL_END_MS / 1000, self,
                                       TOKEN_THUMBNAIL_END)
        elif token == TOKEN_THUMBNAIL_REFRESH:
            self.refresh()

    # -- policy -------------------------------------------------------------
    def _on_policy(self, body: dict[str, object]) -> None:
        # 0x100049a0: LPNT carries the tagTNAIL_CONTEXT words. context1 is the
        # sequence, context5 is the policy dword; a repeat of the same
        # sequence only re-sends the reply.
        sequence = int(body["context1"])
        policy = int(body["context5"])
        if sequence == self._policy_sequence:
            self.send_policy_reply()
            return
        self._policy_sequence = sequence
        self.sequence = sequence
        self.policy = policy
        self.send_policy_reply()
        self.refresh()

    def send_policy_reply(self) -> None:
        self.layer.send(build_packet(
            Magic.TRNT, THUMBNAIL,
            encode(Magic.TRNT, sequence=self.sequence, policy=self.policy)),
            self._teacher_target())

    def _teacher_target(self) -> tuple[str, int]:
        return self.layer.target(_u32_to_ip(self._teacher_ip))

    # -- upload -------------------------------------------------------------
    def refresh(self) -> None:
        """Re-read the frame and upload it if it changed."""
        frame = self.frame_provider()
        if not frame:
            # 0x100046c0's "no frame" branch: retry after the policy interval.
            self.layer.timers.schedule(self._refresh_ms / 1000, self,
                                       TOKEN_THUMBNAIL_REFRESH)
            return
        if len(frame) > THUMBNAIL_MAX_BYTES:
            raise ValueError(
                f"frame is {len(frame)} bytes, the native cap is {THUMBNAIL_MAX_BYTES}")
        self._frame = frame
        self._sent_sequence += 1
        self.send_fragments(range(self._fragment_count()))

    def _fragment_count(self) -> int:
        return (len(self._frame) + THUMBNAIL_FRAGMENT - 1) // THUMBNAIL_FRAGMENT

    def send_fragments(self, indexes) -> None:
        total = len(self._frame)
        count = self._fragment_count()
        for index in indexes:
            if index >= count:
                continue
            offset = index * THUMBNAIL_FRAGMENT
            chunk = self._frame[offset:offset + THUMBNAIL_FRAGMENT]
            self.layer.send(build_packet(
                Magic.LANT, THUMBNAIL,
                encode(Magic.LANT, sequence=self._sent_sequence,
                       frameNumber=self.uploaded, totalSize=total,
                       offset=offset, fragmentLength=len(chunk), data=chunk)),
                self._teacher_target())
        self.uploaded += 1
        self.send_end()

    def send_end(self) -> None:
        self.layer.send(build_packet(
            Magic.DENT, THUMBNAIL,
            encode(Magic.DENT, sequence=self._sent_sequence,
                   frameNumber=self.uploaded, totalSize=len(self._frame))),
            self._teacher_target())

    def _on_ack(self, body: dict[str, object]) -> None:
        # 0x100049a0: SRNT carries the indexes of fragments the teacher is
        # still missing; blockCount == -1 means it received none of them.
        if int(body["sequence"]) != self._sent_sequence:
            return
        status = int(body["status"])
        if status:
            # +4 == 1: everything arrived, wait for the next refresh.
            self.layer.timers.schedule(self._refresh_ms / 1000, self,
                                       TOKEN_THUMBNAIL_REFRESH)
            return
        count = int(body["blockCount"])
        if count < 0:
            missing = range(self._fragment_count())
        else:
            missing = [int(b) for b in body["blocks"]]
        if not missing:
            self.layer.timers.schedule(self._refresh_ms / 1000, self,
                                       TOKEN_THUMBNAIL_REFRESH)
            return
        self.resends += 1
        self.send_fragments(missing)
        self.layer.timers.schedule(THUMBNAIL_END_MS / 1000, self,
                                   TOKEN_THUMBNAIL_END)
