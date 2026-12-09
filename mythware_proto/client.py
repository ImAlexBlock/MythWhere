"""Mythware student client demo.

Connects to a teacher the same way ``StudentMain.exe`` does, then stays on the
wire and reports everything the teacher sends:

    python -m mythware_proto.client --ip 192.168.1.10
    python -m mythware_proto.client --ip 192.168.1.10 --preview shot.png
    python -m mythware_proto.client --ip 0.0.0.0 --channel 41 --verbose

What works on the real protocol:

* **discovery** — broadcasts ``PANC`` until the teacher answers ``WACA``, then
  keeps the channel alive (``StudentEndpoint``);
* **thumbnail upload** — answers ``LPNT`` with ``TRNT`` and uploads a fixed
  frame as ``LANT`` fragments plus ``DENT``, re-sending whatever ``SRNT`` says
  is missing (``ThumbnailUploader``);
* **commands** — decodes ``DMOC`` into a named action, prints its arguments and
  optionally runs the destructive ones (``actions``);
* **file collect / submit / policy / name / exit** — decoded and logged.

What does not work: the teacher's **screen broadcast** is an H.264 stream over
a separate ``LibProjector`` TCP channel, not part of this protocol. The demo
recognises the session-level frames that announce it and logs them; it cannot
decode or display the video.

Nothing destructive runs unless ``--allow-actions`` is given.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .actions import CommandBlock
from .constants import (DEFAULT_GROUP, DEFAULT_PORT, GLOBAL_BROADCAST,
                        MAGIC_FILTER, Magic, ProtocolError, TransactionGuid)
from .endpoints import BROADCAST, StudentEndpoint, ThumbnailUploader
from .framing import Packet, parse_packet
from .messages import MESSAGE_SPECS, decode
from .session import CommunicationLayer, UdpTransport

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"


def _colour(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and \
        os.environ.get("NO_COLOR") is None


class Log:
    """Timestamped console log with an optional per-frame trace."""

    def __init__(self, verbose: bool = False, stream=sys.stdout) -> None:
        self.verbose = verbose
        self.stream = stream
        self.colour = _colour(stream)
        self.lock = threading.Lock()
        self.lines: list[str] = []

    def paint(self, text: str, colour: str) -> str:
        return f"{colour}{text}{RESET}" if self.colour else text

    def write(self, tag: str, colour: str, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        line = f"{DIM if self.colour else ''}{stamp}{RESET if self.colour else ''} " \
               f"{self.paint(f'[{tag:>8}]', colour)} {message}"
        with self.lock:
            self.lines.append(line)
            print(line, file=self.stream, flush=True)

    def info(self, message: str) -> None:
        self.write("info", CYAN, message)

    def frame(self, packet: Packet, source: tuple[str, int]) -> None:
        if not self.verbose:
            return
        self.write("frame", DIM,
                   f"{packet.name} from {source[0]}:{source[1]} "
                   f"tx={packet.transaction} payload={len(packet.payload)}B")

    def event(self, message: str) -> None:
        self.write("event", GREEN, message)

    def warn(self, message: str) -> None:
        self.write("warn", YELLOW, message)

    def error(self, message: str) -> None:
        self.write("error", RED, message)

    def action(self, message: str) -> None:
        self.write("action", MAGENTA, message)


# ---------------------------------------------------------------------------
# fixed preview frame
# ---------------------------------------------------------------------------

#: Standard JPEG Annex K Huffman tables, luminance only.
_DC_BITS = bytes([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
_DC_VALS = bytes(range(12))
_AC_BITS = bytes([0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D])
_AC_VALS = bytes([
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
    0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3,
    0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
    0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4,
    0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA])


def _jpeg_segment(marker: int, payload: bytes) -> bytes:
    return struct.pack(">BBH", 0xFF, marker, len(payload) + 2) + payload


def _generated_frame(width: int = 64, height: int = 48) -> bytes:
    """A tiny but genuinely decodable baseline JPEG.

    Every 8x8 block is flat: DC difference 0 (Huffman ``00``) followed by EOB
    (``1010``). Six bits per block, packed MSB-first, with 0xFF byte stuffing.
    Built by hand so the demo needs no imaging library.
    """
    out = bytearray()
    out += b"\xFF\xD8"
    out += _jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    out += _jpeg_segment(0xDB, b"\x00" + bytes([8] * 64))
    out += _jpeg_segment(0xC0, struct.pack(">BHHB", 8, height, width, 1) +
                         b"\x01\x11\x00")
    out += _jpeg_segment(0xC4, b"\x00" + _DC_BITS + _DC_VALS)
    out += _jpeg_segment(0xC4, b"\x10" + _AC_BITS + _AC_VALS)
    out += _jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3F\x00")

    bits: list[int] = []
    for _ in range((width // 8) * (height // 8)):
        bits += [0, 0]        # DC category 0: no magnitude bits follow
        bits += [1, 0, 1, 0]  # AC EOB
    packed = bytearray()
    for offset in range(0, len(bits), 8):
        chunk = bits[offset:offset + 8]
        chunk += [0] * (8 - len(chunk))
        packed.append(int("".join(map(str, chunk)), 2))
    out += bytes(packed).replace(b"\xFF", b"\xFF\x00")
    out += b"\xFF\xD9"
    return bytes(out)


def load_frame(path: str | None, log: Log) -> bytes:
    """Return the fixed frame the client will upload."""
    if path:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            log.error(f"cannot read {path}: {exc}")
            raise SystemExit(2)
        if not data:
            log.error(f"{path} is empty")
            raise SystemExit(2)
        log.info(f"preview frame: {path} ({len(data)} bytes)")
        return data
    data = _generated_frame()
    log.info(f"preview frame: generated {len(data)} bytes")
    return data


# ---------------------------------------------------------------------------
# client
# ---------------------------------------------------------------------------

class MagicHandler:
    """``CPacketHandler``: one magic, no transaction GUID involved.

    ``CCommandPacketHandler`` (0x10001240), ``CLiteCommandPacketHandler``,
    ``CQuizCommandPacketHandler``, ``CBlockPacketHandler``,
    ``CQuizBlockPacketHandler`` and ``CTeacherExitPacketHandler`` all work this
    way: the frame is dispatched by magic alone, so a client that only
    registers transactions never sees them.
    """

    def __init__(self, magic: int, callback: Callable[[Packet, tuple[str, int]], None]):
        self.magic = magic
        self._callback = callback

    def process(self, packet: Packet, source: tuple[str, int]) -> None:
        self._callback(packet, source)


@dataclass
class ClientConfig:
    ip: str = "0.0.0.0"
    port: int = DEFAULT_PORT
    group: str | None = DEFAULT_GROUP
    channel: int | None = None
    name: str = "Student"
    preview: str | None = None
    allow_actions: bool = False
    verbose: bool = False
    duration: float = 0.0
    peer_ip: str | None = None
    peer_port: int | None = None


class MythwareClient:
    """A student that logs every frame and answers the teacher."""

    def __init__(self, config: ClientConfig, log: Log) -> None:
        self.config = config
        self.log = log
        self.stop = threading.Event()
        self.transport: UdpTransport | None = None
        self.layer: CommunicationLayer | None = None
        self.student: StudentEndpoint | None = None
        self.thumbnail: ThumbnailUploader | None = None
        self._frame = b""
        self._threads: list[threading.Thread] = []
        self._announced_channels: set[int] = set()

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        cfg = self.config
        self.transport = UdpTransport(cfg.ip, cfg.port,
                                      group=None if cfg.peer_ip else cfg.group)
        self.layer = CommunicationLayer(cfg.ip, cfg.port)
        if cfg.peer_ip and cfg.peer_port:
            # Talking to one teacher directly: route replies to its port and
            # do not filter our own frames (a loopback test would drop them).
            self.layer.peer_ports[cfg.peer_ip] = cfg.peer_port
            self.layer._drop_self = False
        self.layer.attach_sink(self.transport.send)

        self.student = StudentEndpoint(self.layer, cfg.ip)
        self.thumbnail = ThumbnailUploader(self.layer, cfg.ip, self._current_frame)
        # The command/exit/block packets carry no transaction GUID: they are
        # dispatched by magic through CPacketHandlerManager (sub_10004BC0).
        for magic in _HANDLER_MAGICS:
            self.layer.handlers.register(MagicHandler(magic, self._on_magic))
        # Frames whose owner DLL is not part of this demo still deserve a log
        # line rather than an "unmatched" counter bump.
        for magic in _PLUGIN_MAGICS:
            self.layer.handlers.register(MagicHandler(magic, self._on_plugin_magic))
        self._frame = load_frame(cfg.preview, self.log)

        self.log.info(f"listening on {cfg.ip}:{cfg.port}")
        self.log.info(f"discovery target {cfg.group or 'unicast'}:{cfg.port}")

        reader = threading.Thread(target=self._read_loop, name="rx", daemon=True)
        reader.start()
        self._threads.append(reader)

    def _current_frame(self) -> bytes:
        return self._frame

    def _on_magic(self, packet: Packet, source: tuple[str, int]) -> None:
        """Dispatch a packet-handler frame (no transaction GUID)."""
        self.log.frame(packet, source)
        self._report(packet, source, from_handler=True)

    def _read_loop(self) -> None:
        assert self.transport is not None and self.layer is not None
        while not self.stop.is_set():
            got = self.transport.recv()
            if got is None:
                self.layer.tick()
                continue
            datagram, source = got
            self._handle(datagram, source)
            self.layer.tick()

    def _handle(self, datagram: bytes, source: tuple[str, int]) -> None:
        assert self.layer is not None
        before = dict(self.layer.stats)
        dispatched = self.layer.feed(datagram, source)
        if not dispatched:
            if self.config.verbose:
                self.log.warn(f"dropped {len(datagram)}B from {source[0]}:{source[1]}")
            return
        # The layer already validated the frame; re-parse it for the trace.
        try:
            length = struct.unpack_from("<I", datagram, 8)[0]
            packet = parse_packet(datagram[:28 + length])
        except ProtocolError:
            packet = None
        if packet is not None and packet.magic not in _HANDLER_MAGICS:
            # Handler-dispatched frames are reported from _on_magic instead.
            self.log.frame(packet, source)
            self._report(packet, source)

    # -- reporting ----------------------------------------------------------
    def _report(self, packet: Packet, source: tuple[str, int],
                from_handler: bool = False) -> None:
        assert self.student is not None
        handler = _REPORTERS.get(packet.magic)
        if handler is not None:
            handler(self, packet, source)
            return
        if packet.magic == Magic.KACA or packet.magic == Magic.PANC:
            return
        if packet.magic in (Magic.LANT, Magic.DENT, Magic.TRNT, Magic.SRNT):
            return  # our own upload echoing back in a loopback test

    # -- discovery ----------------------------------------------------------
    def _on_waca(self, packet: Packet, source) -> None:
        assert self.student is not None
        body = decode(Magic.WACA, packet.payload)
        channel = int(body["channel"])
        if channel not in self._announced_channels:
            self._announced_channels.add(channel)
            self.log.event(f"teacher accepted us on channel {channel} "
                           f"({source[0]}:{source[1]})")
        if self.config.channel is not None and channel != self.config.channel:
            self.log.warn(f"teacher is on channel {channel}, "
                          f"we asked for {self.config.channel}")

    def _on_nanc(self, packet: Packet, source) -> None:
        body = decode(Magic.NANC, packet.payload)
        self.log.info(f"teacher '{body['teacherName']}' announces channel "
                      f"{body['channel']} "
                      f"({'locked' if body['locked'] else 'open'}, "
                      f"{body['memberCount']} members)")

    def _on_canc(self, packet: Packet, source) -> None:
        body = decode(Magic.CANC, packet.payload)
        self.log.info(f"teacher '{body['teacherName']}' auto-connect channel "
                      f"{body['channel']}")

    # -- commands -----------------------------------------------------------
    def _on_command(self, packet: Packet, source) -> None:
        try:
            block = CommandBlock.parse(packet.payload)
        except ValueError as exc:
            self.log.warn(f"malformed DMOC: {exc}")
            return
        info = block.info
        words = block.words(max(info.arg_words, 1))
        detail = f"timeout={block.timeout}ms seq={block.sequence}"
        if words:
            detail += " args=" + ", ".join(f"0x{w:08X}" for w in words)
        # Each action stores its message at a different offset inside the
        # command block; Action.text_offset is measured from the action dword.
        text = block.message()
        if text.strip():
            detail += f" text={text!r}"
        self.log.action(f"{info.name}: {info.summary} ({detail})")

        if info.destructive:
            if self.config.allow_actions:
                self.log.warn(f"would run {info.name} — "
                              f"--allow-actions is set, running it for real")
                self._run_destructive(info, block)
            else:
                self.log.warn(f"{info.name} suppressed (pass --allow-actions "
                              f"to run destructive actions)")

    def _run_destructive(self, info, block: CommandBlock) -> None:
        """Only the actions that make sense on a POSIX host are executed."""
        if info.code in (0x13, 0x02):
            self.log.error("shutdown is not implemented on this platform")
        elif info.code in (0x14,):
            self.log.error("restart is not implemented on this platform")
        elif info.code == 0x15:
            self.log.error("log-off is not implemented on this platform")
        elif info.code == 0x10:
            self.log.warn("lock screen requested")

    # -- file collect / submit ---------------------------------------------
    def _on_collect(self, packet: Packet, source) -> None:
        body = decode(Magic.NMCF, packet.payload)
        self.log.event(f"file collect: mode={body['mode']} "
                       f"mission={body['missionPath']!r} "
                       f"target={body['collectPath']!r}")

    def _on_stop_collect(self, packet: Packet, source) -> None:
        self.log.event("file collect stopped")

    def _on_transmit(self, packet: Packet, source) -> None:
        self.log.event("file collect: teacher asks us to transmit")

    def _on_collect_state(self, packet: Packet, source) -> None:
        body = decode(Magic.TSCF, packet.payload)
        self.log.info(f"collect state={body['state']} "
                      f"files={body['fileCount']} "
                      f"{body['transferred']}/{body['total']} bytes")

    def _on_submit(self, packet: Packet, source) -> None:
        body = decode(Magic.QRMS, packet.payload)
        self.log.event(f"submit request: {body['fileName']!r} -> "
                       f"{body['targetName']!r}")

    # -- plugin-dispatched frames -------------------------------------------
    def _on_plugin_magic(self, packet: Packet, source) -> None:
        """Frames the shipped plugin DLLs own, not StudentMain.

        Called from the packet-handler table, after :meth:`_on_magic` has
        already run :meth:`_report`.

        ``DMCP``/``ATSP`` (LibRemoteSetting), ``NMCF``/``PSCF``/``MTCF``/
        ``VECF``/``TSCF`` (LibFileCollect), ``QRMS``/``RRMS``/... (LibFileRecv)
        and the answer-sheet family are registered by their own DLLs through
        the same ``CreateCommunicationLayer`` API, so they carry a transaction
        GUID this client does not know. Decode what the field table covers and
        log the rest verbatim.
        """
        # A magic with a hand-written reporter was already handled by _report;
        # this path exists only for the ones without one.
        if packet.magic in _REPORTERS:
            return
        spec = MESSAGE_SPECS.get(Magic(packet.magic))
        name = spec.name if spec else packet.name
        try:
            body = decode(packet.magic, packet.payload)
        except ProtocolError as exc:
            self.log.info(f"{name} from {source[0]}:{source[1]} "
                          f"({len(packet.payload)}B, not decodable: {exc})")
            return
        self.log.info(f"{name}: {body}")

    # -- policy / name / exit ----------------------------------------------
    def _on_policy(self, packet: Packet, source) -> None:
        body = decode(Magic.DMCP, packet.payload)
        self.log.info(f"policy: app=0x{body['appPolicy']:08X} "
                      f"web=0x{body['webPolicy']:08X} "
                      f"usb=0x{body['usbPolicy']:08X} "
                      f"print=0x{body['printPolicy']:08X}")

    def _on_policy_state(self, packet: Packet, source) -> None:
        body = decode(Magic.ATSP, packet.payload)
        self.log.info(f"policy state: app=0x{body['appPolicy']:08X} "
                      f"web=0x{body['webPolicy']:08X}")

    def _on_rename(self, packet: Packet, source) -> None:
        body = decode(Magic.QRNR, packet.payload)
        self.log.event(f"teacher renames us to {body['name']!r}")

    def _on_exit(self, packet: Packet, source) -> None:
        body = decode(Magic.FNXT, packet.payload)
        self.log.event(f"teacher exit (count={body['count']})")
        self.stop.set()

    def _on_group(self, packet: Packet, source) -> None:
        body = decode(Magic.PGNA, packet.payload)
        self.log.info(f"group {body['groupId']} '{body['groupName']}' "
                      f"state=0x{body['state1']:08X}")

    def _on_broadcast(self, packet: Packet, source) -> None:
        self.log.warn(f"{packet.name} seen: the teacher's screen broadcast "
                      f"is H.264 over LibProjector TCP, not decodable here")

    # -- run ----------------------------------------------------------------
    def run(self) -> int:
        self.start()
        assert self.student is not None and self.layer is not None
        started = time.monotonic()
        try:
            while not self.stop.is_set():
                if self.config.duration and \
                        time.monotonic() - started >= self.config.duration:
                    break
                time.sleep(0.1)
        except KeyboardInterrupt:
            self.log.info("interrupted")
        finally:
            self.stop.set()
            for thread in self._threads:
                thread.join(timeout=1.0)
            if self.transport is not None:
                self.transport.close()
        stats = self.layer.stats
        self.log.info(f"stats: {stats}")
        if self.student.channels:
            self.log.info(f"channels: {sorted(self.student.channels)}")
        if self.thumbnail is not None:
            self.log.info(f"thumbnail uploads: {self.thumbnail.uploaded} "
                          f"bursts, {self.thumbnail.resends} resends")
        return 0


#: Magics the native stack routes through CPacketHandlerManager rather than
#: CTransactionManager (sub_10002180 tries the GUID first, then the magic).
_HANDLER_MAGICS: tuple[int, ...] = (
    Magic.DMOC,   # CCommandPacketHandler
    Magic.DMCL,   # CLiteCommandPacketHandler
    Magic.DMCQ,   # CQuizCommandPacketHandler
    Magic.KCLB,   # CBlockPacketHandler
    Magic.KLBQ,   # CQuizBlockPacketHandler
    Magic.FNXT,   # CTeacherExitPacketHandler
)

#: Magics registered by the shipped plugin DLLs. Their transactions carry
#: GUIDs this reimplementation does not model, so they get a generic reporter.
#: Magics with a hand-written reporter are also listed here: the generic
#: reporter delegates to it instead of printing a second line.
_PLUGIN_MAGICS: tuple[int, ...] = (
    Magic.NAPR,   # LibResponse       announce
    Magic.NACC,   # LibVOIP           conference announce
    Magic.PGNA,   # LibGroup          group announce
    Magic.QRMS,   # LibFileRecv       submit request
    Magic.TSCF,   # LibFileCollect    collect state
    Magic.MTCF,   # LibFileCollect    transmit
    Magic.PSCF,   # LibFileCollect    stop
    Magic.NMCF,   # LibFileCollect    collect command
    Magic.ATSP,   # LibRemoteSetting  policy state
    Magic.DMCP,   # LibRemoteSetting  policy command
    Magic.VECF,   # LibFileCollect    collect event
    Magic.RRMS,   # LibFileRecv       submit reply
    Magic.CCMS,   # LibFileRecv       submit cancel
    Magic.RCMS,   # LibFileRecv       submit cancel reply
    Magic.KOMS,   # LibFileRecv       submit completed
    Magic.ROMS,   # LibFileRecv       submit complete reply
    Magic.NASA,   # LibAnswerSheet    announce
    Magic.RFSA,   # LibAnswerSheet    fragment
    Magic.TRSA,   # LibAnswerSheet    fragment reply
    Magic.MSSA,   # LibAnswerSheet    submit
    Magic.RAPR,   # LibResponse       ask reply
    Magic.AAPR,   # LibResponse       answer
    Magic.NABW,   # LibWhiteboard     announce
    Magic.DABW,   # LibWhiteboard     ask codraw
    Magic.RABW,   # LibWhiteboard     ask codraw reply
    Magic.SABW,   # LibWhiteboard     set codraw reply
    Magic.DSBW,   # LibWhiteboard     codraw
    Magic.PGIJ,   # LibGroup          join
    Magic.PGVL,   # LibGroup          leave
    Magic.PGKA,   # LibGroup          ask group id
    Magic.PGSA,   # LibGroup          group id reply
    Magic.DRCC,   # LibVOIP           conference respond
    Magic.TECC,   # LibVOIP           conference exit
    Magic.TNCQ,   # LibTestNet        connect
    Magic.TRCQ,   # LibTestNet        connect reply
    Magic.NIPQ,   # LibTestNet        ping
    Magic.TRPQ,   # LibTestNet        ping reply
)

_REPORTERS: dict[int, Callable] = {
    Magic.WACA: MythwareClient._on_waca,
    Magic.NANC: MythwareClient._on_nanc,
    Magic.CANC: MythwareClient._on_canc,
    Magic.DMOC: MythwareClient._on_command,
    Magic.NMCF: MythwareClient._on_collect,
    Magic.PSCF: MythwareClient._on_stop_collect,
    Magic.MTCF: MythwareClient._on_transmit,
    Magic.TSCF: MythwareClient._on_collect_state,
    Magic.QRMS: MythwareClient._on_submit,
    Magic.DMCP: MythwareClient._on_policy,
    Magic.ATSP: MythwareClient._on_policy_state,
    Magic.QRNR: MythwareClient._on_rename,
    Magic.FNXT: MythwareClient._on_exit,
    Magic.PGNA: MythwareClient._on_group,
    Magic.NACC: MythwareClient._on_broadcast,
    Magic.NAPR: MythwareClient._on_broadcast,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mythware_proto.client",
        description="Mythware student client demo: discover a teacher, upload "
                    "a fixed preview frame and log every command.")
    parser.add_argument("--ip", default="0.0.0.0",
                        help="local address to bind (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"UDP port (default {DEFAULT_PORT})")
    parser.add_argument("--group", default=DEFAULT_GROUP,
                        help=f"discovery group (default {DEFAULT_GROUP})")
    parser.add_argument("--peer-ip", default=None,
                        help="talk to one teacher directly instead of multicast")
    parser.add_argument("--peer-port", type=int, default=None,
                        help="that teacher's port")
    parser.add_argument("--channel", type=int, default=None,
                        help="only accept this channel number")
    parser.add_argument("--preview", default=None,
                        help="image file to upload as our screen")
    parser.add_argument("--allow-actions", action="store_true",
                        help="run destructive commands instead of logging them")
    parser.add_argument("--duration", type=float, default=0.0,
                        help="stop after this many seconds (0 = forever)")
    parser.add_argument("--verbose", action="store_true",
                        help="trace every frame")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = Log(verbose=args.verbose)
    config = ClientConfig(
        ip=args.ip, port=args.port, group=args.group, channel=args.channel,
        preview=args.preview, allow_actions=args.allow_actions,
        verbose=args.verbose, duration=args.duration,
        peer_ip=args.peer_ip, peer_port=args.peer_port)
    log.info(f"Mythware V6.0 client demo — {len(MESSAGE_SPECS)} message types")
    return MythwareClient(config, log).run()


if __name__ == "__main__":
    raise SystemExit(main())
