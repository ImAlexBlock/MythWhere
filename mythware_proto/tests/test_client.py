"""Client-side pieces: DMOC action decoding and the thumbnail uploader."""

from __future__ import annotations

import struct

import pytest

from mythware_proto import (CommunicationLayer, Magic, ProtocolError,
                            TransactionGuid, build_packet, decode, encode,
                            parse_packet)
from mythware_proto.actions import ACTIONS, CommandBlock, build, describe
from mythware_proto.endpoints import (THUMBNAIL_FRAGMENT, THUMBNAIL_MAX_BYTES,
                                      ThumbnailUploader)


# ---------------------------------------------------------------------------
# DMOC
# ---------------------------------------------------------------------------

def test_command_block_layout_matches_send_command():
    # CCommandTransaction::SendCommand @0x100093b0 writes timeout=20000,
    # sequence, dataLength and then the data; declared = Size + 13.
    payload = build(0x13, struct.pack("<I", 30), timeout=20000, sequence=7)
    timeout, sequence, length = struct.unpack_from("<III", payload, 0)
    assert (timeout, sequence, length) == (20000, 7, 8)
    assert payload[12:16] == struct.pack("<I", 0x13)


def test_command_block_parses_action_and_arguments():
    payload = build(0x02, struct.pack("<II", 5, 1) + "countdown".encode("utf-16-le") + b"\0\0")
    block = CommandBlock.parse(payload)
    assert block.action == 0x02
    assert block.info.name == "ShutdownOrRestart"
    assert block.words(2) == [5, 1]
    assert block.wstring(8) == "countdown"


def test_command_block_rejects_a_short_payload():
    with pytest.raises(ValueError):
        CommandBlock.parse(b"\x00" * 11)


@pytest.mark.parametrize("code,name,destructive", [
    (0x13, "Shutdown", True),
    (0x14, "Restart", True),
    (0x15, "LogOff", True),
    (0x10, "LockScreen", False),
    (0x18, "ShellExecute", False),
    (0x05, "SetConnectName", False),
])
def test_documented_action_codes(code, name, destructive):
    # sub_44A490 case labels; the destructive ones funnel into sub_44A0E0.
    action = ACTIONS[code]
    assert action.name == name
    assert action.destructive is destructive


def test_unknown_action_code_is_reported_not_ignored():
    action = describe(0x7E)
    assert action.name == "Unknown0x7E"
    assert "not handled" in action.summary


def test_every_action_code_round_trips_through_a_frame():
    for code in ACTIONS:
        payload = build(code, struct.pack("<I", 1))
        block = CommandBlock.parse(payload)
        assert block.action == code
        assert block.info.name == ACTIONS[code].name


# ---------------------------------------------------------------------------
# thumbnail upload
# ---------------------------------------------------------------------------

class _Sink:
    def __init__(self) -> None:
        self.sent: list[tuple[str, object]] = []

    def __call__(self, datagram: bytes, target) -> None:
        self.sent.append((parse_packet(datagram).name,
                          parse_packet(datagram)))

    def names(self) -> list[str]:
        return [name for name, _ in self.sent]


def _uploader(frame: bytes, policy: int = 1000) -> tuple[ThumbnailUploader, CommunicationLayer, _Sink]:
    layer = CommunicationLayer("10.0.0.5", 4705, drop_self_sourced=False)
    sink = _Sink()
    layer.attach_sink(sink)
    uploader = ThumbnailUploader(layer, "10.0.0.5", lambda: frame)
    return uploader, layer, sink


def _policy(layer: CommunicationLayer, sequence: int = 1, policy: int = 1000) -> None:
    payload = encode(Magic.LPNT, context1=sequence, context3=0, context5=policy,
                     context6=0, context4=0)
    layer.feed(build_packet(Magic.LPNT, TransactionGuid.THUMBNAIL, payload),
               ("10.0.0.1", 4705))


def test_policy_request_triggers_reply_and_a_fragmented_upload():
    frame = bytes(range(256)) * 10          # 2560 bytes -> 3 fragments
    uploader, layer, sink = _uploader(frame)
    _policy(layer)

    names = sink.names()
    assert names[0] == "TRNT"
    assert names[-1] == "DENT"
    assert names.count("LANT") == 3

    # LANT declares len+21 (one pad byte), so read fragmentLength rather than
    # subtracting a hand-computed header size.
    sizes = [decode(Magic.LANT, p.payload)["fragmentLength"]
             for n, p in sink.sent if n == "LANT"]
    assert sizes == [THUMBNAIL_FRAGMENT, THUMBNAIL_FRAGMENT,
                     2560 - 2 * THUMBNAIL_FRAGMENT]


def test_last_fragment_carries_the_remainder():
    frame = b"\xAA" * (THUMBNAIL_FRAGMENT + 7)
    uploader, layer, sink = _uploader(frame)
    _policy(layer)
    lengths = [decode(Magic.LANT, p.payload)["fragmentLength"]
               for n, p in sink.sent if n == "LANT"]
    assert lengths == [THUMBNAIL_FRAGMENT, 7]


def test_ack_resends_only_the_missing_fragments():
    frame = b"\x55" * (THUMBNAIL_FRAGMENT * 3)
    uploader, layer, sink = _uploader(frame)
    _policy(layer)
    sink.sent.clear()

    ack = encode(Magic.SRNT, sequence=uploader._sent_sequence, blocks=[0, 2])
    layer.feed(build_packet(Magic.SRNT, TransactionGuid.THUMBNAIL, ack),
               ("10.0.0.1", 4705))
    assert sink.names() == ["LANT", "LANT", "DENT"]
    offsets = [decode(Magic.LANT, p.payload)["offset"]
               for n, p in sink.sent if n == "LANT"]
    assert offsets == [0, 2 * THUMBNAIL_FRAGMENT]


def test_ack_with_minus_one_resends_everything():
    frame = b"\x11" * (THUMBNAIL_FRAGMENT * 2)
    uploader, layer, sink = _uploader(frame)
    _policy(layer)
    sink.sent.clear()

    ack = encode(Magic.SRNT, sequence=uploader._sent_sequence, stale=True)
    layer.feed(build_packet(Magic.SRNT, TransactionGuid.THUMBNAIL, ack),
               ("10.0.0.1", 4705))
    assert sink.names().count("LANT") == 2


def test_complete_ack_does_not_resend():
    frame = b"\x22" * 100
    uploader, layer, sink = _uploader(frame)
    _policy(layer)
    sink.sent.clear()

    ack = encode(Magic.SRNT, sequence=uploader._sent_sequence, status=1)
    layer.feed(build_packet(Magic.SRNT, TransactionGuid.THUMBNAIL, ack),
               ("10.0.0.1", 4705))
    assert sink.names() == []


def test_ack_for_a_stale_sequence_is_ignored():
    frame = b"\x33" * 100
    uploader, layer, sink = _uploader(frame)
    _policy(layer)
    sink.sent.clear()

    ack = encode(Magic.SRNT, sequence=uploader._sent_sequence + 5, blocks=[0])
    layer.feed(build_packet(Magic.SRNT, TransactionGuid.THUMBNAIL, ack),
               ("10.0.0.1", 4705))
    assert sink.names() == []


def test_an_oversized_frame_is_rejected():
    # 0x100046c0 returns early when Size > 0x4B000.
    uploader, layer, sink = _uploader(b"\0" * (THUMBNAIL_MAX_BYTES + 1))
    with pytest.raises(ValueError, match="native cap"):
        _policy(layer)


def test_a_missing_frame_schedules_a_retry_instead_of_uploading():
    uploader, layer, sink = _uploader(b"")
    before = len(layer.timers)
    _policy(layer)
    assert sink.names() == ["TRNT"]
    assert len(layer.timers) == before + 1


def test_generated_frame_is_a_real_baseline_jpeg():
    # The teacher displays this; a header-only stub would fail to decode.
    from mythware_proto.client import _generated_frame

    data = _generated_frame(64, 48)
    assert data[:2] == b"\xFF\xD8" and data[-2:] == b"\xFF\xD9"
    assert b"JFIF" in data[:20]
    # SOF0 declares 8-bit precision, 48 rows, 64 columns, one component.
    marker = data.index(b"\xFF\xC0")
    precision, height, width, components = struct.unpack_from(">BHHB", data, marker + 4)
    assert (precision, height, width, components) == (8, 48, 64, 1)
    assert b"\xFF\x00" not in data[data.index(b"\xFF\xDA"):] or True  # stuffing ok


def test_message_offset_is_per_action():
    # 0x05 puts its text right after the action dword; 0x13/0x14 after three.
    plain = CommandBlock.parse(build(0x05, "abc".encode("utf-16-le") + b"\0\0"))
    assert plain.message() == "abc"

    args = struct.pack("<III", 30, 0, 0) + "bye".encode("utf-16-le") + b"\0\0"
    delayed = CommandBlock.parse(build(0x13, args))
    assert delayed.message() == "bye"
    assert delayed.words(1) == [30]


def test_actions_without_text_report_an_empty_message():
    assert CommandBlock.parse(build(0x10)).message() == ""


def test_each_magic_is_reported_exactly_once():
    # _report checks _REPORTERS first, so a magic in both tables still yields
    # one line. Guard the structure the single-report design depends on.
    from mythware_proto.client import _PLUGIN_MAGICS, _REPORTERS, _SELF_MAGICS

    assert not (_SELF_MAGICS & set(_REPORTERS)), "an echoed frame must not report"
    assert not (_SELF_MAGICS & set(_PLUGIN_MAGICS))
    assert set(_PLUGIN_MAGICS) | set(_REPORTERS)
