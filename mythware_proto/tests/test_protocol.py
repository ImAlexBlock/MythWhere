"""Byte-exactness tests for the reimplemented protocol.

Every expected value here is derived from the decompiled builders in
`LibBaseTrans.dll` / `LibComLayer.dll`; the offsets in the assertions are the
ones documented in PROTOCOL.md.
"""

from __future__ import annotations

import os
import re
import struct
import uuid

import pytest

from mythware_proto import (
    DES_KEY,
    HEADER_SIZE,
    MESSAGE_SPECS,
    Magic,
    Packet,
    ProtocolError,
    TransactionGuid,
    build_packet,
    decode,
    decrypt_blob,
    encode,
    encrypt_blob,
    iter_packets,
    parse_packet,
)
from mythware_proto.codec import ClientId
from mythware_proto.config import FEATURE_MAGIC, FeatureFile
from mythware_proto.session import (
    CommunicationLayer,
    PacketHandlerTable,
    TimeoutHeap,
    TransactionTable,
)

#: The vendor's own Feature.dat, extracted from the shipped installer. It is
#: not redistributed, so the tests that need it skip when the reverse-engineering
#: workspace is absent.
FEATURE_PATH = "work/extracted/Feature.dat"
requires_feature_dat = pytest.mark.skipif(
    not os.path.exists(FEATURE_PATH),
    reason=f"vendor file {FEATURE_PATH} not present")


# ---------------------------------------------------------------------------
# DES / Feature.dat
# ---------------------------------------------------------------------------

def test_des_matches_fips_vector():
    # FIPS 46-3 / the classic worked example from "DES illustrated".
    ct = encrypt_blob(bytes.fromhex("0123456789ABCDEF"),
                      bytes.fromhex("133457799BBCDFF1"))
    assert ct.hex().upper() == "85E813540F0AB405"
    assert decrypt_blob(ct, bytes.fromhex("133457799BBCDFF1")) == \
        bytes.fromhex("0123456789ABCDEF")


def test_des_ecb_rejects_ragged_input():
    with pytest.raises(ProtocolError):
        decrypt_blob(b"1234567")


@requires_feature_dat
def test_feature_dat_decrypts_to_known_entries():
    with open(FEATURE_PATH, "rb") as fh:
        raw = fh.read()
    plain = decrypt_blob(raw, DES_KEY)
    magic, version, count = struct.unpack_from("<III", plain, 0)
    assert magic == FEATURE_MAGIC == 0x454C4350
    assert version == 0x00020004
    assert count == 35
    assert 12 + count * 260 == len(plain)

    feature = FeatureFile.from_bytes(raw)
    assert feature.require("ComlayerPort") == 4705
    assert feature.require("ComlayerAddress") == 0x2A3232E0
    assert feature.require("UninstIdCount") == 1
    assert feature.require("TrailDays") == 30
    # 30 switches + ComlayerAddress/ComlayerPort/UninstIdCount/UninstId0/TrailDays.
    assert sum(1 for k in feature.entries if k.startswith("Enable_")) == 30


@requires_feature_dat
def test_feature_dat_reencrypts_to_same_entries():
    with open(FEATURE_PATH, "rb") as fh:
        original = FeatureFile.from_bytes(fh.read())
    again = FeatureFile.from_bytes(original.to_bytes())
    assert again.entries == original.entries
    assert again.version == original.version


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------

def test_header_layout_is_28_bytes():
    tx = uuid.UUID("F96A6D19-5B29-46B9-AB95-8A143ECDDC26")
    frame = build_packet(Magic.PANC, tx, b"\x01\x00\x00\x00\x02\x00\x00\x00")
    assert len(frame) == HEADER_SIZE + 8
    magic, version, length = struct.unpack_from("<III", frame, 0)
    assert (magic, version, length) == (int(Magic.PANC), 0x00010000, 8)
    assert frame[12:28] == tx.bytes_le
    parsed = parse_packet(frame)
    assert parsed.transaction == tx and parsed.payload == frame[28:]


def test_parse_rejects_bad_version_and_truncation():
    tx = uuid.uuid4()
    good = bytearray(build_packet(Magic.KACA, tx, b"\x07\x00\x00\x00"))
    bad = bytearray(good)
    struct.pack_into("<I", bad, 4, 0x00020000)
    with pytest.raises(ProtocolError):
        parse_packet(bytes(bad))
    with pytest.raises(ProtocolError):
        parse_packet(bytes(good[:-1]))
    with pytest.raises(ProtocolError):
        parse_packet(bytes(good) + b"\0")


def test_iter_packets_walks_concatenated_frames():
    tx = uuid.uuid4()
    stream = build_packet(Magic.KACA, tx, b"\0" * 4) + \
        build_packet(Magic.TFNC, tx, b"\1" * 4)
    assert [p.magic for p in iter_packets(stream)] == [Magic.KACA, Magic.TFNC]


# ---------------------------------------------------------------------------
# payload codecs
# ---------------------------------------------------------------------------

def test_every_fixed_length_spec_encodes_to_its_declared_length():
    for spec in MESSAGE_SPECS.values():
        if spec.fixed_length is None:
            continue
        values = _sample(spec)
        payload = encode(spec.magic, **values)
        # encode() returns the declared payload; transport slack is separate.
        assert len(payload) == spec.fixed_length, spec.name


def test_every_spec_roundtrips_its_sample():
    for spec in MESSAGE_SPECS.values():
        values = _sample(spec)
        payload = encode(spec.magic, **values)
        decoded = decode(spec.magic, payload)
        for key, want in values.items():
            if key not in decoded or key in _PACKED:
                continue
            if key == "channel" and spec.custom in (
                    "announce_channel", "announce_auto_connect"):
                continue  # packed into the flags dword for these two only
            got = decoded[key]
            if isinstance(want, list) and want and isinstance(want[0], tuple):
                assert [(c.value, c.sub) for c in got] == want, f"{spec.name}.{key}"
            elif isinstance(want, tuple):
                assert (got.value, got.sub) == want, f"{spec.name}.{key}"
            else:
                assert got == want, f"{spec.name}.{key}"


#: Names the NANC/CANC custom codecs derive from a single flags dword, so they
#: never appear in the decoded mapping. ``channel`` is only packed for those two
#: messages; everywhere else it is an ordinary u32 and must round-trip.
_PACKED = {"flags", "locked", "nameChars", "memberCount"}


def _sample(spec):
    """Build one plausible value per field for `spec`."""
    values: dict[str, object] = {}
    for fld in spec.fields:
        kind = fld.kind
        if "[]" in kind:
            count_field = kind.split(":", 1)[1] if ":" in kind else None
            # custom codecs derive the count from the array itself
            n = int(values.get(count_field, 0)) if count_field in values else 0
            if count_field is not None and spec.custom is not None:
                n = 2
                values[count_field] = n
            elem = kind.split("[", 1)[0]
            values[fld.name] = [((i + 1), (i + 2)) if elem == "clientid" else (i + 1)
                                for i in range(n)]
            continue
        if kind.startswith("u8"):
            values[fld.name] = 3
        elif kind.startswith("u16"):
            values[fld.name] = 300
        elif kind.startswith("i32"):
            values[fld.name] = -1
        elif kind.startswith("u64"):
            values[fld.name] = 0x1122334455667788
        elif kind.startswith("u32"):
            if fld.name in ("locked", "nameChars"):
                values[fld.name] = 1
            elif fld.name.endswith("Count") or fld.name == "count":
                values[fld.name] = 2
            elif fld.name in ("dataLength", "length", "fragmentLength", "textLength",
                              "pingLength"):
                values[fld.name] = 4
            else:
                values[fld.name] = 7
        elif kind.startswith("wstr_fixed"):
            values[fld.name] = "x"
        elif kind == "wstr" and fld.name.endswith("Name"):
            values[fld.name] = "x"
        elif kind == "wstr":
            values[fld.name] = "teacher"
        elif kind == "clientid":
            values[fld.name] = (1, 2)
        elif kind == "guid":
            values[fld.name] = uuid.UUID(int=0x11)
        elif kind.startswith("bytes:"):
            ref = kind.split(":", 1)[1]
            n = 4 if not ref.isdigit() else int(ref)
            values[fld.name] = b"\xAA" * n
        elif kind == "rest":
            values[fld.name] = b"\xBB\xCC"
    # length fields must agree with the bytes we just produced
    for fld in spec.fields:
        if fld.kind.startswith("bytes:"):
            ref = fld.kind.split(":", 1)[1]
            if not ref.isdigit() and ref in values:
                values[ref] = len(values[fld.name])
    return values


def test_apply_channel_matches_native_layout():
    # CFindTeacherTransaction::SendApplyChannel @0x10005950:
    #   v6[7] = *(this+11) -> payload+0 (channel)
    #   v6[8] = *(this+10) -> payload+4 (teacher/client id word)
    payload = encode(Magic.PANC, channel=0x11, teacherIp=0x22)
    assert payload == struct.pack("<II", 0x11, 0x22)


def test_auto_connect_announce_is_84_bytes_with_flags_at_zero():
    # SendAnnounceAutoConnect @0x10005c60: header.length = 0x54 (84) and the
    # socket send is 0x70 (112) total, so the payload is the declared 84.
    payload = encode(Magic.CANC, channel=5, teacherIp=0x0A000001, interval=7,
                     autoConnect=1, teacherName="abc")
    assert len(payload) == 84
    frame = build_packet(Magic.CANC, uuid.UUID(int=1), payload)
    assert len(frame) == 112
    assert int.from_bytes(frame[8:12], "little") == 84
    flags, ip, interval, auto = struct.unpack_from("<IIII", payload, 0)
    assert flags & 0xFF == 5
    assert flags >> 17 == 3  # "abc"
    assert (ip, interval, auto) == (0x0A000001, 7, 1)
    assert payload[16:22] == "abc".encode("utf-16-le")
    assert decode(Magic.CANC, payload)["channel"] == 5


def test_announce_channel_packs_count_and_name_length_into_one_dword():
    # SendAnnounceChannel @0x10005a10: flags = locked | count<<8 | chars<<17,
    # name at payload+8, members after its terminator, declared = written+1.
    payload = encode(Magic.NANC, locked=1, channel=9, teacherIp=0x0A000001,
                     teacherName="Mr. T",
                     members=[(0xAABBCCDD, 0x1122), (0x01020304, 0x0506)])
    flags = struct.unpack_from("<I", payload, 0)[0]
    assert flags & 0xFF == 9
    assert (flags >> 8) & 0xFF == 2
    assert (flags >> 16) & 1 == 1
    assert flags >> 17 == len("Mr. T")
    assert struct.unpack_from("<I", payload, 4)[0] == 0x0A000001
    assert payload[8:8 + 10] == "Mr. T".encode("utf-16-le")
    assert payload[8 + 10:8 + 12] == b"\0\0"
    members = payload[8 + 12:]
    assert len(members) == 2 * 6 + 1  # the trailing pad byte
    assert members[:6] == struct.pack("<IH", 0xAABBCCDD, 0x1122)
    decoded = decode(Magic.NANC, payload)
    assert decoded["teacherName"] == "Mr. T"
    assert decoded["members"][1] == ClientId(0x01020304, 0x0506)


def test_teacher_exit_batches_declare_six_bytes_more_than_written():
    # SendExitPacketInternal @0x10008b90: declared 6*n+14, writes 6*n+8.
    payload = encode(Magic.FNXT, teacherIp=0x01020304, count=2,
                     clientIds=[(1, 2), (3, 4)])
    assert len(payload) == 6 * 2 + 14
    assert struct.unpack_from("<II", payload, 0) == (0x01020304, 2)
    assert payload[8:14] == struct.pack("<IH", 1, 2)


def test_submit_request_layout_uses_two_utf16_fields():
    # SendReuestPacket: 8 dwords, then a 64-byte name at +32 and a 520-byte
    # name at +96, for a declared total of 616.
    payload = encode(
        Magic.QRMS, submitGuidLow=1, submitGuidMid=2, submitGuidHigh=3,
        submitGuidRest=4, flags=5, quotaHigh=6, quotaLow=7, autoAccept=1,
        fileName="hw.txt", targetName="class 1")
    assert len(payload) == 616
    assert struct.unpack_from("<8I", payload, 0) == (1, 2, 3, 4, 5, 6, 7, 1)
    assert payload[32:32 + 12] == "hw.txt".encode("utf-16-le")
    assert payload[96:96 + 14] == "class 1".encode("utf-16-le")


def test_block_packet_is_33_bytes_of_header_plus_data():
    # SendDataPacket @0x1000d930: op, param4, targetIp, param12, totalSize,
    # blockIndex, sequence, dataLength, data.
    payload = encode(Magic.KCLB, operation=1, param4=2, targetIp=3, param12=4,
                     totalSize=5000, blockIndex=5, sequence=6, dataLength=3,
                     data=b"xyz")
    # declared length is dataLength + 33; the builder writes one pad byte
    assert len(payload) == 3 + 33
    assert struct.unpack_from("<7I", payload, 0) == (1, 2, 3, 4, 5000, 5, 6)
    assert struct.unpack_from("<I", payload, 28)[0] == 3
    assert payload[32:35] == b"xyz"
    # ProcessBlock derives the block count from totalSize (this+8 = (n+1023)>>10)
    assert (5000 + 1023) >> 10 == 5


def test_block_ret_bitmap_count_sentinel():
    # SendBlockRet @0x1000dfd0: count is -1 when nothing was accepted.
    empty = encode(Magic.TRKB, echo=7, targetIp=0x0A000001, receivedBytes=0)
    assert struct.unpack_from("<i", empty, 12)[0] == -1
    assert len(empty) == 20

    partial = encode(Magic.TRKB, echo=7, targetIp=0x0A000001,
                     receivedBytes=2048, bitmap=[0, 4])
    assert len(partial) == 4 * 2 + 20
    # +0 echoes the sync packet's +24, +4 is the request's targetIp,
    # +8 is the receiver's byte accumulator.
    assert struct.unpack_from("<3I", partial, 0) == (7, 0x0A000001, 2048)
    assert struct.unpack_from("<i", partial, 12)[0] == 2
    assert struct.unpack_from("<2I", partial, 16) == (0, 4)


def test_quiz_data_ret_places_bitmap_at_eighteen():
    payload = encode(Magic.TRDQ, targetIp=1, blockStart=2, bitmap=[7])
    assert len(payload) == 4 * 1 + 22
    assert struct.unpack_from("<I", payload, 10)[0] == 2
    assert struct.unpack_from("<i", payload, 14)[0] == 1
    assert struct.unpack_from("<I", payload, 18)[0] == 7


def test_length_mismatch_between_field_and_bytes_is_rejected():
    with pytest.raises(ProtocolError):
        encode(Magic.DMOC, timeout=20000, sequence=1, dataLength=9, data=b"abc")


def test_decode_rejects_wrong_declared_length():
    with pytest.raises(ProtocolError):
        decode(Magic.PANC, b"\0" * 7)


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

class _RecordingTransaction:
    def __init__(self, transaction: uuid.UUID) -> None:
        self.transaction = transaction
        self.seen: list[Packet] = []
        self.timeouts: list[int] = []

    def on_receive(self, packet: Packet, source) -> None:
        self.seen.append(packet)

    def on_timeout(self, token: int) -> None:
        self.timeouts.append(token)


class _RecordingHandler:
    def __init__(self, magic: int) -> None:
        self.magic = magic
        self.seen: list[Packet] = []

    def process(self, packet: Packet, source) -> None:
        self.seen.append(packet)


def test_dispatch_prefers_transaction_then_handler():
    tx = uuid.uuid4()
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    transaction = _RecordingTransaction(tx)
    handler = _RecordingHandler(Magic.DMOC)
    layer.transactions.register(transaction)
    layer.handlers.register(handler)

    # Live transaction: routed to it, never to the packet handler.
    layer.feed(build_packet(Magic.DMOC, tx, b"\0" * 13), ("10.0.0.2", 4705))
    assert len(transaction.seen) == 1 and not handler.seen

    # Unknown transaction but known magic: falls through to the handler.
    layer.feed(build_packet(Magic.DMOC, uuid.uuid4(), b"\0" * 13), ("10.0.0.2", 4705))
    assert len(handler.seen) == 1

    # Neither: counted as unmatched, nothing raised.
    layer.feed(build_packet(Magic.KACA, uuid.uuid4(), b"\0" * 4), ("10.0.0.2", 4705))
    assert layer.stats["unmatched"] == 1


def test_dispatch_drops_self_sourced_and_oversized_datagrams():
    layer = CommunicationLayer(local_ip="10.0.0.1")
    handler = _RecordingHandler(Magic.KACA)
    layer.handlers.register(handler)

    layer.feed(build_packet(Magic.KACA, uuid.uuid4(), b"\0" * 4), ("10.0.0.1", 4705))
    assert not handler.seen  # source == local address

    big = build_packet(Magic.KACA, uuid.uuid4(), b"\0" * 1500)
    layer.feed(big, ("10.0.0.2", 4705))
    assert not handler.seen  # > MAGIC_FILTER (1440)
    assert layer.stats["dropped"] == 2


def test_dispatch_ignores_trailing_bytes_like_the_native_receiver():
    # sub_10002180 only requires len >= length + 28; the surplus is ignored.
    layer = CommunicationLayer(local_ip="10.0.0.1", drop_self_sourced=False)
    handler = _RecordingHandler(Magic.KACA)
    layer.handlers.register(handler)
    frame = build_packet(Magic.KACA, uuid.uuid4(), b"\x05\0\0\0")
    layer.feed(frame + b"\xFF\xFF", ("10.0.0.2", 4705))
    assert handler.seen[0].payload == b"\x05\0\0\0"


def test_timeout_heap_fires_in_deadline_order():
    fired: list[int] = []

    class Recorder:
        transaction = uuid.uuid4()

        def on_receive(self, packet, source):
            pass

        def on_timeout(self, token):
            fired.append(token)

    heap = TimeoutHeap()
    rec = Recorder()
    heap.schedule(0.02, rec, token=1)
    heap.schedule(0.01, rec, token=2)
    assert heap.pop_due() == []
    due = heap.pop_due(now=float("inf"))
    assert [t.token for t in due] == [2, 1]


def test_tables_are_plain_registries():
    tx_table, hd_table = TransactionTable(), PacketHandlerTable()
    rec, hd = _RecordingTransaction(uuid.uuid4()), _RecordingHandler(Magic.PANC)
    tx_table.register(rec)
    hd_table.register(hd)
    assert tx_table.lookup(rec.transaction) is rec
    assert hd_table.lookup(Magic.PANC) is hd
    tx_table.unregister(rec.transaction)
    assert len(tx_table) == 0


def test_command_ret_carries_the_senders_own_address():
    # SendCommandRet @0x10009690 and the quiz variant @0x1000a070 both write
    # v[7] = layer->GetIpAddress(), i.e. the sender's address, not the peer's.
    for magic in (Magic.TRMC, Magic.TRMQ):
        payload = encode(magic, senderIp=0x0A000001)
        assert len(payload) == 4
        assert struct.unpack_from("<I", payload, 0)[0] == 0x0A000001
        assert decode(magic, payload) == {"senderIp": 0x0A000001}


def test_stop_and_transmit_collect_send_a_bare_header():
    # SendStopCommand @0x1000b140 / SendTransmitCommand @0x1000b330 set the
    # payload length to 0 and hand the socket exactly 28 bytes.
    for magic in (Magic.PSCF, Magic.MTCF):
        payload = encode(magic)
        assert payload == b""
        assert len(build_packet(magic, TransactionGuid.EXTRA, payload)) == 28


def test_rename_reply_puts_result_before_the_name():
    # SendRenameRequestRetPacket @0x10007ef0: v8[7]=result, v8[8]=nameLength.
    payload = encode(Magic.TRNR, result=1, nameLength=4, name="Alex")
    assert len(payload) == 72
    assert struct.unpack_from("<II", payload, 0) == (1, 4)
    assert payload[8:16] == "Alex".encode("utf-16-le")
    assert decode(Magic.TRNR, payload)["name"] == "Alex"


def test_passive_name_change_sequence_follows_the_client_id():
    # CPassiveNameTransaction::SendNameChangePacket @0x10008500.
    payload = encode(Magic.QRNR, clientId=(0x11223344, 0x5566), sequence=7,
                     name="Bob")
    assert len(payload) == 74
    assert struct.unpack_from("<IHI", payload, 0) == (0x11223344, 0x5566, 7)
    assert payload[10:16] == "Bob".encode("utf-16-le")


def test_cancel_connect_ends_with_the_students_own_address():
    # SendCancelConnectToTeacher @0x10006380: *(u32*)(v8+34) = this+10.
    payload = encode(Magic.NCTC, clientId=(0x11223344, 0x5566),
                     studentIp=0x0A000002)
    assert len(payload) == 10
    assert struct.unpack_from("<IHI", payload, 0) == (0x11223344, 0x5566, 0x0A000002)


def test_proc_and_web_requests_carry_an_id_not_an_address():
    # SendProcRequestPacket @0x10013d00 / SendWebRequestPacket @0x10014f20
    # both copy a3 (an id from the list) into v[7]; the address is the target.
    for magic, field in ((Magic.QRIP, "procId"), (Magic.QRIW, "webId")):
        payload = encode(magic, **{field: 0x2A})
        assert len(payload) == 4
        assert decode(magic, payload) == {field: 0x2A}


def test_block_close_carries_the_target_address_not_a_block_id():
    # SendBlockClose @0x1000e120 writes v4[7] = this+5, the same address that
    # KCLB carries at payload+8; it is not a block index.
    payload = encode(Magic.SCKB, targetIp=0x0A000002)
    assert len(payload) == 4
    assert decode(Magic.SCKB, payload) == {"targetIp": 0x0A000002}
    quiz = encode(Magic.SCBQ, targetIp=0x0A000002)
    assert decode(Magic.SCBQ, quiz) == {"targetIp": 0x0A000002}


def test_thumbnail_policy_request_is_a_verbatim_context_copy():
    # SendPolicyToMember @0x100044d0 copies tagTNAIL_CONTEXT +1/+3/+5/+6/+4.
    payload = encode(Magic.LPNT, context1=1, context3=3, context5=5,
                     context6=6, context4=4)
    assert len(payload) == 20
    assert struct.unpack_from("<5I", payload, 0) == (1, 3, 5, 6, 4)


def test_policy_state_reports_the_senders_own_address_first():
    # SendPolicyState @0x10013640: v5[7] = layer->GetIpAddress().
    payload = encode(Magic.ATSP, senderIp=0x0A000002, appPolicy=1,
                     webPolicy=2, usbPolicy=3, printPolicy=4)
    assert len(payload) == 20
    assert struct.unpack_from("<5I", payload, 0) == (0x0A000002, 1, 2, 3, 4)


def test_proc_info_leads_with_the_sender_and_an_unsigned_length():
    # SendProcessInfo @0x10014740: length = *(u16*)Src + 13.
    payload = encode(Magic.TRIP, senderIp=0x0A000002, peerIp=0x0A000001,
                     length=4, data=b"abcd")
    assert len(payload) == 4 + 13
    assert struct.unpack_from("<3I", payload, 0) == (0x0A000002, 0x0A000001, 4)
    assert payload[12:16] == b"abcd"


def test_default_discovery_target_is_the_multicast_group():
    # StudentMain!sub_5160F0 hard-codes inet_addr("224.50.50.42"); Feature.dat
    # stores the same value as ComlayerAddress, so the default target is the
    # multicast group, not the global broadcast address.
    import socket

    from mythware_proto.constants import (DEFAULT_ADDRESS_RAW, DEFAULT_GROUP,
                                          GLOBAL_BROADCAST)
    from mythware_proto.endpoints import BROADCAST

    # The literal comes from the disassembly of sub_5160F0, not from the
    # constant under test, so this fails if either drifts.
    assert socket.inet_ntoa(struct.pack("<I", DEFAULT_ADDRESS_RAW)) == "224.50.50.42"
    assert DEFAULT_GROUP == "224.50.50.42"
    assert BROADCAST == ("224.50.50.42", 4705)
    assert BROADCAST[0] != GLOBAL_BROADCAST


@requires_feature_dat
def test_feature_dat_group_matches_the_hardcoded_fallback():
    # The shipped Feature.dat must agree with sub_5160F0's fallback constant.
    from mythware_proto.config import parse_feature_dat

    f = parse_feature_dat(FEATURE_PATH)
    # Literal from sub_5160F0: inet_addr("224.50.50.42") == 0x2A3232E0.
    assert f.require("ComlayerAddress") == 0x2A3232E0
    assert f.require("ComlayerPort") == 4705


@pytest.mark.parametrize("count", [0, 1, 2, 3, 4, 35])
def test_feature_dat_encrypts_any_entry_count(count):
    # sub_413770 rounds the file up to a whole number of DES blocks before
    # encrypting; 12 + 260*n is only 8-aligned for odd n, so even counts must
    # be padded or encryption fails outright.
    feature = FeatureFile()
    feature.entries = {f"Key{i}": i for i in range(count)}
    blob = feature.to_bytes()
    assert len(blob) % 8 == 0
    assert FeatureFile.from_bytes(blob).entries == feature.entries


def test_teacher_exit_reply_leads_with_the_responders_address():
    # CTeacherExitPacketHandler::ProcessPacket @0x10001040 writes
    # GetIpAddress() at +28 and the matched client id at +32/+36.
    payload = encode(Magic.TRXT, senderIp=0x0A000002, clientId=(0x11223344, 0x5566))
    assert len(payload) == 10
    assert struct.unpack_from("<I", payload, 0)[0] == 0x0A000002
    assert struct.unpack_from("<IH", payload, 4) == (0x11223344, 0x5566)
    assert decode(Magic.TRXT, payload)["senderIp"] == 0x0A000002


def test_thumbnail_ack_covers_all_three_native_forms():
    # 0x10003f30 answers a DENT in one of three shapes.
    listed = encode(Magic.SRNT, sequence=5, blocks=[1, 4])
    assert len(listed) == 14 + 2 * 2
    assert decode(Magic.SRNT, listed) == {
        "sequence": 5, "status": 0, "blockCount": 2, "blocks": [1, 4]}

    complete = encode(Magic.SRNT, sequence=5, status=1)
    assert len(complete) == 14
    assert struct.unpack_from("<3I", complete, 0) == (5, 1, 0)
    assert decode(Magic.SRNT, complete)["blocks"] == []

    stale = encode(Magic.SRNT, sequence=5, stale=True)
    assert len(stale) == 14
    assert struct.unpack_from("<Ii", stale, 4) == (0, -1)
    # -1 must not be read as 4294967295 entries.
    assert decode(Magic.SRNT, stale)["blockCount"] == -1


def test_encode_rejects_an_unknown_field_name():
    # A misspelt field used to be dropped and the default sent silently.
    with pytest.raises(ProtocolError, match="unknown field"):
        encode(Magic.PANC, channel=1, teacherIp=2, typo=99)
    # The packed announce values are still accepted.
    encode(Magic.NANC, channel=1, locked=0, teacherIp=2,
           teacherName="x", members=[])


def test_custom_codec_decode_respects_the_declared_length():
    payload = encode(Magic.CANC, channel=1, teacherIp=1, interval=5,
                     teacherName="x")
    assert len(payload) == 84
    decode(Magic.CANC, payload)
    with pytest.raises(ProtocolError):
        decode(Magic.CANC, payload + b"\0")


@pytest.mark.parametrize("entries", [
    {"a\0b": 1}, {"\u4e2d": 1}, {"X": -1}, {"X": 2 ** 32},
])
def test_feature_dat_rejects_unrepresentable_entries(entries):
    # The name field is NUL-terminated latin1 and the value is a u32; anything
    # else used to round-trip to different data or raise a bare struct error.
    feature = FeatureFile()
    feature.entries = entries
    with pytest.raises(ProtocolError):
        feature.to_bytes()


def test_feature_dat_roundtrips_with_a_custom_key():
    feature = FeatureFile()
    feature.entries = {"Key": 7}
    key = b"ABCDEFGH"
    assert FeatureFile.from_bytes(feature.to_bytes(key), key).entries == feature.entries


def test_block_ret_caps_the_bitmap_at_the_native_stack_buffer():
    # CBlockRecverTransaction::SendBlockRet keeps Src[256] on the stack and
    # breaks at v2 >= 256; v10[10] is then that truncated count.
    payload = encode(Magic.TRKB, echo=1, targetIp=2, receivedBytes=3,
                     bitmap=list(range(300)))
    decoded = decode(Magic.TRKB, payload)
    assert decoded["count"] == 256
    assert decoded["bitmap"] == list(range(256))

    # No accepted block yet -> this+9 == 0 -> v10[10] = -1.
    assert decode(Magic.TRKB, encode(Magic.TRKB))["count"] == -1

    # A receiver that trusts a larger count would over-read the stack buffer.
    with pytest.raises(ProtocolError, match="exceeds the 256-entry buffer"):
        decode(Magic.TRKB, b"\0" * 12 + (999).to_bytes(4, "little") + b"\0" * 16)


def test_spec_table_field_counts_match_the_decoders():
    # PROTOCOL.md 3.2 lists a field count per message; the packed announces
    # decode to more keys than the declarative table has fields.
    doc = open("PROTOCOL.md", encoding="utf-8").read()
    section = doc[doc.index("### 3.2 报文总表"):]
    checked = 0
    for line in section.splitlines():
        match = re.match(r"\| `([A-Z]{4})` \| `0x([0-9a-f]+)` \| (\d+) \|", line)
        if not match:
            continue
        name, count = match.group(1), int(match.group(3))
        spec = next(s for s in MESSAGE_SPECS.values() if s.magic.name == name)
        assert len(spec.fields) == count, (
            f"{name}: doc says {count}, spec has {len(spec.fields)} fields")
        checked += 1
    assert checked >= 70


def _kind_size(kind: str, values: dict[str, object]) -> int:
    base, _, arg = kind.partition(":")
    base = base.split("[", 1)[0]
    if "[]" in kind:
        return 0  # variable-length arrays are checked through their count field
    if base == "wstr_fixed":
        return 2 * int(arg)
    if base == "wstr":
        return 2 * (len(str(values.get("teacherName", ""))) + 1)
    if base == "bytes":
        return int(arg) if arg and arg.isdigit() else 0
    return {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4,
            "u64": 8, "i64": 8, "clientid": 6, "guid": 16}.get(base, 0)


def test_declared_length_matches_the_last_field_end():
    # encode and decode share one field table, so a wrong offset round-trips.
    # Pin the table against the declared length instead.
    for spec in MESSAGE_SPECS.values():
        if spec.fixed_length is None or spec.custom is not None:
            continue
        values = _sample(spec)
        cursor = 0
        for fld in spec.fields:
            if fld.offset is not None:
                cursor = fld.offset
            cursor += _kind_size(fld.kind, values)
        assert cursor <= spec.fixed_length, f"{spec.name}: fields end at {cursor}"
        assert spec.fixed_length - cursor <= spec.trailing_pad + 4, (
            f"{spec.name}: {spec.fixed_length - cursor} unexplained tail bytes")


def test_encode_returns_the_declared_length_and_the_frame_adds_the_header():
    # 0x10005c60 stores 0x54 in header.length and pushes 0x70 at the socket:
    # 112 total = 28-byte header + 84-byte payload. encode() must stop at 84.
    payload = encode(Magic.CANC, channel=1, teacherIp=1, interval=5,
                     teacherName="abc")
    assert len(payload) == MESSAGE_SPECS[Magic.CANC].fixed_length == 84
    frame = build_packet(Magic.CANC, uuid.UUID(int=1), payload)
    assert len(frame) == 112
    assert struct.unpack_from("<I", frame, 8)[0] == 84


@pytest.mark.parametrize("magic,values", [
    (Magic.NANC, dict(channel=1, teacherIp=1, teacherName="T", members=[])),
    (Magic.CANC, dict(channel=1, teacherIp=1, interval=5, teacherName="T")),
    (Magic.SRNT, dict(sequence=1, blocks=[2])),
    (Magic.TRKB, dict(bitmap=[1])),
    (Magic.TRDQ, dict(bitmap=[1])),
])
def test_custom_codecs_reject_trailing_bytes(magic, values):
    # The trailing-slack check was skipped for every custom codec, so a frame
    # padded with junk decoded cleanly.
    payload = encode(magic, **values)
    decode(magic, payload)
    with pytest.raises(ProtocolError):
        decode(magic, payload + b"\xff")


@pytest.mark.parametrize("magic,values", [
    (Magic.NANC, dict(channel=1, teacherIp=1, teacherName="T", members=[])),
    (Magic.CANC, dict(channel=1, teacherIp=1, interval=5, teacherName="T")),
    (Magic.SRNT, dict(sequence=1, blocks=[2])),
    (Magic.TRKB, dict(bitmap=[1])),
    (Magic.TRDQ, dict(bitmap=[1])),
])
def test_decode_output_can_be_fed_back_to_encode(magic, values):
    # The packed announces decode to keys (flags, nameChars, ...) that the
    # encoder must accept, or a decode/re-encode round trip breaks.
    payload = encode(magic, **values)
    assert encode(magic, **decode(magic, payload)) == payload


def test_a_supplied_flags_dword_must_match_the_derived_one():
    # `flags` is rebuilt from channel/memberCount/locked/nameChars; accepting a
    # different value silently sent the derived one.
    body = dict(channel=1, teacherIp=1, teacherName="T", members=[])
    derived = struct.unpack_from("<I", encode(Magic.NANC, **body), 0)[0]
    assert encode(Magic.NANC, flags=derived, **body)
    with pytest.raises(ProtocolError, match="disagrees with the derived"):
        encode(Magic.NANC, flags=0xDEADBEEF, **body)


def test_thumbnail_ack_with_no_missing_blocks_uses_the_complete_form():
    # The native code never emits +4=0,+8=0; that state means "all received".
    assert decode(Magic.SRNT, encode(Magic.SRNT, sequence=1))["status"] == 1
    assert decode(Magic.SRNT, encode(Magic.SRNT, sequence=1, blocks=[]))["status"] == 1
