"""Declarative payload layouts for every Mythware packet type.

Each spec describes the payload *after* the 28-byte frame header. Offsets are
payload-relative and were derived from the decompiled builders in
``LibBaseTrans.dll``: for a ``_DWORD *`` builder variable ``v``, the payload
offset of ``v[n]`` is ``4*n - 28`` (the 28-byte header occupies dwords 0..6).

Two irregularities of the original code are modelled explicitly:

``fixed_length``
    The length written into the header. Some builders write fewer bytes than
    they declare (typically one trailing byte, ``+4`` for the id-list/bitmap
    messages). ``encode`` zero-fills to ``fixed_length`` so the frame matches
    the header, and ``decode`` tolerates that tail.

``trailing_pad``
    Same idea for variable-length messages: declared length is
    ``written + trailing_pad``.

Field kinds:
  "u8" "u16" "u32" "i32" "u64"  little-endian scalars
  "wstr"                        NUL-terminated UTF-16LE (not length-prefixed)
  "wstr_fixed:N"                UTF-16LE in an N-byte field, NUL padded
  "clientid"                    6-byte tagCLIENTID (u32 + u16)
  "guid"                        16-byte Windows GUID (little-endian layout)
  "bytes:N"                     fixed N raw bytes
  "bytes:len_field"             N raw bytes, N taken from an earlier field
  "u32[]:count_field"           count_field copies of u32
  "clientid[]:count_field"      count_field copies of a 6-byte ClientId
  "rest"                        all remaining payload bytes
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass
from typing import Callable, Sequence

from .codec import CLIENT_ID_SIZE, ClientId, Reader, Writer
from .constants import Magic, ProtocolError


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    kind: str
    #: payload-relative offset, or None to continue at the cursor
    offset: int | None = None
    doc: str = ""


@dataclass(frozen=True, slots=True)
class MessageSpec:
    magic: Magic
    name: str
    fields: tuple[Field, ...] = ()
    #: declared payload length for fixed-size messages
    fixed_length: int | None = None
    #: bytes the builder declares but does not write (variable-size messages)
    trailing_pad: int = 0
    #: extra bytes the *datagram* carries beyond ``length + 28`` (CANC's
    #: 0x10005c60 declares 84 but the socket send is 112 bytes in total).
    datagram_slack: int = 0
    note: str = ""
    #: key into _CUSTOM for messages the declarative encoder cannot express
    custom: str | None = None

    def field_names(self) -> tuple[str, ...]:
        return tuple(f.name for f in self.fields)


def F(name: str, kind: str, offset: int | None = None, doc: str = "") -> Field:
    return Field(name, kind, offset, doc)


MESSAGE_SPECS: dict[Magic, MessageSpec] = {}


def _spec(magic: Magic, name: str, fields: Sequence[Field] = (),
          length: int | None = None, pad: int = 0, note: str = "",
          custom: str | None = None, slack: int = 0) -> MessageSpec:
    if magic in MESSAGE_SPECS:
        raise RuntimeError(f"duplicate spec for {magic.name}")
    spec = MessageSpec(magic=magic, name=name, fields=tuple(fields),
                       fixed_length=length, trailing_pad=pad, note=note,
                       custom=custom, datagram_slack=slack)
    MESSAGE_SPECS[magic] = spec
    return spec


# ---------------------------------------------------------------------------
# FindTeacher  (CFindTeacherTransaction / CPassiveFindTeacherTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.PANC, "ApplyChannel", [
    F("channel", "u32", 0),
    F("teacherIp", "u32", 4, "this+10 = local IP (a5 of Startup)"),
], length=8, note="SendApplyChannel @0x10005950: v6[7]=this+11, v6[8]=this+10")

#: NANC packs three values into one dword; see `_pack_announce_channel`.
_spec(Magic.NANC, "AnnounceChannel", [
    # payload+0 is the packed dword, rebuilt from channel/memberCount/locked/
    # nameChars; it is not an input, so it is not a field.
    F("teacherIp", "u32", 4, "this+10 = local IP; students unicast KACA here"),
    F("teacherName", "wstr", 8),
    F("members", "clientid[]:memberCount", None,
      "variable position: immediately after the name's NUL terminator"),
], note="SendAnnounceChannel @0x10005a10; declared = 11+2*chars+6*n (one pad byte)",
      custom="announce_channel")

_spec(Magic.OONC, "AnnounceOnlyOne", [
    F("teacherIp", "u32", 0, "this+10 = local IP"),
    F("channel", "u32", 4, "this+11"),
    F("interval", "u32", 8, "this+15 (announce interval)"),
    F("sequence", "u32", 12, "this+1572, incremented per send"),
], length=16, note="SendAnnounceOnlyOne @0x10005b80")

_spec(Magic.CANC, "AnnounceAutoConnect", [
    # payload+0 is derived from channel/nameChars; see the NANC note.
    F("teacherIp", "u32", 4, "this+10 = local IP; students unicast KACA here"),
    F("interval", "u32", 8, "this+15 (announce interval, ms/1000)"),
    F("autoConnect", "u32", 12, "always 1"),
    F("teacherName", "wstr_fixed:34", 16),
], length=84,
      note="SendAnnounceAutoConnect @0x10005c60: header.length = 0x54 (84), "
           "socket send = 0x70 (112) total, i.e. 28-byte header + 84-byte payload",
      custom="announce_auto_connect")

_spec(Magic.KACA, "AskAccessible", [
    F("studentIp", "u32", 0, "this+10 = the student's own IP; teacher answers here"),
], length=4, note="SendAskAccessible @0x10006b00: v5[7] = this+10")

_spec(Magic.WACA, "AnswerAccessible", [
    F("teacherIp", "u32", 0, "this+10 = local IP"),
    F("channel", "u32", 4, "this+11"),
], length=8, note="SendAnswerAccessible @0x10005ef0: v5[7]=this+10, v5[8]=this+11")

_spec(Magic.TFNC, "FightChannel", [
    F("teacherIp", "u32", 0, "this+10 = the fighting teacher's own IP"),
], length=4, note="SendFightChannel @0x10005e40: v5[7] = this+10, no channel field")

_spec(Magic.TQNC, "QuitChannel", [
    F("channel", "u32", 0),
], length=4, note="SendQuitChannel @0x10005d80")

_spec(Magic.NCTC, "CancelConnect", [
    F("clientId", "clientid", 0),
    F("studentIp", "u32", 6, "this+10; the passive side's own address"),
], length=10,
      note="SendCancelConnectToTeacher @0x10006380: *(u32*)(v8+28)=clientId, "
           "*(u16*)(v8+32)=clientId.sub, *(u32*)(v8+34)=this+10")

_spec(Magic.JRTC, "RejectConnect", [
    F("teacherIp", "u32", 0, "this+10"),
    F("reason", "u32", 4, "a3"),
    F("value", "u32", 8, "a4"),
], length=12, note="SendRejectConnectToStudent @0x100054d0: v8[7]=this+10, v8[8]=a3, v8[9]=a4")

# ---------------------------------------------------------------------------
# Name  (CNameTransaction / CPassiveNameTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.GCMN, "NameChange", [
    F("channel", "u32", 0),
    F("name", "wstr_fixed:32", 4),
], length=68, note="SendNameChangePacket @0x10007e20")

_spec(Magic.TRNR, "RenameRequestRet", [
    F("result", "u32", 0, "1 = accepted, 0 = rejected"),
    F("nameLength", "u32", 4, "chars, echoed from the stored record"),
    F("name", "wstr_fixed:32", 8),
], length=72,
      note="SendRenameRequestRetPacket @0x10007ef0: v8[7]=result, v8[8]=nameLength, name at v8+9")

_spec(Magic.QRNR, "PassiveNameChange", [
    F("clientId", "clientid", 0),
    F("sequence", "u32", 6, "this+12, incremented per change"),
    F("name", "wstr_fixed:32", 10),
], length=74,
      note="CPassiveNameTransaction::SendNameChangePacket @0x10008500: v7[7]=clientId.lo, "
           "*(u16*)(v7+32)=clientId.sub, *(u32*)(v7+34)=sequence, name at v7+38")

_spec(Magic.TRMN, "PassiveNameChangeRet", [
    F("clientId", "clientid", 0),
    F("result", "u32", 6),
], length=10, note="SendNameChangeRetPacket @0x100085e0")

# ---------------------------------------------------------------------------
# TeacherExit  (CTeacherExitTransacation / CTeacherExitPacketHandler)
# ---------------------------------------------------------------------------

_spec(Magic.FNXT, "TeacherExit", [
    F("teacherIp", "u32", 0),
    F("count", "u32", 4),
    F("clientIds", "clientid[]:count", 8),
], pad=6, note="SendExitPacketInternal @0x10008b90; declared = 14+6*n")

_spec(Magic.TRXT, "TeacherExitRet", [
    F("senderIp", "u32", 0, "layer->GetIpAddress(); the responder's own address"),
    F("clientId", "clientid", 4, "this+12 / this+16, the client that exited"),
], length=10,
      note="CTeacherExitPacketHandler::ProcessPacket @0x10001040: "
           "*(u32*)(v15+28)=GetIpAddress(), *(u32*)(v15+32)=this+3, *(u16*)(v15+36)=*(u16*)(this+8)")

# ---------------------------------------------------------------------------
# Command  (CCommandTransaction / CQuizCommandTransaction / CLiteCommand)
# ---------------------------------------------------------------------------

_spec(Magic.DMOC, "Command", [
    F("timeout", "u32", 0, "always 20000"),
    F("sequence", "u32", 4),
    F("dataLength", "u32", 8),
    F("data", "bytes:dataLength", 12),
], pad=1, note="SendCommand @0x100093b0; declared = len+13")

_spec(Magic.TRMC, "CommandRet", [
    F("senderIp", "u32", 0, "layer->GetIpAddress(); the sender's own address"),
], length=4, note="SendCommandRet @0x10009690: v5[7] = GetIpAddress()")

_spec(Magic.DMCQ, "QuizCommand", [
    F("timeout", "u32", 0, "always 80000"),
    F("sequence", "u32", 4),
    F("arg", "u32", 8),
    F("quizFlags", "u32", 12),
    F("option", "u16", 16),
    F("dataLength", "u32", 18),
    F("data", "bytes:dataLength", 22),
], pad=1, note="SendCommand @0x10009d40; declared = len+23")

_spec(Magic.TRMQ, "QuizCommandRet", [
    F("senderIp", "u32", 0, "layer->GetIpAddress()"),
], length=4, note="SendCommandRet (quiz) @0x1000a070: v5[7] = GetIpAddress()")

_spec(Magic.DMCL, "LiteCommand", [
    F("dataLength", "u32", 0),
    F("data", "bytes:dataLength", 4),
], pad=1,
      note="SendLiteCommand @0x1000a200: v9[2] = Size+5, data at v9+8; "
           "CLiteCommandPacketHandler @0x10001300 requires len >= dataLength+33")

# ---------------------------------------------------------------------------
# FileCollect  (CFileCollectTransaction / CPassiveFileCollectTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.NMCF, "CollectCommand", [
    F("channel", "u32", 0),
    F("mode", "u32", 4),
    F("memberId", "u32", 8),
    F("count", "u32", 12),
    F("missionPath", "wstr_fixed:260", 16),
    F("collectPath", "wstr_fixed:260", 536),
], length=1056, note="SendCollectCommand @0x1000b030; two 260-wchar path fields")

_spec(Magic.PSCF, "StopCollect", [], length=0, note="SendStopCommand @0x1000b140: v6[2] = 0, send(28) — header only")
_spec(Magic.MTCF, "TransmitCollect", [], length=0, note="SendTransmitCommand @0x1000b330: v6[2] = 0, send(28) — header only")

_spec(Magic.VECF, "CollectEvent", [
    F("senderIp", "u32", 0, "layer->GetIpAddress()"),
    F("eventCode", "u32", 4),
    F("length", "u32", 8),
    F("data", "bytes:length", 12),
], pad=1, note="LogEvent @0x1000b4e0; declared = len+13")

_spec(Magic.TSCF, "CollectState", [
    F("senderIp", "u32", 0, "this+16"),
    F("state", "u32", 4, "this+20"),
    F("clientState", "u32", 8, "this+10"),
    F("fileCount", "u32", 12, "(this+13 - this+12) / 520"),
    F("transferred", "u32", 16, "this+18"),
    F("total", "u32", 20, "this+19"),
    F("elapsed", "u32", 24, "this+21"),
], length=28, note="UpdateCollectState @0x1000c000")

# ---------------------------------------------------------------------------
# Thumbnail  (CThumbnailTransaction / CPassiveThumbnailTransaction)
# ---------------------------------------------------------------------------

#: ``+4`` selects the SRNT form; see `_encode_thumbnail_ack`.
SRNT_MISSING = 0   # +4=0, +8=count, u16 array from +12   (declared 14+2n)
SRNT_COMPLETE = 1  # +4=1, +8=0, no array                  (declared 14)
# The stale form shares +4=0 with MISSING and is selected by `stale`, because
# only +8 distinguishes them (-1 vs a count).

_spec(Magic.SRNT, "ThumbnailAck", [
    F("sequence", "u32", 0),
    F("status", "u32", 4, "0 = missing-block list, 1 = everything received"),
    F("blockCount", "i32", 8, "count, or -1 when the sequence did not match"),
    F("blocks", "u16[]:blockCount", 12, "indexes of blocks still missing"),
], note="CThumbnailTransaction::OnReceiveComplete @0x10003f30; three forms, "
        "declared 14+2n for a list and 14 for the two empty ones",
      custom="thumbnail_ack")

_spec(Magic.LPNT, "PolicyRequest", [
    F("context1", "u32", 0, "tagTNAIL_CONTEXT +1"),
    F("context3", "u32", 4, "tagTNAIL_CONTEXT +3"),
    F("context5", "u32", 8, "tagTNAIL_CONTEXT +5"),
    F("context6", "u32", 12, "tagTNAIL_CONTEXT +6"),
    F("context4", "u32", 16, "tagTNAIL_CONTEXT +4"),
], length=20,
      note="SendPolicyToMember @0x100044d0: v6[7..11] = ctx+1, +3, +5, +6, +4")

_spec(Magic.LANT, "ThumbnailFragment", [
    F("sequence", "u32", 0),
    F("frameNumber", "u32", 4),
    F("totalSize", "u32", 8),
    F("offset", "u32", 12, "fragmentIndex << 10"),
    F("fragmentLength", "u32", 16, "1024 except the last fragment"),
    F("data", "bytes:fragmentLength", 20),
], pad=1, note="SendThumbnail @0x100046c0; declared = len+21")

_spec(Magic.TRNT, "PolicyReply", [
    F("sequence", "u32", 0),
    F("policy", "u32", 4),
], length=8, note="SendPolicyReply @0x10004d90")

_spec(Magic.DENT, "ThumbnailEnd", [
    F("sequence", "u32", 0),
    F("frameNumber", "u32", 4),
    F("totalSize", "u32", 8),
], length=12, note="SendThumbnailEndPacket @0x10004e40")

# ---------------------------------------------------------------------------
# SubmitFile  (CSubmitFileTransaction / CSubmitFileClientTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.QRMS, "SubmitRequest", [
    F("submitGuidLow", "u32", 0),
    F("submitGuidMid", "u32", 4),
    F("submitGuidHigh", "u32", 8),
    F("submitGuidRest", "u32", 12),
    F("flags", "u32", 16, "tagSUBMIT_REQUEST +4"),
    F("quotaHigh", "u32", 20),
    F("quotaLow", "u32", 24),
    F("autoAccept", "u32", 28),
    F("fileName", "wstr_fixed:32", 32),
    F("targetName", "wstr_fixed:260", 96),
], length=616, note="SendReuestPacket @0x100031b0; 4+4 dwords then two UTF-16 fields")

_spec(Magic.RRMS, "SubmitRequestRet", [
    F("result", "u32", 0, "a3: 0 accepted, 1 rejected"),
    F("busy", "u32", 4, "a4"),
    F("full", "u32", 8, "a5"),
    F("quotaHigh", "u32", 12, "this+8"),
    F("quotaLow", "u32", 16, "this+9"),
    F("fileCount", "u32", 20, "this+10"),
], length=24, note="SendRequestRetPacket @0x10002780: v8[7..12]")

_spec(Magic.CCMS, "SubmitCancel", [
    F("guidLow", "u32", 0), F("guidMid", "u32", 4), F("guidHigh", "u32", 8),
    F("guidRest", "u32", 12), F("extra", "u32", 16, "this+15"),
], length=20, note="SendCancelPacket @0x100032d0: v5[7..11]")

_spec(Magic.RCMS, "SubmitCancelRet", [F("result", "u32", 0)], length=4,
      note="SendCancelRetPacket @0x10002850: v6[7] = a3")
_spec(Magic.ROMS, "SubmitCompleteRet", [F("result", "u32", 0)], length=4,
      note="SendCompleteRetPacket @0x10002900: v5[7] = a2")

_spec(Magic.KOMS, "SubmitCompleted", [
    F("guidLow", "u32", 0), F("guidMid", "u32", 4), F("guidHigh", "u32", 8),
    F("guidRest", "u32", 12),
    F("extra", "u32", 16, "this+15"),
    F("result", "u32", 20, "a2"),
    F("fileName", "wstr_fixed:32", 24, "this+64"),
], length=88,
      note="SendCompletedPacket @0x100033a0: v6[7..12], name at v6+13")

# ---------------------------------------------------------------------------
# Group  (LibGroup / LibGroupTeach plugin transactions)
# ---------------------------------------------------------------------------

_spec(Magic.PGIJ, "JoinGroup", [
    F("groupId", "u32", 0),
    F("clientId", "clientid", 4),
    F("memberId", "u32", 10),
    F("flags", "u32", 14),
    F("groupName", "wstr_fixed:33", 18),
    F("command", "u64", 84),
], length=92, note="SendJoinGroupPacket @0x10012810")

_spec(Magic.PGVL, "LeaveGroup", [
    F("memberId", "u32", 0),
    F("groupId", "u32", 4),
    F("groupName", "wstr_fixed:33", 8),
], length=74, note="SendLeaveGroupPacket @0x10012910")

_spec(Magic.PGNA, "GroupAnnounce", [
    F("groupId", "u32", 0, "this+30"),
    F("clientId", "clientid", 4, "this+25 / *(u16*)(this+52)"),
    F("memberId", "u32", 10, "this+4"),
    F("flags", "u32", 14, "bit0|bit2|bit1|bit4 from this+5/+6/+7/+8"),
    F("groupName", "wstr_fixed:33", 18, "this+36"),
    F("state1", "u32", 84, "this+28"),
    F("state2", "u32", 88, "this+29"),
], length=92, note="SendAnnouncePacket @0x100129f0")

_spec(Magic.PGKA, "AskGroupId", [F("memberId", "u32", 0)], length=4,
      note="SendAskGroupIdPacket @0x10011610")

_spec(Magic.PGSA, "GroupIdReply", [F("group", "bytes:150", 0)], length=150,
      note="SendGroupIdReply @0x10011470: qmemcpy(v6+7, a3, 150) — raw tagANSWERGROUPID")

# ---------------------------------------------------------------------------
# Policy  (CPolicyTransaction / CPolicyClientTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.DMCP, "PolicyCommand", [
    F("peerIp", "u32", 0),
    F("appPolicy", "u32", 4),
    F("webPolicy", "u32", 8),
    F("usbPolicy", "u32", 12),
    F("printPolicy", "u32", 16),
], length=20, note="SendPolicyCommand @0x10013380")

_spec(Magic.ATSP, "PolicyState", [
    F("senderIp", "u32", 0, "layer->GetIpAddress()"),
    F("appPolicy", "u32", 4, "this+10"),
    F("webPolicy", "u32", 8, "this+11"),
    F("usbPolicy", "u32", 12, "this+12"),
    F("printPolicy", "u32", 16, "this+13"),
], length=20, note="SendPolicyState @0x10013640")

# ---------------------------------------------------------------------------
# Application / WebSite
# ---------------------------------------------------------------------------

_spec(Magic.QRIP, "ProcRequest", [
    F("procId", "u32", 0, "process id to query; the address is the datagram target"),
], length=4, note="SendProcRequestPacket @0x10013d00: v6[7] = a3 (process id)")

_spec(Magic.LDIP, "ProcIdList", [
    F("peerIp", "u32", 0),
    F("count", "u32", 4),
    F("processIds", "u32[]:count", 8),
], pad=4, note="SendProcessIdList @0x100145d0; declared = 4*n+12")

_spec(Magic.TRIP, "ProcInfo", [
    F("senderIp", "u32", 0, "layer->GetIpAddress()"),
    F("peerIp", "u32", 4, "tagAPPLICATIONDATA +1"),
    F("length", "u32", 8, "zero-extended from the u16 length in tagAPPLICATIONDATA"),
    F("data", "bytes:length", 12),
], pad=1, note="SendProcessInfo @0x10014740; declared = len+13")

_spec(Magic.QRIW, "WebRequest", [
    F("webId", "u32", 0, "website id to query"),
], length=4, note="SendWebRequestPacket @0x10014f20: v6[7] = a3 (web id)")

_spec(Magic.LDIW, "WebIdList", [
    F("peerIp", "u32", 0),
    F("count", "u32", 4),
    F("webIds", "u32[]:count", 8),
], pad=4, note="SendWebIdList @0x10015640; declared = 4*n+12")

_spec(Magic.TRIW, "WebInfo", [
    F("senderIp", "u32", 0, "layer->GetIpAddress()"),
    F("peerIp", "u32", 4, "tagWEBSITEDATA +1"),
    F("length", "u32", 8),
    F("data", "bytes:length", 12),
], pad=1, note="SendWebInfo @0x100157b0; declared = len+13")

# ---------------------------------------------------------------------------
# AnswerSheet / Response / Whiteboard
# ---------------------------------------------------------------------------

_spec(Magic.NASA, "AnswerAnnounce", [
    F("senderIp", "u32", 0, "this+7"),
    F("state", "u32", 4, "this+6"),
    F("sequence", "u32", 8, "this+9"),
], length=12, note="SendAnnouncePacket @0x100174a0: v4[7..9]")

_spec(Magic.RFSA, "AnswerFragment", [
    F("channel", "u32", 0),
    F("answerIndex", "u32", 4),
    F("answerId", "u32", 8),
    F("totalSize", "u32", 12),
    F("fragmentLength", "u32", 16),
    F("blockIndex", "u32", 20),
    F("blockStart", "u32", 24),
    F("flags", "u16", 28, "tagANSWERDATA_STUDENT_SIDE +13"),
    F("totalBlocks", "u32", 30, "tagANSWERDATA_STUDENT_SIDE +3"),
    F("data", "bytes:fragmentLength", 34),
], pad=1, note="SendAnswer @0x10017620; declared = len+35")

_spec(Magic.TRSA, "AnswerFragmentRet", [
    F("channel", "u32", 0),
    F("blockIndex", "u32", 4),
    F("result", "u32", 8),
], length=12, note="SendAnswerFragRet @0x100166d0: v6[7..9] = tagANSWERFRAG_RET +0/+1/+2")

_spec(Magic.MSSA, "SubmitAnswer", [], length=0, note="SendSubmitCommand @0x10016860")

_spec(Magic.RAPR, "AskAnswerRet", [
    F("answerIndex", "u32", 0, "this+9"),
    F("answerId", "u32", 4, "this+10"),
    F("result", "u32", 8, "a3"),
], length=12, note="SendAskAnswerRetPacket @0x10018e30: v6[7..9]")

_spec(Magic.AAPR, "ResponseAnswer", [
    F("channel", "u32", 0),
    F("answerIndex", "u32", 4),
    F("answerId", "u32", 8),
    F("textLength", "u32", 12, "2*chars, excluding the NUL terminator"),
    F("text", "bytes:textLength", 16),
], pad=2,
      note="SendAnswer @0x10019580: v4[10] = 2*chars (NUL excluded), the copy "
           "then writes the NUL too, declared = 2*chars+18")

_spec(Magic.RABW, "AskCodrawRet", [
    F("peerId", "u32", 0, "this+16"),
    F("result", "u32", 4, "a3"),
], length=8, note="SendAskCodrawRetPacket @0x1001a480: v6[7]=this+16, v6[8]=a3")

_spec(Magic.DSBW, "Codraw", [
    F("peerId", "u32", 0, "this+16"),
    F("action", "u32", 4, "a3"),
], length=8, note="SendCodraw @0x1001a540: v6[7]=this+16, v6[8]=a3")

_spec(Magic.SABW, "SetCodrawRet", [
    F("peerId", "u32", 0, "this+12"),
    F("result", "u32", 4, "a2"),
], length=8, note="SendSetCodrawRetPacket @0x1001a9e0: v5[7]=this+12, v5[8]=a2")

_spec(Magic.DABW, "AskCodraw", [F("peerId", "u32", 0, "this+12")], length=4,
      note="CWhiteboardClientTransaction::AskCodraw @0x1001a930: v4[7]=this+12")

_spec(Magic.NABW, "WhiteboardAnnounce", [F("body", "bytes:88", 0)], length=88,
      note="UpdateAnnouncement @0x1001a3b0; 88-byte tagWHITEBOARD_ANNOUNCE copied verbatim")

_spec(Magic.NAPR, "ResponseAnnounce", [
    F("state", "u32", 0),
    F("answerIndex", "u32", 4),
    F("answerId", "u32", 8),
    F("sizeA", "u32", 12, "state==2 only"),
    F("sizeB", "u32", 16, "state==2 only"),
    F("progressA", "u32", 20, "state 3/4 only"),
    F("progressB", "u32", 24, "state 3/4 only"),
    F("flags", "u32", 28, "bit1 toggled"),
    F("count", "u32", 32, "state 4/5 only"),
    F("name", "wstr_fixed:34", 36, "state 4/5 only"),
], length=104, note="UpdateAnnouncement @0x10018a20; memset to 104 then filled")

# ---------------------------------------------------------------------------
# ConferenceCall  (CConferenceCallTransaction)
# ---------------------------------------------------------------------------

_spec(Magic.NACC, "ConferenceAnnounce", [
    F("state", "u32", 0, "this+18"),
    F("peerIp", "u32", 4, "this+16"),
    F("senderIp", "u32", 8, "layer->GetIpAddress()"),
    F("code", "u32", 12, "this+19"),
    F("flags", "u32", 16, "this+20"),
    F("count", "u32", 20, "this+21"),
    F("name", "wstr_fixed:32", 24, "this+88, wcsncpy of 32 wchars"),
], length=88, note="SendAnnouncePacket @0x1000ccc0")

_spec(Magic.DRCC, "ConferenceRespond", [
    F("peerIp", "u32", 0), F("action", "u32", 4),
], length=8, note="SendRespondPacket @0x1000cdb0")

_spec(Magic.TECC, "ConferenceExit", [F("peerIp", "u32", 0)], length=4,
      note="SendExitPacket @0x1000ce70")

# ---------------------------------------------------------------------------
# Block / QuizBlock  (CBlockSenderTransaction / CBlockRecverTransaction)
# ---------------------------------------------------------------------------

_BLOCK_FIELDS = [
    F("operation", "u32", 0, "1=data, 2=sync, 4=stop"),
    F("param4", "u32", 4, "StartSendBlock arg a2, stored at this+4, opaque"),
    F("targetIp", "u32", 8, "StartSendBlock arg a3; receiver requires this == its local IP"),
    F("param12", "u32", 12, "StartSendBlock arg a4, stored at this+6, opaque"),
    F("totalSize", "u32", 16, "blockCount = (totalSize + 1023) >> 10"),
    F("blockIndex", "u32", 20, "data only; never written for sync/stop"),
    F("sequence", "u32", 24, "this+11, incremented once per send round"),
    F("dataLength", "u32", 28, "data only; sync/stop write 0"),
    F("data", "bytes:dataLength", 32, "data only"),
]

_spec(Magic.KCLB, "Block", _BLOCK_FIELDS, pad=1,
      note="SendDataPacket @0x1000d930 / SendSyncPacket @0x1000da50 / SendStopPacket @0x1000db20; declared = len+33")

#: ``Src[256]`` in CBlockRecverTransaction::SendBlockRet bounds the bitmap.
BLOCK_RET_LIMIT = 256

_spec(Magic.TRKB, "BlockRet", [
    F("echo", "u32", 0, "request's sequence; sender ignores replies with echo < its sequence"),
    F("targetIp", "u32", 4, "request's payload+8, unused by the sender"),
    F("receivedBytes", "u32", 8, "receiver's byte accumulator, unused by the sender"),
    F("count", "i32", 12, "-1 when nothing has been received yet"),
    F("bitmap", "u32[]:count", 16, "missing block indexes"),
], note="SendBlockRet @0x1000dfd0; declared = 4*n+20, writes 4*n+16",
      custom="block_ret")

_spec(Magic.SCKB, "BlockClose", [
    F("targetIp", "u32", 0, "this+5, the same address KCLB carries at +8"),
], length=4, note="SendBlockClose @0x1000e120: v4[7] = this+5")

_spec(Magic.KLBQ, "QuizBlock", _BLOCK_FIELDS, pad=1,
      note="CQuizBlockSenderTransaction @0x1000e750/0x1000e870/0x1000e940; same 33-byte structure as KCLB")

_spec(Magic.TRBQ, "QuizBlockRet", [
    F("echo", "u32", 0),
    F("targetIp", "u32", 4),
    F("receivedBytes", "u32", 8),
    F("count", "i32", 12),
    F("bitmap", "u32[]:count", 16),
], note="SendBlockRet (quiz) @0x1000eda0; declared = 4*n+20, writes 4*n+16",
      custom="block_ret")

_spec(Magic.SCBQ, "QuizBlockClose", [
    F("targetIp", "u32", 0, "this+5"),
], length=4, note="SendBlockClose (quiz) @0x1000eef0: v4[7] = this+5")

# ---------------------------------------------------------------------------
# TestNet / QuizFile
# ---------------------------------------------------------------------------

_spec(Magic.TNCQ, "TestConnect", [
    F("localIp", "u32", 0, "this+8"),
    F("peerIp", "u32", 4, "this+9"),
    F("port", "u16", 8, "this+20 (u16)"),
], length=10,
      note="SendConnectPacket @0x1000f930: *(v4+28)=this+8, *(v4+32)=this+9, "
           "*(u16*)(v4+36)=*(u16*)(this+20)")

_spec(Magic.TRCQ, "TestConnectRet", [F("result", "u32", 0)], length=4,
      note="SendConnectRetPacket @0x1000f3f0")

_spec(Magic.NIPQ, "TestPing", [
    F("localIp", "u32", 0, "this+8"),
    F("peerIp", "u32", 4, "this+9"),
    F("port", "u16", 8, "this+20"),
    F("pingLength", "u32", 10, "this+267"),
    F("data", "bytes:pingLength", 14, "this+42, the ping payload"),
], pad=1, note="SendPingPacket @0x1000f9f0; declared = len+15")

_spec(Magic.TRPQ, "TestPingRet", [
    F("sequence", "u32", 0),
    F("length", "u32", 4),
    F("data", "bytes:length", 8),
], pad=1, note="SendPingRet @0x1000f1d0; declared = len+9")

_spec(Magic.TADQ, "QuizData", [
    F("sequence", "u32", 0),
    F("length", "u32", 4),
    F("data", "bytes:length", 8),
], pad=1, note="SendData @0x10010190; declared = len+9")

_spec(Magic.FCDQ, "QuizConfirm", [F("sequence", "u32", 0)], length=4,
      note="SendConfirm @0x100102a0")

_spec(Magic.TRDQ, "QuizDataRet", [
    F("targetIp", "u32", 0, "this+5"),
    F("blockStart", "u32", 10),
    F("count", "i32", 14, "-1 when nothing has been received yet"),
    F("bitmap", "u32[]:count", 18),
], note="SendQuizDataRetPacket @0x100107f0; declared = 4*n+22, writes 4*n+18",
      custom="quiz_data_ret")

#: name -> spec, for CLI/debug use.
BY_NAME: dict[str, MessageSpec] = {s.name: s for s in MESSAGE_SPECS.values()}


def fields_for(magic: int | Magic) -> tuple[Field, ...]:
    spec = MESSAGE_SPECS.get(Magic(int(magic)))
    if spec is None:
        raise ProtocolError(f"unknown magic 0x{int(magic):08X}")
    return spec.fields


# ---------------------------------------------------------------------------
# encode / decode
# ---------------------------------------------------------------------------

_SCALARS = {"u8": "B", "u16": "H", "u32": "I", "i32": "i", "u64": "Q"}


def _split(kind: str) -> tuple[str, str | None]:
    base, _, arg = kind.partition(":")
    return base, (arg or None)


def _write(w: Writer, kind: str, value, values: dict[str, object]) -> None:
    base, arg = _split(kind)
    if base in _SCALARS:
        w.raw(struct.pack("<" + _SCALARS[base], int(value)))
    elif base == "wstr":
        w.wstr(str(value))
    elif base == "wstr_fixed":
        w.wstr_fixed(str(value), int(arg or 0))
    elif base == "clientid":
        w.client_id(value if isinstance(value, ClientId) else ClientId(*value))
    elif base == "guid":
        w.guid(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)))
    elif base == "bytes":
        data = bytes(value)
        if arg is not None and arg.isdigit():
            if len(data) != int(arg):
                raise ProtocolError(f"field needs {arg} bytes, got {len(data)}")
        elif arg is not None:
            want = int(values.get(arg, -1))
            if want != len(data):
                raise ProtocolError(
                    f"length field {arg}={want} disagrees with {len(data)} bytes")
        w.raw(data)
    elif base == "rest":
        w.raw(bytes(value))
    else:
        raise ProtocolError(f"unknown field kind {kind!r}")


def _read(r: Reader, kind: str, values: dict[str, object]):
    base, arg = _split(kind)
    if base in _SCALARS:
        return struct.unpack("<" + _SCALARS[base], r.take(struct.calcsize(_SCALARS[base])))[0]
    if base == "wstr":
        return r.wstr()
    if base == "wstr_fixed":
        return r.wstr_fixed(int(arg or 0))
    if base == "clientid":
        return r.client_id()
    if base == "guid":
        return r.guid()
    if base == "bytes":
        if arg is not None and arg.isdigit():
            n = int(arg)
        elif arg is not None:
            n = int(values.get(arg, 0))
        else:
            n = r.remaining
        return r.take(n)
    if base == "rest":
        return r.rest()
    raise ProtocolError(f"unknown field kind {kind!r}")


def _count_for(spec: MessageSpec, kind: str, values: dict[str, object]) -> int:
    base, arg = _split(kind)
    if arg is None:
        raise ProtocolError(f"{spec.name}: array kind {kind!r} needs a count field")
    n = values.get(arg)
    if n is None:
        raise ProtocolError(f"{spec.name}: missing count field {arg!r}")
    return int(n)


# --- custom codecs ---------------------------------------------------------
#
# Three messages pack several values into a single dword, so they cannot be
# described field-by-field. Each entry returns the exact payload the native
# builder emits.

def _encode_announce_channel(v: dict[str, object]) -> bytes:
    """CFindTeacherTransaction::SendAnnounceChannel @0x10005a10.

    ``flags`` (payload+0) is ``locked | memberCount<<8 | nameChars<<17`` and is
    written *after* the name, because nameChars is only known then. The name
    starts at payload+8 and members follow its terminator. The builder then
    declares ``11 + 2*chars + 6*n`` bytes, i.e. one more than it wrote.
    """
    name = str(v["teacherName"])
    raw = name.encode("utf-16-le", "surrogatepass")
    chars = len(raw) // 2
    members = list(v.get("members") or ())
    count = int(v.get("memberCount", len(members)))
    if count != len(members):
        raise ProtocolError(
            f"memberCount={count} but {len(members)} member ids supplied")
    flags = (int(v.get("channel", 0)) & 0xFF) | ((count & 0xFF) << 8)
    if v.get("locked"):
        flags |= 1 << 16
    flags |= chars << 17
    if "flags" in v and int(v["flags"]) != flags:
        raise ProtocolError(
            f"AnnounceChannel: flags=0x{int(v['flags']):08X} disagrees with the "
            f"derived 0x{flags:08X} (channel/memberCount/locked/nameChars)")
    w = Writer()
    w.u32(flags).u32(int(v.get("teacherIp", 0))).raw(raw + b"\0\0")
    for m in members:
        w.client_id(m if isinstance(m, ClientId) else ClientId(*m))
    w.u8(0)  # the one declared-but-unwritten byte
    return w.bytes()


#: SendAnnounceAutoConnect declares an 84-byte payload but hands the socket
#: 112 bytes (0x10005d5c: `push 70h`). The extra 28 bytes carry whatever the
#: name's NUL terminator and the following object bytes happen to be, so the
#: bytes past +84 are written as zero here rather than truncated away.
#: CANC's declared payload (0x10005d50 writes 0x54 to header.length).
CANC_PAYLOAD = 84
#: Bytes left for the UTF-16 name and its NUL after the four leading dwords.
CANC_NAME_SPACE = CANC_PAYLOAD - 16


def _encode_announce_auto_connect(v: dict[str, object]) -> bytes:
    """CFindTeacherTransaction::SendAnnounceAutoConnect @0x10005c60.

    Writes ``flags`` (bit17+ = name chars), the teacher address, the interval,
    1, then the name at payload+16 and pads to the declared 84.

    ``0x10005d50`` stores ``0x54`` in the header length and ``0x10005d5c``
    pushes ``0x70`` to the socket send, so the datagram is 112 bytes total --
    the 28-byte header plus the 84-byte payload. The name copy is an unbounded
    do-while, so a name longer than 33 chars spills past the declared payload
    into whatever follows it; the encoder rejects that instead of reproducing
    the overrun.
    """
    name = str(v["teacherName"])
    raw = name.encode("utf-16-le", "surrogatepass")
    chars = len(raw) // 2
    flags = (int(v.get("channel", 0)) & 0xFF) | (chars << 17)
    if "flags" in v and int(v["flags"]) != flags:
        raise ProtocolError(
            f"AnnounceAutoConnect: flags=0x{int(v['flags']):08X} disagrees with "
            f"the derived 0x{flags:08X} (channel/nameChars)")
    body = raw + b"\0\0"
    if len(body) > CANC_NAME_SPACE:
        raise ProtocolError(
            f"AnnounceAutoConnect: name needs {len(body)}B, "
            f"declared payload leaves {CANC_NAME_SPACE}B")
    w = Writer()
    w.u32(flags).u32(int(v.get("teacherIp", 0))).u32(int(v.get("interval", 0)))
    w.u32(int(v.get("autoConnect", 1)))
    w.raw(body)
    w.pad_to(CANC_PAYLOAD)
    return w.bytes()


def _decode_announce_auto_connect(payload: bytes) -> dict[str, object]:
    r = Reader(payload)
    flags = r.u32()
    sender_id = r.u32()
    interval = r.u32()
    auto = r.u32()
    return {
        "flags": flags,
        "channel": flags & 0xFF,
        "locked": (flags >> 16) & 1,
        "nameChars": flags >> 17,
        "teacherIp": sender_id,
        "interval": interval,
        "autoConnect": auto,
        "teacherName": r.wstr_fixed(34),
    }


def _decode_announce_channel(payload: bytes) -> dict[str, object]:
    r = Reader(payload)
    flags = r.u32()
    sender_id = r.u32()
    name = r.wstr()
    count = (flags >> 8) & 0xFF
    members = [r.client_id() for _ in range(count)] if count else []
    return {
        "flags": flags,
        "channel": flags & 0xFF,
        "memberCount": count,
        "locked": (flags >> 16) & 1,
        "nameChars": flags >> 17,
        "teacherIp": sender_id,
        "teacherName": name,
        "members": members,
    }


def _encode_block_ret(v: dict[str, object]) -> bytes:
    """CBlockRecverTransaction::SendBlockRet @0x1000dfd0.

    ``count`` (payload+12) is the number of bitmap entries, or -1 when the
    receiver has not accepted any block yet; declared length is ``4*n + 20``
    while only ``4*n + 16`` bytes are written.
    """
    # Src[256] on the stack bounds the list; the native loop breaks at 256 and
    # v10[10] = v2, so the count is always the truncated length. It is -1 only
    # when the receiver has not accepted any block yet (this+9 == 0).
    bitmap = [int(i) for i in (v.get("bitmap") or ())][:BLOCK_RET_LIMIT]
    count = -1 if not bitmap else len(bitmap)
    if "count" in v and int(v["count"]) != count:
        raise ProtocolError(
            f"BlockRet.count must be {count} for {len(bitmap)} entries")
    w = Writer()
    w.u32(int(v.get("echo", 0)))
    w.u32(int(v.get("targetIp", 0)))
    w.u32(int(v.get("receivedBytes", 0)))
    w.u32(count & 0xFFFFFFFF)
    for idx in bitmap:
        w.u32(int(idx))
    w.u32(0)  # declared-but-unwritten dword
    return w.bytes()


def _decode_block_ret(payload: bytes) -> dict[str, object]:
    r = Reader(payload)
    out = {"echo": r.u32(), "targetIp": r.u32(), "receivedBytes": r.u32()}
    count = struct.unpack("<i", r.take(4))[0]
    out["count"] = count
    if count > BLOCK_RET_LIMIT:
        raise ProtocolError(
            f"BlockRet.count {count} exceeds the {BLOCK_RET_LIMIT}-entry buffer")
    out["bitmap"] = [r.u32() for _ in range(max(count, 0))]
    return out


def _encode_quiz_data_ret(v: dict[str, object]) -> bytes:
    """CQuizFileRecverTransaction::SendQuizDataRetPacket @0x100107f0."""
    # Src[256] on the stack bounds the list; the native loop breaks at 256 and
    # v10[10] = v2, so the count is always the truncated length. It is -1 only
    # when the receiver has not accepted any block yet (this+9 == 0).
    bitmap = [int(i) for i in (v.get("bitmap") or ())][:BLOCK_RET_LIMIT]
    count = -1 if not bitmap else len(bitmap)
    if "count" in v and int(v["count"]) != count:
        raise ProtocolError(
            f"BlockRet.count must be {count} for {len(bitmap)} entries")
    w = Writer()
    w.u32(int(v.get("targetIp", 0)))
    w.pad_to(10)
    w.u32(int(v.get("blockStart", 0)))
    w.u32(count & 0xFFFFFFFF)
    for idx in bitmap:
        w.u32(int(idx))
    w.u32(0)
    return w.bytes()


def _decode_quiz_data_ret(payload: bytes) -> dict[str, object]:
    r = Reader(payload)
    out = {"targetIp": r.u32()}
    r.take(6)
    out["blockStart"] = r.u32()
    count = struct.unpack("<i", r.take(4))[0]
    out["count"] = count
    if count > BLOCK_RET_LIMIT:
        raise ProtocolError(
            f"BlockRet.count {count} exceeds the {BLOCK_RET_LIMIT}-entry buffer")
    out["bitmap"] = [r.u32() for _ in range(max(count, 0))]
    return out


def _encode_thumbnail_ack(v: dict[str, object]) -> bytes:
    """CThumbnailTransaction::OnReceiveComplete @0x10003f30.

    The receiver answers a DENT in one of three forms:

    * the DENT sequence did not match -> ``+4=0, +8=-1``, no array (14 bytes)
    * every block arrived            -> ``+4=1, +8=0``,  no array (14 bytes)
    * some blocks are missing        -> ``+4=0, +8=n``, u16 array at +12

    The builder sizes the list form as ``14 + 2*n``; the native code writes
    ``12 + 2*n`` and leaves the last dword's high half unwritten, so the
    encoder zero-pads one u16 to match the declared length.
    """
    blocks = [int(b) & 0xFFFF for b in (v.get("blocks") or ())]
    status = int(v.get("status", SRNT_MISSING))
    if status == SRNT_COMPLETE:
        return struct.pack("<IIIH", int(v["sequence"]), 1, 0, 0)[:14]
    if not blocks and not v.get("stale") and "blockCount" not in v:
        # Nothing missing and no sequence mismatch: the native "all received"
        # form. A +4=0/+8=0 payload is one it never emits.
        return struct.pack("<IIIH", int(v["sequence"]), SRNT_COMPLETE, 0, 0)[:14]
    count = int(v.get("blockCount", -1 if not blocks and v.get("stale") else len(blocks)))
    w = Writer()
    w.u32(int(v["sequence"])).u32(status).i32(count)
    for b in blocks:
        w.u16(b)
    w.u16(0)  # declared 14+2*n, written 12+2*n
    return w.bytes()


def _decode_thumbnail_ack(payload: bytes) -> dict[str, object]:
    r = Reader(payload)
    out: dict[str, object] = {"sequence": r.u32(), "status": r.u32()}
    count = struct.unpack("<i", r.take(4))[0]
    out["blockCount"] = count
    # -1 means "the sequence did not match": there is no array to read.
    out["blocks"] = [r.u16() for _ in range(count)] if count > 0 else []
    return out


#: Names the custom codecs read that the declarative field table omits: the
#: values NANC/CANC pack into their flags dword, and SRNT's ``stale`` sentinel.
_CUSTOM_EXTRA: dict[str, frozenset[str]] = {
    # `flags` is a declared field but the codecs derive it; `nameChars`,
    # `locked`, `channel` and `memberCount` are what it expands to, and they
    # are what decode() returns, so they must be accepted back.
    "thumbnail_ack": frozenset({"stale", "blockCount", "blocks"}),
    "announce_channel": frozenset(
        {"flags", "channel", "locked", "memberCount", "nameChars"}),
    "announce_auto_connect": frozenset(
        {"flags", "channel", "locked", "nameChars"}),
    "block_ret": frozenset({"count", "bitmap"}),
    "quiz_data_ret": frozenset({"count", "bitmap", "blockStart"}),
}

#: Declared payload length of a custom message, computed from its decoded
#: body. Each is the formula the native builder stores into header.length;
#: a longer datagram is trailing padding the native receive path ignores.
_CUSTOM_LIMIT: dict[str, "Callable[[dict[str, object]], int | None]"] = {
    # 0x10005a10: 11 + 2*chars + 6*members (one byte of padding).
    "announce_channel": lambda d: (
        11 + 2 * len(str(d.get("teacherName", ""))) + 6 * len(d.get("members") or ())),
    # 0x10005d50 stores a fixed 84.
    "announce_auto_connect": lambda d: CANC_PAYLOAD,
    # 0x10003f30: 14 for the two arrayless forms, 14 + 2*n for the list form.
    "thumbnail_ack": lambda d: 14 + 2 * max(int(d.get("blockCount") or 0), 0),
    # 0x1000dfd0 / 0x1000eda0: 4*n + 20.
    "block_ret": lambda d: 4 * max(int(d.get("count") or 0), 0) + 20,
    # 0x100107f0: 4*n + 22.
    "quiz_data_ret": lambda d: 4 * max(int(d.get("count") or 0), 0) + 22,
}

_CUSTOM: dict[str, tuple] = {
    "thumbnail_ack": (_encode_thumbnail_ack, _decode_thumbnail_ack),
    "announce_auto_connect": (_encode_announce_auto_connect,
                              _decode_announce_auto_connect),
    "announce_channel": (_encode_announce_channel, _decode_announce_channel),
    "block_ret": (_encode_block_ret, _decode_block_ret),
    "quiz_data_ret": (_encode_quiz_data_ret, _decode_quiz_data_ret),
}


def _reject_unknown(spec: MessageSpec, values: dict[str, object]) -> None:
    """A misspelt field name would otherwise be sent as a silent default."""
    known = {f.name for f in spec.fields}
    # The custom codecs read a few names the field table does not declare.
    known |= _CUSTOM_EXTRA.get(spec.custom or "", frozenset())
    unknown = set(values) - known
    if unknown:
        raise ProtocolError(
            f"{spec.name}: unknown field(s) {', '.join(sorted(unknown))}")


def encode(magic: int | Magic, **values) -> bytes:
    """Encode a payload; returns exactly the declared payload length."""
    spec = MESSAGE_SPECS.get(Magic(int(magic)))
    if spec is None:
        raise ProtocolError(f"unknown magic 0x{int(magic):08X}")
    _reject_unknown(spec, values)
    if spec.custom is not None:
        return _CUSTOM[spec.custom][0](values)
    w = Writer()
    provided = dict(values)
    for fld in spec.fields:
        if fld.offset is not None:
            w.pad_to(fld.offset)
        kind = fld.kind
        if "[]" in kind:
            elem = kind.split("[", 1)[0]
            for item in list(provided.get(fld.name, ())):
                _write(w, elem, item, provided)
            continue
        if fld.name not in provided:
            raise ProtocolError(f"{spec.name}: missing field {fld.name!r}")
        _write(w, kind, provided[fld.name], provided)
    target = spec.fixed_length
    if target is not None:
        if len(w) > target:
            raise ProtocolError(
                f"{spec.name}: encoded {len(w)} bytes exceeds declared {target}")
        w.pad_to(target)
    elif spec.trailing_pad:
        w.raw(b"\0" * spec.trailing_pad)
    return w.bytes()


def decode(magic: int | Magic, payload: bytes) -> dict[str, object]:
    """Decode a payload into a field-name -> value mapping."""
    spec = MESSAGE_SPECS.get(Magic(int(magic)))
    if spec is None:
        raise ProtocolError(f"unknown magic 0x{int(magic):08X}")
    if spec.custom is not None:
        out = _CUSTOM[spec.custom][1](payload)
        # Custom codecs are variable-size, so their declared length is computed
        # from the decoded body; anything longer is padding or corruption.
        limit = _CUSTOM_LIMIT[spec.custom](out)
        if limit is not None and len(payload) > limit:
            raise ProtocolError(
                f"{spec.name}: payload {len(payload)}B, expected at most {limit}B")
        return out
    if spec.fixed_length is not None and len(payload) != spec.fixed_length:
        raise ProtocolError(
            f"{spec.name}: payload {len(payload)}B, declared {spec.fixed_length}B")
    r = Reader(payload)
    out: dict[str, object] = {}
    for fld in spec.fields:
        if fld.offset is not None:
            if fld.offset < r.offset:
                raise ProtocolError(f"{spec.name}.{fld.name}: overlapping offset")
            r.take(fld.offset - r.offset)
        kind = fld.kind
        if "[]" in kind:
            elem = kind.split("[", 1)[0]
            n = _count_for(spec, kind, out)
            unit = CLIENT_ID_SIZE if elem == "clientid" else 4
            if n < 0 or n * unit > r.remaining:
                raise ProtocolError(f"{spec.name}.{fld.name}: implausible count {n}")
            out[fld.name] = [_read(r, elem, out) for _ in range(n)]
        else:
            out[fld.name] = _read(r, kind, out)
    if spec.fixed_length is None and r.remaining > spec.trailing_pad:
        raise ProtocolError(
            f"{spec.name}: {r.remaining} trailing bytes, expected {spec.trailing_pad}")
    return out
