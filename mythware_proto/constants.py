"""Protocol constants: packet magics, transaction GUIDs, framing limits.

Every value here is taken from LibBaseTrans.dll / LibComLayer.dll /
StudentMain.exe; see PROTOCOL.md for the address evidence.
"""

from __future__ import annotations

import enum
import struct
import uuid


class ProtocolError(Exception):
    """Raised on malformed frames or payloads."""


#: Fixed header size: magic, version, length, transaction GUID.
HEADER_SIZE = 28

#: Hard receive-buffer limit of the transport (LibComLayer sub_10002980).
MAGIC_FILTER = 0x5A0

#: Constant `version` field in every frame (0x00010000).
VERSION = 0x00010000


def _magic(text: str) -> int:
    """Magic constants are little-endian u32 of their 4-char ASCII form."""
    raw = text.encode("ascii")
    if len(raw) != 4:
        raise ValueError(f"magic must be 4 chars: {text!r}")
    return struct.unpack("<I", raw)[0]


class Magic(enum.IntEnum):
    """Packet magic values, named after their wire bytes."""

    # --- FindTeacher -------------------------------------------------------
    PANC = _magic("PANC")  # ApplyChannel
    NANC = _magic("NANC")  # AnnounceChannel
    OONC = _magic("OONC")  # AnnounceOnlyOne
    CANC = _magic("CANC")  # AnnounceAutoConnect
    KACA = _magic("KACA")  # AskAccessible
    WACA = _magic("WACA")  # AnswerAccessible
    TFNC = _magic("TFNC")  # FightChannel
    TQNC = _magic("TQNC")  # QuitChannel
    NCTC = _magic("NCTC")  # CancelConnectToTeacher
    JRTC = _magic("JRTC")  # RejectConnectToStudent

    # --- Name --------------------------------------------------------------
    GCMN = _magic("GCMN")  # NameChange
    TRNR = _magic("TRNR")  # RenameRequestRet
    QRNR = _magic("QRNR")  # PassiveNameChange
    TRMN = _magic("TRMN")  # PassiveNameChangeRet

    # --- TeacherExit -------------------------------------------------------
    FNXT = _magic("FNXT")  # TeacherExit
    TRXT = _magic("TRXT")  # TeacherExitRet

    # --- Command -----------------------------------------------------------
    DMOC = _magic("DMOC")  # Command
    TRMC = _magic("TRMC")  # CommandRet
    DMCQ = _magic("DMCQ")  # QuizCommand
    TRMQ = _magic("TRMQ")  # QuizCommandRet
    DMCL = _magic("DMCL")  # LiteCommand

    # --- FileCollect -------------------------------------------------------
    NMCF = _magic("NMCF")  # CollectCommand
    PSCF = _magic("PSCF")  # StopCommand
    MTCF = _magic("MTCF")  # TransmitCommand
    VECF = _magic("VECF")  # CollectEvent
    TSCF = _magic("TSCF")  # CollectState

    # --- Thumbnail ---------------------------------------------------------
    SRNT = _magic("SRNT")  # StudentThumbnailData
    LPNT = _magic("LPNT")  # PolicyRequest
    LANT = _magic("LANT")  # ThumbnailFragment
    TRNT = _magic("TRNT")  # PolicyReply
    DENT = _magic("DENT")  # ThumbnailEnd

    # --- SubmitFile --------------------------------------------------------
    QRMS = _magic("QRMS")  # SubmitRequest
    RRMS = _magic("RRMS")  # SubmitRequestRet
    CCMS = _magic("CCMS")  # SubmitCancel
    RCMS = _magic("RCMS")  # SubmitCancelRet
    KOMS = _magic("KOMS")  # SubmitCompleted
    ROMS = _magic("ROMS")  # SubmitCompleteRet

    # --- Group -------------------------------------------------------------
    PGIJ = _magic("PGIJ")  # JoinGroup
    PGVL = _magic("PGVL")  # LeaveGroup
    PGNA = _magic("PGNA")  # GroupAnnounce
    PGKA = _magic("PGKA")  # AskGroupId
    PGSA = _magic("PGSA")  # GroupIdReply

    # --- Policy ------------------------------------------------------------
    DMCP = _magic("DMCP")  # PolicyCommand
    ATSP = _magic("ATSP")  # PolicyState

    # --- Application / WebSite --------------------------------------------
    QRIP = _magic("QRIP")  # ProcRequest
    LDIP = _magic("LDIP")  # ProcIdList
    TRIP = _magic("TRIP")  # ProcInfo
    QRIW = _magic("QRIW")  # WebRequest
    LDIW = _magic("LDIW")  # WebIdList
    TRIW = _magic("TRIW")  # WebInfo

    # --- AnswerSheet / Response / Whiteboard ------------------------------
    NASA = _magic("NASA")  # AnswerAnnounce
    RFSA = _magic("RFSA")  # AnswerFrag
    TRSA = _magic("TRSA")  # AnswerFragRet
    MSSA = _magic("MSSA")  # SubmitCommand
    RAPR = _magic("RAPR")  # AskAnswerRet
    AAPR = _magic("AAPR")  # ResponseAnswer
    RABW = _magic("RABW")  # AskCodrawRet
    DSBW = _magic("DSBW")  # Codraw
    SABW = _magic("SABW")  # SetCodrawRet
    DABW = _magic("DABW")  # AskCodraw
    NABW = _magic("NABW")  # WhiteboardAnnounce
    NAPR = _magic("NAPR")  # ResponseAnnounce

    # --- ConferenceCall ----------------------------------------------------
    NACC = _magic("NACC")  # Announce
    DRCC = _magic("DRCC")  # Respond
    TECC = _magic("TECC")  # Exit

    # --- Block / QuizBlock -------------------------------------------------
    KCLB = _magic("KCLB")  # Block data
    TRKB = _magic("TRKB")  # BlockRet
    SCKB = _magic("SCKB")  # BlockClose
    KLBQ = _magic("KLBQ")  # QuizBlock data
    TRBQ = _magic("TRBQ")  # QuizBlockRet
    SCBQ = _magic("SCBQ")  # QuizBlockClose

    # --- TestNet / QuizFile ------------------------------------------------
    TNCQ = _magic("TNCQ")  # Connect
    TRCQ = _magic("TRCQ")  # ConnectRet
    NIPQ = _magic("NIPQ")  # Ping
    TRPQ = _magic("TRPQ")  # PingRet
    TADQ = _magic("TADQ")  # QuizData
    FCDQ = _magic("FCDQ")  # QuizConfirm
    TRDQ = _magic("TRDQ")  # QuizDataRet


class TransactionGuid:
    """Transaction GUIDs as stored in the binaries (little-endian GUID layout)."""

    APPLICATION = uuid.UUID("8B9A0E84-D5C6-455C-8219-A2124E933DE8")
    WEBSITE = uuid.UUID("6C887804-DA45-4B8A-BBE8-3E1DFF3803EE")
    FIND_TEACHER = uuid.UUID("F96A6D19-5B29-46B9-AB95-8A143ECDDC26")
    NAME = uuid.UUID("92E4B166-9A3F-4A36-943A-3DA3BD976041")
    THUMBNAIL = uuid.UUID("BE8D3AAA-902B-4566-908E-A29526218540")
    EXTRA = uuid.UUID("7304FE70-97FA-4187-A98E-7BEEBE6475E0")

    # Plugin-supplied transactions.
    GROUP = uuid.UUID("443311AF-44A2-427C-B21D-8E0A0FFA0C07")
    GROUP_ALT = uuid.UUID("D97DFAF5-6538-4B83-8018-EF017C60F6A2")
    GROUP_TEACH = uuid.UUID("BEFEEAD9-3B2D-4427-8C09-90B630AEDBCC")
    GROUP_TEACH_ALT = uuid.UUID("7C16B80E-3987-4F48-84D5-247C4FE81F25")
    TEST_NET = uuid.UUID("6B05D769-4E30-4B48-B061-CE587B652359")
    TEST_NET_ALT = uuid.UUID("B2BC0E38-89C3-440F-A729-326B97C5D788")
    WHITEBOARD = uuid.UUID("E197454A-1C0A-4878-92B8-19802A8E97D3")
    RESPONSE = uuid.UUID("05AE28CB-264D-4E52-B6D9-429A649DD40E")
    FPS_VIEWER = uuid.UUID("8F32063E-09B8-41B9-8E72-B820155FDA09")


#: Default UDP port when Feature.dat has no `ComlayerPort` entry.
DEFAULT_PORT = 4705

#: Default group address, exactly as Feature.dat stores it (network byte order).
#: StudentMain!sub_5160F0 hard-codes the same value as its fallback:
#:   dword_571538 = inet_addr("224.50.50.42")
DEFAULT_ADDRESS_RAW = 0x2A3232E0

#: The same address in dotted form: the default multicast group.
DEFAULT_GROUP = "224.50.50.42"

#: Global broadcast address, used when the registry sets BroadcastMode = 1.
GLOBAL_BROADCAST = "255.255.255.255"
