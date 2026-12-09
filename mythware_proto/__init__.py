"""Mythware / 极域课堂管理系统 V6.0 (2016 豪华版) protocol reimplementation.

Wire format, transaction layer and payload codecs reverse-engineered from
LibComLayer.dll (UDP transport + transaction/packet dispatch), LibBaseTrans.dll
(transaction & packet-handler implementations) and StudentMain.exe (session
bootstrap, configuration store).

See PROTOCOL.md for the evidence-backed specification.
"""

from .constants import (
    HEADER_SIZE,
    MAGIC_FILTER,
    Magic,
    TransactionGuid,
    ProtocolError,
)
from .framing import Packet, parse_packet, build_packet, parse_stream, iter_packets
from .codec import (
    Reader,
    Writer,
    wstr,
    read_wstr,
    ClientId,
    GUID,
)
from .messages import (
    MESSAGE_SPECS,
    MessageSpec,
    encode,
    decode,
    fields_for,
)
from .session import (
    TransactionHandler,
    PacketHandler,
    TransactionTable,
    PacketHandlerTable,
    TimeoutHeap,
    CommunicationLayer,
    UdpTransport,
    Session,
)
from .endpoints import (
    StudentEndpoint,
    TeacherEndpoint,
    ChannelRecord,
    ThumbnailUploader,
    BROADCAST,
)
from .actions import ACTIONS, Action, CommandBlock, describe
from .config import (
    DES_KEY,
    decrypt_blob,
    encrypt_blob,
    parse_feature_dat,
    FeatureFile,
    FeatureEntry,
)

__all__ = [
    "HEADER_SIZE",
    "MAGIC_FILTER",
    "Magic",
    "TransactionGuid",
    "ProtocolError",
    "Packet",
    "parse_packet",
    "build_packet",
    "parse_stream",
    "iter_packets",
    "Reader",
    "Writer",
    "wstr",
    "read_wstr",
    "ClientId",
    "GUID",
    "MESSAGE_SPECS",
    "MessageSpec",
    "encode",
    "decode",
    "fields_for",
    "TransactionHandler",
    "PacketHandler",
    "TransactionTable",
    "PacketHandlerTable",
    "TimeoutHeap",
    "CommunicationLayer",
    "UdpTransport",
    "Session",
    "StudentEndpoint",
    "TeacherEndpoint",
    "ChannelRecord",
    "ThumbnailUploader",
    "BROADCAST",
    "ACTIONS",
    "Action",
    "CommandBlock",
    "describe",
    "DES_KEY",
    "decrypt_blob",
    "encrypt_blob",
    "parse_feature_dat",
    "FeatureFile",
    "FeatureEntry",
]
