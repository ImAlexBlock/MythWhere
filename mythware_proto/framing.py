"""Frame codec for the 28-byte Mythware packet header.

Wire layout (all little-endian, LibComLayer sub_10002180 validates it):

    offset  size  field
    0x00    4     magic       u32, four-char code
    0x04    4     version     u32, always 0x00010000
    0x08    4     length      u32, payload length (header excluded)
    0x0C    16    transaction GUID (Windows layout, raw bytes)
    0x1C    N     payload
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass
from typing import Iterator

from .constants import HEADER_SIZE, VERSION, Magic, ProtocolError

_HEADER = struct.Struct("<III16s")


@dataclass(frozen=True, slots=True)
class Packet:
    """A single decoded frame."""

    magic: int
    transaction: uuid.UUID
    payload: bytes
    version: int = VERSION

    @property
    def name(self) -> str:
        try:
            return Magic(self.magic).name
        except ValueError:
            return f"0x{self.magic:08X}"

    def __len__(self) -> int:
        return HEADER_SIZE + len(self.payload)

    def to_bytes(self) -> bytes:
        return _HEADER.pack(self.magic, self.version, len(self.payload),
                            self.transaction.bytes_le) + self.payload

    def __repr__(self) -> str:
        return (f"Packet({self.name}, tx={self.transaction}, "
                f"payload={len(self.payload)}B)")


def build_packet(magic: int | Magic, transaction: uuid.UUID | str,
                 payload: bytes = b"", version: int = VERSION) -> bytes:
    """Encode a full frame (header + payload).

    ``version`` exists so this path and :meth:`Packet.to_bytes` agree; every
    frame the native code builds uses the default 0x00010000.
    """
    tx = transaction if isinstance(transaction, uuid.UUID) else uuid.UUID(str(transaction))
    return _HEADER.pack(int(magic), version, len(payload), tx.bytes_le) + payload


def parse_packet(data: bytes) -> Packet:
    """Decode exactly one frame; raises ProtocolError on malformed input."""
    if len(data) < HEADER_SIZE:
        raise ProtocolError(f"frame shorter than header: {len(data)} < {HEADER_SIZE}")
    magic, version, length, raw_tx = _HEADER.unpack_from(data, 0)
    if version != VERSION:
        raise ProtocolError(f"bad version 0x{version:08X}, expected 0x{VERSION:08X}")
    total = HEADER_SIZE + length
    if len(data) < total:
        raise ProtocolError(f"truncated frame: have {len(data)}, need {total}")
    if len(data) > total:
        raise ProtocolError(f"trailing bytes: {len(data) - total}")
    return Packet(magic, uuid.UUID(bytes_le=raw_tx), data[HEADER_SIZE:total], version)


def parse_stream(data: bytes) -> list[Packet]:
    """Decode every frame in a buffer (UDP: normally exactly one)."""
    return list(iter_packets(data))


def iter_packets(data: bytes) -> Iterator[Packet]:
    """Yield frames from a concatenated buffer; raises on truncation."""
    off = 0
    end = len(data)
    while off < end:
        if end - off < HEADER_SIZE:
            raise ProtocolError(f"trailing partial header at {off}")
        magic, version, length, raw_tx = _HEADER.unpack_from(data, off)
        if version != VERSION:
            raise ProtocolError(f"bad version 0x{version:08X} at {off}")
        total = HEADER_SIZE + length
        if off + total > end:
            raise ProtocolError(f"truncated frame at {off}: need {total}, have {end - off}")
        yield Packet(magic, uuid.UUID(bytes_le=raw_tx),
                     data[off + HEADER_SIZE:off + total], version)
        off += total
