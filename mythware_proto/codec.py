"""Primitive value codecs used by the payload structures.

The native code is 32-bit MSVC: `int`/`unsigned`/`DWORD` are 4 bytes
little-endian, `WORD` is 2 bytes, `QWORD` is 8 bytes. Strings are UTF-16LE
and NUL-terminated; `ClientId` is the 6-byte `tagCLIENTID` (u32 + u16).
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass

from .constants import ProtocolError

#: `tagCLIENTID`: a u32 and a u16, packed (see CFindTeacherTransaction::AddUnconnectedMember).
CLIENT_ID_SIZE = 6


class Reader:
    """Cursor over a payload buffer."""

    __slots__ = ("_buf", "_off")

    def __init__(self, buf: bytes) -> None:
        self._buf = buf
        self._off = 0

    @property
    def offset(self) -> int:
        return self._off

    @property
    def remaining(self) -> int:
        return len(self._buf) - self._off

    def take(self, n: int) -> bytes:
        if n < 0:
            raise ProtocolError(f"negative length {n}")
        if self._off + n > len(self._buf):
            raise ProtocolError(
                f"payload underflow: need {n} at {self._off}, have {self.remaining}")
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def guid(self) -> uuid.UUID:
        return uuid.UUID(bytes_le=self.take(16))

    def client_id(self) -> "ClientId":
        return ClientId.from_bytes(self.take(CLIENT_ID_SIZE))

    def wstr(self) -> str:
        """Read a NUL-terminated UTF-16LE string."""
        start = self._off
        buf = self._buf
        i = start
        while True:
            if i + 2 > len(buf):
                raise ProtocolError(f"unterminated wide string at {start}")
            if buf[i] == 0 and buf[i + 1] == 0:
                text = buf[start:i].decode("utf-16-le", "surrogatepass")
                self._off = i + 2
                return text
            i += 2

    def wstr_fixed(self, chars: int) -> str:
        """Read a fixed-capacity NUL-padded UTF-16LE string field."""
        raw = self.take(chars * 2)
        end = 0
        while end + 1 < len(raw) and not (raw[end] == 0 and raw[end + 1] == 0):
            end += 2
        return raw[:end].decode("utf-16-le", "surrogatepass")

    def rest(self) -> bytes:
        return self.take(self.remaining)


class Writer:
    """Append-only payload builder."""

    __slots__ = ("_parts", "_len")

    def __init__(self) -> None:
        self._parts: list[bytes] = []
        self._len = 0

    def __len__(self) -> int:
        return self._len

    def _add(self, b: bytes) -> "Writer":
        self._parts.append(b)
        self._len += len(b)
        return self

    def u8(self, v: int) -> "Writer":
        return self._add(struct.pack("<B", v & 0xFF))

    def u16(self, v: int) -> "Writer":
        return self._add(struct.pack("<H", v & 0xFFFF))

    def u32(self, v: int) -> "Writer":
        return self._add(struct.pack("<I", v & 0xFFFFFFFF))

    def i32(self, v: int) -> "Writer":
        return self._add(struct.pack("<i", v))

    def u64(self, v: int) -> "Writer":
        return self._add(struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def guid(self, g: uuid.UUID) -> "Writer":
        return self._add(g.bytes_le)

    def client_id(self, cid: "ClientId") -> "Writer":
        return self._add(cid.to_bytes())

    def wstr(self, s: str) -> "Writer":
        return self._add(s.encode("utf-16-le", "surrogatepass") + b"\0\0")

    def wstr_fixed(self, s: str, chars: int) -> "Writer":
        """Write exactly `chars` UTF-16 code units, NUL terminated and padded."""
        limit = chars * 2
        raw = s.encode("utf-16-le", "surrogatepass")[:limit - 2] if limit >= 2 else b""
        return self._add(raw + b"\0" * (limit - len(raw)))

    def raw(self, b: bytes) -> "Writer":
        return self._add(b)

    def pad_to(self, offset: int) -> "Writer":
        if offset < self._len:
            raise ProtocolError(f"pad_to({offset}) behind cursor {self._len}")
        return self._add(b"\0" * (offset - self._len))

    def bytes(self) -> bytes:
        return b"".join(self._parts)


@dataclass(frozen=True, slots=True)
class ClientId:
    """`tagCLIENTID`: 4-byte value + 2-byte discriminator (6 bytes on the wire)."""

    value: int
    sub: int = 0

    def to_bytes(self) -> bytes:
        return struct.pack("<IH", self.value & 0xFFFFFFFF, self.sub & 0xFFFF)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "ClientId":
        if len(raw) != CLIENT_ID_SIZE:
            raise ProtocolError(f"ClientId needs 6 bytes, got {len(raw)}")
        value, sub = struct.unpack("<IH", raw)
        return cls(value, sub)

    def __str__(self) -> str:
        return f"{self.value:08X}:{self.sub:04X}"


#: Convenience aliases so callers can write `wstr("x")` / `read_wstr(buf)`.
def wstr(s: str) -> bytes:
    return s.encode("utf-16-le", "surrogatepass") + b"\0\0"


def read_wstr(buf: bytes, offset: int = 0) -> tuple[str, int]:
    r = Reader(buf)
    r.take(offset)
    text = r.wstr()
    return text, r.offset


class GUID:
    """Alias for `uuid.UUID` with explicit Windows byte-order helpers."""

    @staticmethod
    def from_le(raw: bytes) -> uuid.UUID:
        return uuid.UUID(bytes_le=raw)

    @staticmethod
    def to_le(g: uuid.UUID) -> bytes:
        return g.bytes_le

    @staticmethod
    def from_wire_string(s: str) -> uuid.UUID:
        return uuid.UUID(s)
