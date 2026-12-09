"""`Feature.dat` configuration store: single-DES/ECB container.

The file is a whole-file DES-ECB encryption (no IV, no padding — the length is
always a multiple of 8) of the structure below, which
``StudentMain.exe!sub_412380`` parses:

    offset  size  field
    0x00    4     magic   0x454C4350 ("PCLE")
    0x04    4     version 0x00020004
    0x08    4     count
    0x0C    260*count  { char name[256]; u32 value; }

The key is derived in ``sub_4134D0`` as ``k0^=k2`` and ``k1^=k3`` with the four
constants built by ``sub_413480``:

    k0 = 0x4E4149F5   k1 = 0x494E4E51   k2 = 1982   k3 = 2402

``sub_4134D0`` computes ``v8 = k1 ^ k3`` and ``v9 = k0 ^ k2`` and lays ``v8``
out first, so the key is::

    key = LE32(k1^k3) || LE32(k0^k2) = "3GNI" || "KNAN" = "3GNIKNAN"

Verified: decrypting the shipped `Feature.dat` yields magic `PCLE`, version
0x20004, 35 entries, and the whole file is consumed exactly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .constants import ProtocolError

#: DES key used for `Feature.dat` and `wkssettings2.dat`.
DES_KEY = b"3GNIKNAN"

FEATURE_MAGIC = 0x454C4350  # "PCLE"
FEATURE_VERSION = 0x00020004

#: Entry stride: 256-byte name + u32 value.
ENTRY_SIZE = 260
NAME_SIZE = 256

# ---------------------------------------------------------------------------
# DES (ECB, no padding)
# ---------------------------------------------------------------------------

_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13,
      14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
      24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
        59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6,
        61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56,
        34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_S = [
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


def _permute(value: int, table: list[int], width: int) -> int:
    out = 0
    for position in table:
        out = (out << 1) | ((value >> (width - position)) & 1)
    return out


def _key_schedule(key: bytes) -> list[int]:
    if len(key) != 8:
        raise ProtocolError(f"DES key must be 8 bytes, got {len(key)}")
    k = _permute(int.from_bytes(key, "big"), _PC1, 64)
    c, d = (k >> 28) & 0x0FFFFFFF, k & 0x0FFFFFFF
    schedule = []
    for shift in _SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        schedule.append(_permute((c << 28) | d, _PC2, 56))
    return schedule


def _feistel(right: int, subkey: int) -> int:
    x = _permute(right, _E, 32) ^ subkey
    out = 0
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six >> 4) & 2) | (six & 1)
        col = (six >> 1) & 0xF
        out = (out << 4) | _S[i][row][col]
    return _permute(out, _P, 32)


def _crypt_block(block: bytes, schedule: list[int], decrypt: bool) -> bytes:
    if len(block) != 8:
        raise ProtocolError(f"DES block must be 8 bytes, got {len(block)}")
    x = _permute(int.from_bytes(block, "big"), _IP, 64)
    left, right = (x >> 32) & 0xFFFFFFFF, x & 0xFFFFFFFF
    for subkey in (reversed(schedule) if decrypt else schedule):
        left, right = right, left ^ _feistel(right, subkey)
    return _permute((right << 32) | left, _FP, 64).to_bytes(8, "big")


def encrypt_blob(data: bytes, key: bytes = DES_KEY) -> bytes:
    """DES-ECB encrypt `data`; its length must be a multiple of 8."""
    if len(data) % 8:
        raise ProtocolError(f"DES-ECB input must be a multiple of 8, got {len(data)}")
    schedule = _key_schedule(key)
    return b"".join(_crypt_block(data[i:i + 8], schedule, False)
                    for i in range(0, len(data), 8))


def decrypt_blob(data: bytes, key: bytes = DES_KEY) -> bytes:
    """DES-ECB decrypt `data`; its length must be a multiple of 8."""
    if len(data) % 8:
        raise ProtocolError(f"DES-ECB input must be a multiple of 8, got {len(data)}")
    schedule = _key_schedule(key)
    return b"".join(_crypt_block(data[i:i + 8], schedule, True)
                    for i in range(0, len(data), 8))


# ---------------------------------------------------------------------------
# Feature.dat container
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class FeatureEntry:
    name: str
    value: int


@dataclass(slots=True)
class FeatureFile:
    version: int = FEATURE_VERSION
    entries: dict[str, int] = field(default_factory=dict)

    def get(self, name: str, default: int | None = None) -> int | None:
        return self.entries.get(name, default)

    def require(self, name: str) -> int:
        try:
            return self.entries[name]
        except KeyError:
            raise ProtocolError(f"Feature.dat has no {name!r} entry") from None

    def to_bytes(self, key: bytes = DES_KEY) -> bytes:
        """Serialise and DES-encrypt back into the on-disk container."""
        head = struct.pack("<III", FEATURE_MAGIC, self.version, len(self.entries))
        body = bytearray()
        for name, value in self.entries.items():
            if "\0" in name:
                # The name field is NUL-terminated, so an embedded NUL would be
                # truncated on the way back and the round trip would not hold.
                raise ProtocolError(f"entry name contains NUL: {name!r}")
            try:
                raw = name.encode("latin1")
            except UnicodeEncodeError:
                raise ProtocolError(
                    f"entry name is not representable in latin1: {name!r}") from None
            if len(raw) >= NAME_SIZE:
                raise ProtocolError(f"entry name too long: {name!r}")
            if not 0 <= value <= 0xFFFFFFFF:
                raise ProtocolError(f"entry {name!r} value out of u32 range: {value}")
            body += raw.ljust(NAME_SIZE, b"\0")
            body += struct.pack("<I", value)
        plain = head + bytes(body)
        # sub_413770 rounds the file up to a whole number of DES blocks before
        # encrypting (v8 = Length - (Length & 7) + 8); the 12-byte header plus
        # 260 bytes per entry is only 8-aligned when the count is odd.
        if len(plain) % 8:
            plain += b"\0" * (8 - len(plain) % 8)
        return encrypt_blob(plain, key)

    @classmethod
    def from_bytes(cls, data: bytes, key: bytes = DES_KEY) -> "FeatureFile":
        plain = decrypt_blob(data, key)
        if len(plain) < 12:
            raise ProtocolError("Feature.dat shorter than its header")
        magic, version, count = struct.unpack_from("<III", plain, 0)
        if magic != FEATURE_MAGIC:
            raise ProtocolError(
                f"bad Feature.dat magic 0x{magic:08X} (wrong key or not encrypted)")
        need = 12 + count * ENTRY_SIZE
        if len(plain) < need:
            raise ProtocolError(
                f"Feature.dat truncated: {len(plain)} < {need} for {count} entries")
        # sub_413770 rounds the file up to a whole DES block, so at most 7 bytes
        # of padding may follow the last entry; anything more is malformed.
        if len(plain) - need > 7:
            raise ProtocolError(
                f"Feature.dat has {len(plain) - need} trailing bytes after "
                f"{count} entries")
        entries: dict[str, int] = {}
        off = 12
        for _ in range(count):
            name = plain[off:off + NAME_SIZE].split(b"\0", 1)[0].decode("latin1")
            value = struct.unpack_from("<I", plain, off + NAME_SIZE)[0]
            entries[name] = value
            off += ENTRY_SIZE
        return cls(version=version, entries=entries)


def parse_feature_dat(path, key: bytes = DES_KEY) -> FeatureFile:
    with open(path, "rb") as fh:
        return FeatureFile.from_bytes(fh.read(), key)
