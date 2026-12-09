"""``DMOC`` action codes, as decoded by ``StudentMain!sub_44A490``.

The wire payload of ``DMOC`` is opaque to the transaction layer: the 4-byte
``timeout``, a ``sequence``, a ``dataLength`` and then ``data``. The first
dword of ``data`` is the action code, and everything after it is that action's
arguments.

Two dispatch tables exist in the binary:

* ``sub_44A490`` (0x44A490) handles the *session* commands — this table.
* ``sub_44CA70`` (0x44CA70) handles the screen-broadcast / remote-control
  block, which arrives inside the ``LibProjector`` TCP stream rather than here.

Evidence for each row is the ``case`` label in ``sub_44A490`` plus the call it
makes. ``sub_44A0E0`` is the power helper: ``(mode, flags)`` where mode 0/1/2/3
means "exit the shell", "kill every window", "log off" and "restart the
machine", and the second argument is the ``-f``/``-nf`` + ``-b``/``-nb`` pair
passed to the shipped ``Shutdown.exe``.

Codes the binary does not handle are listed in :data:`UNKNOWN` so the client
can log them instead of silently ignoring them.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Action:
    """One ``DMOC`` action code."""

    code: int
    name: str
    summary: str
    #: True when the native handler would shut the machine down or restart it.
    destructive: bool = False
    #: Number of leading u32 arguments the handler reads from ``data + 4``.
    arg_words: int = 0
    #: Byte offset of the UTF-16 message inside ``data`` (i.e. from the action
    #: dword), or 0 when the action carries no text.
    text_offset: int = 0


#: ``sub_44A490`` switch table. Codes are the low dword of the command block
#: with bit 28 masked off (the "no balloon" flag).
ACTIONS: dict[int, Action] = {
    0x00: Action(0x00, "SubmitStop", "stop the current submit/collect flow"),
    0x01: Action(0x01, "Unused", "handled by the outer switch only"),
    0x02: Action(0x02, "ShutdownOrRestart",
                  "power off (no balloon) or show the countdown balloon",
                  destructive=True, arg_words=3, text_offset=16),
    0x03: Action(0x03, "Volume", "set/mute the output volume", arg_words=3),
    0x05: Action(0x05, "SetConnectName",
                  "store Preferences\\ConnectName and show a balloon",
                  arg_words=1, text_offset=4),
    0x06: Action(0x06, "ScreenShare",
                  "enter the shared-screen layout, start the refresh timer",
                  arg_words=4),
    0x07: Action(0x07, "HideToolbar", "close the floating toolbar"),
    0x09: Action(0x09, "TransferLimits",
                  "store LimiteSize / LimiteNums", arg_words=2),
    0x0A: Action(0x0A, "LockScreenFlag",
                  "store Preferences\\Enablelockscreen", arg_words=1),
    0x0B: Action(0x0B, "UnlockPassword",
                  "store Preferences\\unlockscreen", arg_words=1),
    0x0D: Action(0x0D, "ExecProgram", "run a program block", arg_words=1),
    0x0E: Action(0x0E, "DesktopToggle", "switch desktop / keyboard hook"),
    0x0F: Action(0x0F, "ExecFile", "run a file with arguments", arg_words=3),
    0x10: Action(0x10, "LockScreen", "lock the workstation"),
    0x11: Action(0x11, "UnlockScreen", "release the lock", arg_words=1),
    0x12: Action(0x12, "KillChildProcess", "terminate the spawned process"),
    0x13: Action(0x13, "Shutdown", "power the machine off",
                  destructive=True, arg_words=3, text_offset=16),
    0x14: Action(0x14, "Restart", "restart the machine",
                  destructive=True, arg_words=3, text_offset=16),
    0x15: Action(0x15, "LogOff", "log the current user off", destructive=True),
    0x16: Action(0x16, "WebPolicy", "apply the website policy", arg_words=1),
    0x17: Action(0x17, "NetPolicy", "apply the five network policy words",
                  arg_words=5),
    0x18: Action(0x18, "ShellExecute", "open a path with ShellExecute", arg_words=2),
    0x19: Action(0x19, "ToolbarCommand", "forward to the toolbar object"),
    0x1A: Action(0x1A, "BalloonAndStop", "show a balloon, stop the broadcast",
                  arg_words=3),
    0x1B: Action(0x1B, "ConfigBlock", "apply a configuration block", arg_words=1),
    0x21: Action(0x21, "PolicyBlock", "apply a policy block", arg_words=1),
}

#: Codes with a documented name but no handler in this build.
UNKNOWN_HINT = {
    0x04: "no handler",
    0x08: "no handler",
    0x0C: "no handler",
    0x1C: "no handler",
    0x1D: "no handler",
    0x1E: "no handler",
    0x1F: "no handler",
    0x20: "no handler",
}


def describe(code: int) -> Action:
    """Look up an action code, inventing a placeholder when unknown."""
    known = ACTIONS.get(code)
    if known is not None:
        return known
    return Action(code, f"Unknown0x{code:02X}",
                  UNKNOWN_HINT.get(code, "not handled by this build"))


@dataclass(frozen=True, slots=True)
class CommandBlock:
    """A decoded ``DMOC`` payload.

    The wire form is ``timeout``, ``sequence``, ``dataLength``, ``data``; the
    action code is the first dword of ``data`` and the rest is its argument
    bytes.
    """

    timeout: int
    sequence: int
    action: int
    args: bytes

    @classmethod
    def parse(cls, payload: bytes) -> "CommandBlock":
        if len(payload) < 12:
            raise ValueError(f"command block shorter than 12 bytes: {len(payload)}")
        timeout, sequence, length = struct.unpack_from("<III", payload, 0)
        data = payload[12:12 + length]
        if len(data) < 4:
            return cls(timeout, sequence, -1, b"")
        return cls(timeout, sequence, struct.unpack_from("<I", data, 0)[0], data[4:])

    @property
    def info(self) -> Action:
        return describe(self.action)

    def message(self) -> str:
        """The action's UTF-16 message, or ``""`` when it carries none."""
        offset = self.info.text_offset
        if offset < 4:
            return ""
        return self.wstring(offset - 4)

    def words(self, count: int) -> list[int]:
        """Read up to ``count`` little-endian u32 arguments."""
        out = []
        for index in range(count):
            offset = index * 4
            if offset + 4 > len(self.args):
                break
            out.append(struct.unpack_from("<I", self.args, offset)[0])
        return out

    def wstring(self, offset: int = 0) -> str:
        """Read a NUL-terminated UTF-16LE string from the argument area.

        ``offset`` is relative to the start of ``args`` (the bytes after the
        action dword). :attr:`Action.text_offset` is measured from the action
        dword instead, so subtract one dword to use it here.
        """
        raw = self.args[offset:]
        end = 0
        while end + 1 < len(raw):
            if raw[end] == 0 and raw[end + 1] == 0:
                break
            end += 2
        return raw[:end].decode("utf-16-le", "replace")


def build(action: int, args: bytes = b"", *, timeout: int = 20000,
          sequence: int = 1) -> bytes:
    """Encode a ``DMOC`` payload (teacher side, used by tests and the demo)."""
    data = struct.pack("<I", action) + args
    return struct.pack("<III", timeout, sequence, len(data)) + data
