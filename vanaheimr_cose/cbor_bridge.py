# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""CBOR bridge for Vanaheimr COSE.

Provides two CBOR modes:
- Lenient decoding (`decode_lenient`) and order-preserving encoding (`encode_preserve`)
  for COSE envelopes and header buckets, preserving exact wire key order.
- RFC 8949 Core Deterministic Encoding (`encode_deterministic`) for RFC 9679
  COSE Key Thumbprints and payload canonicalization.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
import math
import struct
from typing import Any

from .errors import CoseError


@dataclass(frozen=True)
class CoseParseLimits:
    """Resource limits for parsing untrusted COSE messages."""

    max_message_bytes: int = 32 * 1024 * 1024
    max_depth: int = 64
    max_items: int = 65_536
    max_signatures: int = 64
    max_recipients: int = 128
    max_recipient_depth: int = 8
    # Appended to preserve the positional arguments of existing callers.
    max_string_bytes: int = 16 * 1024 * 1024

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value < 0:
                raise CoseError(f"{field.name} must be a non-negative integer!")
        if self.max_depth > 64:
            raise CoseError("max_depth cannot exceed 64 levels!")

    def check_string_size(self, size: int) -> None:
        if size > self.max_string_bytes:
            raise CoseError(
                f"COSE string size limit exceeded (maximum {self.max_string_bytes})!"
            )


DEFAULT_PARSE_LIMITS = CoseParseLimits()


@dataclass(frozen=True)
class CborTag:
    """A CBOR tagged data item (major type 6)."""

    number: int
    value: Any


@dataclass(frozen=True)
class CborMap:
    """Order-preserving CBOR map (major type 5) safe against Python bool/int key collisions."""

    entries: tuple[tuple[Any, Any], ...]

    @staticmethod
    def from_pairs(pairs: list[tuple[Any, Any]] | tuple[tuple[Any, Any], ...]) -> CborMap:
        return CborMap(tuple(pairs))


@dataclass(frozen=True)
class CborSimple:
    """A CBOR simple value (major type 7, other than bool/null/undefined)."""

    value: int


class _CborUndefinedType:
    """Singleton representing CBOR undefined (0xF7)."""

    def __repr__(self) -> str:
        return "CborUndefined"


CborUndefined = _CborUndefinedType()


def is_cbor_int(value: Any) -> bool:
    """True for CBOR integers (Python int excluding bool)."""
    return type(value) is int


def cbor_as_int(value: Any) -> int | None:
    return value if type(value) is int else None


def cbor_as_bytes(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def cbor_type_name(value: Any) -> str:
    if type(value) is bool:
        return "bool"
    if type(value) is int:
        return "int"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "bytes"
    if isinstance(value, str):
        return "text"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, (CborMap, dict)):
        return "map"
    if isinstance(value, CborTag):
        return "tag"
    if value is None:
        return "null"
    if value is CborUndefined:
        return "undefined"
    if isinstance(value, CborSimple):
        return "simple"
    if isinstance(value, float):
        return "float"
    return type(value).__name__


def _write_head(major: int, arg: int, out: bytearray) -> None:
    prefix = major << 5
    if arg < 24:
        out.append(prefix | arg)
    elif arg < 0x100:
        out.append(prefix | 24)
        out.append(arg)
    elif arg < 0x10000:
        out.append(prefix | 25)
        out.extend(arg.to_bytes(2, "big"))
    elif arg < 0x100000000:
        out.append(prefix | 26)
        out.extend(arg.to_bytes(4, "big"))
    elif arg < (1 << 64):
        out.append(prefix | 27)
        out.extend(arg.to_bytes(8, "big"))
    else:
        raise CoseError("CBOR argument exceeds uint64!")


def _encode_float(value: float, out: bytearray) -> None:
    if math.isnan(value):
        out.extend(b"\xf9\x7e\x00")
        return
    # Preserve -0.0 sign bit while picking shortest lossless IEEE-754 width.
    is_neg = math.copysign(1.0, value) < 0.0
    for marker, fmt in ((0xF9, ">e"), (0xFA, ">f"), (0xFB, ">d")):
        try:
            raw = struct.pack(fmt, value)
        except OverflowError:
            continue
        unpacked = struct.unpack(fmt, raw)[0]
        if unpacked == value and (math.copysign(1.0, unpacked) < 0.0) == is_neg:
            out.append(marker)
            out.extend(raw)
            return
    out.append(0xFB)
    out.extend(struct.pack(">d", value))


def _encode_into(value: Any, out: bytearray, deterministic: bool) -> None:
    if value is None:
        out.append(0xF6)
        return
    if value is CborUndefined:
        out.append(0xF7)
        return
    if type(value) is bool:
        out.append(0xF5 if value else 0xF4)
        return
    if type(value) is int:
        if value >= 0:
            if value < (1 << 64):
                _write_head(0, value, out)
                return
            size = (value.bit_length() + 7) // 8
            _write_head(6, 2, out)
            _write_head(2, size, out)
            out.extend(value.to_bytes(size, "big"))
            return
        mag = -1 - value
        if mag < (1 << 64):
            _write_head(1, mag, out)
            return
        size = (mag.bit_length() + 7) // 8
        _write_head(6, 3, out)
        _write_head(2, size, out)
        out.extend(mag.to_bytes(size, "big"))
        return
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        _write_head(2, len(raw), out)
        out.extend(raw)
        return
    if isinstance(value, str):
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CoseError(f"Invalid UTF-8 string: {exc}") from exc
        _write_head(3, len(raw), out)
        out.extend(raw)
        return
    if isinstance(value, (list, tuple)):
        _write_head(4, len(value), out)
        for item in value:
            _encode_into(item, out, deterministic)
        return
    if isinstance(value, CborMap):
        entries = value.entries
    elif isinstance(value, dict):
        entries = tuple(value.items())
    elif isinstance(value, CborTag):
        _write_head(6, value.number, out)
        _encode_into(value.value, out, deterministic)
        return
    elif isinstance(value, CborSimple):
        if value.value < 24:
            out.append(0xE0 | value.value)
        else:
            out.append(0xF8)
            out.append(value.value)
        return
    elif isinstance(value, float):
        _encode_float(value, out)
        return
    else:
        raise CoseError(f"Unsupported CBOR value type '{type(value).__name__}'!")

    _write_head(5, len(entries), out)
    if deterministic:
        encoded_pairs: list[tuple[bytes, bytes]] = []
        seen_keys: set[bytes] = set()
        for k, v in entries:
            kb = encode_deterministic(k)
            if kb in seen_keys:
                raise CoseError("Duplicate key in deterministic CBOR map!")
            seen_keys.add(kb)
            vb = encode_deterministic(v)
            encoded_pairs.append((kb, vb))
        encoded_pairs.sort(key=lambda pair: pair[0])
        for kb, vb in encoded_pairs:
            out.extend(kb)
            out.extend(vb)
    else:
        for k, v in entries:
            _encode_into(k, out, False)
            _encode_into(v, out, False)


def encode_preserve(value: Any) -> bytes:
    """Encode a CBOR value preserving map entry order (used for COSE envelopes and headers)."""
    out = bytearray()
    _encode_into(value, out, deterministic=False)
    return bytes(out)


def encode_deterministic(value: Any) -> bytes:
    """Encode a CBOR value using RFC 8949 Core Deterministic Encoding."""
    out = bytearray()
    _encode_into(value, out, deterministic=True)
    return bytes(out)


def check_cbor_limits(value: Any, limits: CoseParseLimits) -> None:
    """Bound traversal before measuring the exact re-encoded size."""
    items = 0
    minimum = 0

    def check_size(size: int) -> None:
        if size > limits.max_message_bytes:
            raise CoseError(f"COSE message size limit exceeded (maximum {limits.max_message_bytes})!")

    def count_string(size: int) -> None:
        nonlocal minimum
        limits.check_string_size(size)
        minimum += size
        check_size(minimum)

    def visit(item: Any, depth: int) -> None:
        nonlocal items, minimum
        minimum += 1
        check_size(minimum)
        items += 1
        if depth > limits.max_depth:
            raise CoseError(f"COSE nesting depth limit exceeded (maximum {limits.max_depth})!")
        if items > limits.max_items:
            raise CoseError(f"COSE item count limit exceeded (maximum {limits.max_items})!")
        if isinstance(item, (bytes, bytearray)):
            count_string(len(item))
        elif isinstance(item, memoryview):
            count_string(item.nbytes)
        elif isinstance(item, str):
            # Reject a clearly oversized string before encoding it.
            limits.check_string_size(len(item))
            try:
                count_string(len(item.encode("utf-8")))
            except UnicodeEncodeError as exc:
                raise CoseError("Invalid UTF-8 in CBOR text string!") from exc
        elif isinstance(item, CborTag):
            visit(item.value, depth + 1)
        elif isinstance(item, (list, tuple)):
            for child in item:
                visit(child, depth + 1)
        elif isinstance(item, (CborMap, dict)):
            entries = item.entries if isinstance(item, CborMap) else item.items()
            for key, child in entries:
                visit(key, depth + 1)
                visit(child, depth + 1)

    visit(value, 0)
    check_size(len(encode_preserve(value)))


class _LenientDecoder:
    def __init__(self, data: bytes, limits: CoseParseLimits) -> None:
        self.data = data
        self.length = len(data)
        self.pos = 0
        self.limits = limits
        self.items = 0

    def next_byte(self) -> int:
        if self.pos >= self.length:
            raise CoseError("Unexpected end of CBOR input!")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_slice(self, count: int) -> bytes:
        end = self.pos + count
        if count < 0 or end > self.length:
            raise CoseError("Unexpected end of CBOR input!")
        s = self.data[self.pos:end]
        self.pos = end
        return s

    def read_arg(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            return self.next_byte()
        if ai == 25:
            return int.from_bytes(self.read_slice(2), "big")
        if ai == 26:
            return int.from_bytes(self.read_slice(4), "big")
        if ai == 27:
            return int.from_bytes(self.read_slice(8), "big")
        raise CoseError(f"Invalid CBOR additional info {ai}!")

    def count_item(self) -> None:
        self.items += 1
        if self.items > self.limits.max_items:
            raise CoseError(
                f"COSE item count limit exceeded (maximum {self.limits.max_items})!"
            )

    def read_chunk(self, major: int, previous: int) -> bytes:
        self.count_item()
        initial = self.next_byte()
        if initial >> 5 != major or initial & 31 == 31:
            raise CoseError("Expected a definite string chunk of the same type!")
        size = self.read_arg(initial & 31)
        self.limits.check_string_size(previous + size)
        return self.read_slice(size)

    def read_item(self, depth: int) -> Any:
        if depth > self.limits.max_depth:
            raise CoseError(
                f"COSE nesting depth limit exceeded (maximum {self.limits.max_depth})!"
            )
        self.count_item()
        initial = self.next_byte()
        major = initial >> 5
        ai = initial & 0x1F

        if major == 0:
            return self.read_arg(ai)
        if major == 1:
            return -1 - self.read_arg(ai)
        if major == 2:
            if ai == 31:
                buf = bytearray()
                while True:
                    if self.pos >= self.length:
                        raise CoseError("Unterminated indefinite byte string!")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    buf.extend(self.read_chunk(2, len(buf)))
                return bytes(buf)
            size = self.read_arg(ai)
            self.limits.check_string_size(size)
            return self.read_slice(size)
        if major == 3:
            if ai == 31:
                parts: list[str] = []
                total = 0
                while True:
                    if self.pos >= self.length:
                        raise CoseError("Unterminated indefinite text string!")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    chunk = self.read_chunk(3, total)
                    total += len(chunk)
                    try:
                        parts.append(chunk.decode("utf-8"))
                    except UnicodeDecodeError as exc:
                        raise CoseError("Invalid UTF-8 in CBOR text chunk!") from exc
                return "".join(parts)
            size = self.read_arg(ai)
            self.limits.check_string_size(size)
            raw = self.read_slice(size)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CoseError("Invalid UTF-8 in CBOR text string!") from exc
        if major == 4:
            items: list[Any] = []
            if ai == 31:
                while True:
                    if self.pos >= self.length:
                        raise CoseError("Unterminated indefinite array!")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    items.append(self.read_item(depth + 1))
            else:
                count = self.read_arg(ai)
                if count > self.limits.max_items:
                    raise CoseError(
                        f"COSE item count limit exceeded (maximum {self.limits.max_items})!"
                    )
                for _ in range(count):
                    items.append(self.read_item(depth + 1))
            return items
        if major == 5:
            pairs: list[tuple[Any, Any]] = []
            if ai == 31:
                while True:
                    if self.pos >= self.length:
                        raise CoseError("Unterminated indefinite map!")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    k = self.read_item(depth + 1)
                    v = self.read_item(depth + 1)
                    pairs.append((k, v))
            else:
                count = self.read_arg(ai)
                if count * 2 > self.limits.max_items:
                    raise CoseError(
                        f"COSE item count limit exceeded (maximum {self.limits.max_items})!"
                    )
                for _ in range(count):
                    k = self.read_item(depth + 1)
                    v = self.read_item(depth + 1)
                    pairs.append((k, v))
            return CborMap(tuple(pairs))
        if major == 6:
            tag = self.read_arg(ai)
            inner = self.read_item(depth + 1)
            if tag == 2:
                if not isinstance(inner, bytes):
                    raise CoseError("CBOR tag 2 (bignum) must wrap a byte string!")
                return int.from_bytes(inner, "big")
            if tag == 3:
                if not isinstance(inner, bytes):
                    raise CoseError("CBOR tag 3 (negative bignum) must wrap a byte string!")
                return -1 - int.from_bytes(inner, "big")
            return CborTag(tag, inner)
        # major == 7
        if ai < 20:
            return CborSimple(ai)
        if ai == 20:
            return False
        if ai == 21:
            return True
        if ai == 22:
            return None
        if ai == 23:
            return CborUndefined
        if ai == 24:
            s = self.next_byte()
            if s < 32:
                raise CoseError("Invalid 2-byte CBOR simple value below 32!")
            return CborSimple(s)
        if ai == 25:
            return struct.unpack(">e", self.read_slice(2))[0]
        if ai == 26:
            return struct.unpack(">f", self.read_slice(4))[0]
        if ai == 27:
            return struct.unpack(">d", self.read_slice(8))[0]
        if ai == 31:
            raise CoseError("Unexpected CBOR break stop code!")
        raise CoseError(f"Invalid CBOR major 7 AI {ai}!")


def decode_lenient(data: bytes | bytearray | memoryview, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS) -> Any:
    """Lenient RFC 8949 CBOR decoder enforcing message, string, depth and item limits."""
    raw = bytes(data)
    if len(raw) > limits.max_message_bytes:
        raise CoseError(
            f"COSE message size limit exceeded (maximum {limits.max_message_bytes})!"
        )
    dec = _LenientDecoder(raw, limits)
    val = dec.read_item(0)
    if dec.pos != dec.length:
        raise CoseError(
            f"Trailing bytes after CBOR data item ({dec.length - dec.pos} byte(s) remaining)!"
        )
    return val


def canonicalize_payload(payload: bytes) -> bytes:
    """Rewrite payload in RFC 8949 Core Deterministic Encoding if it is one well-formed CBOR item."""
    try:
        val = decode_lenient(payload, DEFAULT_PARSE_LIMITS)
        return encode_deterministic(val)
    except CoseError:
        return bytes(payload)


def is_canonical_payload(payload: bytes) -> bool:
    """True if payload is one well-formed CBOR item equal byte-for-byte to its deterministic encoding."""
    try:
        val = decode_lenient(payload, DEFAULT_PARSE_LIMITS)
        return encode_deterministic(val) == bytes(payload)
    except CoseError:
        return False
