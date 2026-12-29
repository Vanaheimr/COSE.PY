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
from typing import Any

from . import _cbor_core as core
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


class _Encoder(core.Encoder):
    tag_type = CborTag
    reject_duplicate_keys = True

    def write_extra(self, value: Any, out: bytearray, deterministic: bool) -> None:
        if value is CborUndefined:
            out.append(0xF7)
        elif isinstance(value, CborSimple):
            if type(value.value) is not int or not 0 <= value.value <= 255:
                raise CoseError("Invalid CBOR simple value!")
            if value.value < 24:
                out.append(0xE0 | value.value)
            else:
                out.extend((0xF8, value.value))
        elif isinstance(value, (bytearray, memoryview)):
            self.write(bytes(value), out, deterministic)
        elif isinstance(value, tuple):
            self.write(list(value), out, deterministic)
        elif isinstance(value, CborMap):
            self.write_map(value.entries, len(value.entries), out, deterministic)
        else:
            raise CoseError(f"Unsupported CBOR value type '{type(value).__name__}'!")


_encoder = _Encoder()


def _encode(value: Any, deterministic: bool) -> bytes:
    try:
        return _encoder.encode(value, deterministic)
    except core.WireError as exc:
        raise CoseError(str(exc)) from exc


def encode_preserve(value: Any) -> bytes:
    """Encode a CBOR value preserving map entry order (used for COSE envelopes and headers)."""
    return _encode(value, False)


def encode_deterministic(value: Any) -> bytes:
    """Encode a CBOR value using RFC 8949 Core Deterministic Encoding."""
    return _encode(value, True)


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


class _LenientDecoder(core.Reader):
    tag_type = CborTag
    preferred_heads = False
    allow_indefinite = True

    def read_map(self, count: int, depth: int, start: int) -> CborMap:
        return CborMap(tuple((self.item(depth), self.item(depth)) for _ in range(count)))

    def simple(self, ai: int, start: int) -> Any:
        if ai < 20:
            return CborSimple(ai)
        if ai == 23:
            return CborUndefined
        if ai == 24:
            value = self.take(1)[0]
            if value < 32:
                raise CoseError("Invalid 2-byte CBOR simple value below 32!")
            return CborSimple(value)
        if ai == 31:
            raise CoseError("Unexpected CBOR break stop code!")
        raise CoseError(f"Invalid CBOR major 7 AI {ai}!")

    def indefinite(self, major: int, depth: int) -> Any:
        # Chunks count against the same budget as regular items. Each text
        # chunk must be valid UTF-8 by itself, even at a code point boundary.
        buf = bytearray()
        items: list[Any] = []
        total = 0
        while self.pos < len(self.data):
            if self.data[self.pos] == 0xFF:
                self.pos += 1
                if major == 2:
                    return bytes(buf)
                if major == 3:
                    return "".join(items)
                if major == 4:
                    return items
                return CborMap(tuple(items))
            if major == 4:
                items.append(self.item(depth + 1))
            elif major == 5:
                items.append((self.item(depth + 1), self.item(depth + 1)))
            else:
                self.count_item()
                start = self.pos
                chunk_type, ai = divmod(self.take(1)[0], 32)
                if chunk_type != major or ai == 31:
                    raise CoseError("Expected a definite string chunk of the same type!")
                size = self.argument(ai, start)
                chunk = self.string(major, size, start, previous=total)
                total += size
                if isinstance(chunk, bytes):
                    buf.extend(chunk)
                else:
                    items.append(chunk)
        kind = ("byte string", "text string", "array", "map")[major - 2]
        raise CoseError(f"Unterminated indefinite {kind}!")


def decode_lenient(data: bytes | bytearray | memoryview, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS) -> Any:
    """Lenient RFC 8949 CBOR decoder enforcing message, string, depth and item limits."""
    raw = bytes(data)
    if len(raw) > limits.max_message_bytes:
        raise CoseError(
            f"COSE message size limit exceeded (maximum {limits.max_message_bytes})!"
        )
    dec = _LenientDecoder(memoryview(raw), limits.max_depth, limits.max_items, limits.max_string_bytes)
    try:
        val = dec.item()
    except core.WireError as exc:
        messages = {
            "TRUNCATED": "Unexpected end of CBOR input!",
            "STRING": f"COSE string size limit exceeded (maximum {limits.max_string_bytes})!",
            "ITEMS": f"COSE item count limit exceeded (maximum {limits.max_items})!",
            "DEPTH": f"COSE nesting depth limit exceeded (maximum {limits.max_depth})!",
            "UTF8": "Invalid UTF-8 in CBOR text string!",
        }
        raise CoseError(messages.get(exc.kind, str(exc))) from exc
    if dec.pos != len(raw):
        raise CoseError(
            f"Trailing bytes after CBOR data item ({len(raw) - dec.pos} byte(s) remaining)!"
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
