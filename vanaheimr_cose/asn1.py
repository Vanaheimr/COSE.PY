# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Strict ASN.1 DER reader for X.509 certificates (ITU-T X.690 / RFC 5280)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .errors import CoseError


class DerTag:
    BOOLEAN = 0x01
    INTEGER = 0x02
    BIT_STRING = 0x03
    OCTET_STRING = 0x04
    NULL = 0x05
    OBJECT_IDENTIFIER = 0x06
    UTF8_STRING = 0x0C
    PRINTABLE_STRING = 0x13
    TELETEX_STRING = 0x14
    IA5_STRING = 0x16
    UTC_TIME = 0x17
    GENERALIZED_TIME = 0x18
    UNIVERSAL_STRING = 0x1C
    BMP_STRING = 0x1E
    SEQUENCE = 0x30
    SET = 0x31


def context_tag(number: int) -> int:
    return 0xA0 | number


@dataclass(frozen=True)
class Asn1Node:
    tag: int
    content: bytes
    encoded: bytes


class DerCursor:
    def __init__(self, data: bytes, what: str) -> None:
        self.data = data
        self.length = len(data)
        self.what = what
        self.at = 0

    @property
    def at_end(self) -> bool:
        return self.at >= self.length

    def _fail(self, reason: str) -> CoseError:
        return CoseError(f"{self.what}: {reason}")

    def read(self, expected_tag: int | None = None) -> Asn1Node:
        start = self.at
        if self.at + 2 > self.length:
            raise self._fail(
                f"a DER record needs at least two octets, and only {self.length - self.at} remain"
            )
        tag_id = self.data[self.at]
        self.at += 1
        if (tag_id & 0x1F) == 0x1F:
            raise self._fail(
                "a DER identifier of more than one octet is not something a certificate contains"
            )
        if expected_tag is not None and tag_id != expected_tag:
            raise self._fail(f"expected DER tag 0x{expected_tag:02x}, found 0x{tag_id:02x}")

        first = self.data[self.at]
        self.at += 1
        if first == 0x80:
            raise self._fail("an indefinite length is BER, not DER")
        if first == 0xFF:
            raise self._fail("0xFF is not a valid DER length octet")
        if first < 0x80:
            rec_len = first
        else:
            count = first & 0x7F
            if count > 8:
                raise self._fail(f"DER length of {count} octets is too long")
            if self.at + count > self.length:
                raise self._fail("long-form DER length runs past end of data")
            if self.data[self.at] == 0x00:
                raise self._fail("DER length must not have a leading zero octet")
            rec_len = int.from_bytes(self.data[self.at : self.at + count], "big")
            self.at += count
            if rec_len < 0x80:
                raise self._fail(f"length {rec_len} must be encoded in short form")

        end = self.at + rec_len
        if end > self.length:
            raise self._fail(
                f"a record claims {rec_len} octets, and only {self.length - self.at} remain"
            )
        content = self.data[self.at : end]
        self.at = end
        return Asn1Node(tag=tag_id, content=content, encoded=self.data[start : self.at])

    def read_tag(self, expected_tag: int) -> Asn1Node:
        return self.read(expected_tag)

    def read_any(self) -> Asn1Node:
        return self.read(None)

    def peek_is(self, expected_tag: int) -> bool:
        return not self.at_end and self.data[self.at] == expected_tag

    def read_optional(self, expected_tag: int) -> Asn1Node | None:
        if self.peek_is(expected_tag):
            return self.read_tag(expected_tag)
        return None

    def expect_end(self) -> None:
        if not self.at_end:
            raise self._fail(
                f"{self.length - self.at} octets follow the structure and should not"
            )


def der_contents(node: Asn1Node, what: str) -> DerCursor:
    return DerCursor(node.content, what)


def der_integer(node: Asn1Node, what: str) -> int:
    b = node.content
    if not b:
        raise CoseError(f"{what}: DER INTEGER must not be empty")
    if len(b) > 1 and (
        (b[0] == 0x00 and (b[1] & 0x80) == 0) or (b[0] == 0xFF and (b[1] & 0x80) != 0)
    ):
        raise CoseError(f"{what}: DER INTEGER must be minimally encoded")
    return int.from_bytes(b, "big", signed=True)


def der_unsigned_integer(node: Asn1Node, what: str) -> bytes:
    val = der_integer(node, what)
    if val <= 0:
        raise CoseError(f"{what}: expected a positive DER INTEGER")
    b = node.content
    return b[1:] if b[0] == 0x00 else b


def der_bit_string_raw(node: Asn1Node, what: str) -> tuple[int, bytes]:
    c = node.content
    if not c:
        raise CoseError(f"{what}: DER BIT STRING needs at least its unused-bit count")
    unused = c[0]
    if unused > 7:
        raise CoseError(f"{what}: DER BIT STRING cannot have {unused} unused bits")
    if unused != 0 and len(c) == 1:
        raise CoseError(f"{what}: empty DER BIT STRING must declare 0 unused bits")
    if unused != 0:
        mask = (1 << unused) - 1
        if (c[-1] & mask) != 0:
            raise CoseError(f"{what}: unused bits in DER BIT STRING must be zero")
    return (unused, c[1:])


def der_bit_string(node: Asn1Node, what: str) -> bytes:
    unused, raw = der_bit_string_raw(node, what)
    if unused != 0:
        raise CoseError(f"{what}: expected octet-aligned BIT STRING, but {unused} bits are unused")
    return raw


def der_boolean(node: Asn1Node, what: str) -> bool:
    if len(node.content) != 1:
        raise CoseError(f"{what}: DER BOOLEAN must be 1 octet")
    if node.content[0] == 0x00:
        return False
    if node.content[0] == 0xFF:
        return True
    raise CoseError(
        f"{what}: DER BOOLEAN must be 0x00 or 0xFF, found 0x{node.content[0]:02x}"
    )


def der_oid(node: Asn1Node, what: str) -> str:
    b = node.content
    if not b:
        raise CoseError(f"{what}: DER OBJECT IDENTIFIER must not be empty")
    arcs: list[str] = []
    value = 0
    started = False
    for idx, octet in enumerate(b):
        if not started and octet == 0x80:
            raise CoseError(f"{what}: an arc of a DER OBJECT IDENTIFIER must be minimally encoded")
        started = True
        value = (value << 7) | (octet & 0x7F)
        if (octet & 0x80) != 0:
            if idx == len(b) - 1:
                raise CoseError(f"{what}: DER OBJECT IDENTIFIER ends in the middle of an arc")
            continue
        if not arcs:
            first = 0 if value < 40 else (1 if value < 80 else 2)
            arcs.append(str(first))
            arcs.append(str(value - first * 40))
        else:
            arcs.append(str(value))
        value = 0
        started = False
    return ".".join(arcs)


def der_string(node: Asn1Node, what: str) -> str:
    if node.tag in (DerTag.UTF8_STRING, DerTag.PRINTABLE_STRING, DerTag.IA5_STRING):
        try:
            return node.content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CoseError(f"{what}: content is not valid UTF-8") from exc
    if node.tag == DerTag.TELETEX_STRING:
        return node.content.decode("latin-1")
    if node.tag == DerTag.BMP_STRING:
        if len(node.content) % 2 != 0:
            raise CoseError(f"{what}: BMPString must have even byte length")
        try:
            return node.content.decode("utf-16-be")
        except UnicodeDecodeError as exc:
            raise CoseError(f"{what}: invalid UTF-16BE in BMPString") from exc
    if node.tag == DerTag.UNIVERSAL_STRING:
        if len(node.content) % 4 != 0:
            raise CoseError(f"{what}: UniversalString must have length divisible by 4")
        try:
            return node.content.decode("utf-32-be")
        except UnicodeDecodeError as exc:
            raise CoseError(f"{what}: invalid UTF-32BE in UniversalString") from exc
    raise CoseError(f"{what}: 0x{node.tag:02x} is not a string type an X.509 name may use")


def _days_in_month(year: int, month: int) -> int:
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    if month == 2:
        leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
        return 29 if leap else 28
    return 0


def _days_from_civil(year: int, month: int, day: int) -> int:
    y = year - (1 if month <= 2 else 0)
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146_097 + doe - 719_468


@dataclass(frozen=True, order=True)
class UtcTimestamp:
    """Validated UTC timestamp with second precision."""

    unix_seconds: int
    year: int
    month: int
    day: int
    hour: int
    minute: int
    second: int

    @classmethod
    def from_ymd_hms(
        cls,
        year: int,
        month: int,
        day: int,
        hour: int,
        minute: int,
        second: int,
    ) -> UtcTimestamp:
        if not (1 <= month <= 12 and 0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
            raise CoseError(
                f"Invalid UTC timestamp {year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z!"
            )
        max_day = _days_in_month(year, month)
        if not (1 <= day <= max_day):
            raise CoseError(f"Invalid calendar date {year:04d}-{month:02d}-{day:02d}!")
        secs = _days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
        return cls(secs, year, month, day, hour, minute, second)

    @classmethod
    def parse_iso8601(cls, text: str) -> UtcTimestamp:
        s = text.strip()
        if not s.endswith("Z"):
            raise CoseError(f"Expected UTC ISO-8601 timestamp ending in 'Z', got '{s}'!")
        main = s[:-1].split(".")[0]
        if (
            len(main) != 19
            or main[4] != "-"
            or main[7] != "-"
            or main[10] != "T"
            or main[13] != ":"
            or main[16] != ":"
        ):
            raise CoseError(f"Invalid ISO-8601 UTC timestamp '{s}'!")
        try:
            return cls.from_ymd_hms(
                int(main[0:4]),
                int(main[5:7]),
                int(main[8:10]),
                int(main[11:13]),
                int(main[14:16]),
                int(main[17:19]),
            )
        except ValueError as exc:
            raise CoseError(f"Invalid ISO-8601 UTC timestamp '{s}'!") from exc

    @classmethod
    def now(cls) -> UtcTimestamp:
        dt = datetime.now(timezone.utc)
        return cls.from_ymd_hms(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)

    def to_iso_string(self) -> str:
        return f"{self.year:04d}-{self.month:02d}-{self.day:02d}T{self.hour:02d}:{self.minute:02d}:{self.second:02d}Z"


def der_time(node: Asn1Node, what: str) -> UtcTimestamp:
    try:
        text = node.content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CoseError(f"{what}: non-ASCII time value") from exc
    if node.tag == DerTag.UTC_TIME:
        if len(text) != 13 or not text.endswith("Z") or not text[:12].isdigit():
            raise CoseError(
                f"{what}: '{text}' is not a DER UTCTime of the form YYMMDDHHMMSSZ"
            )
        yy = int(text[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        try:
            return UtcTimestamp.from_ymd_hms(
                year, int(text[2:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12])
            )
        except CoseError as exc:
            raise CoseError(f"{what}: '{text}' is not a valid UTC time") from exc
    if node.tag == DerTag.GENERALIZED_TIME:
        if len(text) != 15 or not text.endswith("Z") or not text[:14].isdigit():
            raise CoseError(
                f"{what}: '{text}' is not a DER GeneralizedTime of the form YYYYMMDDHHMMSSZ"
            )
        try:
            return UtcTimestamp.from_ymd_hms(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
            )
        except CoseError as exc:
            raise CoseError(f"{what}: '{text}' is not a valid UTC time") from exc
    raise CoseError(f"{what}: 0x{node.tag:02x} is not a DER time tag")
