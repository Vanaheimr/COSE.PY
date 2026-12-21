# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""String budgets shared by the COSE.TS, COSE.NET, COSE.PY and COSE.RS parsers."""

import unittest

from vanaheimr_cose import (
    CborTag, CoseEncrypt, CoseEncrypt0, CoseError, CoseKey, CoseMac, CoseMac0,
    CoseParseLimits, CoseSign, CoseSign1, DEFAULT_PARSE_LIMITS, decode_lenient, encode_preserve,
)


class StringLimitTests(unittest.TestCase):
    def test_exact_utf8_and_chunk_limits(self):
        for hex_value in (
            "8440a0440102030440",
            "8440a05f420102420304ff40",
            "8440a1182a64f09f8c8d4040",
            "8440a164f09f8c8d004040",
            "8440a1182a7f62c3a962c3a9ff4040",
            "8440a1182a82440102030444050607084040",
        ):
            with self.subTest(hex_value=hex_value):
                data = bytes.fromhex(hex_value)
                value = decode_lenient(data)
                for parse, source in ((CoseSign1.parse_bytes, data), (CoseSign1.parse_cbor, value)):
                    parse(source, CoseParseLimits(max_string_bytes=4))
                    with self.assertRaisesRegex(CoseError, "string size"):
                        parse(source, CoseParseLimits(max_string_bytes=3))

    def test_all_message_and_key_parsers(self):
        body = [b"", {}, b"abcd"]
        recipient = [b"", {}, b""]
        for cls, value in (
            (CoseSign1, body + [b""]),
            (CoseSign, body + [[[b"", {}, b""]]]),
            (CoseMac0, body + [b""]),
            (CoseMac, body + [b"", [recipient]]),
            (CoseEncrypt0, body),
            (CoseEncrypt, body + [[recipient]]),
            (CoseKey, {1: 4, -1: b"abcd"}),
        ):
            with self.subTest(cls=cls):
                for parse, source in ((cls.parse_cbor, value), (cls.parse_bytes, encode_preserve(value))):
                    parse(source, CoseParseLimits(max_string_bytes=4))
                    with self.assertRaisesRegex(CoseError, "string size"):
                        parse(source, CoseParseLimits(max_string_bytes=3))

    def test_zero_and_invalid_limits(self):
        for invalid in (-1, 0.1, True):
            with self.assertRaises(CoseError):
                CoseParseLimits(max_string_bytes=invalid)
        zero = CoseParseLimits(max_string_bytes=0)
        CoseSign1.parse_bytes(bytes.fromhex("8440a04040"), zero)
        for payload in (b"x", bytearray(b"x"), memoryview(b"x")):
            with self.assertRaisesRegex(CoseError, "string size"):
                CoseSign1.parse_cbor(CborTag(18, [b"", {}, payload, b""]), zero)

    def test_tree_and_wire_budgets(self):
        data = bytes.fromhex("8440a1182a014040")
        for field, exact in (("max_message_bytes", len(data)), ("max_depth", 2),
                             ("max_items", 7), ("max_signatures", 1)):
            for parse, value in ((CoseSign1.parse_bytes, data), (CoseSign1.parse_cbor, decode_lenient(data))):
                parse(value, CoseParseLimits(**{field: exact}))
                with self.assertRaises(CoseError):
                    parse(value, CoseParseLimits(**{field: exact - 1}))
        for invalid in ({"max_depth": 65}, {"max_items": -1}):
            with self.assertRaises(CoseError):
                CoseParseLimits(**invalid)
        for malformed in ("5f5f40ffff", "7f7f60ffff"):
            with self.assertRaises(CoseError):
                decode_lenient(bytes.fromhex(malformed))

    def test_larger_payload_requires_opt_in(self):
        self.assertEqual(DEFAULT_PARSE_LIMITS.max_string_bytes, 16 * 1024 * 1024)
        size = DEFAULT_PARSE_LIMITS.max_string_bytes + 1
        data = encode_preserve([b"", {}, bytes(size), b""])
        with self.assertRaisesRegex(CoseError, "string size"):
            CoseSign1.parse_bytes(data)
        CoseSign1.parse_bytes(data, CoseParseLimits(max_string_bytes=size))
