# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Wire behaviour of the standalone COSE profile, also run against its wheel."""

import unittest

from vanaheimr_cose import (
    CborMap, CborSimple, CborTag, CoseError, CoseParseLimits, CoseSign1,
    decode_lenient, encode_deterministic, encode_preserve,
)


class EnvelopeProfile(unittest.TestCase):
    def test_exact_protected_bytes(self):
        # The third header has a deliberately long encoding for algorithm -7.
        for value in ("8440a04040", "8441a0a04040", "8444a1013806a04040",
                      "8446a20441010126a04040"):
            wire = bytes.fromhex(value)
            with self.subTest(value=value):
                self.assertEqual(CoseSign1.parse_bytes(wire).to_bytes(), wire)

    def test_map_keys_keep_their_types_and_order(self):
        raw = bytes.fromhex("bff5000101ff")
        value = decode_lenient(raw)
        self.assertIsInstance(value, CborMap)
        self.assertIs(value.entries[0][0], True)
        self.assertIs(type(value.entries[1][0]), int)
        self.assertEqual(encode_preserve(value), bytes.fromhex("a2f5000101"))
        self.assertEqual(encode_deterministic(value), bytes.fromhex("a20101f500"))
        repeated = decode_lenient(bytes.fromhex("a20100180101"))
        self.assertEqual(encode_preserve(repeated), bytes.fromhex("a201000101"))
        with self.assertRaises(CoseError):
            encode_deterministic(repeated)

    def test_chunks_share_the_budget_and_decode_separately(self):
        wire = bytes.fromhex("7f62c2b56141ff")
        self.assertEqual(decode_lenient(wire, CoseParseLimits(max_items=3, max_string_bytes=3)), "µA")
        for limit in (CoseParseLimits(max_items=2), CoseParseLimits(max_string_bytes=2)):
            with self.assertRaises(CoseError):
                decode_lenient(wire, limit)
        for value in ("7f61c261b5ff", "5f5fffff", "7f40ff", "bf01ff", "9f01", "5f41", "7f"):
            with self.subTest(value=value), self.assertRaises(CoseError):
                decode_lenient(bytes.fromhex(value))

    def test_extra_types_and_boundary_errors(self):
        for value in ("e0", "f7", "f820", "f8ff"):
            wire = bytes.fromhex(value)
            self.assertEqual(encode_preserve(decode_lenient(wire)), wire)
        self.assertEqual(encode_preserve(CborTag(0, None)), bytes.fromhex("c0f6"))
        for item in (CborTag(-1, None), CborTag(2**64, None), CborSimple(256), CborSimple(-1)):
            with self.assertRaises(CoseError):
                encode_preserve(item)
