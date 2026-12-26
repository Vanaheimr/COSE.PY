# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Printing a key must never reveal its secret part."""

from __future__ import annotations

from dataclasses import fields, replace
import unittest

from vanaheimr_cose import CoseAlgorithm, CoseCurve, CoseKey
from vanaheimr_cose.recipient import AgreedRecipient
from vanaheimr_cose.rsa import RsaOtherPrime, RsaPrivateKey

SECRET = b"Z" * 32


class KeyReprTests(unittest.TestCase):
    def assert_hidden(self, value: object, *secrets: bytes) -> None:
        for text in (repr(value), str(value), f"{value}", "%r" % (value,), repr([value])):
            for secret in secrets:
                self.assertNotIn(repr(secret)[2:-1], text)

    def test_private_keys_of_every_type_hide_their_secret(self) -> None:
        keys = [
            CoseKey.from_private_scalar(CoseCurve.P256, SECRET),
            CoseKey.from_okp_private_key(CoseCurve.ED25519, SECRET),
            CoseKey.from_akp_seed(CoseAlgorithm.ML_DSA_44, SECRET),
            CoseKey.from_symmetric_key(SECRET),
        ]
        for key in keys:
            with self.subTest(key_type=key.key_type):
                self.assert_hidden(key, SECRET)
                self.assertIn("=<redacted>", repr(key))
                for public in (key.x, key.y, key.pub_key):
                    if public is not None:
                        self.assertIn(repr(public), repr(key))
        # An object that holds a key prints it through the same method.
        self.assert_hidden(AgreedRecipient(None, keys[-1]), SECRET)  # type: ignore[arg-type]

    def test_every_field_that_is_not_public_is_redacted(self) -> None:
        public = {
            "key_type",
            "key_identifier",
            "algorithm",
            "key_operations",
            "curve_id",
            "x",
            "y",
            "pub_key",
            "n",
            "e",
        }
        base = CoseKey.from_symmetric_key(SECRET)
        for item in fields(CoseKey):
            if item.name == "additional" or item.name in public:
                continue
            with self.subTest(field=item.name):
                key = replace(base, **{"k": None, item.name: b"Y" * 8})
                self.assert_hidden(key, b"Y" * 8)
                self.assertIn(f"{item.name}=<redacted>", repr(key))

    def test_an_unknown_parameter_shows_its_label_only(self) -> None:
        key = replace(
            CoseKey.from_symmetric_key(SECRET), additional=(("vendorSecret", b"Y" * 8),)
        )
        self.assert_hidden(key, b"Y" * 8)
        self.assertIn("'vendorSecret': <redacted>", repr(key))

    def test_rsa_private_keys_show_only_the_public_part(self) -> None:
        secrets = [bytes([letter]) * 8 for letter in b"ABCDEFGHI"]
        other = RsaOtherPrime(*secrets[:3])
        key = RsaPrivateKey(b"N" * 8, b"X" * 8, *secrets[3:], other=(other,))
        self.assert_hidden(other, *secrets)
        self.assert_hidden(key, *secrets)
        self.assertEqual(repr(key), "RsaPrivateKey(n=b'NNNNNNNN', e=b'XXXXXXXX')")


if __name__ == "__main__":
    unittest.main()
