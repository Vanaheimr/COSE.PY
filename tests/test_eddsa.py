# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Ed25519 and Ed448 against RFC 8032 and against keys and signatures no signer makes."""

from __future__ import annotations

import unittest

from vanaheimr_cose import CoseCurve, CoseError
from vanaheimr_cose.eddsa import eddsa_public_key_for, eddsa_sign, eddsa_verify

EDDSA_CURVES = [CoseCurve.ED25519, CoseCurve.ED448]

# RFC 8032, 7.1 (tests 1 and 2) and 7.4 (blank and 1 octet):
# curve, private key, public key, message, signature.
RFC_8032: list[tuple[CoseCurve, str, str, str, str]] = [
    (
        CoseCurve.ED25519,
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb88215"
        "90a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        CoseCurve.ED25519,
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e4"
        "3e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        CoseCurve.ED448,
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3f"
        "cc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf12476"
        "9b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        "",
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f03"
        "4f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d"
        "345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d958"
        "08ff2e652600",
    ),
    (
        CoseCurve.ED448,
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5"
        "e8d2877c5e3bc397a659949ef8021e954e0a12274e",
        "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb"
        "00742802b8438ea4cb82169c235160627b4c3a9480",
        "03",
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143"
        "c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36"
        "bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d23444"
        "1cf807c03a00",
    ),
]

# Over the message "sample": what is odd about it, curve, verdict, public key, signature.
# The verdicts are those of RFC 8032 without the cofactor, apart from the keys of
# small order, which are always refused. "component" is a component of small order.
# OpenSSL alone would answer differently in several rows.
EDGE_CASES: list[tuple[str, CoseCurve, bool, str, str]] = [
    (
        "ordinary",
        CoseCurve.ED25519,
        True,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
        "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd60229944ac86"
        "ebc78aa8430a3c0e5ca1ea97919caa5b9b3b1cef362f156805e0fe03",
    ),
    (
        "component in R",
        CoseCurve.ED25519,
        False,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
        "e6ff0e4955925b2100e8ceebbd4ffe93e6fdfc71c226b33409a570d916254f72c5bc558c"
        "90425b2d9819d94eae055734a422bb068d851a10336acedc1f78a409",
    ),
    (
        "component in key",
        CoseCurve.ED25519,
        True,
        "b502ff3d92e31d8190b4aa4ea0414005167fad089c4de9dac8a2fc850fed4f58",
        "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd602287bf8edc"
        "040ddd40cd165a8607a4865be081548ba321f85893cc525881d47f07",
    ),
    (
        "key of small order",
        CoseCurve.ED25519,
        False,
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "000000000000000000000000000000000000000000000000000000000000008000000000"
        "00000000000000000000000000000000000000000000000000000000",
    ),
    (
        "key y = p + 1",
        CoseCurve.ED25519,
        False,
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd602202000000"
        "00000000000000000000000000000000000000000000000000000000",
    ),
    (
        "key x = 0 with sign",
        CoseCurve.ED25519,
        False,
        "0100000000000000000000000000000000000000000000000000000000000080",
        "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd602202000000"
        "00000000000000000000000000000000000000000000000000000000",
    ),
    (
        "component in key",
        CoseCurve.ED25519,
        False,
        "b502ff3d92e31d8190b4aa4ea0414005167fad089c4de9dac8a2fc850fed4f58",
        "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b167129c727fcb"
        "ccacc4cc3d9a8c721fc58c46429ca24c97882b1d20add252a2e7cd09",
    ),
    (
        "key of small order",
        CoseCurve.ED25519,
        False,
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc0500000000"
        "00000000000000000000000000000000000000000000000000000000",
    ),
    (
        "R is the neutral point",
        CoseCurve.ED25519,
        True,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
        "010000000000000000000000000000000000000000000000000000000000000038440f5f"
        "c74eaea2d76d2cccf1820844e75e7f3d5349c3ace97c2bbc79c5950e",
    ),
    (
        "s + L",
        CoseCurve.ED25519,
        False,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
        "b862409fb5c4c4123df2abf7462b88f041ad36dd6864ce872fd5472be363c5b1de0fb5f0"
        "bdb882e37d446ad3a8a446e1589018138d6fd73d19935a5c315af610",
    ),
    (
        "ordinary",
        CoseCurve.ED448,
        True,
        "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462"
        "a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
        "ed8693eacdfbeada6ba0cdd1beb2bcbb98302a3a8365650db8c4d88a726de3b7d74d8835"
        "a0d76e03b0c2865020d659b38d04d74a63e905ae8036bd638b9dfd04835ee46214674502"
        "25a8a4455d24e1a0b3052df2252caea996d7028c171b5c03bd76abea6d7a59b927ac201c"
        "84ed60361c00",
    ),
    (
        "component in R",
        CoseCurve.ED448,
        False,
        "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462"
        "a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
        "55555555555555555555555555555555555555555555555555555555a9aaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00df5d377c2a9c5095955b35cbb0cece"
        "60edb1b8fefb7fd026f1aba67c03dd0076df9f40308ffa9179e41aa67f0313f3e0a3efd4"
        "e4cd25a90400",
    ),
    (
        "component in key",
        CoseCurve.ED448,
        False,
        "1a4ff94096ea572f5b5896590e1b7ee0dd1bd5876c325c338f3b67f13a6af5cf7f01c4ce"
        "2a83459bdfcbcb67db3b35c7faac2fe15cd5515c80",
        "ed8693eacdfbeada6ba0cdd1beb2bcbb98302a3a8365650db8c4d88a726de3b7d74d8835"
        "a0d76e03b0c2865020d659b38d04d74a63e905ae807953b4d960033b1c8950a1991150e8"
        "d984930dc3595b4615486bda5ad751641aed1ccef3766b18232bcb69cec90905445d8b7d"
        "7b7601330900",
    ),
    (
        "key of small order",
        CoseCurve.ED448,
        False,
        "000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000080",
        "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000",
    ),
    (
        "key of small order",
        CoseCurve.ED448,
        False,
        "000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000080000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000",
    ),
    (
        "component in key",
        CoseCurve.ED448,
        True,
        "1a4ff94096ea572f5b5896590e1b7ee0dd1bd5876c325c338f3b67f13a6af5cf7f01c4ce"
        "2a83459bdfcbcb67db3b35c7faac2fe15cd5515c80",
        "3918e56df836e2325b4f0d5d2844d4b57294caa17ef9d8c0c15b8a7b22c30dc945d85704"
        "2fc0b79c971b02dea5334b1627e5cdace47790d400ccb306cd06fd715614c15314e3b679"
        "c8b4681324b45fd19afeaa37cbf8840b6447d07b43451ea012e0901057c35725eb902fa5"
        "e5eb63e11b00",
    ),
    (
        "R is the neutral point",
        CoseCurve.ED448,
        True,
        "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462"
        "a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
        "010000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000005eb72f52b44898384a0d05bf876e08"
        "cce58b7e52bd786c444596dda1fb13ced6bf1dd745212d1e519e2050dba4ea12c80129df"
        "1ea186fa1e00",
    ),
    (
        "s + L",
        CoseCurve.ED448,
        False,
        "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462"
        "a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
        "7f37acad3f0de2095c2b9766e834b7bb403c7a68d8c9842ffd46397b0ef578ca400ed079"
        "717e419475b88335b2bc73739c69fd903cdade7d804d079cd7fafcc45a0c3273038c9196"
        "76bd0a724dddf0c6f3ebcac61141a76c96ceefd6338257dc6bc24f492d4dbda287390a81"
        "d2a671ad5500",
    ),
]


class EddsaTests(unittest.TestCase):
    def test_rfc_8032(self) -> None:
        for curve, private, public, message, signature in RFC_8032:
            with self.subTest(curve=curve.curve_name, message=message):
                key, data = bytes.fromhex(private), bytes.fromhex(message)
                self.assertEqual(eddsa_public_key_for(curve, key).hex(), public)
                self.assertEqual(eddsa_sign(curve, data, key).hex(), signature)
                raw = bytes.fromhex(signature)
                self.assertTrue(eddsa_verify(curve, raw, data, bytes.fromhex(public)))
                self.assertFalse(eddsa_verify(curve, raw, data + b"x", bytes.fromhex(public)))

    def test_edge_cases(self) -> None:
        for name, curve, verdict, public, signature in EDGE_CASES:
            with self.subTest(curve=curve.curve_name, case=name, public=public[:8]):
                self.assertIs(
                    eddsa_verify(curve, bytes.fromhex(signature), b"sample", bytes.fromhex(public)),
                    verdict,
                )

    def test_wrong_lengths(self) -> None:
        for curve in EDDSA_CURVES:
            key = bytes(range(curve.field_size))
            public = eddsa_public_key_for(curve, key)
            signature = eddsa_sign(curve, b"", key)
            for wrong in (b"", key[:-1], key + b"\x00"):
                with self.subTest(curve=curve.curve_name, length=len(wrong)):
                    with self.assertRaises(CoseError):
                        eddsa_sign(curve, b"", wrong)
                    with self.assertRaises(CoseError):
                        eddsa_public_key_for(curve, wrong)
                    self.assertFalse(eddsa_verify(curve, signature, b"", wrong))
            for wrong in (public[:-1], public + b"\x00"):
                self.assertFalse(eddsa_verify(curve, signature, b"", wrong))
            for wrong in (b"", signature[:-1], signature + b"\x00"):
                with self.assertRaises(CoseError):
                    eddsa_verify(curve, wrong, b"", public)

    def test_other_curves_are_refused(self) -> None:
        for curve in (CoseCurve.P256, CoseCurve.X25519):
            with self.subTest(curve=curve.curve_name):
                with self.assertRaises(CoseError):
                    eddsa_sign(curve, b"", bytes(32))
                with self.assertRaises(CoseError):
                    eddsa_public_key_for(curve, bytes(32))
                with self.assertRaises(CoseError):
                    eddsa_verify(curve, bytes(64), b"", bytes(32))


if __name__ == "__main__":
    unittest.main()
