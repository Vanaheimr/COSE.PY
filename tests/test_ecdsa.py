# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""ECDSA and ECDH on all eight EC2 curves, against fixed values."""

from __future__ import annotations

import hashlib
import unittest

from vanaheimr_cose import CoseCurve, CoseError
from vanaheimr_cose.ecdsa import (
    ec2_decompress_y,
    ec2_ecdh_secret,
    ec2_is_on_curve,
    ec2_public_key_for,
    ecdsa_sign,
    ecdsa_verify,
)

EC2_CURVES = [curve for curve in CoseCurve if curve.is_ec2]

# RFC 6979, A.2.5 to A.2.7, message "sample": curve, hash, private key, r || s.
RFC_6979: list[tuple[CoseCurve, str, str, str]] = [
    (
        CoseCurve.P256,
        "sha256",
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c94"
        "2d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    ),
    (
        CoseCurve.P256,
        "sha384",
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f049"
        "1e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954",
    ),
    (
        CoseCurve.P256,
        "sha512",
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1a"
        "dbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
    ),
    (
        CoseCurve.P384,
        "sha256",
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e"
        "4c70a825f872c9ea60d2edf5",
        "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888"
        "e63355d92fa2b3c36d8fb2cdf3aa443fb107745bf4bd77cb3891674632068a10ca67e3d4"
        "5db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
    ),
    (
        CoseCurve.P384,
        "sha384",
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e"
        "4c70a825f872c9ea60d2edf5",
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a64815"
        "2e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526"
        "203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
    ),
    (
        CoseCurve.P384,
        "sha512",
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e"
        "4c70a825f872c9ea60d2edf5",
        "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35c"
        "c900056d7c99cd7882433709512c8cceee3890a84058ce1e22dbc2198f42323ce8aca913"
        "5329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5",
    ),
    (
        CoseCurve.P521,
        "sha256",
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb"
        "32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "01511bb4d675114fe266fc4372b87682baecc01d3cc62cf2303c92b3526012659d16876e"
        "25c7c1e57648f23b73564d67f61c6f14d527d54972810421e7d87589e1a7004a171143a8"
        "3163d6df460aaf61522695f207a58b95c0644d87e52aa1a347916e4f7a72930b1bc06dbe"
        "22ce3f58264afd23704cbb63b29b931f7de6c9d949a7ecfc",
    ),
    (
        CoseCurve.P521,
        "sha384",
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb"
        "32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "01ea842a0e17d2de4f92c15315c63ddf72685c18195c2bb95e572b9c5136ca4b4b576ad7"
        "12a52be9730627d16054ba40cc0b8d3ff035b12ae75168397f5d50c6745101f21a3cee06"
        "6e1961025fb048bd5fe2b7924d0cd797babe0a83b66f1e35eeaf5fde143fa85dc394a7de"
        "e766523393784484bdf3e00114a1c857cde1aa203db65d61",
    ),
    (
        CoseCurve.P521,
        "sha512",
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb"
        "32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1"
        "ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa00617cce7cf5"
        "064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723"
        "d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a",
    ),
]

# The RFC has no other curves. These come from the pure-Python ECDSA that this
# package had before it used OpenSSL, so two implementations agree on them.
OTHER_CURVES: list[tuple[CoseCurve, str, str, str]] = [
    (
        CoseCurve.SECP256K1,
        "sha256",
        "80a564e87a5a293a629442f470407b9340346597f157549847b2b05214d0817c",
        "9246792750c9724f90b37077937700c0a54563e1b68c70a733caaa3daed214742ea949bb"
        "f06186eb13cb83cdf18eddb8410f90a0d0ee89236832fa4bfa810b20",
    ),
    (
        CoseCurve.BRAINPOOL_P256R1,
        "sha256",
        "0c8160efa7e8242c881a175f8117733aa67e3a7cd0e0d596dc78576324dffb80",
        "3b5880b7ba4e469c4ea53cee84d7ec6c64a65769738dd40234abe7485e3e474c3276ef07"
        "261db9d45ca833a4fdc1bc9da4c3a37829a332df558f1abd5525ad99",
    ),
    (
        CoseCurve.BRAINPOOL_P320R1,
        "sha384",
        "46428b753135802a65dda52302972420a0f56a9c122c93f2c7b861040785477d440294c6"
        "4c6440d7",
        "95f762a02d451c746d6fdcc8da6b0dddaece5d228427f922aa4637e12f6d7642dd087973"
        "3b5fc928a61856d76b063e5b737a16c62eff21931ce54e7136a631df166a5cd3a0af00eb"
        "cdc71a20a9b53750",
    ),
    (
        CoseCurve.BRAINPOOL_P384R1,
        "sha384",
        "7402def9593465dbaaa02bf192c0917b3ee7f9837864ff77cf094649085df9164bf150d7"
        "8a366b3d1083c164aa6fb890",
        "09726b5f89f6ed99ba1674122408ecb32db0edb972b1fbee64ffeeb81e366b5310f16cd0"
        "ad1ed9b7f7212e2014f3a22872c974e9ef3dadc6544e44c7049345464de67932f19ae4c0"
        "ba19d012290f6d10d92f61ac1eb4a6e5fc7c33403c53ba68",
    ),
    (
        CoseCurve.BRAINPOOL_P512R1,
        "sha512",
        "542fdf2e9c02f9fb4cc30fb67b00b482980c53f57850e24d8d2e9a927a75de88a1f09416"
        "6237ed99735a6712d222a70109f978486522a5c08505ce1b737f7a0c",
        "0bcd082c8a0c1b887010aabc3c06fcb1e576452fce1c53cb8483c6cb5eb3e35fceb441ec"
        "0ae93f7967f914449112412ea038ce2f439dc82da339e5d135bc21c763bf85eec00d7823"
        "3d7d9fc606fa5928fe8ee3a1fa020d52b17d83f56d85fb6e81bb7202061bf19f636b201c"
        "51c636fe4d44ed7bc0e458532fe42ac146fbe6f7",
    ),
]


class EcdsaTests(unittest.TestCase):
    def test_deterministic_signatures(self) -> None:
        for curve, name, private, expected in RFC_6979 + OTHER_CURVES:
            with self.subTest(curve=curve.curve_name, hash=name):
                message_hash = hashlib.new(name, b"sample").digest()
                key = bytes.fromhex(private)
                signature = ecdsa_sign(curve, message_hash, key)
                self.assertEqual(signature.hex(), expected)
                public = ec2_public_key_for(curve, key)
                self.assertTrue(ecdsa_verify(curve, signature, message_hash, public))
                changed = signature[:-1] + bytes([signature[-1] ^ 1])
                self.assertFalse(ecdsa_verify(curve, changed, message_hash, public))

    def test_the_published_parameters_are_those_of_openssl(self) -> None:
        for curve in EC2_CURVES:
            with self.subTest(curve=curve.curve_name):
                params = curve.weierstrass_params
                assert params is not None
                size = curve.field_size
                x, y = params.gx.to_bytes(size, "big"), params.gy.to_bytes(size, "big")
                minus_y = (params.p - params.gy).to_bytes(size, "big")
                one = (1).to_bytes(size, "big")
                last = (params.n - 1).to_bytes(size, "big")
                self.assertEqual(ec2_public_key_for(curve, one), b"\x04" + x + y)
                self.assertEqual(ec2_public_key_for(curve, last), b"\x04" + x + minus_y)

    def test_private_scalars_outside_the_range_are_refused(self) -> None:
        for curve in EC2_CURVES:
            params = curve.weierstrass_params
            assert params is not None
            public = ec2_public_key_for(curve, b"\x01")
            for scalar in (0, params.n):
                with self.subTest(curve=curve.curve_name, scalar=scalar):
                    private = scalar.to_bytes(curve.order_size, "big")
                    with self.assertRaises(CoseError):
                        ecdsa_sign(curve, b"\x01" * 32, private)
                    with self.assertRaises(CoseError):
                        ec2_public_key_for(curve, private)
                    with self.assertRaises(CoseError):
                        ec2_ecdh_secret(curve, private, public)

    def test_high_s_is_accepted_and_values_outside_the_range_are_not(self) -> None:
        for curve in EC2_CURVES:
            with self.subTest(curve=curve.curve_name):
                params = curve.weierstrass_params
                assert params is not None
                size, message_hash = curve.order_size, b"\x07" * 32
                public = ec2_public_key_for(curve, b"\x02")
                signature = ecdsa_sign(curve, message_hash, b"\x02")
                r, s = signature[:size], signature[size:]
                other_s = (params.n - int.from_bytes(s, "big")).to_bytes(size, "big")
                zero, order = bytes(size), params.n.to_bytes(size, "big")
                self.assertTrue(ecdsa_verify(curve, r + other_s, message_hash, public))
                for wrong in (zero + s, r + zero, order + s, r + order):
                    self.assertFalse(ecdsa_verify(curve, wrong, message_hash, public))
                with self.assertRaises(CoseError):
                    ecdsa_verify(curve, signature[:-1], message_hash, public)

    def test_points_that_are_not_on_the_curve_are_refused(self) -> None:
        for curve in EC2_CURVES:
            public = ec2_public_key_for(curve, b"\x03")
            size = curve.field_size
            self.assertTrue(ec2_is_on_curve(curve, public))
            self.assertEqual(
                ec2_decompress_y(curve, public[1 : 1 + size], bool(public[-1] & 1)),
                public[1 + size :],
            )
            signature = ecdsa_sign(curve, b"\x07" * 32, b"\x03")
            off_curve = public[:-1] + bytes([public[-1] ^ 1])
            hybrid = bytes([6 + (public[-1] & 1)]) + public[1:]
            for point in (b"", b"\x00", off_curve, hybrid, public[:-1], public + b"\x00"):
                with self.subTest(curve=curve.curve_name, point=point[:2].hex()):
                    self.assertFalse(ec2_is_on_curve(curve, point))
                    self.assertFalse(ecdsa_verify(curve, signature, b"\x07" * 32, point))
                    with self.assertRaises(CoseError):
                        ec2_ecdh_secret(curve, b"\x03", point)

    def test_ecdh_agrees_and_keeps_leading_zeroes(self) -> None:
        for curve in EC2_CURVES:
            with self.subTest(curve=curve.curve_name):
                peer = ec2_public_key_for(curve, b"\x05")
                scalar = next(
                    value
                    for value in range(1, 5000)
                    if ec2_public_key_for(curve, (5 * value).to_bytes(4, "big"))[1] == 0
                )
                secret = ec2_ecdh_secret(curve, scalar.to_bytes(4, "big"), peer)
                self.assertEqual(len(secret), curve.field_size)
                self.assertEqual(secret[0], 0)
                public = ec2_public_key_for(curve, scalar.to_bytes(4, "big"))
                self.assertEqual(secret, ec2_ecdh_secret(curve, b"\x05", public))

    def test_a_hash_of_another_length_is_refused(self) -> None:
        public = ec2_public_key_for(CoseCurve.P256, b"\x01")
        for length in (0, 20, 33):
            with self.subTest(length=length):
                with self.assertRaises(CoseError):
                    ecdsa_sign(CoseCurve.P256, bytes(length), b"\x01")
                with self.assertRaises(CoseError):
                    ecdsa_verify(CoseCurve.P256, bytes(64), bytes(length), public)


if __name__ == "__main__":
    unittest.main()
