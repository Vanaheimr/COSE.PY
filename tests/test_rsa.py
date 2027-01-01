# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""RSA signatures with two and three primes, computed by OpenSSL."""

from __future__ import annotations

import builtins
from dataclasses import replace
import hashlib
import secrets
from typing import Any
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from vanaheimr_cose import CoseError, DigestAlgorithm, RsaOtherPrime, RsaPrivateKey, RsaScheme
from vanaheimr_cose.rsa import _as_quotient, _openssl_key, rsa_sign, rsa_verify

MESSAGE = b"1.10 kWh"

# Test keys of MCBORConformanceTests, vectors/cose-sign.json.
TWO_PRIMES = RsaPrivateKey(
    n=bytes.fromhex(
        "a9444b7f1ead3049f224c9b2d57c2f7ae79aae794e54011c152c4dba9f34536a799d0359"
        "d859e787b8b44daa781f76c55515eac686aac60e26100b10cf04f48135b64d2478126ebe"
        "7cf4f64c8761d018ec26ebf1c6dea8883d1a9debef915324ccbaa57757294225d805f335"
        "83129397bc7c33185993f778d24607c3f20d1d60b47a5c3974427bc23b0f3727ecb60729"
        "b579c8363bda8edf5537aa18c417a964f51b1ca8283f5836f4c95d48904850d1db6cf7fe"
        "62c7407831a9c4f3e216938c10a7bacc13ba5168f5e55966d8fa03b1089630e45b3e0005"
        "354544874eb045a26238354603e5e83bc28ad8f3478b4aec4310034ddc0974598f99b623"
        "394252c3"
    ),
    e=bytes.fromhex("010001"),
    d=bytes.fromhex(
        "12ae0b48e1994a5176cc11884f600f9b5830ed5d4cc41f853a5ef3cb0b23caaadef5f177"
        "3a559da41041b1aa84ec2ffed20783abda13c19cb11da722f93dba40022df6b07621ce9f"
        "ee09589f1477ba6fedabd3f11039e54e77b3d6c6c15effd6795385cc384dc0d38d5606c3"
        "9a8df3c4d493be4dcb20f5b81b388845db1210723bc6cd2c8a647a3acaf4204bd6fe9c5a"
        "8bf76d4394f84f7afec9a135fae4616d4507f223dcc57b9b7d0610815543ef3927767d52"
        "6eadae6ab1ae08c70da2ff659e4d479eae2023459dafa71bac715efb3660e3343d2fd6c3"
        "5cd5e58d0f08707d79e30486d4637b85c5e5f4321bd2ca332c64f9ee4293d6e382312bd2"
        "a944f535"
    ),
    p=bytes.fromhex(
        "eee7089de483a7f45b1351c4c6238040406775108b947e8f9a16f4da8267aa1a5ba0a8ff"
        "7318d470000ffdfffe1dcb5aa721771d7f3679c1339c0459105e686aedc02223e9537464"
        "77fa32a40c2c5dea680a5ecaa4dfc782f3310682f36746c293cc5ecc7f1b785d799cb0ec"
        "1be47c376eb6f51450eba975c73c4072f7f1d76d"
    ),
    q=bytes.fromhex(
        "b56174a7bc3cbe5844160b7060def835511c434a2350548b2fb7909acb93a2489e6d1575"
        "bda6a25322e562c60a1861a45852a02745ff474b5e3bd24cafa1a7d31df3ef3c84b3f0f8"
        "c70057d35d0a1fbaa68f56f43b6b04a111107e8b8c3cd19214e073c768fe78d07bbba024"
        "31c2cdffef9d7247c1298706140d76f7fb3e84ef"
    ),
    dp=bytes.fromhex(
        "47431939e7f931b75d177533aa1adaddcf984cbe23b4a6cff519d5edfc2a29fe74c886c0"
        "b4377adef1d5d361720eb7231269941b735fef8fa6f26a059b315e1a4f53199bf6b4932a"
        "88f353f9c53bd2c3e246fda19aeeb997a12d4590f8441d425b4e021523f130c5494a6927"
        "f4e601fb9305f6331a3441b74537fecd8c92523d"
    ),
    dq=bytes.fromhex(
        "02719cb3c1da83aa06c8d140a35d7db4a2322249f66dd7a5c46fd1b7f4343a048675ebcb"
        "19520c6fd85184e22c32a5e623f68107e66e89145fe1a874b60d1488c8a787baa60312a5"
        "17714ebd9f4c4a9f262d5a3b922d5ff3979a444a370a7ebc5c21a60db2c172f944218407"
        "d8cfca1cbfaabc667118d123e8d3419e17b980eb"
    ),
    q_inv=bytes.fromhex(
        "ec4899c7f2d27c94ffe9767b1b5d4f6577a4fe44a03891447954ba00ea3b5511fba8e580"
        "5a12720b77de322a0a565fc945011cef2d74526cb577d4b03c63d373cdea605c93cac2b6"
        "3f34e009a98997a5910636e83e553a28b58c076cc2873bebcb80179d9181a2246813abec"
        "758ee9c9488ecbf0b72fdc8cb8ec99919fdc005e"
    ),
)

THREE_PRIMES = RsaPrivateKey(
    n=bytes.fromhex(
        "bcb36284d8b8480ecd5173c3a45c735feac58571fada993ca377a1e0819304b82dafe070"
        "fd80803b4090422958205e01384ee6f7a24fd4fb9b914e8157bf28874d29b755e5e179bf"
        "7576b27dd8bb184bd1f5519d18fa98cccb53f782a378273280b5df3ebb5ef18d10f1c55c"
        "b5ef77accbd4674dbdf67b2ab49a406b31021e52532a5c3eb4fdac93ea122b3145933195"
        "c33f87f94d313d6cfd65e102a54bb5f111e208fabaf4a2b4bf11a5b9357495ef423b3871"
        "8c0efd59e1e4adc3450c4e3c406ef4aa78ce935a98c4aecdf27aed1f3971ced402a26481"
        "300d9562f4e14264770d9be4d1652ee4d046dd51658b61747c23406e02ca752d8683c5c7"
        "5eeba903"
    ),
    e=bytes.fromhex("010001"),
    d=bytes.fromhex(
        "3ca58ea95199d096e9481f63a6848c142cb934cd5029478ca4a10366cb5e3beb11cbefdf"
        "80a9f70c941089230e8ec087b5d82e0532a663b645e66a8bc96ec790ccacf69e65d694b1"
        "8308160fba434f68b6df184edc20f483812f7d86f6e25df7758ed38495c543af5193303f"
        "e02fd5059a0ff034f68c6ffad9d93d56a56c96ad1b6db544206e3befc36b248029b25a24"
        "92525be2809b98d360e55619b490443038cc5cf9adee12357aa9b5465331862a363317e8"
        "b2b56cecf239ad5e76e56febe1a285e53c06c9c1ab5988538734e23cd44f240f5b1ab2bf"
        "eb17e31b0fead63f4d2445ff22c0dd19c177777e724629507f2262e66204c4a93691778a"
        "7e330421"
    ),
    p=bytes.fromhex(
        "079aa5ea2806bf86f41f00afdd13cd547ad64b3e9bc86e7de108d7d7f4b5015749e145fc"
        "5aaaad00cbd140083154b1c9f7b561e6d8b07c34e156ec7ccfdbece64abaf76834221d80"
        "cb905cfb1a9701379a45244a7ff5"
    ),
    q=bytes.fromhex(
        "077e3cb613734832add09a392a27135a76c45c99095f25c578d1ec42d84b6cefad7a9697"
        "5bae84d04291809bb828d99803be4634e40be655d13c123103326f88d491ff2eb28786ec"
        "c31386db793ea981ee0f78eff0ad"
    ),
    dp=bytes.fromhex(
        "0294a7ae7a7b1fd14b54a2450d40c534e0a38dd1e7c8f446e072c1de56fc7f42029ee3c3"
        "ab79b55149daf062576ba913247078938203138456ddcb50e8b2790a075ec0ccaab4d152"
        "7ec3b5eabab1790647e32357ed69"
    ),
    dq=bytes.fromhex(
        "0200377df71ba57fc2e21d0c7eb1087df390e39909e39a566cb8c179e7ffdc0af42bf3e2"
        "5edcef221d64750f1fd1e8a8aaf738100f850df0847aa1f0ec859f3ace685dd7be5c6a2e"
        "f6b8541e6ef5c895a55804572dd1"
    ),
    q_inv=bytes.fromhex(
        "0531b5ea58ebcefd727d60b34fb58442e5e3ab2813ace337aaa42ac769a9294fcaa6f4a1"
        "d6bb413d2c405aba36e5bf05f6eb5ca775befd3917ca6c6afedb59da29a9ec3f4dd6db56"
        "33441465cf01654c66df2e5297e6"
    ),
    other=(
        RsaOtherPrime(
            r=bytes.fromhex(
                "034fd1f20cbe22ed6b924ff7c1c9e82402974866447e3fe1ac70ccd2f81cda5d23da0cc1"
                "c8b50407cfb6f0ad3f9c35b3f459fb8ce68cb6025bbd758e4f032154fcf1dc218a12e267"
                "c326d4cbe701ed76c27c05ac6253"
            ),
            d=bytes.fromhex(
                "013040f8ab6804a2cd6ae975d13ec3274122c761a40ce6a1f73f57d21226509b0245bb34"
                "43f1ea2b5f789870a4164c13738a6342d26e06d75bd2e700160cda86646beb82c1c93b24"
                "df9cecdaebe0fe36135f6cadcb6f"
            ),
            t=bytes.fromhex(
                "e792a46ff2bc4c7c0ca3f0516fe2201094c6defb78e91b7007c64f45d48d3328172e1ae5"
                "2c658a801a89b8ad535922eef2875d149b98cf0f6f5c11e42284f8f9e9bb76a870ba39d9"
                "63229ce9189d9958ccddff3998"
            ),
        ),
    ),
)

# Key, scheme, digest, whether the salt is 00 01 02 .. instead of zeros, and the
# SHA-256 of the signature. The former implementation in Python made these.
SIGNATURES: list[tuple[RsaPrivateKey, RsaScheme, DigestAlgorithm, bool, str]] = [
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA256, False,
     "d035f36bba6b6c960dc3503ce29e0023027acacd13093ac16b5da1927eb30bcd"),
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA256, True,
     "e38226d90e850c606da5e1a20a66937fa883fb4e7faa96f46c90b63bd99847c5"),
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA384, False,
     "caa56c48a5aafb86b914204009e3bec73317fccd3f9db9ebf8d477a3c78bcc29"),
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA384, True,
     "3967fb4b6894b1a0f768f4f49a776bb4c75c1e3b2959ec022a5660d8bfd548db"),
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA512, False,
     "9a017c2e768c4846fcef5dc55748d13ccc76928267cc2c043eafa84ab3c5b18c"),
    (TWO_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA512, True,
     "ac5dfb31a7a0a189aaf224e4e8a6fae40bc1de23e8041b09e82f479105e1490a"),
    (TWO_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA256, False,
     "1f83597d35da2941f0d7d219d37c287981c7787241f8fd24fe4d1f00152cb8ff"),
    (TWO_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA384, False,
     "3515baaeb591b563d5f9261ffb9bc4f12a2452f245e0d2f242599ac8533dc340"),
    (TWO_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA512, False,
     "be03e513865dd6abde51e3d2b959c3c3fad185f7f315376471ab0ce78b413ac5"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA256, False,
     "f46a35d5acdc648996340a789bae12f1250e33fab1c316baf6e8af9d895cbbc0"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA256, True,
     "e8fa8947d380416b0f0fb2cf4a5e6c609dca2c2f246328d2b6165123400a4e81"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA384, False,
     "b4f7f7ca3b842f92bb6e595f41f184a888f969f3fdd9042e4abccab0e0e5104a"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA384, True,
     "e48fca26b474867b829e38e73372b7e51466ca1b8eafae7d3ff8d6b3f9e1a8a4"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA512, False,
     "df7a3b8393f8b67744ff7837616204d45b41c519c320a18a94951c875df62a8c"),
    (THREE_PRIMES, RsaScheme.PSS, DigestAlgorithm.SHA512, True,
     "0ac46e4aba30d425f44bccf09939e6d11efe6d701c852c4e6a719bbcd8236154"),
    (THREE_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA256, False,
     "4b952eb20c6fc839a99967f6dfb2612cd10849b47308e12ebb9e243dcbcb5e95"),
    (THREE_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA384, False,
     "428ff913324d71c2e11fdf724555e97a085365e1e72c98a8c47e7d31a0b41470"),
    (THREE_PRIMES, RsaScheme.PKCS1, DigestAlgorithm.SHA512, False,
     "b58e7d4264a41b904927b516c0b55bb5225ad4bd189209bc5a1528f3ebbfc143"),
]

HASHES: dict[DigestAlgorithm, hashes.HashAlgorithm] = {
    DigestAlgorithm.SHA256: hashes.SHA256(),
    DigestAlgorithm.SHA384: hashes.SHA384(),
    DigestAlgorithm.SHA512: hashes.SHA512(),
}


def _plus_two(value: bytes) -> bytes:
    return (int.from_bytes(value, "big") + 2).to_bytes(len(value), "big")


class RsaTests(unittest.TestCase):
    def test_signatures_are_the_same_bytes_as_before(self) -> None:
        for key, scheme, alg, salted, expected in SIGNATURES:
            with self.subTest(primes=2 + len(key.other), scheme=scheme, alg=alg, salted=salted):
                salt = bytes(range(alg.output_len)) if salted else None
                signature = rsa_sign(alg, scheme, key, MESSAGE, salt)
                self.assertEqual(hashlib.sha256(signature).hexdigest(), expected)
                self.assertTrue(rsa_verify(alg, scheme, key.public_key(), MESSAGE, signature))

    def test_openssl_verifies_the_signatures(self) -> None:
        for key in (TWO_PRIMES, THREE_PRIMES):
            public = rsa.RSAPublicNumbers(
                int.from_bytes(key.e, "big"), int.from_bytes(key.n, "big")
            ).public_key()
            for alg, algorithm in HASHES.items():
                salt = secrets.token_bytes(alg.output_len)
                public.verify(
                    rsa_sign(alg, RsaScheme.PSS, key, MESSAGE, salt),
                    MESSAGE,
                    padding.PSS(padding.MGF1(algorithm), alg.output_len),
                    algorithm,
                )
                public.verify(
                    rsa_sign(alg, RsaScheme.PKCS1, key, MESSAGE),
                    MESSAGE,
                    padding.PKCS1v15(),
                    algorithm,
                )

    def test_python_never_computes_with_a_private_exponent(self) -> None:
        exponents: set[int] = set()

        def recording(base: int, exponent: int, modulus: int) -> Any:
            exponents.add(exponent)
            return builtins.pow(base, exponent, modulus)

        with mock.patch("vanaheimr_cose.rsa.pow", recording, create=True):
            for key in (TWO_PRIMES, THREE_PRIMES):
                for scheme in RsaScheme:
                    rsa_sign(DigestAlgorithm.SHA256, scheme, key, MESSAGE)
        self.assertEqual(
            exponents,
            {-1, *(int.from_bytes(key.e, "big") for key in (TWO_PRIMES, THREE_PRIMES))},
        )

    def test_openssl_gets_crt_values_that_belong_together(self) -> None:
        # With wrong ones it would fall back to d, which is correct but slower.
        for key in (TWO_PRIMES, THREE_PRIMES):
            numbers = _openssl_key(key, int.from_bytes(key.n, "big")).private_numbers()
            e = numbers.public_numbers.e
            self.assertEqual(numbers.dmp1 * e % (numbers.p - 1), 1)
            self.assertEqual(numbers.iqmp * numbers.q % numbers.p, 1)
            self.assertEqual(pow(pow(5, e, numbers.q), numbers.dmq1, numbers.q), 5)

    def test_the_quotient_lies_within_its_bounds(self) -> None:
        for bits in (2048, 2049, 2055, 3072, 4096):
            octets = (bits + 7) // 8
            width = 1 << (8 * (octets - 11))
            low = 0x0001FFFFFFFFFFFFFFFF00 * width
            for _ in range(100):
                n = secrets.randbits(bits) | 1 << (bits - 1) | 1
                m = secrets.randbelow(n)
                x, y = _as_quotient(m, n, low, width)
                self.assertEqual((x - m * y) % n, 0)
                self.assertTrue(low <= x < low + width and low <= y < low + width)

    def test_damaged_keys(self) -> None:
        other = THREE_PRIMES.other[0]
        refused = {
            "p": replace(TWO_PRIMES, p=_plus_two(TWO_PRIMES.p)),
            "p = 0": replace(TWO_PRIMES, p=b"\x00"),
            "r = 0": replace(THREE_PRIMES, other=(replace(other, r=b"\x00"),)),
            "e = 1": replace(TWO_PRIMES, e=b"\x01"),
            "e + 2": replace(TWO_PRIMES, e=_plus_two(TWO_PRIMES.e)),
            "d with three primes": replace(THREE_PRIMES, d=_plus_two(THREE_PRIMES.d)),
            "d as long as two moduli": replace(TWO_PRIMES, d=TWO_PRIMES.d + TWO_PRIMES.n),
            "short modulus": replace(TWO_PRIMES, n=TWO_PRIMES.n[:255]),
        }
        # OpenSSL notices the wrong result and computes it again with d.
        signing = {
            "dp": replace(TWO_PRIMES, dp=_plus_two(TWO_PRIMES.dp)),
            "dq": replace(TWO_PRIMES, dq=_plus_two(TWO_PRIMES.dq)),
            "q_inv": replace(TWO_PRIMES, q_inv=_plus_two(TWO_PRIMES.q_inv)),
            "t": replace(THREE_PRIMES, other=(replace(other, t=_plus_two(other.t)),)),
        }
        for scheme in RsaScheme:
            for name, key in refused.items():
                with self.subTest(name, scheme=scheme), self.assertRaises(CoseError):
                    rsa_sign(DigestAlgorithm.SHA256, scheme, key, MESSAGE)
            for name, key in signing.items():
                with self.subTest(name, scheme=scheme):
                    intact = THREE_PRIMES if key.other else TWO_PRIMES
                    self.assertEqual(
                        rsa_sign(DigestAlgorithm.SHA256, scheme, key, MESSAGE),
                        rsa_sign(DigestAlgorithm.SHA256, scheme, intact, MESSAGE),
                    )


if __name__ == "__main__":
    unittest.main()
