# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""ML-DSA by OpenSSL, and the deterministic variant in Python."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import unittest
from unittest import mock

from vanaheimr_cose import CoseAlgorithm, CoseError, CoseKey, CoseSign, CoseSign1, Sign1Options
from vanaheimr_cose.composite import CompositeScheme, composite_sign, composite_verify
from vanaheimr_cose.mldsa import MldsaParam, mldsa_public_key_for, mldsa_sign, mldsa_verify

MESSAGE = b"1.10 kWh"
SEED = bytes(range(32))
DETERMINISTIC = Sign1Options(deterministic=True)

# Parameter set, context, SHA-256 of the public key and of the deterministic
# signature. The former implementation, all in Python, made these.
VECTORS: list[tuple[MldsaParam, bytes, str, str]] = [
    (
        MldsaParam.ML_DSA_44,
        b"",
        "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
        "1da2f217ba48b7622f4e1376388d13e9104cf0ae02b7709b30b9b4b206b53a17",
    ),
    (
        MldsaParam.ML_DSA_44,
        b"context",
        "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
        "f7ebbc1ca97ec9cd69ff690624dd58bbfd88375fe02d25a75e06560a09062ec9",
    ),
    (
        MldsaParam.ML_DSA_65,
        b"",
        "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "765b0014ec61ac89b99ea2bced5a9674891825fc05c2db608d89d5668845976f",
    ),
    (
        MldsaParam.ML_DSA_65,
        b"context",
        "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "96d4284b89638afc3d643a54d99accf4a28c50a2f6d1831829875d6491057379",
    ),
    (
        MldsaParam.ML_DSA_87,
        b"",
        "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
        "d2c11179c3fbaa499275fe7540f8595f3c23d390f02768fb2de6e46fe71853a0",
    ),
    (
        MldsaParam.ML_DSA_87,
        b"context",
        "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
        "4027f27625521df8def846e1936bcb6c1bd8c00582012c163e74ee6d716091d4",
    ),
]

ALGORITHMS = [
    (CoseAlgorithm.ML_DSA_44, 32),
    (CoseAlgorithm.ML_DSA_65, 32),
    (CoseAlgorithm.ML_DSA_87, 32),
    (CoseAlgorithm.ML_DSA_44_ED25519, 64),
]


class MldsaTests(unittest.TestCase):
    def test_public_keys_and_deterministic_signatures_are_the_same_as_before(self) -> None:
        for param, context, public_key_hash, signature_hash in VECTORS:
            with self.subTest(param.param_name, context=context):
                public_key = mldsa_public_key_for(param, SEED)
                signature = mldsa_sign(param, MESSAGE, SEED, context, deterministic=True)
                self.assertEqual(hashlib.sha256(public_key).hexdigest(), public_key_hash)
                self.assertEqual(hashlib.sha256(signature).hexdigest(), signature_hash)
                self.assertTrue(mldsa_verify(param, signature, MESSAGE, public_key, context))

    def test_signatures_differ_by_default(self) -> None:
        for param in MldsaParam:
            with self.subTest(param.param_name):
                public_key = mldsa_public_key_for(param, SEED)
                first = mldsa_sign(param, MESSAGE, SEED, b"context")
                second = mldsa_sign(param, MESSAGE, SEED, b"context")
                self.assertNotEqual(first, second)
                for signature in (first, second):
                    self.assertTrue(mldsa_verify(param, signature, MESSAGE, public_key, b"context"))
                    self.assertFalse(mldsa_verify(param, signature, MESSAGE, public_key))
                    self.assertFalse(mldsa_verify(param, signature, b"", public_key, b"context"))

    def test_python_sees_the_private_key_only_on_request(self) -> None:
        with mock.patch(
            "vanaheimr_cose.mldsa._keygen_internal", side_effect=AssertionError("in Python")
        ):
            for algorithm, seed_size in ALGORITHMS:
                key = CoseKey.from_akp_seed(algorithm, bytes(seed_size))
                signed = CoseSign1.sign(MESSAGE, key)
                self.assertTrue(signed.verify(key.public_key()).verified)
                with self.assertRaisesRegex(AssertionError, "in Python"):
                    CoseSign1.sign(MESSAGE, key, DETERMINISTIC)

    def test_every_way_to_sign_passes_the_option_on(self) -> None:
        for algorithm, seed_size in ALGORITHMS:
            key = CoseKey.from_akp_seed(algorithm, bytes(seed_size))
            unsigned = CoseSign1.sign(MESSAGE, key, DETERMINISTIC)
            first = CoseSign.sign(MESSAGE, key, DETERMINISTIC)
            ways: dict[str, Callable[[Sign1Options], CoseSign | CoseSign1]] = {
                "sign1": lambda options: CoseSign1.sign(MESSAGE, key, options),
                "application algorithm": lambda options: (
                    CoseSign1.sign_with_application_algorithm(MESSAGE, key, options)
                ),
                "countersignature": lambda options: unsigned.add_countersignature(key, options),
                "sign": lambda options: CoseSign.sign(MESSAGE, key, options),
                "second signature": lambda options: first.add_signature(key, options),
            }
            for name, sign in ways.items():
                with self.subTest(name, algorithm=algorithm.alg_name):
                    self.assertEqual(
                        sign(DETERMINISTIC).to_bytes(), sign(DETERMINISTIC).to_bytes()
                    )
                    self.assertNotEqual(
                        sign(Sign1Options()).to_bytes(), sign(Sign1Options()).to_bytes()
                    )

    def test_wrong_lengths(self) -> None:
        long_context = bytes(256)
        for param in MldsaParam:
            public_key = mldsa_public_key_for(param, SEED)
            signature = mldsa_sign(param, MESSAGE, SEED)
            for deterministic in (False, True):
                with self.assertRaises(CoseError):
                    mldsa_sign(param, MESSAGE, SEED[1:], b"", deterministic)
                with self.assertRaises(CoseError):
                    mldsa_sign(param, MESSAGE, SEED, long_context, deterministic)
            with self.assertRaises(CoseError):
                mldsa_public_key_for(param, SEED + b"\x00")
            with self.assertRaises(CoseError):
                mldsa_verify(param, signature[1:], MESSAGE, public_key)
            with self.assertRaises(CoseError):
                mldsa_verify(param, signature, MESSAGE, public_key[1:])
            with self.assertRaises(CoseError):
                mldsa_verify(param, signature, MESSAGE, public_key, long_context)

    def test_composite_needs_both_halves(self) -> None:
        scheme = CompositeScheme.ML_DSA_44_ED25519
        private_key = SEED + SEED
        public_key = CoseKey.from_akp_seed(
            CoseAlgorithm.ML_DSA_44_ED25519, private_key
        ).public_key_bytes()
        signature = composite_sign(scheme, MESSAGE, private_key)
        self.assertTrue(composite_verify(scheme, signature, MESSAGE, public_key))
        for position in (0, len(signature) - 64):
            damaged = bytearray(signature)
            damaged[position] ^= 1
            self.assertFalse(composite_verify(scheme, bytes(damaged), MESSAGE, public_key))


if __name__ == "__main__":
    unittest.main()
