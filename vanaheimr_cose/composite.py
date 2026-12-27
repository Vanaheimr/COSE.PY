# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Hybrid Post-Quantum Composite signatures (ML-DSA-44-Ed25519, RFC 10073, COSE alg -58)."""

from __future__ import annotations

from enum import Enum

from .curve import CoseCurve
from .eddsa import eddsa_public_key_for, eddsa_sign, eddsa_verify
from .errors import CoseError
from .hash import DigestAlgorithm, digest
from .mldsa import MLDSA_SEED_SIZE, MldsaParam, mldsa_public_key_for, mldsa_sign, mldsa_verify

COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
_ED25519_KEY_SIZE = 32
_ED25519_SIG_SIZE = 64


class CompositeScheme(Enum):
    ML_DSA_44_ED25519 = (
        "MLDSA44-Ed25519-SHA512",
        "COMPSIG-MLDSA44-Ed25519-SHA512",
        "1.3.6.1.5.5.7.6.39",
        MldsaParam.ML_DSA_44,
    )

    def __init__(self, scheme_name: str, label: str, oid: str, mldsa_param: MldsaParam) -> None:
        self.scheme_name = scheme_name
        self.label = label
        self.oid = oid
        self.mldsa_param = mldsa_param

    @property
    def mldsa_public_key_size(self) -> int:
        return self.mldsa_param.public_key_size

    @property
    def mldsa_signature_size(self) -> int:
        return self.mldsa_param.signature_size

    @property
    def public_key_size(self) -> int:
        return self.mldsa_public_key_size + _ED25519_KEY_SIZE

    @property
    def private_key_size(self) -> int:
        return MLDSA_SEED_SIZE + _ED25519_KEY_SIZE

    @property
    def signature_size(self) -> int:
        return self.mldsa_signature_size + _ED25519_SIG_SIZE


def composite_message_representative(
    scheme: CompositeScheme,
    message: bytes,
    context: bytes = b"",
) -> bytes:
    """Build RFC 10073 M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)."""
    if len(context) > 255:
        raise CoseError(
            f"A composite signature context may be at most 255 bytes, got {len(context)}!"
        )
    label = scheme.label.encode("ascii")
    ph = digest(DigestAlgorithm.SHA512, message)
    return COMPOSITE_PREFIX + label + bytes([len(context)]) + context + ph


def composite_public_key_for(scheme: CompositeScheme, private_key: bytes) -> bytes:
    if len(private_key) != scheme.private_key_size:
        raise CoseError(
            f"The private key of '{scheme.scheme_name}' must be {scheme.private_key_size} bytes long, got {len(private_key)}!"
        )
    mldsa_pk = mldsa_public_key_for(scheme.mldsa_param, private_key[:MLDSA_SEED_SIZE])
    ed_pk = eddsa_public_key_for(CoseCurve.ED25519, private_key[MLDSA_SEED_SIZE:])
    return mldsa_pk + ed_pk


def composite_sign(
    scheme: CompositeScheme,
    message: bytes,
    private_key: bytes,
    context: bytes = b"",
    deterministic: bool = False,
) -> bytes:
    if len(private_key) != scheme.private_key_size:
        raise CoseError(
            f"The private key of '{scheme.scheme_name}' must be {scheme.private_key_size} bytes long, got {len(private_key)}!"
        )
    m_prime = composite_message_representative(scheme, message, context)
    mldsa_sig = mldsa_sign(
        scheme.mldsa_param,
        m_prime,
        private_key[:MLDSA_SEED_SIZE],
        scheme.label.encode("ascii"),
        deterministic,
    )
    ed_sig = eddsa_sign(CoseCurve.ED25519, m_prime, private_key[MLDSA_SEED_SIZE:])
    return mldsa_sig + ed_sig


def composite_verify(
    scheme: CompositeScheme,
    signature: bytes,
    message: bytes,
    public_key: bytes,
    context: bytes = b"",
) -> bool:
    if len(signature) != scheme.signature_size:
        raise CoseError(
            f"A '{scheme.scheme_name}' signature must be {scheme.signature_size} bytes wide, but was {len(signature)} bytes wide!"
        )
    if len(public_key) != scheme.public_key_size:
        raise CoseError(
            f"A '{scheme.scheme_name}' public key must be {scheme.public_key_size} bytes wide, but was {len(public_key)} bytes wide!"
        )
    m_prime = composite_message_representative(scheme, message, context)
    pk_split = scheme.mldsa_public_key_size
    sig_split = scheme.mldsa_signature_size
    if not eddsa_verify(CoseCurve.ED25519, signature[sig_split:], m_prime, public_key[pk_split:]):
        return False
    return mldsa_verify(
        scheme.mldsa_param,
        signature[:sig_split],
        m_prime,
        public_key[:pk_split],
        scheme.label.encode("ascii"),
    )
