# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""ECDH key agreement and COSE_KDF_Context encoding (RFC 9053 §5.2 & §6.3)."""

from __future__ import annotations

from dataclasses import dataclass

from .cbor_bridge import encode_preserve
from .curve import KEY_TYPE_EC2, CoseCurve
from .ecdsa import ec2_ecdh_secret
from .eddsa import montgomery_ecdh_secret


@dataclass(frozen=True)
class PartyInfo:
    """PartyU or PartyV information in COSE_KDF_Context (RFC 9053 §5.2)."""

    identity: bytes | None = None
    nonce: bytes | int | None = None
    other: bytes | None = None

    @property
    def is_empty(self) -> bool:
        return self.identity is None and self.nonce is None and self.other is None

    def to_cbor(self) -> list[bytes | int | None]:
        return [self.identity, self.nonce, self.other]


@dataclass(frozen=True)
class KdfContextParts:
    """Inputs to COSE_KDF_Context (RFC 9053 §5.2)."""

    algorithm_id: int
    key_length: int
    protected_bytes: bytes
    party_u: PartyInfo | None = None
    party_v: PartyInfo | None = None


def kdf_context(parts: KdfContextParts) -> bytes:
    """Encode a COSE_KDF_Context CBOR structure (RFC 9053 §5.2)."""
    party_u = parts.party_u if parts.party_u is not None else PartyInfo()
    party_v = parts.party_v if parts.party_v is not None else PartyInfo()
    return encode_preserve([
        parts.algorithm_id,
        party_u.to_cbor(),
        party_v.to_cbor(),
        [parts.key_length * 8, parts.protected_bytes],
    ])


def ecdh_shared_secret(curve: CoseCurve, private_key: bytes, public_key: bytes) -> bytes:
    """Compute raw ECDH shared secret on any EC2 curve or X25519/X448."""
    if curve.key_type == KEY_TYPE_EC2:
        return ec2_ecdh_secret(curve, private_key, public_key)
    return montgomery_ecdh_secret(curve, private_key, public_key)
