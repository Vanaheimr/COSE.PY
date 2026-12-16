# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Signature (RFC 9052 §4.1) and COSE_Countersignature (RFC 9338)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .algorithm import CoseAlgorithm
from .cbor_bridge import cbor_as_bytes, cbor_type_name, encode_preserve
from .errors import CoseError
from .headers import CoseHeaders


@dataclass(frozen=True)
class CoseSignature:
    """A three-element COSE_Signature: [ protected, unprotected, signature ]."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    signature: bytes

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        signature: bytes,
    ) -> CoseSignature:
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            signature=bytes(signature),
        )

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    @property
    def key_identifier(self) -> bytes | None:
        return self.protected_header.key_identifier or self.unprotected_header.key_identifier

    @classmethod
    def parse_cbor(cls, value: Any) -> CoseSignature:
        if not isinstance(value, list):
            raise CoseError(
                f"A COSE_Signature must be a CBOR array, but was a CBOR {cbor_type_name(value)}!"
            )
        if len(value) != 3:
            raise CoseError(
                f"A COSE_Signature must be a CBOR array of 3 elements, but had {len(value)}!"
            )
        protected_bytes = cbor_as_bytes(value[0])
        if protected_bytes is None:
            raise CoseError(
                "The protected header bucket of a COSE_Signature must be a byte string!"
            )
        unprotected = CoseHeaders.parse(value[1])
        sig_bytes = cbor_as_bytes(value[2])
        if sig_bytes is None:
            raise CoseError("The signature of a COSE_Signature must be a byte string!")
        return cls.create(protected_bytes, unprotected, sig_bytes)

    def to_cbor(self) -> list[Any]:
        return [self.protected_header_bytes, self.unprotected_header.to_cbor(), self.signature]

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())
