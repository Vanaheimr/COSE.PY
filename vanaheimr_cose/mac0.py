# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Mac0 (RFC 9052 §6.2, CBOR tag 17): symmetric HMAC-authenticated messages."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .algorithm import AlgorithmFamily, CoseAlgorithm, mac_with, verify_mac_with
from .cbor_bridge import (
    DEFAULT_PARSE_LIMITS,
    CborTag,
    CoseParseLimits,
    canonicalize_payload,
    cbor_as_bytes,
    cbor_type_name,
    check_cbor_limits,
    decode_lenient,
    encode_preserve,
)
from .curve import KEY_TYPE_SYMMETRIC
from .errors import CoseError, Verification
from .headers import (
    CoseHeaders,
    resolve_algorithm,
    resolve_payload,
    verify_critical_header_parameters,
)
from .key import CoseKey, CoseKeyOperation
from .labels import HeaderLabel

COSE_MAC0_TAG = 17
MAC0_CONTEXT = "MAC0"

_UNSET: Any = object()


@dataclass(frozen=True)
class Mac0Options:
    key_identifier: Any = _UNSET
    external_aad: bytes | None = None
    detach_payload: bool = False
    canonicalize_payload: bool = True
    tagged: bool = True

    def resolve_kid(self, key: CoseKey) -> bytes | None:
        if self.key_identifier is _UNSET:
            return key.key_identifier
        return self.key_identifier


DEFAULT_MAC0_OPTIONS = Mac0Options()


@dataclass(frozen=True)
class Mac0VerifyOptions:
    external_aad: bytes | None = None
    detached_payload: bytes | None = None
    expected_algorithm: CoseAlgorithm | None = None
    also_understood: tuple[Any, ...] = ()


DEFAULT_MAC0_VERIFY_OPTIONS = Mac0VerifyOptions()


def _require_mac_algorithm(key: CoseKey) -> CoseAlgorithm:
    alg = key.algorithm
    if alg is None:
        raise CoseError(
            "A COSE_Mac0 message needs a MAC algorithm on the key or protected header!"
        )
    if alg.family is not AlgorithmFamily.HMAC:
        raise CoseError(f"The COSE algorithm '{alg.alg_name}' is not a MAC algorithm!")
    return alg


def _require_symmetric_mac(key: CoseKey, alg: CoseAlgorithm) -> None:
    if alg.family is not AlgorithmFamily.HMAC:
        raise CoseError(f"The COSE algorithm '{alg.alg_name}' is not a MAC algorithm!")
    if key.key_type != KEY_TYPE_SYMMETRIC:
        raise CoseError(
            f"A COSE_Mac0 message needs a Symmetric key, got key type {key.key_type}!"
        )
    key.require_algorithm(alg)
    key.require_operation((CoseKeyOperation.MAC_CREATE,))


@dataclass(frozen=True)
class CoseMac0:
    """A COSE_Mac0 message (RFC 9052 §6.2, tag 17)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    payload: bytes | None
    tag: bytes
    is_tagged: bool = True

    @classmethod
    def create_raw(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        payload: bytes | None,
        tag: bytes,
        is_tagged: bool = True,
    ) -> CoseMac0:
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            payload=bytes(payload) if payload is not None else None,
            tag=bytes(tag),
            is_tagged=is_tagged,
        )

    @property
    def is_detached(self) -> bool:
        return self.payload is None

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    @property
    def key_identifier(self) -> bytes | None:
        return self.protected_header.key_identifier or self.unprotected_header.key_identifier

    @staticmethod
    def to_be_maced_bytes(
        protected_header_bytes: bytes,
        payload: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            MAC0_CONTEXT,
            bytes(protected_header_bytes),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
        ])

    def to_be_maced(
        self,
        external_aad: bytes | None = None,
        detached_payload: bytes | None = None,
    ) -> bytes:
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Mac0 message")
        return self.to_be_maced_bytes(self.protected_header_bytes, payload, external_aad)

    @classmethod
    def create(
        cls,
        payload: bytes,
        key: CoseKey,
        options: Mac0Options = DEFAULT_MAC0_OPTIONS,
    ) -> CoseMac0:
        alg = _require_mac_algorithm(key)
        kid = options.resolve_kid(key)
        protected = CoseHeaders(((HeaderLabel.ALGORITHM, alg.id),))
        unprotected = (
            CoseHeaders(((HeaderLabel.KEY_IDENTIFIER, kid),)) if kid is not None else None
        )
        return cls.create_with_headers(payload, key, protected, unprotected, options)

    @classmethod
    def create_with_headers(
        cls,
        payload: bytes,
        key: CoseKey,
        protected_header: CoseHeaders,
        unprotected_header: CoseHeaders | None = None,
        options: Mac0Options = DEFAULT_MAC0_OPTIONS,
    ) -> CoseMac0:
        alg = protected_header.algorithm or _require_mac_algorithm(key)
        if not protected_header.permits_algorithm(alg) or (
            unprotected_header is not None and not unprotected_header.permits_algorithm(alg)
        ):
            raise CoseError("Conflicting or unsupported alg header!")
        _require_symmetric_mac(key, alg)
        protected_bytes = protected_header.to_protected_bytes()
        authenticated = (
            canonicalize_payload(payload) if options.canonicalize_payload else bytes(payload)
        )
        if options.detach_payload and authenticated != payload:
            raise CoseError("Detached payload differs from its canonical CBOR encoding!")
        tbs = cls.to_be_maced_bytes(protected_bytes, authenticated, options.external_aad)
        tag = mac_with(alg, tbs, key.private_key_bytes())
        return cls.create_raw(
            protected_bytes,
            unprotected_header,
            None if options.detach_payload else authenticated,
            tag,
            options.tagged,
        )

    def verify(
        self,
        key: CoseKey,
        options: Mac0VerifyOptions = DEFAULT_MAC0_VERIFY_OPTIONS,
    ) -> Verification:
        crit = verify_critical_header_parameters(
            self.protected_header, self.unprotected_header, options.also_understood
        )
        if not crit.verified:
            return crit
        try:
            alg = resolve_algorithm(
                self.protected_header,
                self.unprotected_header,
                options.expected_algorithm or key.algorithm,
                "This COSE_Mac0 message",
            )
            payload = resolve_payload(
                self.payload, options.detached_payload, "this COSE_Mac0 message"
            )
        except CoseError as exc:
            return Verification.fail(exc.message)
        if alg.family is not AlgorithmFamily.HMAC:
            return Verification.fail(f"The COSE algorithm '{alg.alg_name}' is not a MAC algorithm!")
        if key.key_type != KEY_TYPE_SYMMETRIC:
            return Verification.fail(
                f"A COSE_Mac0 message needs a Symmetric key, got key type {key.key_type}!"
            )
        try:
            key.require_algorithm(alg)
            key.require_operation((CoseKeyOperation.MAC_VERIFY,))
            key_bytes = key.private_key_bytes()
            tbs = self.to_be_maced_bytes(
                self.protected_header_bytes, payload, options.external_aad
            )
            ok = verify_mac_with(alg, tbs, self.tag, key_bytes)
        except CoseError as exc:
            return Verification.fail(exc.message)
        if ok:
            return Verification.ok()
        return Verification.fail("The authentication tag is not valid for this payload and key!")

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseMac0:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseMac0:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value)

    @classmethod
    def _parse_checked(cls, value: Any) -> CoseMac0:
        if isinstance(value, CborTag):
            if value.number != COSE_MAC0_TAG:
                raise CoseError(
                    f"A COSE_Mac0 message must be tagged with CBOR tag {COSE_MAC0_TAG}, got {value.number}!"
                )
            is_tagged = True
            message = value.value
        else:
            is_tagged = False
            message = value
        if not isinstance(message, list):
            raise CoseError(
                f"A COSE_Mac0 message must be a CBOR array, got {cbor_type_name(message)}!"
            )
        if len(message) != 4:
            raise CoseError(f"A COSE_Mac0 message must have 4 elements, got {len(message)}!")
        protected_bytes = cbor_as_bytes(message[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Mac0 must be a byte string!")
        unprotected = CoseHeaders.parse(message[1])
        if message[2] is None:
            payload: bytes | None = None
        else:
            p = cbor_as_bytes(message[2])
            if p is None:
                raise CoseError("The payload of COSE_Mac0 must be a byte string or null!")
            payload = p
        tag_bytes = cbor_as_bytes(message[3])
        if tag_bytes is None:
            raise CoseError("The authentication tag of COSE_Mac0 must be a byte string!")
        return cls.create_raw(protected_bytes, unprotected, payload, tag_bytes, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.payload,
            self.tag,
        ]
        return CborTag(COSE_MAC0_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())

    def detach(self) -> CoseMac0:
        return CoseMac0.create_raw(
            self.protected_header_bytes, self.unprotected_header, None, self.tag, self.is_tagged
        )
