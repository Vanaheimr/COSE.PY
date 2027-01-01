# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Mac (RFC 9052 §6.1, CBOR tag 97): recipient-enveloped HMAC messages."""

from __future__ import annotations

from collections.abc import Sequence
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
from .recipient import CoseRecipient, parse_recipients, require_recipients_compatible
from .x509 import X509Certificate

COSE_MAC_TAG = 97
MAC_CONTEXT = "MAC"


@dataclass(frozen=True)
class MacOptions:
    external_aad: bytes | None = None
    detach_payload: bool = False
    canonicalize_payload: bool = True
    tagged: bool = True


DEFAULT_MAC_OPTIONS = MacOptions()


@dataclass(frozen=True)
class MacVerifyOptions:
    external_aad: bytes | None = None
    detached_payload: bytes | None = None
    expected_algorithm: CoseAlgorithm | None = None
    also_understood: tuple[Any, ...] = ()
    recipient_certificate: X509Certificate | None = None


DEFAULT_MAC_VERIFY_OPTIONS = MacVerifyOptions()


@dataclass(frozen=True)
class CoseMac:
    """A COSE_Mac message (RFC 9052 §6.1, tag 97)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    payload: bytes | None
    tag: bytes
    recipients: tuple[CoseRecipient, ...]
    is_tagged: bool = True

    @classmethod
    def create_raw(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        payload: bytes | None,
        tag: bytes,
        recipients: Sequence[CoseRecipient],
        is_tagged: bool = True,
    ) -> CoseMac:
        recs = tuple(recipients)
        if not recs:
            raise CoseError("A COSE_Mac message must carry at least one recipient!")
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            payload=bytes(payload) if payload is not None else None,
            tag=bytes(tag),
            recipients=recs,
            is_tagged=is_tagged,
        )

    @property
    def is_detached(self) -> bool:
        return self.payload is None

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    @staticmethod
    def to_be_maced_bytes(
        protected_header_bytes: bytes,
        payload: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            MAC_CONTEXT,
            bytes(protected_header_bytes),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
        ])

    def to_be_maced(
        self,
        external_aad: bytes | None = None,
        detached_payload: bytes | None = None,
    ) -> bytes:
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Mac message")
        return self.to_be_maced_bytes(self.protected_header_bytes, payload, external_aad)

    @classmethod
    def create(
        cls,
        payload: bytes,
        content_key: CoseKey,
        recipients: Sequence[CoseRecipient],
        options: MacOptions = DEFAULT_MAC_OPTIONS,
    ) -> CoseMac:
        alg = content_key.algorithm
        if alg is None:
            raise CoseError("A COSE_Mac message needs a MAC algorithm on its content key!")
        if alg.family is not AlgorithmFamily.HMAC:
            raise CoseError(f"The COSE algorithm '{alg.alg_name}' is not a MAC algorithm!")
        if content_key.key_type != KEY_TYPE_SYMMETRIC:
            raise CoseError(
                f"A COSE_Mac message needs a Symmetric content key, got key type {content_key.key_type}!"
            )
        content_key.require_algorithm(alg)
        content_key.require_operation((CoseKeyOperation.MAC_CREATE,))
        require_recipients_compatible(recipients, "A COSE_Mac message")

        protected_bytes = CoseHeaders(((HeaderLabel.ALGORITHM, alg.id),)).to_protected_bytes()
        authenticated = (
            canonicalize_payload(payload) if options.canonicalize_payload else bytes(payload)
        )
        if options.detach_payload and authenticated != payload:
            raise CoseError("Detached payload differs from its canonical CBOR encoding!")
        tbs = cls.to_be_maced_bytes(protected_bytes, authenticated, options.external_aad)
        tag = mac_with(alg, tbs, content_key.private_key_bytes())
        return cls.create_raw(
            protected_bytes,
            None,
            None if options.detach_payload else authenticated,
            tag,
            recipients,
            options.tagged,
        )

    def verify(
        self,
        key: CoseKey,
        options: MacVerifyOptions = DEFAULT_MAC_VERIFY_OPTIONS,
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
                options.expected_algorithm,
                "This COSE_Mac message",
            )
            if alg.family is not AlgorithmFamily.HMAC:
                return Verification.fail(
                    f"The COSE algorithm '{alg.alg_name}' is not a MAC algorithm!"
                )
            payload = resolve_payload(
                self.payload, options.detached_payload, "this COSE_Mac message"
            )
            to_be_maced = self.to_be_maced_bytes(
                self.protected_header_bytes, payload, options.external_aad
            )
        except CoseError as exc:
            return Verification.fail(exc.message)

        tried = 0
        for recipient in self.recipients:
            if options.recipient_certificate is not None and not recipient.is_for(
                options.recipient_certificate
            ):
                continue
            content_key = recipient.content_key(key, alg)
            if content_key is None:
                continue
            tried += 1
            try:
                if verify_mac_with(alg, to_be_maced, self.tag, content_key):
                    return Verification.ok()
            except CoseError:
                pass
        if tried == 0:
            return Verification.fail(
                "None of the recipients of this COSE_Mac message yielded a content key for the given key!"
            )
        return Verification.fail(
            "A recipient yielded a content key, and the authentication tag is not valid under it!"
        )

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseMac:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val, limits)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseMac:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value, limits)

    @classmethod
    def _parse_checked(cls, value: Any, limits: CoseParseLimits) -> CoseMac:
        if isinstance(value, CborTag):
            if value.number != COSE_MAC_TAG:
                raise CoseError(
                    f"A COSE_Mac message must be tagged with CBOR tag {COSE_MAC_TAG}, got {value.number}!"
                )
            is_tagged = True
            message = value.value
        else:
            is_tagged = False
            message = value
        if not isinstance(message, list):
            raise CoseError(
                f"A COSE_Mac message must be a CBOR array, got {cbor_type_name(message)}!"
            )
        if len(message) != 5:
            raise CoseError(f"A COSE_Mac message must have 5 elements, got {len(message)}!")
        protected_bytes = cbor_as_bytes(message[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Mac must be a byte string!")
        unprotected = CoseHeaders.parse(message[1])
        if message[2] is None:
            payload: bytes | None = None
        else:
            p = cbor_as_bytes(message[2])
            if p is None:
                raise CoseError("The payload of COSE_Mac must be a byte string or null!")
            payload = p
        tag_bytes = cbor_as_bytes(message[3])
        if tag_bytes is None:
            raise CoseError("The authentication tag of COSE_Mac must be a byte string!")
        if not isinstance(message[4], list) or not message[4]:
            raise CoseError("A COSE_Mac message must carry a non-empty array of recipients!")
        recipients = parse_recipients(message[4], limits)
        return cls.create_raw(protected_bytes, unprotected, payload, tag_bytes, recipients, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.payload,
            self.tag,
            [r.to_cbor() for r in self.recipients],
        ]
        return CborTag(COSE_MAC_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())
