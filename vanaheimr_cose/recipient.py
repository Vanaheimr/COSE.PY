# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_recipient (RFC 9052 §5.1): direct, AES Key Wrap (A128KW/A192KW/A256KW),
ECDH-ES + HKDF-256/512, and ECDH-ES + A128KW/A192KW/A256KW."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .aead import aes_key_unwrap, aes_key_wrap
from .algorithm import AlgorithmFamily, CoseAlgorithm
from .cbor_bridge import (
    CborMap,
    CoseParseLimits,
    cbor_as_bytes,
    cbor_as_int,
    cbor_type_name,
    encode_preserve,
)
from .curve import KEY_TYPE_EC2, KEY_TYPE_OKP, KEY_TYPE_SYMMETRIC, CoseCurve
from .ecdh import KdfContextParts, PartyInfo, ecdh_shared_secret, kdf_context
from .errors import CoseError
from .hash import DigestAlgorithm, hkdf_derive
from .headers import CoseHeaders
from .key import CoseKey, CoseKeyOperation
from .labels import HeaderLabel
from .x509 import X509Certificate
from .x5chain import CoseCertificateHash

_UNSET: Any = object()


@dataclass(frozen=True)
class RecipientOptions:
    key_identifier: Any = _UNSET
    recipients: tuple[CoseRecipient, ...] = ()

    def resolve_kid(self, key: CoseKey) -> bytes | None:
        if self.key_identifier is _UNSET:
            return key.key_identifier
        return self.key_identifier


DEFAULT_RECIPIENT_OPTIONS = RecipientOptions()


@dataclass(frozen=True)
class EcdhRecipientOptions:
    key_identifier: Any = _UNSET
    recipients: tuple[CoseRecipient, ...] = ()
    salt: bytes | None = None
    party_u: PartyInfo | None = None
    party_v: PartyInfo | None = None
    certificate_thumbprint: CoseCertificateHash | None = None

    def resolve_kid(self, key: CoseKey) -> bytes | None:
        if self.key_identifier is _UNSET:
            return key.key_identifier
        return self.key_identifier


DEFAULT_ECDH_OPTIONS = EcdhRecipientOptions()


@dataclass(frozen=True)
class AgreedRecipient:
    recipient: CoseRecipient
    content_key: CoseKey


def key_wrap_algorithm_for(key_size: int) -> CoseAlgorithm:
    if key_size == 16:
        return CoseAlgorithm.A128KW
    if key_size == 24:
        return CoseAlgorithm.A192KW
    if key_size == 32:
        return CoseAlgorithm.A256KW
    raise CoseError(f"AES key wrap needs a 16, 24, or 32-byte KEK, got {key_size}!")


def content_key_size_of(alg: CoseAlgorithm) -> int:
    if alg.is_content_encryption and alg.key_size is not None:
        return alg.key_size
    if alg.family is AlgorithmFamily.HMAC and alg.hash_alg is not None:
        return alg.hash_alg.output_len
    raise CoseError(
        f"The COSE algorithm '{alg.alg_name}' is not a content algorithm a key can be agreed for!"
    )


def require_recipients_compatible(recipients: Sequence[CoseRecipient], what: str) -> None:
    if len(recipients) > 1 and any(
        r.algorithm is not None and r.algorithm.family is AlgorithmFamily.ECDH_DIRECT
        for r in recipients
    ):
        raise CoseError(
            f"{what} with a direct ECDH key agreement recipient may have only that one recipient!"
        )


def _require_symmetric(key: CoseKey, what: str) -> None:
    if key.key_type != KEY_TYPE_SYMMETRIC:
        raise CoseError(f"{what} needs a Symmetric COSE key, got key type {key.key_type}!")


def _headers_for(alg: CoseAlgorithm, kid: bytes | None) -> CoseHeaders:
    params: list[tuple[Any, Any]] = [(HeaderLabel.ALGORITHM, alg.id)]
    if kid is not None:
        params.append((HeaderLabel.KEY_IDENTIFIER, bytes(kid)))
    return CoseHeaders(params)


def _require_agreement_curve(key: CoseKey, what: str) -> CoseCurve:
    if key.key_type not in (KEY_TYPE_EC2, KEY_TYPE_OKP):
        raise CoseError(f"{what} is not an EC2 or OKP key!")
    crv = key.require_curve()
    if not crv.is_ecdh:
        raise CoseError(f"{what} is on '{crv.curve_name}', which is not a key agreement curve!")
    return crv


def _agree(private_key: CoseKey, public_key: CoseKey, alg: CoseAlgorithm) -> bytes:
    private_key.require_algorithm(alg)
    public_key.require_algorithm(alg)
    private_key.require_operation((CoseKeyOperation.DERIVE_KEY, CoseKeyOperation.DERIVE_BITS))
    if public_key.key_operations is not None:
        if not (isinstance(public_key.key_operations, list) and not public_key.key_operations):
            raise CoseError("ECDH requires empty or absent key_ops on the public key!")
    curve = _require_agreement_curve(private_key, "The private key")
    pub_curve = _require_agreement_curve(public_key, "The public key")
    if pub_curve is not curve:
        raise CoseError(
            f"ECDH needs both keys on the same curve, got '{curve.curve_name}' and '{pub_curve.curve_name}'!"
        )
    if not private_key.is_private:
        raise CoseError("ECDH needs the private half of the key!")
    return ecdh_shared_secret(curve, private_key.private_key_bytes(), public_key.public_key_bytes())


def _hash_of(alg: CoseAlgorithm) -> DigestAlgorithm:
    if alg.hash_alg is None:
        raise CoseError(f"The COSE algorithm '{alg.alg_name}' names no HKDF hash!")
    return alg.hash_alg


def _protected_for(alg: CoseAlgorithm) -> bytes:
    return CoseHeaders(((HeaderLabel.ALGORITHM, alg.id),)).to_protected_bytes()


def _ephemeral_public_key_cbor(key: CoseKey) -> CborMap:
    curve = _require_agreement_curve(key, "The ephemeral key")
    pub_bytes = key.public_key_bytes()
    if key.key_type == KEY_TYPE_OKP:
        return CborMap(((1, KEY_TYPE_OKP), (-1, curve.id), (-2, pub_bytes)))
    fs = curve.field_size
    return CborMap((
        (1, KEY_TYPE_EC2),
        (-1, curve.id),
        (-2, pub_bytes[1 : 1 + fs]),
        (-3, pub_bytes[1 + fs :]),
    ))


def _push_party_headers(
    params: list[tuple[Any, Any]],
    party: PartyInfo,
    id_lbl: int,
    nonce_lbl: int,
    other_lbl: int,
) -> None:
    if party.identity is not None:
        params.append((id_lbl, party.identity))
    if party.nonce is not None:
        params.append((nonce_lbl, party.nonce))
    if party.other is not None:
        params.append((other_lbl, party.other))


def _ecdh_headers_for(
    ephemeral_key: CoseKey,
    options: EcdhRecipientOptions,
    recipient_key: CoseKey,
) -> CoseHeaders:
    params: list[tuple[Any, Any]] = [
        (HeaderLabel.EPHEMERAL_KEY, _ephemeral_public_key_cbor(ephemeral_key))
    ]
    if options.salt is not None:
        params.append((HeaderLabel.SALT, options.salt))
    if options.party_u is not None:
        _push_party_headers(
            params,
            options.party_u,
            HeaderLabel.PARTY_U_IDENTITY,
            HeaderLabel.PARTY_U_NONCE,
            HeaderLabel.PARTY_U_OTHER,
        )
    if options.party_v is not None:
        _push_party_headers(
            params,
            options.party_v,
            HeaderLabel.PARTY_V_IDENTITY,
            HeaderLabel.PARTY_V_NONCE,
            HeaderLabel.PARTY_V_OTHER,
        )
    kid = options.resolve_kid(recipient_key)
    if kid is not None:
        params.append((HeaderLabel.KEY_IDENTIFIER, kid))
    if options.certificate_thumbprint is not None:
        params.append((HeaderLabel.X5_T, options.certificate_thumbprint.to_cbor()))
    return CoseHeaders(params)


@dataclass(frozen=True)
class CoseRecipient:
    """A COSE_recipient structure (RFC 9052 §5.1)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    ciphertext: bytes
    recipients: tuple[CoseRecipient, ...] = ()

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        ciphertext: bytes,
        recipients: Sequence[CoseRecipient] = (),
    ) -> CoseRecipient:
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            ciphertext=bytes(ciphertext),
            recipients=tuple(recipients),
        )

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    @property
    def key_identifier(self) -> bytes | None:
        return self.protected_header.key_identifier or self.unprotected_header.key_identifier

    def _parameter(self, label_id: int) -> Any | None:
        v = self.protected_header.get(label_id)
        if v is None:
            v = self.unprotected_header.get(label_id)
        return v

    def certificate_thumbprint(self) -> CoseCertificateHash | None:
        val = self._parameter(HeaderLabel.X5_T)
        return CoseCertificateHash.from_cbor(val) if val is not None else None

    def is_for(self, certificate: X509Certificate) -> bool:
        try:
            tp = self.certificate_thumbprint()
        except CoseError:
            return False
        return True if tp is None else tp.matches(certificate).verified

    @classmethod
    def direct(
        cls,
        key: CoseKey,
        options: RecipientOptions = DEFAULT_RECIPIENT_OPTIONS,
    ) -> CoseRecipient:
        _require_symmetric(key, "A direct recipient")
        kid = options.resolve_kid(key)
        return cls.create(
            b"", _headers_for(CoseAlgorithm.DIRECT, kid), b"", options.recipients
        )

    @classmethod
    def key_wrap(
        cls,
        content_key: bytes,
        kek_key: CoseKey,
        options: RecipientOptions = DEFAULT_RECIPIENT_OPTIONS,
    ) -> CoseRecipient:
        _require_symmetric(kek_key, "A key-wrap recipient")
        kek = kek_key.private_key_bytes()
        alg = key_wrap_algorithm_for(len(kek))
        kek_key.require_algorithm(alg)
        kek_key.require_operation((CoseKeyOperation.WRAP_KEY, CoseKeyOperation.ENCRYPT))
        kid = options.resolve_kid(kek_key)
        wrapped = aes_key_wrap(kek, content_key)
        return cls.create(b"", _headers_for(alg, kid), wrapped, options.recipients)

    @classmethod
    def ecdh_direct(
        cls,
        recipient_key: CoseKey,
        ephemeral_key: CoseKey,
        content_algorithm: CoseAlgorithm,
        ecdh_algorithm: CoseAlgorithm,
        options: EcdhRecipientOptions = DEFAULT_ECDH_OPTIONS,
    ) -> AgreedRecipient:
        if ecdh_algorithm.family is not AlgorithmFamily.ECDH_DIRECT:
            raise CoseError(
                f"The COSE algorithm '{ecdh_algorithm.alg_name}' is not a direct ECDH key agreement algorithm!"
            )
        key_length = content_key_size_of(content_algorithm)
        protected_bytes = _protected_for(ecdh_algorithm)
        secret = _agree(ephemeral_key, recipient_key, ecdh_algorithm)
        ctx = kdf_context(
            KdfContextParts(
                algorithm_id=content_algorithm.id,
                key_length=key_length,
                protected_bytes=protected_bytes,
                party_u=options.party_u,
                party_v=options.party_v,
            )
        )
        derived = hkdf_derive(_hash_of(ecdh_algorithm), secret, options.salt, ctx, key_length)
        unprotected = _ecdh_headers_for(ephemeral_key, options, recipient_key)
        recipient = cls.create(protected_bytes, unprotected, b"", options.recipients)
        content_key = CoseKey.from_symmetric_key(derived, algorithm=content_algorithm)
        return AgreedRecipient(recipient, content_key)

    @classmethod
    def ecdh_key_wrap(
        cls,
        content_key: bytes,
        recipient_key: CoseKey,
        ephemeral_key: CoseKey,
        ecdh_algorithm: CoseAlgorithm,
        options: EcdhRecipientOptions = DEFAULT_ECDH_OPTIONS,
    ) -> CoseRecipient:
        if ecdh_algorithm.family is not AlgorithmFamily.ECDH_KEY_WRAP:
            raise CoseError(
                f"The COSE algorithm '{ecdh_algorithm.alg_name}' is not an ECDH key agreement with key wrap!"
            )
        kek_len = ecdh_algorithm.key_size
        if kek_len is None:
            raise CoseError(f"Algorithm '{ecdh_algorithm.alg_name}' has no KEK size!")
        kw_alg = key_wrap_algorithm_for(kek_len)
        protected_bytes = _protected_for(ecdh_algorithm)
        secret = _agree(ephemeral_key, recipient_key, ecdh_algorithm)
        ctx = kdf_context(
            KdfContextParts(
                algorithm_id=kw_alg.id,
                key_length=kek_len,
                protected_bytes=protected_bytes,
                party_u=options.party_u,
                party_v=options.party_v,
            )
        )
        kek = hkdf_derive(_hash_of(ecdh_algorithm), secret, options.salt, ctx, kek_len)
        wrapped = aes_key_wrap(kek, content_key)
        unprotected = _ecdh_headers_for(ephemeral_key, options, recipient_key)
        return cls.create(protected_bytes, unprotected, wrapped, options.recipients)

    def _bytes_param(self, label_id: int) -> bytes | None:
        val = self._parameter(label_id)
        if val is None:
            return None
        raw = cbor_as_bytes(val)
        if raw is None:
            raise CoseError("An ECDH header parameter must be a byte string!")
        return raw

    def _party_info(self, id_lbl: int, nonce_lbl: int, other_lbl: int) -> PartyInfo:
        nonce_val = self._parameter(nonce_lbl)
        nonce: bytes | int | None
        if nonce_val is None:
            nonce = None
        elif isinstance(nonce_val, bytes):
            nonce = nonce_val
        elif type(nonce_val) is int:
            nonce = nonce_val
        else:
            raise CoseError("A party nonce must be a byte string or an integer!")
        return PartyInfo(
            identity=self._bytes_param(id_lbl),
            nonce=nonce,
            other=self._bytes_param(other_lbl),
        )

    def _agreed_content_key(
        self,
        alg: CoseAlgorithm,
        key: CoseKey,
        content_algorithm: CoseAlgorithm | None,
    ) -> bytes | None:
        if key.key_type not in (KEY_TYPE_EC2, KEY_TYPE_OKP) or not key.is_private:
            return None
        eph_val = self._parameter(HeaderLabel.EPHEMERAL_KEY)
        if eph_val is None:
            return None
        try:
            ephemeral = CoseKey.parse_cbor(eph_val)
            if ephemeral.key_type != key.key_type or ephemeral.curve_id != key.curve_id:
                return None
            secret = _agree(key, ephemeral, alg)
            salt = self._bytes_param(HeaderLabel.SALT)
            party_u = self._party_info(
                HeaderLabel.PARTY_U_IDENTITY,
                HeaderLabel.PARTY_U_NONCE,
                HeaderLabel.PARTY_U_OTHER,
            )
            party_v = self._party_info(
                HeaderLabel.PARTY_V_IDENTITY,
                HeaderLabel.PARTY_V_NONCE,
                HeaderLabel.PARTY_V_OTHER,
            )
            if alg.family is AlgorithmFamily.ECDH_DIRECT:
                if content_algorithm is None or self.ciphertext:
                    return None
                key_len = content_key_size_of(content_algorithm)
                ctx = kdf_context(
                    KdfContextParts(
                        algorithm_id=content_algorithm.id,
                        key_length=key_len,
                        protected_bytes=self.protected_header_bytes,
                        party_u=party_u,
                        party_v=party_v,
                    )
                )
                return hkdf_derive(_hash_of(alg), secret, salt, ctx, key_len)

            kek_len = alg.key_size
            if kek_len is None:
                return None
            kw_alg = key_wrap_algorithm_for(kek_len)
            ctx = kdf_context(
                KdfContextParts(
                    algorithm_id=kw_alg.id,
                    key_length=kek_len,
                    protected_bytes=self.protected_header_bytes,
                    party_u=party_u,
                    party_v=party_v,
                )
            )
            kek = hkdf_derive(_hash_of(alg), secret, salt, ctx, kek_len)
            return aes_key_unwrap(kek, self.ciphertext)
        except CoseError:
            return None

    def content_key(
        self,
        key: CoseKey,
        content_algorithm: CoseAlgorithm | None = None,
    ) -> bytes | None:
        alg = self.algorithm
        if alg is None:
            return None
        if not self.protected_header.permits_algorithm(alg) or not self.unprotected_header.permits_algorithm(alg):
            return None
        if alg.family in (AlgorithmFamily.ECDH_DIRECT, AlgorithmFamily.ECDH_KEY_WRAP):
            return self._agreed_content_key(alg, key, content_algorithm)
        if key.key_type != KEY_TYPE_SYMMETRIC:
            return None
        try:
            if alg.family is AlgorithmFamily.DIRECT:
                if self.protected_header_bytes or self.ciphertext:
                    return None
                content = content_algorithm or key.algorithm
                if content is not None:
                    key.require_algorithm(content)
                    if content.family is AlgorithmFamily.HMAC:
                        key.require_operation((CoseKeyOperation.MAC_VERIFY,))
                    elif content.is_content_encryption:
                        key.require_operation(
                            (CoseKeyOperation.DECRYPT, CoseKeyOperation.UNWRAP_KEY)
                        )
                    else:
                        return None
                elif key.key_operations is not None:
                    return None
                return key.private_key_bytes()
            if alg.family is AlgorithmFamily.KEY_WRAP:
                if key.k is None or alg.key_size != len(key.k):
                    return None
                key.require_algorithm(alg)
                key.require_operation((CoseKeyOperation.UNWRAP_KEY, CoseKeyOperation.DECRYPT))
                return aes_key_unwrap(key.private_key_bytes(), self.ciphertext)
        except CoseError:
            return None
        return None

    def to_cbor(self) -> list[Any]:
        items: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.ciphertext,
        ]
        if self.recipients:
            items.append([r.to_cbor() for r in self.recipients])
        return items

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())


def parse_recipients(items: list[Any], limits: CoseParseLimits) -> list[CoseRecipient]:
    count = [0]
    return _parse_level(items, 1, limits, count)


def _parse_level(
    items: list[Any],
    depth: int,
    limits: CoseParseLimits,
    count: list[int],
) -> list[CoseRecipient]:
    if depth > limits.max_recipient_depth:
        raise CoseError(
            f"COSE recipient depth limit exceeded (maximum {limits.max_recipient_depth})!"
        )
    count[0] += len(items)
    if count[0] > limits.max_recipients:
        raise CoseError(
            f"COSE recipient count limit exceeded (maximum {limits.max_recipients})!"
        )
    out: list[CoseRecipient] = []
    for val in items:
        if not isinstance(val, list):
            raise CoseError(
                f"A COSE_recipient must be a CBOR array, got {cbor_type_name(val)}!"
            )
        if len(val) not in (3, 4):
            raise CoseError(
                f"A COSE_recipient must have 3 or 4 elements, got {len(val)}!"
            )
        protected_bytes = cbor_as_bytes(val[0])
        if protected_bytes is None:
            raise CoseError(
                "The protected header bucket of COSE_recipient must be a byte string!"
            )
        unprotected = CoseHeaders.parse(val[1])
        if val[2] is None:
            ct = b""
        else:
            b = cbor_as_bytes(val[2])
            if b is None:
                raise CoseError(
                    "The ciphertext of COSE_recipient must be a byte string or null!"
                )
            ct = b
        nested: list[CoseRecipient] = []
        if len(val) == 4:
            if not isinstance(val[3], list) or not val[3]:
                raise CoseError("Nested recipients of COSE_recipient must be a non-empty array!")
            nested = _parse_level(val[3], depth + 1, limits, count)
        out.append(CoseRecipient.create(protected_bytes, unprotected, ct, nested))
    return out
