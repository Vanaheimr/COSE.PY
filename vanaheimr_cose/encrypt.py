# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Encrypt0 (CBOR tag 16) and COSE_Encrypt (CBOR tag 96) with
AES-128/192/256-GCM and ChaCha20/Poly1305 (RFC 9052 §5, RFC 9053 §4)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .aead import (
    AEAD_NONCE_SIZE,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    chacha_poly_decrypt,
    chacha_poly_encrypt,
)
from .algorithm import AlgorithmFamily, CoseAlgorithm
from .cbor_bridge import (
    DEFAULT_PARSE_LIMITS,
    CborTag,
    CoseParseLimits,
    cbor_as_bytes,
    cbor_type_name,
    check_cbor_limits,
    decode_lenient,
    encode_preserve,
)
from .curve import KEY_TYPE_SYMMETRIC
from .errors import CoseError, Decryption
from .headers import (
    CoseHeaders,
    verify_critical_header_parameters,
    verify_initialization_vectors,
)
from .key import CoseKey, CoseKeyOperation
from .labels import HeaderLabel
from .recipient import CoseRecipient, parse_recipients, require_recipients_compatible
from .x509 import X509Certificate

COSE_ENCRYPT0_TAG = 16
COSE_ENCRYPT_TAG = 96
ENCRYPT0_CONTEXT = "Encrypt0"
ENCRYPT_CONTEXT = "Encrypt"

_UNSET: Any = object()


def enc_structure(
    context: str,
    protected_header_bytes: bytes,
    external_aad: bytes | None = None,
) -> bytes:
    """Encode Enc_structure = [ context, protected, external_aad ] (RFC 9052 §5.3)."""
    return encode_preserve([
        context,
        bytes(protected_header_bytes),
        bytes(external_aad) if external_aad is not None else b"",
    ])


@dataclass(frozen=True)
class EncryptOptions:
    iv: bytes
    key_identifier: Any = _UNSET
    external_aad: bytes | None = None
    detach_payload: bool = False
    tagged: bool = True

    def resolve_kid(self, key: CoseKey) -> bytes | None:
        if self.key_identifier is _UNSET:
            return key.key_identifier
        return self.key_identifier


@dataclass(frozen=True)
class DecryptOptions:
    external_aad: bytes | None = None
    detached_ciphertext: bytes | None = None
    expected_algorithm: CoseAlgorithm | None = None
    also_understood: tuple[Any, ...] = ()
    recipient_certificate: X509Certificate | None = None


DEFAULT_DECRYPT_OPTIONS = DecryptOptions()


def _aead_encrypt(
    alg: CoseAlgorithm,
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes,
) -> bytes:
    if alg.family is AlgorithmFamily.CHACHA20_POLY1305:
        return chacha_poly_encrypt(key, nonce, plaintext, aad)
    if alg.family is AlgorithmFamily.AES_GCM:
        return aes_gcm_encrypt(key, nonce, plaintext, aad)
    raise CoseError(f"Algorithm '{alg.alg_name}' is not a content encryption algorithm!")


def _aead_decrypt(
    alg: CoseAlgorithm,
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes | None:
    if alg.family is AlgorithmFamily.CHACHA20_POLY1305:
        return chacha_poly_decrypt(key, nonce, ciphertext, aad)
    if alg.family is AlgorithmFamily.AES_GCM:
        return aes_gcm_decrypt(key, nonce, ciphertext, aad)
    raise CoseError(f"Algorithm '{alg.alg_name}' is not a content encryption algorithm!")


def _require_content_encryption(key: CoseKey) -> CoseAlgorithm:
    alg = key.algorithm
    if alg is None:
        raise CoseError(
            "An encrypted COSE message needs a content encryption algorithm on the key or protected header!"
        )
    if not alg.is_content_encryption:
        raise CoseError(
            f"The COSE algorithm '{alg.alg_name}' is not a supported content encryption algorithm!"
        )
    return alg


def _require_usable(key: CoseKey, alg: CoseAlgorithm) -> None:
    if not alg.is_content_encryption:
        raise CoseError(
            f"The COSE algorithm '{alg.alg_name}' is not a supported content encryption algorithm!"
        )
    if key.key_type != KEY_TYPE_SYMMETRIC:
        raise CoseError(
            f"An encrypted COSE message needs a Symmetric key, got key type {key.key_type}!"
        )
    key.require_algorithm(alg)
    key.require_operation((CoseKeyOperation.ENCRYPT, CoseKeyOperation.WRAP_KEY))
    width = len(key.private_key_bytes())
    if alg.key_size is not None and width != alg.key_size:
        raise CoseError(
            f"Algorithm '{alg.alg_name}' needs a {alg.key_size}-byte key, got {width}!"
        )


def _iv_of(protected: CoseHeaders, unprotected: CoseHeaders) -> bytes | None:
    val = protected.get(HeaderLabel.IV)
    if val is None:
        val = unprotected.get(HeaderLabel.IV)
    if val is None:
        return None
    raw = cbor_as_bytes(val)
    if raw is None:
        raise CoseError("The initialization vector of a COSE message must be a byte string!")
    return raw


def _untag(value: Any, tag: int, elements: int, what: str) -> tuple[bool, list[Any]]:
    if isinstance(value, CborTag):
        if value.number != tag:
            raise CoseError(f"A {what} message must be tagged with CBOR tag {tag}, got {value.number}!")
        is_tagged = True
        msg = value.value
    else:
        is_tagged = False
        msg = value
    if not isinstance(msg, list):
        raise CoseError(f"A {what} message must be a CBOR array, got {cbor_type_name(msg)}!")
    if len(msg) != elements:
        raise CoseError(f"A {what} message must have {elements} elements, got {len(msg)}!")
    return (is_tagged, msg)


def _ciphertext_of(value: Any, what: str) -> bytes | None:
    if value is None:
        return None
    b = cbor_as_bytes(value)
    if b is None:
        raise CoseError(f"The ciphertext of a {what} message must be a byte string or null!")
    return b


def _decrypt_common(
    protected_bytes: bytes,
    protected_header: CoseHeaders,
    unprotected_header: CoseHeaders,
    carried_ct: bytes | None,
    content_key: bytes,
    context: str,
    options: DecryptOptions,
) -> Decryption:
    crit = verify_critical_header_parameters(
        protected_header, unprotected_header, options.also_understood
    )
    if not crit.verified:
        return Decryption.fail(crit.reason or "Critical header failure")
    iv_check = verify_initialization_vectors(protected_header, unprotected_header)
    if not iv_check.verified:
        return Decryption.fail(iv_check.reason or "IV conflict")

    stated = protected_header.algorithm or unprotected_header.algorithm
    alg = options.expected_algorithm or stated
    if alg is None:
        return Decryption.fail(
            "This COSE message does not state its content encryption algorithm!"
        )
    if stated is not None and stated is not alg:
        return Decryption.fail(
            f"Message encrypted with '{stated.alg_name}', but '{alg.alg_name}' was expected!"
        )
    if not protected_header.permits_algorithm(alg) or not unprotected_header.permits_algorithm(alg):
        return Decryption.fail("Conflicting or unsupported alg header!")
    if not alg.is_content_encryption:
        return Decryption.fail(
            f"The COSE algorithm '{alg.alg_name}' is not a supported content encryption algorithm!"
        )
    if alg.key_size is not None and len(content_key) != alg.key_size:
        return Decryption.fail(
            f"Algorithm '{alg.alg_name}' needs a {alg.key_size}-byte key, got {len(content_key)}!"
        )
    try:
        nonce = _iv_of(protected_header, unprotected_header)
    except CoseError as exc:
        return Decryption.fail(exc.message)
    if nonce is None:
        return Decryption.fail("This COSE message carries no IV!")
    if len(nonce) != AEAD_NONCE_SIZE:
        return Decryption.fail(
            f"{alg.alg_name} requires a {AEAD_NONCE_SIZE}-byte nonce, got {len(nonce)}!"
        )

    if carried_ct is not None and options.detached_ciphertext is not None:
        return Decryption.fail(
            "This COSE message carries its ciphertext, and a detached ciphertext was also supplied!"
        )
    body = carried_ct if carried_ct is not None else options.detached_ciphertext
    if body is None:
        return Decryption.fail(
            "This COSE message carries a detached ciphertext, which must be supplied!"
        )
    try:
        aad = enc_structure(context, protected_bytes, options.external_aad)
        pt = _aead_decrypt(alg, content_key, nonce, body, aad)
    except CoseError as exc:
        return Decryption.fail(exc.message)
    if pt is None:
        return Decryption.fail("The ciphertext did not authenticate under this key!")
    return Decryption.ok(pt)


@dataclass(frozen=True)
class CoseEncrypt0:
    """A COSE_Encrypt0 message (RFC 9052 §5.2, tag 16)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    ciphertext: bytes | None
    is_tagged: bool = True

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        ciphertext: bytes | None,
        is_tagged: bool = True,
    ) -> CoseEncrypt0:
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            ciphertext=bytes(ciphertext) if ciphertext is not None else None,
            is_tagged=is_tagged,
        )

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    @property
    def key_identifier(self) -> bytes | None:
        return self.protected_header.key_identifier or self.unprotected_header.key_identifier

    def iv(self) -> bytes | None:
        return _iv_of(self.protected_header, self.unprotected_header)

    @property
    def is_detached(self) -> bool:
        return self.ciphertext is None

    def to_be_encrypted(self, external_aad: bytes | None = None) -> bytes:
        return enc_structure(ENCRYPT0_CONTEXT, self.protected_header_bytes, external_aad)

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes,
        key: CoseKey,
        options: EncryptOptions,
    ) -> CoseEncrypt0:
        alg = _require_content_encryption(key)
        kid = options.resolve_kid(key)
        unprotected: list[tuple[Any, Any]] = [(HeaderLabel.IV, bytes(options.iv))]
        if kid is not None:
            unprotected.append((HeaderLabel.KEY_IDENTIFIER, kid))
        protected = CoseHeaders(((HeaderLabel.ALGORITHM, alg.id),))
        return cls.encrypt_with_headers(plaintext, key, protected, CoseHeaders(unprotected), options)

    @classmethod
    def encrypt_with_headers(
        cls,
        plaintext: bytes,
        key: CoseKey,
        protected_header: CoseHeaders,
        unprotected_header: CoseHeaders | None,
        options: EncryptOptions,
    ) -> CoseEncrypt0:
        alg = protected_header.algorithm or _require_content_encryption(key)
        if not protected_header.permits_algorithm(alg) or (
            unprotected_header is not None and not unprotected_header.permits_algorithm(alg)
        ):
            raise CoseError("Conflicting or unsupported alg header!")
        _require_usable(key, alg)
        protected_bytes = protected_header.to_protected_bytes()
        aad = enc_structure(ENCRYPT0_CONTEXT, protected_bytes, options.external_aad)
        ct = _aead_encrypt(alg, key.private_key_bytes(), options.iv, plaintext, aad)
        return cls.create(
            protected_bytes,
            unprotected_header,
            None if options.detach_payload else ct,
            options.tagged,
        )

    def decrypt(
        self,
        key: CoseKey,
        options: DecryptOptions = DEFAULT_DECRYPT_OPTIONS,
    ) -> Decryption:
        if key.key_type != KEY_TYPE_SYMMETRIC:
            return Decryption.fail(
                f"A COSE_Encrypt0 message needs a Symmetric key, got key type {key.key_type}!"
            )
        alg = options.expected_algorithm or self.algorithm
        try:
            if alg is not None:
                key.require_algorithm(alg)
            key.require_operation((CoseKeyOperation.DECRYPT, CoseKeyOperation.UNWRAP_KEY))
            key_bytes = key.private_key_bytes()
        except CoseError as exc:
            return Decryption.fail(exc.message)
        return _decrypt_common(
            self.protected_header_bytes,
            self.protected_header,
            self.unprotected_header,
            self.ciphertext,
            key_bytes,
            ENCRYPT0_CONTEXT,
            options,
        )

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseEncrypt0:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseEncrypt0:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value)

    @classmethod
    def _parse_checked(cls, value: Any) -> CoseEncrypt0:
        is_tagged, items = _untag(value, COSE_ENCRYPT0_TAG, 3, "COSE_Encrypt0")
        protected_bytes = cbor_as_bytes(items[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Encrypt0 must be a byte string!")
        unprotected = CoseHeaders.parse(items[1])
        ct = _ciphertext_of(items[2], "COSE_Encrypt0")
        return cls.create(protected_bytes, unprotected, ct, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.ciphertext,
        ]
        return CborTag(COSE_ENCRYPT0_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())


@dataclass(frozen=True)
class CoseEncrypt:
    """A COSE_Encrypt message (RFC 9052 §5.1, tag 96)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    ciphertext: bytes | None
    recipients: tuple[CoseRecipient, ...]
    is_tagged: bool = True

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        ciphertext: bytes | None,
        recipients: Sequence[CoseRecipient],
        is_tagged: bool = True,
    ) -> CoseEncrypt:
        recs = tuple(recipients)
        if not recs:
            raise CoseError("A COSE_Encrypt message must carry at least one recipient!")
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            ciphertext=bytes(ciphertext) if ciphertext is not None else None,
            recipients=recs,
            is_tagged=is_tagged,
        )

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        return self.protected_header.algorithm or self.unprotected_header.algorithm

    def iv(self) -> bytes | None:
        return _iv_of(self.protected_header, self.unprotected_header)

    @property
    def is_detached(self) -> bool:
        return self.ciphertext is None

    def to_be_encrypted(self, external_aad: bytes | None = None) -> bytes:
        return enc_structure(ENCRYPT_CONTEXT, self.protected_header_bytes, external_aad)

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes,
        content_key: CoseKey,
        recipients: Sequence[CoseRecipient],
        options: EncryptOptions,
    ) -> CoseEncrypt:
        alg = _require_content_encryption(content_key)
        _require_usable(content_key, alg)
        require_recipients_compatible(recipients, "A COSE_Encrypt message")

        protected_bytes = CoseHeaders(((HeaderLabel.ALGORITHM, alg.id),)).to_protected_bytes()
        aad = enc_structure(ENCRYPT_CONTEXT, protected_bytes, options.external_aad)
        ct = _aead_encrypt(alg, content_key.private_key_bytes(), options.iv, plaintext, aad)
        unprotected = CoseHeaders(((HeaderLabel.IV, bytes(options.iv)),))
        return cls.create(
            protected_bytes,
            unprotected,
            None if options.detach_payload else ct,
            recipients,
            options.tagged,
        )

    def decrypt(
        self,
        key: CoseKey,
        options: DecryptOptions = DEFAULT_DECRYPT_OPTIONS,
    ) -> Decryption:
        tried = 0
        target_alg = options.expected_algorithm or self.algorithm
        for recipient in self.recipients:
            if options.recipient_certificate is not None and not recipient.is_for(
                options.recipient_certificate
            ):
                continue
            content_key = recipient.content_key(key, target_alg)
            if content_key is None:
                continue
            tried += 1
            res = _decrypt_common(
                self.protected_header_bytes,
                self.protected_header,
                self.unprotected_header,
                self.ciphertext,
                content_key,
                ENCRYPT_CONTEXT,
                options,
            )
            if res.decrypted:
                return res
        if tried == 0:
            return Decryption.fail(
                "None of the recipients of this COSE_Encrypt message yielded a content key for the given key!"
            )
        return Decryption.fail(
            "A recipient yielded a content key, but the ciphertext did not authenticate under it!"
        )

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseEncrypt:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val, limits)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseEncrypt:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value, limits)

    @classmethod
    def _parse_checked(cls, value: Any, limits: CoseParseLimits) -> CoseEncrypt:
        is_tagged, items = _untag(value, COSE_ENCRYPT_TAG, 4, "COSE_Encrypt")
        protected_bytes = cbor_as_bytes(items[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Encrypt must be a byte string!")
        unprotected = CoseHeaders.parse(items[1])
        ct = _ciphertext_of(items[2], "COSE_Encrypt")
        if not isinstance(items[3], list) or not items[3]:
            raise CoseError("A COSE_Encrypt message must carry a non-empty array of recipients!")
        recipients = parse_recipients(items[3], limits)
        return cls.create(protected_bytes, unprotected, ct, recipients, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.ciphertext,
            [r.to_cbor() for r in self.recipients],
        ]
        return CborTag(COSE_ENCRYPT_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())
