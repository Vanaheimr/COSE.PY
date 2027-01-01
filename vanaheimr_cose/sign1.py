# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Sign1 (RFC 9052 §4.2, CBOR tag 18), RFC 9338 v2 countersignatures (label 11),
RFC 8152 v1 countersignatures (label 7), and RFC 9360 X.509 chain verification."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from .algorithm import AlgorithmFamily, CoseAlgorithm, sign_with, verify_with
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
from .errors import CoseError, Verification
from .headers import (
    CoseHeaders,
    resolve_algorithm,
    resolve_payload,
    verify_critical_header_parameters,
)
from .key import CoseKey
from .labels import HeaderLabel
from .signature import CoseSignature
from .x509 import X509Certificate
from .x5chain import (
    DEFAULT_CHAIN_OPTIONS,
    ChainValidationOptions,
    CoseCertificateChain,
    CoseCertificateHash,
    certificate_chain_of,
    certificate_thumbprint_of,
    check_chain_length,
    x5chain_of,
)

COSE_SIGN1_TAG = 18
SIGNATURE_CONTEXT = "Signature1"
COUNTERSIGNATURE_CONTEXT = "CounterSignatureV2"
RFC8152_COUNTERSIGNATURE_CONTEXT = "CounterSignature"

_UNSET: Any = object()


@dataclass(frozen=True)
class Sign1Options:
    """Options for signing a COSE_Sign1, COSE_Sign, or countersignature.

    `key_identifier`: omit (default `_UNSET`) to inherit from key; pass `None` to suppress `kid`;
    pass `bytes` to set an explicit `kid`.

    `deterministic`: make ML-DSA signatures, also within a composite, the same bytes each
    time. Python computes them, and how long that takes may depend on the private key. All
    other algorithms give the same bytes each time anyway, RSASSA-PSS with an unchanged `salt`.
    """

    key_identifier: Any = _UNSET
    external_aad: bytes | None = None
    detach_payload: bool = False
    tagged: bool = True
    canonicalize_payload: bool = True
    salt: bytes | None = None
    deterministic: bool = False

    def resolve_kid(self, key: CoseKey) -> bytes | None:
        if self.key_identifier is _UNSET:
            return key.key_identifier
        return self.key_identifier


DEFAULT_SIGN1_OPTIONS = Sign1Options()


@dataclass(frozen=True)
class VerifyOptions:
    external_aad: bytes | None = None
    detached_payload: bytes | None = None
    expected_algorithm: CoseAlgorithm | None = None
    also_understood: tuple[Any, ...] = ()
    max_verification_pairs: int = 4096


DEFAULT_VERIFY_OPTIONS = VerifyOptions()


@dataclass(frozen=True)
class CertificateChainVerification:
    verified: bool
    signer: X509Certificate | None = None
    reason: str | None = None

    @staticmethod
    def ok(signer: X509Certificate) -> CertificateChainVerification:
        return CertificateChainVerification(True, signer, None)

    @staticmethod
    def fail(reason: str) -> CertificateChainVerification:
        return CertificateChainVerification(False, None, reason)


def verify_signature(
    algorithm: CoseAlgorithm,
    key: CoseKey,
    to_be_signed: bytes,
    signature: bytes,
) -> Verification:
    try:
        ver_mat = key.check_verification_key(algorithm)
        ok = verify_with(algorithm, key.curve, to_be_signed, signature, ver_mat)
    except CoseError as exc:
        return Verification.fail(exc.message)
    if ok:
        return Verification.ok()
    return Verification.fail("The signature is not valid for this payload and this key!")


def verify_certified_signer(
    protected: CoseHeaders,
    unprotected: CoseHeaders,
    trust_anchors: Sequence[X509Certificate],
    verify_options: VerifyOptions,
    chain_options: ChainValidationOptions,
    what: str,
    verify: Callable[[CoseKey, tuple[Any, ...]], Verification],
    require_protected_certificate: bool,
) -> CertificateChainVerification:
    """Walk the chain a signer carries to a trust anchor and verify with the key it ends in.

    The signer is a COSE_Sign1 message or one signature of a COSE_Sign message. `verify`
    checks the signature itself, and is told which header parameters have been processed
    here on behalf of a `crit`. Internal.
    """
    understood = (*verify_options.also_understood, HeaderLabel.X5_CHAIN, HeaderLabel.X5_T)
    crit = verify_critical_header_parameters(protected, unprotected, understood)
    if not crit.verified:
        return CertificateChainVerification.fail(crit.reason or "Critical header failure")
    # Count before reading: the DER of every certificate is parsed below.
    carried = x5chain_of(protected, unprotected)
    if isinstance(carried, list):
        length = check_chain_length(len(carried), chain_options)
        if not length.verified:
            return CertificateChainVerification.fail(length.reason or "Chain too long")
    try:
        chain = certificate_chain_of(protected, unprotected)
    except CoseError as exc:
        return CertificateChainVerification.fail(exc.message)
    if chain is None:
        return CertificateChainVerification.fail(f"{what} carries no certificate chain!")
    try:
        thumbprint = certificate_thumbprint_of(protected, unprotected)
    except CoseError as exc:
        return CertificateChainVerification.fail(exc.message)
    if thumbprint is not None:
        m = thumbprint.matches(chain.end_entity)
        if not m.verified:
            return CertificateChainVerification.fail(m.reason or "x5t mismatch")
    # A thumbprint in the protected header has just been matched, so it protects a chain in
    # the unprotected one.
    if (
        require_protected_certificate
        and not protected.has(HeaderLabel.X5_CHAIN)
        and not protected.has(HeaderLabel.X5_T)
    ):
        return CertificateChainVerification.fail(
            f'{what} does not protect its end-entity certificate: neither "x5chain" nor '
            '"x5t" is in its protected header [RFC 9360, Section 2]!'
        )
    val = chain.validate(trust_anchors, chain_options)
    if not val.verified:
        return CertificateChainVerification.fail(val.reason or "Chain validation failed")
    if chain.end_entity.restricted_to_rsassa_pss:
        try:
            alg = resolve_algorithm(
                protected,
                unprotected,
                verify_options.expected_algorithm,
                what,
            )
        except CoseError:
            alg = None
        if alg is not None and alg.family is not AlgorithmFamily.RSA_PSS:
            return CertificateChainVerification.fail(
                f"The end-entity certificate '{chain.end_entity.subject}' restricts its key to RSASSA-PSS, but this message uses '{alg.alg_name}' [RFC 4055, Section 3.1]!"
            )
    res = verify(chain.public_key, understood)
    if res.verified:
        return CertificateChainVerification.ok(chain.end_entity)
    return CertificateChainVerification.fail(res.reason or "Signature verification failed")


@dataclass(frozen=True)
class CoseSign1:
    """A COSE_Sign1 message (RFC 9052 §4.2, tag 18)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    payload: bytes | None
    signature: bytes
    is_tagged: bool = True

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        payload: bytes | None,
        signature: bytes,
        is_tagged: bool = True,
    ) -> CoseSign1:
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            payload=bytes(payload) if payload is not None else None,
            signature=bytes(signature),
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
    def to_be_signed_bytes(
        protected_header_bytes: bytes,
        payload: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            SIGNATURE_CONTEXT,
            bytes(protected_header_bytes),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
        ])

    def to_be_signed(
        self,
        external_aad: bytes | None = None,
        detached_payload: bytes | None = None,
    ) -> bytes:
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Sign1 message")
        return self.to_be_signed_bytes(self.protected_header_bytes, payload, external_aad)

    @classmethod
    def sign(
        cls,
        payload: bytes,
        key: CoseKey,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
    ) -> CoseSign1:
        alg = key.algorithm
        if alg is None:
            raise CoseError("The COSE key does not name the signature algorithm to use!")
        kid = options.resolve_kid(key)
        protected = CoseHeaders.create(algorithm=alg)
        unprotected = CoseHeaders.create(key_identifier=kid) if kid is not None else CoseHeaders.empty()
        return cls.sign_with_headers(payload, key, protected, unprotected, options, None)

    @classmethod
    def sign_with_application_algorithm(
        cls,
        payload: bytes,
        key: CoseKey,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
    ) -> CoseSign1:
        alg = key.algorithm
        if alg is None:
            raise CoseError("The COSE key does not name the signature algorithm to use!")
        kid = options.resolve_kid(key)
        unprotected = CoseHeaders.create(key_identifier=kid) if kid is not None else CoseHeaders.empty()
        return cls.sign_with_headers(payload, key, CoseHeaders.empty(), unprotected, options, alg)

    @classmethod
    def sign_with_headers(
        cls,
        payload: bytes,
        key: CoseKey,
        protected_header: CoseHeaders,
        unprotected_header: CoseHeaders | None = None,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
        application_algorithm: CoseAlgorithm | None = None,
    ) -> CoseSign1:
        stated = protected_header.algorithm
        if application_algorithm is not None and stated is not None and stated is not application_algorithm:
            raise CoseError(
                f"The protected header bucket names '{stated.alg_name}', but the application context names '{application_algorithm.alg_name}'!"
            )
        alg = stated or application_algorithm
        if alg is None:
            raise CoseError(
                "Neither the protected header bucket nor the application context names the signature algorithm!"
            )
        if not protected_header.permits_algorithm(alg) or (
            unprotected_header is not None and not unprotected_header.permits_algorithm(alg)
        ):
            raise CoseError("Conflicting or unsupported alg header!")

        protected_bytes = protected_header.to_protected_bytes()
        signed_payload = canonicalize_payload(payload) if options.canonicalize_payload else bytes(payload)
        if options.detach_payload and signed_payload != payload:
            raise CoseError(
                "Detached payload differs from its canonical CBOR encoding: canonicalize first or set canonicalize_payload = False!"
            )
        signing_mat = key.check_signing_key(alg)
        tbs = cls.to_be_signed_bytes(protected_bytes, signed_payload, options.external_aad)
        sig = sign_with(alg, key.curve, tbs, signing_mat, options.salt, options.deterministic)
        return cls.create(
            protected_bytes,
            unprotected_header,
            None if options.detach_payload else signed_payload,
            sig,
            options.tagged,
        )

    def verify(
        self,
        key: CoseKey,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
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
                "This COSE_Sign1 message",
            )
            payload = resolve_payload(
                self.payload, options.detached_payload, "this COSE_Sign1 message"
            )
            tbs = self.to_be_signed_bytes(
                self.protected_header_bytes, payload, options.external_aad
            )
        except CoseError as exc:
            return Verification.fail(exc.message)
        return verify_signature(alg, key, tbs, self.signature)

    # --------------------------------------------------- X.509 (RFC 9360)

    def certificate_chain(self) -> CoseCertificateChain | None:
        return certificate_chain_of(self.protected_header, self.unprotected_header)

    def certificate_thumbprint(self) -> CoseCertificateHash | None:
        return certificate_thumbprint_of(self.protected_header, self.unprotected_header)

    def verify_with_certificate_chain(
        self,
        trust_anchors: Sequence[X509Certificate],
        verify_options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
        chain_options: ChainValidationOptions = DEFAULT_CHAIN_OPTIONS,
        *,
        require_protected_certificate: bool = False,
    ) -> CertificateChainVerification:
        """Verify this message against the certificate chain it carries.

        `require_protected_certificate` refuses a message whose protected header holds
        neither `x5chain` nor `x5t`. RFC 9360 section 2 requires the end-entity certificate
        to be integrity protected. The default accepts such a message, because the
        certificate may be protected through the external AAD, which only the application
        knows.
        """
        return verify_certified_signer(
            self.protected_header,
            self.unprotected_header,
            trust_anchors,
            verify_options,
            chain_options,
            "This COSE_Sign1 message",
            lambda key, understood: self.verify(
                key, replace(verify_options, also_understood=understood)
            ),
            require_protected_certificate,
        )

    # --------------------------------------------------- Countersignatures

    def _countersignatures_at(self, label_id: int, not_an_array: str) -> list[CoseSignature]:
        val = self.unprotected_header.get(label_id)
        if val is None:
            return []
        if not isinstance(val, list):
            raise CoseError(not_an_array)
        if val and isinstance(val[0], list):
            return [CoseSignature.parse_cbor(item) for item in val]
        return [CoseSignature.parse_cbor(val)]

    def countersignatures(self) -> list[CoseSignature]:
        return self._countersignatures_at(
            HeaderLabel.COUNTER_SIGNATURE_V2,
            "The countersignature header parameter must be a COSE_Countersignature or an array of them!",
        )

    def rfc8152_countersignatures(self) -> list[CoseSignature]:
        return self._countersignatures_at(
            HeaderLabel.COUNTER_SIGNATURE,
            "The RFC 8152 counter signature header parameter must be a COSE_Signature or an array of them!",
        )

    @staticmethod
    def to_be_countersigned_bytes(
        body_protected: bytes,
        countersig_protected: bytes,
        payload: bytes,
        signature: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            COUNTERSIGNATURE_CONTEXT,
            bytes(body_protected),
            bytes(countersig_protected),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
            [bytes(signature)],
        ])

    @staticmethod
    def to_be_rfc8152_countersigned_bytes(
        body_protected: bytes,
        countersig_protected: bytes,
        payload: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            RFC8152_COUNTERSIGNATURE_CONTEXT,
            bytes(body_protected),
            bytes(countersig_protected),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
        ])

    def to_be_countersigned(
        self,
        countersig: CoseSignature,
        external_aad: bytes | None = None,
        detached_payload: bytes | None = None,
    ) -> bytes:
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Sign1 message")
        return self.to_be_countersigned_bytes(
            self.protected_header_bytes,
            countersig.protected_header_bytes,
            payload,
            self.signature,
            external_aad,
        )

    def add_countersignature(
        self,
        key: CoseKey,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
        detached_payload: bytes | None = None,
    ) -> CoseSign1:
        alg = key.algorithm
        if alg is None:
            raise CoseError("The COSE key does not name the signature algorithm to use!")
        kid = options.resolve_kid(key)
        protected_bytes = CoseHeaders.create(algorithm=alg).to_protected_bytes()
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Sign1 message")
        signing_mat = key.check_signing_key(alg)
        tbs = self.to_be_countersigned_bytes(
            self.protected_header_bytes,
            protected_bytes,
            payload,
            self.signature,
            options.external_aad,
        )
        sig = sign_with(alg, key.curve, tbs, signing_mat, options.salt, options.deterministic)
        added = CoseSignature.create(
            protected_bytes,
            CoseHeaders.create(key_identifier=kid) if kid is not None else CoseHeaders.empty(),
            sig,
        )
        all_cs = self.countersignatures()
        all_cs.append(added)
        cbor_val: Any = (
            all_cs[0].to_cbor() if len(all_cs) == 1 else [c.to_cbor() for c in all_cs]
        )
        new_unprotected = self.unprotected_header.with_param(
            HeaderLabel.COUNTER_SIGNATURE_V2, cbor_val
        )
        return CoseSign1.create(
            self.protected_header_bytes, new_unprotected, self.payload, self.signature, self.is_tagged
        )

    def _verify_any_countersignature(
        self,
        countersig: CoseSignature,
        key: CoseKey,
        options: VerifyOptions,
        build_tbs: Callable[[bytes], bytes],
    ) -> Verification:
        crit = verify_critical_header_parameters(
            countersig.protected_header, countersig.unprotected_header, options.also_understood
        )
        if not crit.verified:
            return crit
        try:
            alg = resolve_algorithm(
                countersig.protected_header,
                countersig.unprotected_header,
                options.expected_algorithm or key.algorithm,
                "This countersignature",
            )
            payload = resolve_payload(
                self.payload, options.detached_payload, "this COSE_Sign1 message"
            )
            tbs = build_tbs(payload)
        except CoseError as exc:
            return Verification.fail(exc.message)
        return verify_signature(alg, key, tbs, countersig.signature)

    def verify_countersignature(
        self,
        countersig: CoseSignature,
        key: CoseKey,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> Verification:
        return self._verify_any_countersignature(
            countersig,
            key,
            options,
            lambda payload: self.to_be_countersigned_bytes(
                self.protected_header_bytes,
                countersig.protected_header_bytes,
                payload,
                self.signature,
                options.external_aad,
            ),
        )

    def verify_rfc8152_countersignature(
        self,
        countersig: CoseSignature,
        key: CoseKey,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> Verification:
        return self._verify_any_countersignature(
            countersig,
            key,
            options,
            lambda payload: self.to_be_rfc8152_countersigned_bytes(
                self.protected_header_bytes,
                countersig.protected_header_bytes,
                payload,
                options.external_aad,
            ),
        )

    # --------------------------------------------------- Serialization

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseSign1:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val, limits)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseSign1:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value, limits)

    @classmethod
    def _parse_checked(cls, value: Any, limits: CoseParseLimits) -> CoseSign1:
        if isinstance(value, CborTag):
            if value.number != COSE_SIGN1_TAG:
                raise CoseError(
                    f"A COSE_Sign1 message must be tagged with CBOR tag {COSE_SIGN1_TAG}, got {value.number}!"
                )
            is_tagged = True
            message = value.value
        else:
            is_tagged = False
            message = value

        if not isinstance(message, list):
            raise CoseError(
                f"A COSE_Sign1 message must be a CBOR array, but was a CBOR {cbor_type_name(message)}!"
            )
        if len(message) != 4:
            raise CoseError(f"A COSE_Sign1 message must have 4 elements, got {len(message)}!")
        protected_bytes = cbor_as_bytes(message[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Sign1 must be a byte string!")
        unprotected = CoseHeaders.parse(message[1])
        if message[2] is None:
            payload: bytes | None = None
        else:
            p = cbor_as_bytes(message[2])
            if p is None:
                raise CoseError("The payload of COSE_Sign1 must be a byte string or null!")
            payload = p
        sig_bytes = cbor_as_bytes(message[3])
        if sig_bytes is None:
            raise CoseError("The signature of COSE_Sign1 must be a byte string!")

        sig_count = 1
        for label_id in (HeaderLabel.COUNTER_SIGNATURE, HeaderLabel.COUNTER_SIGNATURE_V2):
            counter = unprotected.get(label_id)
            if counter is not None:
                if isinstance(counter, list) and counter and isinstance(counter[0], list):
                    sig_count += len(counter)
                else:
                    sig_count += 1
        if sig_count > limits.max_signatures:
            raise CoseError(
                f"COSE signature count limit exceeded (maximum {limits.max_signatures})!"
            )

        return cls.create(protected_bytes, unprotected, payload, sig_bytes, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.payload,
            self.signature,
        ]
        return CborTag(COSE_SIGN1_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())

    def detach(self) -> CoseSign1:
        return CoseSign1.create(
            self.protected_header_bytes, self.unprotected_header, None, self.signature, self.is_tagged
        )

    def attach(self, payload: bytes) -> CoseSign1:
        if self.payload is not None and self.payload != payload:
            raise CoseError("This COSE_Sign1 message already carries a different payload!")
        return CoseSign1.create(
            self.protected_header_bytes,
            self.unprotected_header,
            payload,
            self.signature,
            self.is_tagged,
        )
