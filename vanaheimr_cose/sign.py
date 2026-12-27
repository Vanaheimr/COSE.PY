# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Sign (RFC 9052 §4.1, CBOR tag 98): multi-signer signed messages."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .algorithm import sign_with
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
from .hash import DigestAlgorithm
from .headers import (
    CoseHeaders,
    resolve_algorithm,
    resolve_payload,
    verify_critical_header_parameters,
)
from .key import CoseKey
from .labels import HeaderLabel
from .sign1 import (
    DEFAULT_SIGN1_OPTIONS,
    DEFAULT_VERIFY_OPTIONS,
    CertificateChainVerification,
    Sign1Options,
    VerifyOptions,
    verify_certified_signer,
    verify_signature,
)
from .signature import CoseSignature
from .x509 import X509Certificate
from .x5chain import DEFAULT_CHAIN_OPTIONS, ChainValidationOptions, CoseCertificateChain

COSE_SIGN_TAG = 98
SIGNATURE_CONTEXT = "Signature"


@dataclass(frozen=True)
class KeyVerification:
    """One result in caller key order, without the key itself."""

    key_index: int
    verified: bool
    reason: str | None


@dataclass(frozen=True)
class SignatureVerification:
    """Verification results for a signature in wire order."""

    signature_index: int
    results: tuple[KeyVerification, ...]


def _signature_over(
    body_protected: bytes,
    payload: bytes,
    key: CoseKey,
    options: Sign1Options,
    certificate_chain: CoseCertificateChain | None,
) -> CoseSignature:
    alg = key.algorithm
    if alg is None:
        raise CoseError("The COSE key does not name the signature algorithm to use!")
    kid = options.resolve_kid(key)
    protected = CoseHeaders.create(algorithm=alg)
    if certificate_chain is not None:
        protected = protected.with_param(HeaderLabel.X5_CHAIN, certificate_chain.to_cbor())
    protected_bytes = protected.to_protected_bytes()
    signing_mat = key.check_signing_key(alg)
    tbs = CoseSign.to_be_signed_bytes(
        body_protected, protected_bytes, payload, options.external_aad
    )
    sig = sign_with(alg, key.curve, tbs, signing_mat, options.salt, options.deterministic)
    return CoseSignature.create(
        protected_bytes,
        CoseHeaders.create(key_identifier=kid) if kid is not None else CoseHeaders.empty(),
        sig,
    )


@dataclass(frozen=True)
class CoseSign:
    """A multi-signer COSE_Sign message (RFC 9052 §4.1, tag 98)."""

    protected_header_bytes: bytes
    protected_header: CoseHeaders
    unprotected_header: CoseHeaders
    payload: bytes | None
    signatures: tuple[CoseSignature, ...]
    is_tagged: bool = True

    @classmethod
    def create(
        cls,
        protected_header_bytes: bytes,
        unprotected_header: CoseHeaders | None,
        payload: bytes | None,
        signatures: Sequence[CoseSignature],
        is_tagged: bool = True,
    ) -> CoseSign:
        sigs = tuple(signatures)
        if not sigs:
            raise CoseError("A COSE_Sign message must carry at least one signature!")
        protected = CoseHeaders.parse_protected(protected_header_bytes)
        return cls(
            protected_header_bytes=bytes(protected_header_bytes),
            protected_header=protected,
            unprotected_header=unprotected_header if unprotected_header is not None else CoseHeaders.empty(),
            payload=bytes(payload) if payload is not None else None,
            signatures=sigs,
            is_tagged=is_tagged,
        )

    @property
    def is_detached(self) -> bool:
        return self.payload is None

    @staticmethod
    def to_be_signed_bytes(
        body_protected: bytes,
        signature_protected: bytes,
        payload: bytes,
        external_aad: bytes | None = None,
    ) -> bytes:
        return encode_preserve([
            SIGNATURE_CONTEXT,
            bytes(body_protected),
            bytes(signature_protected),
            bytes(external_aad) if external_aad is not None else b"",
            bytes(payload),
        ])

    def to_be_signed(
        self,
        signature: CoseSignature,
        external_aad: bytes | None = None,
        detached_payload: bytes | None = None,
    ) -> bytes:
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Sign message")
        return self.to_be_signed_bytes(
            self.protected_header_bytes, signature.protected_header_bytes, payload, external_aad
        )

    @classmethod
    def sign(
        cls,
        payload: bytes,
        key: CoseKey,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
        *,
        certificate_chain: CoseCertificateChain | None = None,
    ) -> CoseSign:
        """Sign a payload with a first signer.

        `certificate_chain` holds the certificates of this signer, end-entity first. They
        travel as `x5chain` in the protected bucket of its signature. The chain is written
        as given: whether it is valid and certifies the key is for the verifier to find out.
        """
        signed = canonicalize_payload(payload) if options.canonicalize_payload else bytes(payload)
        if options.detach_payload and signed != payload:
            raise CoseError("Detached payload differs from its canonical CBOR encoding!")
        first_sig = _signature_over(b"", signed, key, options, certificate_chain)
        return cls.create(
            b"",
            CoseHeaders.empty(),
            None if options.detach_payload else signed,
            (first_sig,),
            options.tagged,
        )

    def add_signature(
        self,
        key: CoseKey,
        options: Sign1Options = DEFAULT_SIGN1_OPTIONS,
        detached_payload: bytes | None = None,
        *,
        certificate_chain: CoseCertificateChain | None = None,
    ) -> CoseSign:
        """Return a copy with one more signer, which may bring its own `certificate_chain`."""
        payload = resolve_payload(self.payload, detached_payload, "this COSE_Sign message")
        next_sig = _signature_over(
            self.protected_header_bytes, payload, key, options, certificate_chain
        )
        return CoseSign.create(
            self.protected_header_bytes,
            self.unprotected_header,
            self.payload,
            (*self.signatures, next_sig),
            self.is_tagged,
        )

    def verify(
        self,
        signature: CoseSignature,
        key: CoseKey,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> Verification:
        if signature not in self.signatures:
            return Verification.fail(
                "The given signature is not one of the signatures of this COSE_Sign message!"
            )
        return self._verifier_for(signature, options, options.external_aad)(key)

    def verify_with_certificate_chain(
        self,
        signature: CoseSignature,
        trust_anchors: Sequence[X509Certificate],
        verify_options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
        chain_options: ChainValidationOptions = DEFAULT_CHAIN_OPTIONS,
        *,
        require_protected_certificate: bool = False,
    ) -> CertificateChainVerification:
        """Verify one signature of this message against the certificate chain it carries.

        The chain is walked to one of the trust anchors, and the signature has to verify with
        the key of its end-entity certificate. Every signer brings its own chain. One in the
        header of the message body names no signer and is not looked at.

        A success vouches for this one signature. To count signers, collect the keys
        certified this way and pass them to `verify_threshold` or `verify_all`, which count
        every key once.

        `require_protected_certificate` refuses a signature whose protected header holds
        neither `x5chain` nor `x5t`, as on `CoseSign1`.
        """
        if signature not in self.signatures:
            return CertificateChainVerification.fail(
                "The given signature is not one of the signatures of this COSE_Sign message!"
            )
        return verify_certified_signer(
            signature.protected_header,
            signature.unprotected_header,
            trust_anchors,
            verify_options,
            chain_options,
            "This signature of a COSE_Sign message",
            lambda key, understood: self._verifier_for(
                signature, verify_options, verify_options.external_aad, understood
            )(key),
            require_protected_certificate,
        )

    def _verifier_for(
        self,
        signature: CoseSignature,
        options: VerifyOptions,
        external_aad: bytes | None,
        understood: tuple[Any, ...] | None = None,
    ) -> Callable[[CoseKey], Verification]:
        """Resolve common inputs once and encode Sig_structure at most once per row.

        Header parameters `understood` on behalf of the signature alone do not satisfy a
        `crit` of the body.
        """
        body_crit = verify_critical_header_parameters(
            self.protected_header, self.unprotected_header, options.also_understood
        )
        if not body_crit.verified:
            return lambda _: body_crit
        sig_crit = verify_critical_header_parameters(
            signature.protected_header,
            signature.unprotected_header,
            options.also_understood if understood is None else understood,
        )
        if not sig_crit.verified:
            return lambda _: sig_crit
        try:
            payload = resolve_payload(
                self.payload, options.detached_payload, "this COSE_Sign message"
            )
        except CoseError as exc:
            failure = Verification.fail(exc.message)
            return lambda _: failure

        tbs: bytes | None = None

        def verify_key(key: CoseKey) -> Verification:
            nonlocal tbs
            try:
                alg = resolve_algorithm(
                    signature.protected_header,
                    signature.unprotected_header,
                    options.expected_algorithm or key.algorithm,
                    "This signature of a COSE_Sign message",
                )
                if tbs is None:
                    tbs = self.to_be_signed_bytes(
                        self.protected_header_bytes, signature.protected_header_bytes, payload, external_aad
                    )
            except CoseError as exc:
                return Verification.fail(exc.message)
            return verify_signature(alg, key, tbs, signature.signature)

        return verify_key

    def _check_pairs(self, key_count: int, options: VerifyOptions) -> None:
        maximum = options.max_verification_pairs
        if type(maximum) is not int or maximum < 0:
            raise CoseError("max_verification_pairs must be a non-negative integer!")
        if len(self.signatures) * key_count > maximum:
            raise CoseError("The number of signature and key pairs exceeds max_verification_pairs!")

    def verify_signatures(
        self,
        keys: Sequence[CoseKey],
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
        *,
        external_aad_for_signature: Callable[[CoseSignature, int], bytes | None] | None = None,
    ) -> tuple[SignatureVerification, ...]:
        """Check each signature against each key, retaining aliases and failure reasons.

        The optional callback overrides external_aad once per row. An invalid or
        exceeded pair budget raises CoseError before invoking the callback.
        """
        self._check_pairs(len(keys), options)
        candidates = tuple(keys)
        rows = []
        for i, signature in enumerate(self.signatures):
            aad = (options.external_aad if external_aad_for_signature is None
                   else external_aad_for_signature(signature, i))
            verify_key = self._verifier_for(signature, options, aad)
            results = []
            for j, key in enumerate(candidates):
                outcome = verify_key(key)
                results.append(KeyVerification(j, outcome.verified, outcome.reason))
            rows.append(SignatureVerification(i, tuple(results)))
        return tuple(rows)

    def verify_any(
        self,
        key: CoseKey,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> CoseSignature | None:
        for sig in self.signatures:
            if self.verify(sig, key, options).verified:
                return sig
        return None

    def verify_threshold(
        self,
        keys: Sequence[CoseKey],
        threshold: int,
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> Verification:
        if threshold <= 0:
            return Verification.fail("The signature threshold must be at least 1!")
        if threshold > len(keys) or threshold > len(self.signatures):
            return Verification.fail(
                "The signature threshold exceeds the available keys or signatures!"
            )
        try:
            self._check_pairs(len(keys), options)
        except CoseError as exc:
            return Verification.fail(exc.message)
        candidates: dict[bytes, list[CoseKey]] = {}
        for key in keys:
            if key.key_type == KEY_TYPE_SYMMETRIC:
                continue
            try:
                tp = key.thumbprint(DigestAlgorithm.SHA256)
            except CoseError:
                continue
            candidates.setdefault(tp, []).append(key)
        if threshold > len(candidates):
            return Verification.fail("Too few distinct public keys for the signature threshold!")

        counted_keys: set[bytes] = set()
        counted_sigs: set[bytes] = set()
        for sig in self.signatures:
            if sig.signature in counted_sigs:
                continue
            verify_key = self._verifier_for(sig, options, options.external_aad)
            for tp, aliases in candidates.items():
                if tp in counted_keys:
                    continue
                if any(verify_key(k).verified for k in aliases):
                    counted_keys.add(tp)
                    counted_sigs.add(sig.signature)
                    if len(counted_keys) == threshold:
                        return Verification.ok()
                    break
        return Verification.fail(
            f"Only {len(counted_keys)} distinct signers verified, need {threshold}!"
        )

    def verify_all(
        self,
        keys: Sequence[CoseKey],
        options: VerifyOptions = DEFAULT_VERIFY_OPTIONS,
    ) -> Verification:
        if len(keys) != len(self.signatures):
            return Verification.fail("Expected exactly one signature per supplied key!")
        return self.verify_threshold(keys, len(keys), options)

    @classmethod
    def parse_bytes(
        cls,
        data: bytes,
        limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseSign:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val, limits)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseSign:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value, limits)

    @classmethod
    def _parse_checked(cls, value: Any, limits: CoseParseLimits) -> CoseSign:
        if isinstance(value, CborTag):
            if value.number != COSE_SIGN_TAG:
                raise CoseError(
                    f"A COSE_Sign message must be tagged with CBOR tag {COSE_SIGN_TAG}, got {value.number}!"
                )
            is_tagged = True
            message = value.value
        else:
            is_tagged = False
            message = value

        if not isinstance(message, list):
            raise CoseError(
                f"A COSE_Sign message must be a CBOR array, got {cbor_type_name(message)}!"
            )
        if len(message) != 4:
            raise CoseError(f"A COSE_Sign message must have 4 elements, got {len(message)}!")
        protected_bytes = cbor_as_bytes(message[0])
        if protected_bytes is None:
            raise CoseError("The protected header bucket of COSE_Sign must be a byte string!")
        unprotected = CoseHeaders.parse(message[1])
        if message[2] is None:
            payload: bytes | None = None
        else:
            p = cbor_as_bytes(message[2])
            if p is None:
                raise CoseError("The payload of COSE_Sign must be a byte string or null!")
            payload = p
        if not isinstance(message[3], list):
            raise CoseError("The signatures of COSE_Sign must be a CBOR array!")
        if len(message[3]) > limits.max_signatures:
            raise CoseError(
                f"COSE signature count limit exceeded (maximum {limits.max_signatures})!"
            )
        sigs = [CoseSignature.parse_cbor(item) for item in message[3]]
        return cls.create(protected_bytes, unprotected, payload, sigs, is_tagged)

    def to_cbor(self) -> Any:
        arr: list[Any] = [
            self.protected_header_bytes,
            self.unprotected_header.to_cbor(),
            self.payload,
            [s.to_cbor() for s in self.signatures],
        ]
        return CborTag(COSE_SIGN_TAG, arr) if self.is_tagged else arr

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())
