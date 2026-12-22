# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE X.509 header parameters (RFC 9360): x5chain (label 33) and x5t (label 34),
plus RFC 5280 certificate path validation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .algorithm import AlgorithmFamily, CoseAlgorithm
from .asn1 import UtcTimestamp
from .cbor_bridge import cbor_as_bytes, cbor_as_int, cbor_type_name
from .errors import CoseError, Verification
from .hash import DigestAlgorithm, tags_equal
from .headers import CoseHeaders
from .key import CoseKey
from .labels import HeaderLabel
from .x509 import KeyUsageBit, X509Certificate, permits_names


@dataclass(frozen=True)
class ChainValidationOptions:
    at: UtcTimestamp | None = None
    required_extended_key_usage: str | None = None
    required_certificate_policy: str | None = None
    #: Maximum certificates in the chain, checked before any signature.
    #: A trust anchor counts only when the chain includes it.
    max_certificates: int = 16


DEFAULT_CHAIN_OPTIONS = ChainValidationOptions()


def check_chain_length(count: int, options: ChainValidationOptions) -> Verification:
    """Refuse an oversized chain. Internal, so that a message can ask before it reads any DER."""
    maximum = options.max_certificates
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0:
        return Verification.fail("max_certificates must be a non-negative integer!")
    if count > maximum:
        return Verification.fail(
            f"The certificate chain holds {count} certificates, which exceeds max_certificates ({maximum})!"
        )
    return Verification.ok()


class CoseCertificateChain:
    """An ordered COSE_X509 certificate chain (RFC 9360 §2, end-entity first)."""

    __slots__ = ("_certificates",)

    def __init__(self, certificates: Sequence[X509Certificate]) -> None:
        certs = tuple(certificates)
        if not certs:
            raise CoseError("A certificate chain must hold at least one certificate!")
        self._certificates = certs

    @property
    def certificates(self) -> tuple[X509Certificate, ...]:
        return self._certificates

    @property
    def end_entity(self) -> X509Certificate:
        return self._certificates[0]

    @property
    def public_key(self) -> CoseKey:
        return self._certificates[0].public_key

    @classmethod
    def from_cbor(cls, value: Any) -> CoseCertificateChain:
        encoded: list[bytes] = []
        raw = cbor_as_bytes(value)
        if raw is not None:
            encoded.append(raw)
        elif isinstance(value, list):
            if len(value) < 2:
                raise CoseError(
                    "A COSE_X509 of fewer than two certificates must be a bare byte string, not an array!"
                )
            for item in value:
                b = cbor_as_bytes(item)
                if b is None:
                    raise CoseError("Every certificate of a COSE_X509 must be a byte string!")
                encoded.append(b)
        else:
            raise CoseError(
                f"A COSE_X509 must be a byte string or an array of them, but was a CBOR {cbor_type_name(value)}!"
            )

        certs: list[X509Certificate] = []
        for idx, der in enumerate(encoded):
            try:
                certs.append(X509Certificate.parse(der))
            except CoseError as exc:
                raise CoseError(
                    f"The certificate at position {idx} of the COSE_X509 could not be read: {exc.message}"
                ) from exc
        return cls(certs)

    def to_cbor(self) -> bytes | list[bytes]:
        if len(self._certificates) == 1:
            return self._certificates[0].encoded
        return [c.encoded for c in self._certificates]

    def validate(
        self,
        trust_anchors: Sequence[X509Certificate],
        options: ChainValidationOptions = DEFAULT_CHAIN_OPTIONS,
    ) -> Verification:
        length = check_chain_length(len(self._certificates), options)
        if not length.verified:
            return length
        at = options.at if options.at is not None else UtcTimestamp.now()
        if not trust_anchors:
            return Verification.fail(
                "A certificate chain can not be validated without at least one trust anchor!"
            )
        for cert in self._certificates:
            valid = cert.is_valid_at(at)
            if not valid.verified:
                return valid
        if not self.end_entity.allows(KeyUsageBit.DIGITAL_SIGNATURE):
            return Verification.fail(
                f"The end-entity certificate '{self.end_entity.subject}' is not allowed to create digital signatures!"
            )
        last = self._certificates[-1]
        if any(anchor.equals(last) for anchor in trust_anchors):
            links = self._verify_links()
            if not links.verified:
                return links
            return _validate_path(list(self._certificates), options)

        failure = Verification.fail(
            f"The certificate chain ends at '{last.subject}', which is neither a trust anchor nor issued by one!"
        )
        # The links below do not depend on the candidate anchor, so check them once.
        checked: Verification | None = None
        for issuer in trust_anchors:
            if not last.issuer.equivalent_to(issuer.subject):
                continue
            issued = last.verify_signed_by(issuer)
            if not issued.verified:
                failure = issued
                continue
            if checked is None:
                checked = self._verify_links()
            if not checked.verified:
                return checked
            valid = issuer.is_valid_at(at)
            if not valid.verified:
                failure = valid
                continue
            allowed = _may_issue(issuer)
            if not allowed.verified:
                failure = allowed
                continue
            res = _validate_path([*self._certificates, issuer], options)
            if res.verified:
                return res
            failure = res
        return failure

    def _verify_links(self) -> Verification:
        """Check that each certificate was issued by the next one, from the anchor's end downwards.

        An issuer is authenticated before its key checks anything, so a sender without a
        certified key cannot make this verify a long chain of its own certificates.
        """
        for i in range(len(self._certificates) - 2, -1, -1):
            issuer = self._certificates[i + 1]
            allowed = _may_issue(issuer)
            if not allowed.verified:
                return allowed
            issued = self._certificates[i].verify_signed_by(issuer)
            if not issued.verified:
                return issued
        return Verification.ok()


def x5chain_of(protected: CoseHeaders, unprotected: CoseHeaders) -> Any | None:
    """The raw `x5chain` of one signer's header buckets, the protected one first."""
    value = protected.get(HeaderLabel.X5_CHAIN)
    return value if value is not None else unprotected.get(HeaderLabel.X5_CHAIN)


def certificate_chain_of(
    protected: CoseHeaders, unprotected: CoseHeaders
) -> CoseCertificateChain | None:
    value = x5chain_of(protected, unprotected)
    return CoseCertificateChain.from_cbor(value) if value is not None else None


def certificate_thumbprint_of(
    protected: CoseHeaders, unprotected: CoseHeaders
) -> CoseCertificateHash | None:
    value = protected.get(HeaderLabel.X5_T)
    if value is None:
        value = unprotected.get(HeaderLabel.X5_T)
    return CoseCertificateHash.from_cbor(value) if value is not None else None


def _may_issue(cert: X509Certificate) -> Verification:
    if not cert.is_certificate_authority:
        return Verification.fail(
            f"The certificate '{cert.subject}' issued another one although it is not a certification authority!"
        )
    if not cert.allows(KeyUsageBit.KEY_CERT_SIGN):
        return Verification.fail(
            f"The certificate '{cert.subject}' issued another one although it is not allowed to sign certificates!"
        )
    return Verification.ok()


def _validate_path(path: list[X509Certificate], options: ChainValidationOptions) -> Verification:
    purpose = options.required_extended_key_usage
    policy = options.required_certificate_policy
    if policy == "2.5.29.32.0" or purpose == "2.5.29.37.0":
        return Verification.fail("An application must request a specific policy or purpose OID!")

    intermediates = 0
    for index, cert in enumerate(path):
        subject = cert.subject.format_dn()
        if cert.unsupported_extensions:
            return Verification.fail(
                f"Unsupported X.509 extension on '{subject}': {', '.join(cert.unsupported_extensions)}!"
            )

        if purpose is not None:
            if cert.extended_key_usage is None:
                if index == 0:
                    return Verification.fail(
                        f"Certificate '{subject}' does not permit extendedKeyUsage '{purpose}'!"
                    )
            else:
                if purpose not in cert.extended_key_usage and (
                    index == 0 or "2.5.29.37.0" not in cert.extended_key_usage
                ):
                    return Verification.fail(
                        f"Certificate '{subject}' does not permit extendedKeyUsage '{purpose}'!"
                    )
        elif cert.extended_key_usage is not None:
            if "2.5.29.37.0" not in cert.extended_key_usage:
                return Verification.fail(
                    f"Certificate '{subject}' restricts extendedKeyUsage. Specify required_extended_key_usage!"
                )

        if policy is not None and (index == 0 or index < len(path) - 1):
            if cert.certificate_policies is None or policy not in cert.certificate_policies:
                return Verification.fail(
                    f"Certificate '{subject}' does not assert certificate policy '{policy}'!"
                )

        if (
            cert.basic_constraints is not None
            and cert.basic_constraints.path_length is not None
            and intermediates > cert.basic_constraints.path_length
        ):
            return Verification.fail(
                f"Certificate '{subject}' exceeds its pathLenConstraint of {cert.basic_constraints.path_length}!"
            )

        if cert.name_constraints is not None:
            if not cert.is_certificate_authority:
                return Verification.fail("Only a CA may impose name constraints!")
            for child in range(index):
                below = path[child]
                if child != 0 and below.issuer.equivalent_to(below.subject):
                    continue
                if not permits_names(cert.name_constraints, below):
                    return Verification.fail(
                        f"Certificate '{below.subject}' violates name constraints of '{subject}'!"
                    )

        if index > 0 and not cert.issuer.equivalent_to(cert.subject):
            intermediates += 1

    return Verification.ok()


def _usable_hash_of(algorithm: CoseAlgorithm) -> DigestAlgorithm | None:
    return algorithm.hash_alg if algorithm.family is AlgorithmFamily.HASH else None


def _not_usable_hash_error(algorithm: CoseAlgorithm, where: str) -> str:
    if algorithm.family is AlgorithmFamily.HASH:
        return f"The COSE algorithm '{algorithm.alg_name}'{where} is a hash algorithm this implementation does not compute!"
    return f"The COSE algorithm '{algorithm.alg_name}'{where} is not a hash algorithm!"


@dataclass(frozen=True)
class CoseCertificateHash:
    """A COSE_CertHash (x5t, RFC 9360 §2): [ hashAlg: int, hashValue: bstr ]."""

    algorithm: CoseAlgorithm
    value: bytes

    @classmethod
    def from_certificate(
        cls,
        certificate: X509Certificate,
        algorithm: CoseAlgorithm = CoseAlgorithm.SHA256,
    ) -> CoseCertificateHash:
        hash_alg = _usable_hash_of(algorithm)
        if hash_alg is None:
            raise CoseError(_not_usable_hash_error(algorithm, ""))
        return cls(algorithm, certificate.thumbprint(hash_alg))

    @classmethod
    def from_cbor(cls, value: Any) -> CoseCertificateHash:
        if not isinstance(value, list):
            raise CoseError(
                f"A COSE_CertHash must be a CBOR array, but was a CBOR {cbor_type_name(value)}!"
            )
        if len(value) != 2:
            raise CoseError(
                f"A COSE_CertHash must hold exactly two elements, but held {len(value)}!"
            )
        hash_bytes = cbor_as_bytes(value[1])
        if hash_bytes is None:
            raise CoseError("The hash value of a COSE_CertHash must be a byte string!")
        alg_id = cbor_as_int(value[0])
        if alg_id is None:
            raise CoseError("The hash algorithm of a COSE_CertHash must be an integer!")
        alg = CoseAlgorithm.from_id(alg_id)
        if alg is None:
            raise CoseError(
                f"The COSE algorithm {alg_id} of the COSE_CertHash is not registered!"
            )
        if _usable_hash_of(alg) is None:
            raise CoseError(_not_usable_hash_error(alg, " of the COSE_CertHash"))
        return cls(alg, hash_bytes)

    def to_cbor(self) -> list[int | bytes]:
        return [self.algorithm.id, self.value]

    def matches(self, certificate: X509Certificate) -> Verification:
        hash_alg = _usable_hash_of(self.algorithm)
        if hash_alg is None:
            return Verification.fail(
                _not_usable_hash_error(self.algorithm, " of the certificate thumbprint")
            )
        if tags_equal(certificate.thumbprint(hash_alg), self.value):
            return Verification.ok()
        return Verification.fail(
            f"The certificate thumbprint does not match the certificate '{certificate.subject}'!"
        )
