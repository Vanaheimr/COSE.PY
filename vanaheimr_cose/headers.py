# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE header buckets (RFC 9052 §3), crit validation (§3.1), IV conflict checks,
and algorithm/payload resolution."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from .algorithm import CoseAlgorithm
from .cbor_bridge import (
    DEFAULT_PARSE_LIMITS,
    CborMap,
    cbor_as_bytes,
    cbor_as_int,
    cbor_type_name,
    decode_lenient,
    encode_preserve,
)
from .errors import CoseError, Verification
from .labels import HeaderLabel, header_label_name, is_understood, same_label


class CoseHeaders:
    """Immutable bucket of COSE header parameters (RFC 9052 §3)."""

    __slots__ = ("_parameters",)

    def __init__(self, parameters: Iterable[tuple[Any, Any]] = ()) -> None:
        items = tuple(parameters)
        for i, (key, _) in enumerate(items):
            if type(key) not in (int, str):
                continue
            for prev_key, _ in items[:i]:
                if same_label(prev_key, key):
                    raise CoseError(
                        f"The COSE header parameter '{header_label_name(key)}' was given more than once!"
                    )
        self._parameters: tuple[tuple[Any, Any], ...] = items

    @classmethod
    def empty(cls) -> CoseHeaders:
        return cls(())

    @classmethod
    def create(
        cls,
        algorithm: CoseAlgorithm | None = None,
        key_identifier: bytes | None = None,
    ) -> CoseHeaders:
        params: list[tuple[Any, Any]] = []
        if algorithm is not None:
            params.append((HeaderLabel.ALGORITHM, algorithm.id))
        if key_identifier is not None:
            params.append((HeaderLabel.KEY_IDENTIFIER, bytes(key_identifier)))
        return cls(params)

    @classmethod
    def parse(cls, value: Any) -> CoseHeaders:
        if isinstance(value, CborMap):
            return cls(value.entries)
        if isinstance(value, dict):
            return cls(value.items())
        raise CoseError(
            f"A bucket of COSE header parameters must be a CBOR map, but was a CBOR {cbor_type_name(value)}!"
        )

    @classmethod
    def parse_protected(cls, data: bytes) -> CoseHeaders:
        if not data:
            return cls.empty()
        val = decode_lenient(data, DEFAULT_PARSE_LIMITS)
        return cls.parse(val)

    @property
    def parameters(self) -> tuple[tuple[Any, Any], ...]:
        return self._parameters

    def __len__(self) -> int:
        return len(self._parameters)

    def __bool__(self) -> bool:
        return bool(self._parameters)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CoseHeaders):
            return NotImplemented
        return self._parameters == other._parameters

    def get(self, label: Any) -> Any | None:
        for k, v in self._parameters:
            if same_label(k, label):
                return v
        return None

    def has(self, label: Any) -> bool:
        return any(same_label(k, label) for k, _ in self._parameters)

    def with_param(self, label: Any, value: Any) -> CoseHeaders:
        updated: list[tuple[Any, Any]] = []
        replaced = False
        for k, v in self._parameters:
            if same_label(k, label):
                updated.append((label, value))
                replaced = True
            else:
                updated.append((k, v))
        if not replaced:
            updated.append((label, value))
        return CoseHeaders(updated)

    @property
    def algorithm(self) -> CoseAlgorithm | None:
        val = self.get(HeaderLabel.ALGORITHM)
        alg_id = cbor_as_int(val)
        return CoseAlgorithm.from_id(alg_id) if alg_id is not None else None

    def permits_algorithm(self, algorithm: CoseAlgorithm) -> bool:
        if not self.has(HeaderLabel.ALGORITHM):
            return True
        return cbor_as_int(self.get(HeaderLabel.ALGORITHM)) == algorithm.id

    @property
    def key_identifier(self) -> bytes | None:
        return cbor_as_bytes(self.get(HeaderLabel.KEY_IDENTIFIER))

    @property
    def content_type(self) -> Any | None:
        return self.get(HeaderLabel.CONTENT_TYPE)

    @property
    def critical(self) -> list[Any] | None:
        val = self.get(HeaderLabel.CRITICAL)
        return val if isinstance(val, list) else None

    def to_cbor(self) -> CborMap:
        return CborMap(self._parameters)

    def to_protected_bytes(self) -> bytes:
        if not self._parameters:
            return b""
        return encode_preserve(self.to_cbor())


def verify_critical_header_parameters(
    protected_header: CoseHeaders,
    unprotected_header: CoseHeaders,
    also_understood: Sequence[Any] = (),
) -> Verification:
    """Enforce RFC 9052 §3.1 `crit` header rules."""
    if unprotected_header.has(HeaderLabel.CRITICAL):
        return Verification.fail(
            'The "crit" header parameter must be placed within the protected header bucket!'
        )
    if not protected_header.has(HeaderLabel.CRITICAL):
        return Verification.ok()
    critical = protected_header.critical
    if critical is None:
        return Verification.fail(
            'The "crit" header parameter must be an array of header parameter labels!'
        )
    if not critical:
        return Verification.fail(
            'The "crit" header parameter must list at least one header parameter label!'
        )
    for each in critical:
        if not protected_header.has(each):
            return Verification.fail(
                f'The "crit" header parameter lists \'{header_label_name(each)}\', which is not present within the protected header bucket!'
            )
        if not is_understood(each) and not any(same_label(u, each) for u in also_understood):
            return Verification.fail(
                f'The "crit" header parameter demands that \'{header_label_name(each)}\' be understood, which this implementation does not!'
            )
    return Verification.ok()


def verify_initialization_vectors(
    protected_header: CoseHeaders,
    unprotected_header: CoseHeaders,
) -> Verification:
    """Enforce RFC 9052 §3.1 rule forbidding both IV (5) and Partial IV (6) in one layer."""
    has_iv = protected_header.has(HeaderLabel.IV) or unprotected_header.has(HeaderLabel.IV)
    has_partial = protected_header.has(HeaderLabel.PARTIAL_IV) or unprotected_header.has(
        HeaderLabel.PARTIAL_IV
    )
    if has_iv and has_partial:
        return Verification.fail(
            'The "IV" and "Partial IV" header parameters must not both be present within the same security layer!'
        )
    return Verification.ok()


def resolve_algorithm(
    protected_header: CoseHeaders,
    unprotected_header: CoseHeaders,
    expected: CoseAlgorithm | None,
    what: str,
) -> CoseAlgorithm:
    """Resolve algorithm for verification; never silently trust an unprotected alg."""
    alg = expected if expected is not None else protected_header.algorithm
    if alg is None:
        unprot = unprotected_header.algorithm
        if unprot is not None:
            raise CoseError(
                f"{what} states its algorithm '{unprot.alg_name}' within the unprotected header bucket only, where it is not covered by the signature: pass the expected algorithm explicitly in order to accept it!"
            )
        raise CoseError(
            f"{what} does not state its signature algorithm: pass the expected algorithm explicitly!"
        )
    stated = protected_header.algorithm or unprotected_header.algorithm
    if stated is not None and stated is not alg:
        raise CoseError(
            f"{what} was signed with the algorithm '{stated.alg_name}', but the algorithm '{alg.alg_name}' was expected!"
        )
    if not protected_header.permits_algorithm(alg) or not unprotected_header.permits_algorithm(alg):
        raise CoseError(f"{what} has a conflicting or unsupported alg header!")
    return alg


def resolve_payload(
    carried: bytes | None,
    detached: bytes | None,
    what: str,
) -> bytes:
    if carried is not None and detached is not None:
        raise CoseError(
            f"{what} carries its payload, therefore no detached payload must be supplied!"
        )
    if carried is not None:
        return carried
    if detached is not None:
        return detached
    raise CoseError(f"The payload of {what} is detached, therefore it must be supplied!")
