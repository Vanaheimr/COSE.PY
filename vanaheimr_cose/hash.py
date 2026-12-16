# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""SHA-2 digests, HMAC, HKDF (RFC 5869), and constant-time tag comparison."""

from __future__ import annotations

from enum import Enum
import hashlib
import hmac as stdlib_hmac

from .errors import CoseError


class DigestAlgorithm(Enum):
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"

    @property
    def output_len(self) -> int:
        if self is DigestAlgorithm.SHA256:
            return 32
        if self is DigestAlgorithm.SHA384:
            return 48
        return 64

    @property
    def hashlib_name(self) -> str:
        if self is DigestAlgorithm.SHA256:
            return "sha256"
        if self is DigestAlgorithm.SHA384:
            return "sha384"
        return "sha512"


def digest(alg: DigestAlgorithm, data: bytes) -> bytes:
    return hashlib.new(alg.hashlib_name, data).digest()


def hmac_digest(alg: DigestAlgorithm, key: bytes, data: bytes) -> bytes:
    return stdlib_hmac.digest(key, data, alg.hashlib_name)


def mac_tag(alg: DigestAlgorithm, tag_size: int, key: bytes, data: bytes) -> bytes:
    full = hmac_digest(alg, key, data)
    if tag_size > len(full):
        raise CoseError(
            f"Requested MAC tag size {tag_size} exceeds {alg.value} output ({len(full)})!"
        )
    return full[:tag_size]


def hkdf_derive(
    alg: DigestAlgorithm,
    ikm: bytes,
    salt: bytes | None,
    info: bytes,
    length: int,
) -> bytes:
    """RFC 5869 HKDF-Extract + HKDF-Expand."""
    h_len = alg.output_len
    if length == 0:
        return b""
    if length > 255 * h_len:
        raise CoseError(
            f"HKDF output length {length} exceeds maximum {255 * h_len} for {alg.value}!"
        )
    actual_salt = salt if (salt is not None and len(salt) > 0) else (b"\x00" * h_len)
    prk = hmac_digest(alg, actual_salt, ikm)
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_digest(alg, prk, t + info + bytes([counter]))
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def tags_equal(left: bytes, right: bytes) -> bool:
    """Constant-time byte string equality."""
    return stdlib_hmac.compare_digest(left, right)
