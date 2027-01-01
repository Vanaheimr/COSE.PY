# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""ECDSA (RFC 6979 deterministic, lowS=False), point decompression, curve
membership validation, and EC2 ECDH across all 8 COSE EC2 curves.

OpenSSL does the arithmetic, through the `cryptography` package. It is built to
handle private scalars and nonces in constant time, which Python integers cannot.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .curve import CoseCurve
from .errors import CoseError

_CURVES: dict[CoseCurve, ec.EllipticCurve] = {
    CoseCurve.P256: ec.SECP256R1(),
    CoseCurve.P384: ec.SECP384R1(),
    CoseCurve.P521: ec.SECP521R1(),
    CoseCurve.SECP256K1: ec.SECP256K1(),
    CoseCurve.BRAINPOOL_P256R1: ec.BrainpoolP256R1(),
    CoseCurve.BRAINPOOL_P320R1: ec.BrainpoolP320R1(),
    CoseCurve.BRAINPOOL_P384R1: ec.BrainpoolP384R1(),
    CoseCurve.BRAINPOOL_P512R1: ec.BrainpoolP512R1(),
}

_HASHES: dict[int, hashes.HashAlgorithm] = {
    32: hashes.SHA256(),
    48: hashes.SHA384(),
    64: hashes.SHA512(),
}


class _InvalidPoint(CoseError):
    """The bytes are not a point on the curve."""


def _curve_for(curve: CoseCurve) -> ec.EllipticCurve:
    found = _CURVES.get(curve)
    if found is None:
        raise CoseError(f"The elliptic curve '{curve.curve_name}' is not an EC2 Weierstrass curve!")
    return found


def _prehashed(message_hash: bytes) -> Prehashed:
    algorithm = _HASHES.get(len(message_hash))
    if algorithm is None:
        raise CoseError(
            f"ECDSA needs a SHA-256, SHA-384 or SHA-512 hash, but got {len(message_hash)} bytes!"
        )
    return Prehashed(algorithm)


def _unsupported(curve: CoseCurve, error: UnsupportedAlgorithm) -> CoseError:
    return CoseError(
        f"The OpenSSL behind the 'cryptography' package does not support this operation on '{curve.curve_name}': {error}"
    )


def _private_key(curve: CoseCurve, private_key: bytes) -> ec.EllipticCurvePrivateKey:
    group = _curve_for(curve)
    scalar = int.from_bytes(private_key, "big")
    if not 0 < scalar < group.group_order:
        raise CoseError(
            f"The private key is not within [1, n-1] for curve '{curve.curve_name}'!"
        )
    try:
        return ec.derive_private_key(scalar, group)
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error


def _public_key(curve: CoseCurve, point: bytes) -> ec.EllipticCurvePublicKey:
    """Read a compressed or uncompressed SEC 1 point and check that it is on the curve."""
    group = _curve_for(curve)
    if not point:
        raise _InvalidPoint("Empty elliptic curve public key!")
    if point[0] not in (0x02, 0x03, 0x04):
        raise _InvalidPoint(f"Unsupported EC point prefix 0x{point[0]:02x}!")
    form = "uncompressed" if point[0] == 0x04 else "compressed"
    expected = 1 + curve.field_size * (2 if point[0] == 0x04 else 1)
    if len(point) != expected:
        raise _InvalidPoint(
            f"Invalid {form} EC point length: expected {expected}, got {len(point)}!"
        )
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(group, point)
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error
    except ValueError as error:
        raise _InvalidPoint(f"The EC public key is not a point on '{curve.curve_name}'!") from error


def _uncompressed(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def ecdsa_sign(curve: CoseCurve, message_hash: bytes, private_key: bytes) -> bytes:
    """Deterministic RFC 6979 ECDSA signing returning raw `r || s` with lowS=False."""
    key = _private_key(curve, private_key)
    algorithm = ec.ECDSA(_prehashed(message_hash), deterministic_signing=True)
    try:
        r, s = decode_dss_signature(key.sign(message_hash, algorithm))
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error
    return r.to_bytes(curve.order_size, "big") + s.to_bytes(curve.order_size, "big")


def ecdsa_verify(
    curve: CoseCurve,
    signature: bytes,
    message_hash: bytes,
    public_key: bytes,
) -> bool:
    """Verify a raw `r || s` ECDSA signature (accepting both low-S and high-S)."""
    group = _curve_for(curve)
    size = curve.order_size
    if len(signature) != 2 * size:
        raise CoseError(
            f"An ECDSA signature on the curve '{curve.curve_name}' must be {2 * size} bytes wide (r || s), but was {len(signature)} bytes wide!"
        )
    algorithm = ec.ECDSA(_prehashed(message_hash))
    try:
        key = _public_key(curve, public_key)
    except _InvalidPoint:
        return False
    r = int.from_bytes(signature[:size], "big")
    s = int.from_bytes(signature[size:], "big")
    if not (0 < r < group.group_order and 0 < s < group.group_order):
        return False
    try:
        key.verify(encode_dss_signature(r, s), message_hash, algorithm)
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error
    return True


def ec2_public_key_for(curve: CoseCurve, private_key: bytes) -> bytes:
    """Compute uncompressed public key `0x04 || x || y` from private scalar `d`."""
    return _uncompressed(_private_key(curve, private_key).public_key())


def ec2_decompress_y(curve: CoseCurve, x: bytes, odd_y: bool) -> bytes:
    _curve_for(curve)
    if len(x) != curve.field_size:
        raise CoseError(
            f"The x coordinate for '{curve.curve_name}' must be {curve.field_size} bytes wide, got {len(x)}!"
        )
    point = _uncompressed(_public_key(curve, (b"\x03" if odd_y else b"\x02") + x))
    return point[1 + curve.field_size :]


def ec2_is_on_curve(curve: CoseCurve, point: bytes) -> bool:
    if curve not in _CURVES:
        return False
    try:
        _public_key(curve, point)
    except _InvalidPoint:
        return False
    return True


def ec2_ecdh_secret(curve: CoseCurve, private_key: bytes, public_key: bytes) -> bytes:
    """Compute fixed-width `x` coordinate of `d * Q` (preserving leading zeroes, RFC 9053 §6.3.1)."""
    key = _private_key(curve, private_key)
    peer = _public_key(curve, public_key)
    try:
        return key.exchange(ec.ECDH(), peer)
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error
    except ValueError as error:
        raise CoseError(f"ECDH on '{curve.curve_name}' failed!") from error
