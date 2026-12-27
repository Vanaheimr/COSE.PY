# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Strict RFC 8032 EdDSA (Ed25519 & Ed448) and RFC 7748 Montgomery ECDH (X25519 & X448).

OpenSSL does everything that touches a private key, through the `cryptography`
package. It is built to handle private scalars and nonces in constant time,
which Python integers cannot.

Verification handles public values only. Ed25519 uses OpenSSL here too, after a
check of the public key that OpenSSL does not make. Ed448 is verified in Python,
because OpenSSL ignores a component of small order in R and in the public key.
Using it would change which signatures this library accepts.
"""

from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .curve import CoseCurve
from .errors import CoseError

# ----------------------------------------------------------------- Ed25519 --

_ED25519_P = (1 << 255) - 19

# The y coordinates of the eight points of small order (1, 2, 4 and 8).
_ED25519_SMALL_ORDER_Y = frozenset(
    {
        0,
        1,
        _ED25519_P - 1,
        0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826,
        0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7,
    }
)


def _ed25519_is_acceptable_public_key(public_key: bytes) -> bool:
    """Refuse a y that is not below p, and a point of small order.

    The sign bit needs no check of its own: it can only be wrong where x is 0,
    and both of those points are of small order.
    """
    if len(public_key) != 32:
        return False
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    return y < _ED25519_P and y not in _ED25519_SMALL_ORDER_Y


def _ed25519_verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if not _ed25519_is_acceptable_public_key(public_key):
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    except UnsupportedAlgorithm as error:
        raise _unsupported(CoseCurve.ED25519, error) from error
    return True


# ------------------------------------------------------------------- Ed448 --
# Public values only: nothing below may be given a private key or a nonce.
# RFC 8032 §5.2: x^2 + y^2 = 1 + d*x^2*y^2 over F_p, p = 2^448 - 2^224 - 1

_ED448_P = (1 << 448) - (1 << 224) - 1
_ED448_L = (1 << 446) - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D
_ED448_D = (-39081) % _ED448_P
_ED448_GX = 224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710
_ED448_GY = 298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660
_ED448_ZERO = (0, 1, 1)
_ED448_BASE = (_ED448_GX, _ED448_GY, 1)
_ED448_DOM4 = b"SigEd448\x00\x00"


def _ed448_add(
    p1: tuple[int, int, int],
    p2: tuple[int, int, int],
) -> tuple[int, int, int]:
    p = _ED448_P
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    a = (z1 * z2) % p
    b = (a * a) % p
    c = (x1 * x2) % p
    d = (y1 * y2) % p
    e = (_ED448_D * c * d) % p
    f = (b - e) % p
    g = (b + e) % p
    h = ((x1 + y1) * (x2 + y2)) % p
    x3 = (a * f * (h - c - d)) % p
    y3 = (a * g * (d - c)) % p
    z3 = (f * g) % p
    return (x3, y3, z3)


def _ed448_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    p = _ED448_P
    x1, y1, z1 = pt
    b = ((x1 + y1) * (x1 + y1)) % p
    c = (x1 * x1) % p
    d = (y1 * y1) % p
    e = (c + d) % p
    h = (z1 * z1) % p
    j = (e - 2 * h) % p
    x3 = ((b - e) * j) % p
    y3 = (e * (c - d)) % p
    z3 = (e * j) % p
    return (x3, y3, z3)


def _ed448_mul(k: int, pt: tuple[int, int, int]) -> tuple[int, int, int]:
    res = _ED448_ZERO
    addend = pt
    while k > 0:
        if k & 1:
            res = _ed448_add(res, addend)
        addend = _ed448_double(addend)
        k >>= 1
    return res


def _ed448_equal(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> bool:
    p = _ED448_P
    return (p1[0] * p2[2] - p2[0] * p1[2]) % p == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0


def _ed448_decode(encoded: bytes) -> tuple[int, int, int] | None:
    if len(encoded) != 57:
        return None
    if (encoded[56] & 0x7F) != 0:
        return None
    sign = (encoded[56] >> 7) & 1
    y = int.from_bytes(encoded[:56], "little")
    p = _ED448_P
    if y >= p:
        return None
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED448_D * y2 - 1) % p
    # p ≡ 3 (mod 4) so sqrt(u / v) = u^3 * v * (u^5 * v^3)^((p-3)/4)
    # Simpler: x2 = u * v^-1 mod p, x = x2^((p+1)//4) mod p
    if v == 0:
        return None
    x2 = (u * pow(v, -1, p)) % p
    if x2 == 0:
        return None if sign else (0, y, 1)
    x = pow(x2, (p + 1) // 4, p)
    if (x * x) % p != x2:
        return None
    if (x & 1) != sign:
        x = p - x
    return (x, y, 1)


def _ed448_is_small_order(pt: tuple[int, int, int]) -> bool:
    p4 = _ed448_double(_ed448_double(pt))
    return _ed448_equal(p4, _ED448_ZERO)


def _ed448_verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    a_pt = _ed448_decode(public_key)
    if a_pt is None or _ed448_is_small_order(a_pt):
        return False
    r_enc = signature[:57]
    r_pt = _ed448_decode(r_enc)
    if r_pt is None:
        return False
    s = int.from_bytes(signature[57:], "little")
    if s >= _ED448_L:
        return False
    k = int.from_bytes(hashlib.shake_256(_ED448_DOM4 + r_enc + public_key + message).digest(114), "little") % _ED448_L
    lhs = _ed448_mul(s, _ED448_BASE)
    rhs = _ed448_add(r_pt, _ed448_mul(k, a_pt))
    return _ed448_equal(lhs, rhs)


# ------------------------------------------------------------ Public API ---


def eddsa_signature_size(curve: CoseCurve) -> int:
    if curve is CoseCurve.ED25519:
        return 64
    if curve is CoseCurve.ED448:
        return 114
    raise CoseError(f"The curve '{curve.curve_name}' is not an EdDSA signature curve!")


def _private_key(
    curve: CoseCurve, private_key: bytes
) -> ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey:
    size = eddsa_signature_size(curve) // 2
    if len(private_key) != size:
        raise CoseError(
            f"{curve.curve_name} private key must be {size} bytes, got {len(private_key)}!"
        )
    try:
        if curve is CoseCurve.ED25519:
            return ed25519.Ed25519PrivateKey.from_private_bytes(private_key)
        return ed448.Ed448PrivateKey.from_private_bytes(private_key)
    except UnsupportedAlgorithm as error:
        raise _unsupported(curve, error) from error


def _unsupported(curve: CoseCurve, error: UnsupportedAlgorithm) -> CoseError:
    return CoseError(
        f"The OpenSSL behind the 'cryptography' package does not support '{curve.curve_name}': {error}"
    )


def eddsa_sign(curve: CoseCurve, message: bytes, private_key: bytes) -> bytes:
    return _private_key(curve, private_key).sign(message)


def eddsa_verify(
    curve: CoseCurve,
    signature: bytes,
    message: bytes,
    public_key: bytes,
) -> bool:
    expected = eddsa_signature_size(curve)
    if len(signature) != expected:
        raise CoseError(
            f"An EdDSA signature on '{curve.curve_name}' must be {expected} bytes wide, but was {len(signature)} bytes wide!"
        )
    if curve is CoseCurve.ED25519:
        return _ed25519_verify_strict(public_key, message, signature)
    return _ed448_verify_strict(public_key, message, signature)


def eddsa_public_key_for(curve: CoseCurve, private_key: bytes) -> bytes:
    return _private_key(curve, private_key).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def montgomery_public_key_for(curve: CoseCurve, private_key: bytes) -> bytes:
    if curve is CoseCurve.X25519:
        if len(private_key) != 32:
            raise CoseError(f"X25519 private key must be 32 bytes, got {len(private_key)}!")
        sk = x25519.X25519PrivateKey.from_private_bytes(private_key)
        return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if curve is CoseCurve.X448:
        if len(private_key) != 56:
            raise CoseError(f"X448 private key must be 56 bytes, got {len(private_key)}!")
        sk448 = x448.X448PrivateKey.from_private_bytes(private_key)
        return sk448.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    raise CoseError(
        f"The curve '{curve.curve_name}' is not a Montgomery key agreement curve!"
    )


def montgomery_ecdh_secret(curve: CoseCurve, private_key: bytes, public_key: bytes) -> bytes:
    """Compute X25519 or X448 shared secret, rejecting all-zero low-order outputs (RFC 7748 §6.1)."""
    if curve is CoseCurve.X25519:
        if len(private_key) != 32:
            raise CoseError(f"X25519 private key must be 32 bytes, got {len(private_key)}!")
        if len(public_key) != 32:
            raise CoseError(f"X25519 public key must be 32 bytes, got {len(public_key)}!")
        sk = x25519.X25519PrivateKey.from_private_bytes(private_key)
        pk = x25519.X25519PublicKey.from_public_bytes(public_key)
        try:
            secret = sk.exchange(pk)
        except ValueError as exc:
            raise CoseError(
                "The X25519 shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!"
            ) from exc
    elif curve is CoseCurve.X448:
        if len(private_key) != 56:
            raise CoseError(f"X448 private key must be 56 bytes, got {len(private_key)}!")
        if len(public_key) != 56:
            raise CoseError(f"X448 public key must be 56 bytes, got {len(public_key)}!")
        sk448 = x448.X448PrivateKey.from_private_bytes(private_key)
        pk448 = x448.X448PublicKey.from_public_bytes(public_key)
        try:
            secret = sk448.exchange(pk448)
        except ValueError as exc:
            raise CoseError(
                "The X448 shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!"
            ) from exc
    else:
        raise CoseError(
            f"The curve '{curve.curve_name}' is not a Montgomery key agreement curve!"
        )

    if all(b == 0 for b in secret):
        raise CoseError(
            f"The {curve.curve_name} shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!"
        )
    return secret
