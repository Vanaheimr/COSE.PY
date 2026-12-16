# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Strict RFC 8032 EdDSA (Ed25519 & Ed448) and RFC 7748 Montgomery ECDH (X25519 & X448)."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import x448, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .curve import CoseCurve
from .errors import CoseError

# ----------------------------------------------------------------- Ed25519 --
# RFC 8032 §5.1: -x^2 + y^2 = 1 + d*x^2*y^2 over F_p, p = 2^255 - 19

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_GY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    p = _ED25519_P
    y2 = (y * y) % p
    x2 = ((y2 - 1) * pow((_ED25519_D * y2 + 1) % p, -1, p)) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = (x * _ED25519_I) % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_ED25519_GX = _ed25519_recover_x(_ED25519_GY, 0)
assert _ED25519_GX is not None
# Extended twisted Edwards coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, x*y = T/Z
_ED25519_ZERO = (0, 1, 1, 0)
_ED25519_BASE = (_ED25519_GX, _ED25519_GY, 1, (_ED25519_GX * _ED25519_GY) % _ED25519_P)


def _ed25519_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    p = _ED25519_P
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * t1 * t2 * _ED25519_D) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    p = _ED25519_P
    x1, y1, z1, _ = pt
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    h = (a + b) % p
    e = (h - ((x1 + y1) * (x1 + y1))) % p
    g = (a - b) % p
    f = (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_mul(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _ED25519_ZERO
    addend = pt
    while k > 0:
        if k & 1:
            res = _ed25519_add(res, addend)
        addend = _ed25519_double(addend)
        k >>= 1
    return res


def _ed25519_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    p = _ED25519_P
    return (p1[0] * p2[2] - p2[0] * p1[2]) % p == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0


def _ed25519_encode(pt: tuple[int, int, int, int]) -> bytes:
    p = _ED25519_P
    z_inv = pow(pt[2], -1, p)
    x = (pt[0] * z_inv) % p
    y = (pt[1] * z_inv) % p
    val = y | ((x & 1) << 255)
    return val.to_bytes(32, "little")


def _ed25519_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    val = int.from_bytes(encoded, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_is_small_order(pt: tuple[int, int, int, int]) -> bool:
    # A point has small order (1, 2, 4, or 8) iff 8 * pt == identity.
    p8 = _ed25519_double(_ed25519_double(_ed25519_double(pt)))
    return _ed25519_equal(p8, _ED25519_ZERO)


def _ed25519_expand_secret(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= ~7
    a &= ~(1 << 255)
    a |= 1 << 254
    return (a, h[32:])


def _ed25519_public_key(seed: bytes) -> bytes:
    a, _ = _ed25519_expand_secret(seed)
    return _ed25519_encode(_ed25519_mul(a, _ED25519_BASE))


def _ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _ed25519_expand_secret(seed)
    pk = _ed25519_encode(_ed25519_mul(a, _ED25519_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_enc = _ed25519_encode(_ed25519_mul(r, _ED25519_BASE))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return r_enc + s.to_bytes(32, "little")


def _ed25519_verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    a_pt = _ed25519_decode(public_key)
    if a_pt is None or _ed25519_is_small_order(a_pt):
        return False
    r_enc = signature[:32]
    r_pt = _ed25519_decode(r_enc)
    if r_pt is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + public_key + message).digest(), "little") % _ED25519_L
    lhs = _ed25519_mul(s, _ED25519_BASE)
    rhs = _ed25519_add(r_pt, _ed25519_mul(k, a_pt))
    return _ed25519_equal(lhs, rhs)


# ------------------------------------------------------------------- Ed448 --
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


def _ed448_encode(pt: tuple[int, int, int]) -> bytes:
    p = _ED448_P
    z_inv = pow(pt[2], -1, p)
    x = (pt[0] * z_inv) % p
    y = (pt[1] * z_inv) % p
    val = y | ((x & 1) << 455)
    return val.to_bytes(57, "little")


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


def _ed448_expand_secret(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.shake_256(seed).digest(114)
    s_bytes = bytearray(h[:57])
    s_bytes[0] &= 0xFC
    s_bytes[55] |= 0x80
    s_bytes[56] = 0x00
    a = int.from_bytes(s_bytes, "little")
    return (a, h[57:])


def _ed448_public_key(seed: bytes) -> bytes:
    a, _ = _ed448_expand_secret(seed)
    return _ed448_encode(_ed448_mul(a, _ED448_BASE))


def _ed448_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _ed448_expand_secret(seed)
    pk = _ed448_encode(_ed448_mul(a, _ED448_BASE))
    r = int.from_bytes(hashlib.shake_256(_ED448_DOM4 + prefix + message).digest(114), "little") % _ED448_L
    r_enc = _ed448_encode(_ed448_mul(r, _ED448_BASE))
    k = int.from_bytes(hashlib.shake_256(_ED448_DOM4 + r_enc + pk + message).digest(114), "little") % _ED448_L
    s = (r + k * a) % _ED448_L
    return r_enc + s.to_bytes(57, "little")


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


def eddsa_sign(curve: CoseCurve, message: bytes, private_key: bytes) -> bytes:
    if curve is CoseCurve.ED25519:
        if len(private_key) != 32:
            raise CoseError(f"Ed25519 private key must be 32 bytes, got {len(private_key)}!")
        return _ed25519_sign(private_key, message)
    if curve is CoseCurve.ED448:
        if len(private_key) != 57:
            raise CoseError(f"Ed448 private key must be 57 bytes, got {len(private_key)}!")
        return _ed448_sign(private_key, message)
    raise CoseError(f"The curve '{curve.curve_name}' is not an EdDSA signature curve!")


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
    if curve is CoseCurve.ED448:
        return _ed448_verify_strict(public_key, message, signature)
    raise CoseError(f"The curve '{curve.curve_name}' is not an EdDSA signature curve!")


def eddsa_public_key_for(curve: CoseCurve, private_key: bytes) -> bytes:
    if curve is CoseCurve.ED25519:
        if len(private_key) != 32:
            raise CoseError(f"Ed25519 private key must be 32 bytes, got {len(private_key)}!")
        return _ed25519_public_key(private_key)
    if curve is CoseCurve.ED448:
        if len(private_key) != 57:
            raise CoseError(f"Ed448 private key must be 57 bytes, got {len(private_key)}!")
        return _ed448_public_key(private_key)
    raise CoseError(f"The curve '{curve.curve_name}' is not an EdDSA signature curve!")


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
