# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Pure-Python ECDSA (RFC 6979 deterministic, lowS=False), point decompression,
curve membership validation, and EC2 ECDH across all 8 COSE EC2 curves."""

from __future__ import annotations

from dataclasses import dataclass

from .curve import CoseCurve, WeierstrassParams
from .errors import CoseError
from .hash import DigestAlgorithm, hmac_digest


@dataclass(frozen=True)
class _JacPoint:
    x: int
    y: int
    z: int


class _CurveDomain:
    def __init__(self, curve: CoseCurve, params: WeierstrassParams) -> None:
        self.curve = curve
        self.p = params.p
        self.a = params.a
        self.b = params.b
        self.gx = params.gx
        self.gy = params.gy
        self.n = params.n
        self.field_size = curve.field_size
        self.order_size = curve.order_size
        self.qlen = self.n.bit_length()
        self.inf = _JacPoint(0, 1, 0)
        self.gen = _JacPoint(self.gx, self.gy, 1)

    def double(self, pt: _JacPoint) -> _JacPoint:
        if pt.z == 0 or pt.y == 0:
            return self.inf
        p = self.p
        y2 = (pt.y * pt.y) % p
        s = (4 * pt.x * y2) % p
        z2 = (pt.z * pt.z) % p
        z4 = (z2 * z2) % p
        m = (3 * pt.x * pt.x + self.a * z4) % p
        x3 = (m * m - 2 * s) % p
        y3 = (m * (s - x3) - 8 * y2 * y2) % p
        z3 = (2 * pt.y * pt.z) % p
        return _JacPoint(x3, y3, z3)

    def add(self, p1: _JacPoint, p2: _JacPoint) -> _JacPoint:
        if p1.z == 0:
            return p2
        if p2.z == 0:
            return p1
        p = self.p
        z1z1 = (p1.z * p1.z) % p
        z2z2 = (p2.z * p2.z) % p
        u1 = (p1.x * z2z2) % p
        u2 = (p2.x * z1z1) % p
        s1 = (p1.y * p2.z * z2z2) % p
        s2 = (p2.y * p1.z * z1z1) % p
        if u1 == u2:
            if s1 == s2:
                return self.double(p1)
            return self.inf
        h = (u2 - u1) % p
        r = (s2 - s1) % p
        hh = (h * h) % p
        hhh = (h * hh) % p
        v = (u1 * hh) % p
        x3 = (r * r - hhh - 2 * v) % p
        y3 = (r * (v - x3) - s1 * hhh) % p
        z3 = (p1.z * p2.z * h) % p
        return _JacPoint(x3, y3, z3)

    def scalar_mul(self, k: int, pt: _JacPoint) -> _JacPoint:
        res = self.inf
        addend = pt
        while k > 0:
            if k & 1:
                res = self.add(res, addend)
            addend = self.double(addend)
            k >>= 1
        return res

    def to_affine(self, pt: _JacPoint) -> tuple[int, int] | None:
        if pt.z == 0:
            return None
        p = self.p
        z_inv = pow(pt.z, -1, p)
        z_inv2 = (z_inv * z_inv) % p
        z_inv3 = (z_inv2 * z_inv) % p
        return ((pt.x * z_inv2) % p, (pt.y * z_inv3) % p)

    def is_on_curve_xy(self, x: int, y: int) -> bool:
        p = self.p
        if not (0 <= x < p and 0 <= y < p):
            return False
        return (y * y) % p == (x * x * x + self.a * x + self.b) % p

    def decompress_y_val(self, x: int, odd_y: bool) -> int:
        if not (0 <= x < self.p):
            raise CoseError("EC x coordinate is >= field prime p!")
        rhs = (x * x * x + self.a * x + self.b) % self.p
        y = _mod_sqrt(rhs, self.p)
        if y is None:
            raise CoseError("EC x coordinate does not correspond to a point on the curve!")
        if (y & 1) == (1 if odd_y else 0):
            return y
        if y == 0:
            raise CoseError("Decompressed y = 0 cannot have odd parity!")
        return self.p - y

    def parse_public_point(self, data: bytes) -> tuple[int, int]:
        if not data:
            raise CoseError("Empty elliptic curve public key!")
        tag = data[0]
        if tag == 0x04:
            expected = 1 + 2 * self.field_size
            if len(data) != expected:
                raise CoseError(
                    f"Invalid uncompressed EC point length: expected {expected}, got {len(data)}!"
                )
            x = int.from_bytes(data[1 : 1 + self.field_size], "big")
            y = int.from_bytes(data[1 + self.field_size :], "big")
            if not self.is_on_curve_xy(x, y):
                raise CoseError("EC public key point is not on curve!")
            return (x, y)
        if tag in (0x02, 0x03):
            expected = 1 + self.field_size
            if len(data) != expected:
                raise CoseError(
                    f"Invalid compressed EC point length: expected {expected}, got {len(data)}!"
                )
            x = int.from_bytes(data[1:], "big")
            y = self.decompress_y_val(x, tag == 0x03)
            return (x, y)
        raise CoseError(f"Unsupported EC point prefix 0x{tag:02x}!")

    def bits2int(self, b: bytes) -> int:
        blen = len(b) * 8
        val = int.from_bytes(b, "big")
        if blen > self.qlen:
            return val >> (blen - self.qlen)
        return val

    def int2octets(self, v: int) -> bytes:
        return v.to_bytes(self.order_size, "big")

    def bits2octets(self, b: bytes) -> bytes:
        z1 = self.bits2int(b)
        z2 = z1 % self.n
        return self.int2octets(z2)


_DOMAINS: dict[CoseCurve, _CurveDomain] = {}


def _domain_for(curve: CoseCurve) -> _CurveDomain:
    dom = _DOMAINS.get(curve)
    if dom is not None:
        return dom
    params = curve.weierstrass_params
    if params is None:
        raise CoseError(f"The elliptic curve '{curve.curve_name}' is not an EC2 Weierstrass curve!")
    dom = _CurveDomain(curve, params)
    _DOMAINS[curve] = dom
    return dom


def _mod_sqrt(a: int, p: int) -> int | None:
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        r = pow(a, (p + 1) // 4, p)
        return r if (r * r) % p == a else None
    # Tonelli-Shanks
    q = p - 1
    s = 0
    while (q & 1) == 0:
        q >>= 1
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2i = (t * t) % p
        while t2i != 1:
            t2i = (t2i * t2i) % p
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r


def _rfc6979_hash_for(curve: CoseCurve, msg_hash_len: int) -> DigestAlgorithm:
    if msg_hash_len == 32:
        return DigestAlgorithm.SHA256
    if msg_hash_len == 48:
        return DigestAlgorithm.SHA384
    if msg_hash_len == 64:
        return DigestAlgorithm.SHA512
    if curve in (CoseCurve.P256, CoseCurve.SECP256K1, CoseCurve.BRAINPOOL_P256R1):
        return DigestAlgorithm.SHA256
    if curve in (CoseCurve.P384, CoseCurve.BRAINPOOL_P320R1, CoseCurve.BRAINPOOL_P384R1):
        return DigestAlgorithm.SHA384
    return DigestAlgorithm.SHA512


def ecdsa_sign(curve: CoseCurve, message_hash: bytes, private_key: bytes) -> bytes:
    """Deterministic RFC 6979 ECDSA signing returning raw `r || s` with lowS=False."""
    dom = _domain_for(curve)
    d = int.from_bytes(private_key, "big")
    if d <= 0 or d >= dom.n:
        raise CoseError(
            f"The private key is not within [1, n-1] for curve '{curve.curve_name}'!"
        )

    e = dom.bits2int(message_hash) % dom.n
    hash_alg = _rfc6979_hash_for(curve, len(message_hash))
    hlen = hash_alg.output_len

    x_octets = dom.int2octets(d)
    h1_octets = dom.bits2octets(message_hash)

    v = b"\x01" * hlen
    k_hmac = b"\x00" * hlen

    k_hmac = hmac_digest(hash_alg, k_hmac, v + b"\x00" + x_octets + h1_octets)
    v = hmac_digest(hash_alg, k_hmac, v)
    k_hmac = hmac_digest(hash_alg, k_hmac, v + b"\x01" + x_octets + h1_octets)
    v = hmac_digest(hash_alg, k_hmac, v)

    rolen = dom.order_size
    while True:
        t = bytearray()
        while len(t) < rolen:
            v = hmac_digest(hash_alg, k_hmac, v)
            t.extend(v)
        k = dom.bits2int(bytes(t[:rolen]))
        if 0 < k < dom.n:
            pt = dom.to_affine(dom.scalar_mul(k, dom.gen))
            if pt is not None:
                r = pt[0] % dom.n
                if r != 0:
                    k_inv = pow(k, -1, dom.n)
                    s = (k_inv * (e + r * d)) % dom.n
                    if s != 0:
                        return r.to_bytes(rolen, "big") + s.to_bytes(rolen, "big")
        k_hmac = hmac_digest(hash_alg, k_hmac, v + b"\x00")
        v = hmac_digest(hash_alg, k_hmac, v)


def ecdsa_verify(
    curve: CoseCurve,
    signature: bytes,
    message_hash: bytes,
    public_key: bytes,
) -> bool:
    """Verify a raw `r || s` ECDSA signature (accepting both low-S and high-S)."""
    dom = _domain_for(curve)
    expected = 2 * dom.order_size
    if len(signature) != expected:
        raise CoseError(
            f"An ECDSA signature on the curve '{curve.curve_name}' must be {expected} bytes wide (r || s), but was {len(signature)} bytes wide!"
        )
    try:
        qx, qy = dom.parse_public_point(public_key)
    except CoseError:
        return False

    r = int.from_bytes(signature[: dom.order_size], "big")
    s = int.from_bytes(signature[dom.order_size :], "big")
    if r <= 0 or r >= dom.n or s <= 0 or s >= dom.n:
        return False

    s_inv = pow(s, -1, dom.n)
    e = dom.bits2int(message_hash) % dom.n
    u1 = (e * s_inv) % dom.n
    u2 = (r * s_inv) % dom.n

    p1 = dom.scalar_mul(u1, dom.gen)
    p2 = dom.scalar_mul(u2, _JacPoint(qx, qy, 1))
    aff = dom.to_affine(dom.add(p1, p2))
    if aff is None:
        return False
    return (aff[0] % dom.n) == r


def ec2_public_key_for(curve: CoseCurve, private_key: bytes) -> bytes:
    """Compute uncompressed public key `0x04 || x || y` from private scalar `d`."""
    dom = _domain_for(curve)
    d = int.from_bytes(private_key, "big")
    if d <= 0 or d >= dom.n:
        raise CoseError(
            f"The private key is not within [1, n-1] for curve '{curve.curve_name}'!"
        )
    aff = dom.to_affine(dom.scalar_mul(d, dom.gen))
    if aff is None:
        raise CoseError("Scalar multiplication yielded point at infinity!")
    return b"\x04" + aff[0].to_bytes(dom.field_size, "big") + aff[1].to_bytes(dom.field_size, "big")


def ec2_decompress_y(curve: CoseCurve, x: bytes, odd_y: bool) -> bytes:
    dom = _domain_for(curve)
    if len(x) != dom.field_size:
        raise CoseError(
            f"The x coordinate for '{curve.curve_name}' must be {dom.field_size} bytes wide, got {len(x)}!"
        )
    y = dom.decompress_y_val(int.from_bytes(x, "big"), odd_y)
    return y.to_bytes(dom.field_size, "big")


def ec2_is_on_curve(curve: CoseCurve, uncompressed: bytes) -> bool:
    try:
        dom = _domain_for(curve)
        dom.parse_public_point(uncompressed)
        return True
    except CoseError:
        return False


def ec2_ecdh_secret(curve: CoseCurve, private_key: bytes, public_key: bytes) -> bytes:
    """Compute fixed-width `x` coordinate of `d * Q` (preserving leading zeroes, RFC 9053 §6.3.1)."""
    dom = _domain_for(curve)
    d = int.from_bytes(private_key, "big")
    if d <= 0 or d >= dom.n:
        raise CoseError(f"ECDH private scalar out of range for '{curve.curve_name}'!")
    qx, qy = dom.parse_public_point(public_key)
    aff = dom.to_affine(dom.scalar_mul(d, _JacPoint(qx, qy, 1)))
    if aff is None:
        raise CoseError("ECDH yielded the point at infinity!")
    return aff[0].to_bytes(dom.field_size, "big")
