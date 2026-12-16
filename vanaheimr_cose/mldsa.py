# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Pure-Python Post-Quantum ML-DSA (FIPS 204 / RFC 9964) for COSE:
ML-DSA-44 (-48), ML-DSA-65 (-49), and ML-DSA-87 (-50).

Uses deterministic FIPS 204 signing (rnd = 0^32) for byte-identical
cross-implementation reproducibility.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac as stdlib_hmac

from .errors import CoseError

MLDSA_SEED_SIZE = 32

_Q = 8380417
_D = 13
_N = 256
_INV_N = pow(_N, -1, _Q)  # 8347681


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_ZETAS: tuple[int, ...] = tuple(pow(1753, _bitrev8(i), _Q) for i in range(256))


@dataclass(frozen=True)
class _MldsaSpec:
    name: str
    tau: int
    lam: int
    gamma1: int
    gamma2: int
    k: int
    l: int
    eta: int
    beta: int
    omega: int
    pk_len: int
    sig_len: int

    @property
    def c_tilde_len(self) -> int:
        return self.lam // 4

    @property
    def z_bits(self) -> int:
        return 18 if self.gamma1 == (1 << 17) else 20

    @property
    def w1_bits(self) -> int:
        return 6 if self.gamma2 == (_Q - 1) // 88 else 4


class MldsaParam(Enum):
    ML_DSA_44 = _MldsaSpec("ML-DSA-44", 39, 128, 1 << 17, (_Q - 1) // 88, 4, 4, 2, 78, 80, 1312, 2420)
    ML_DSA_65 = _MldsaSpec("ML-DSA-65", 49, 192, 1 << 19, (_Q - 1) // 32, 6, 5, 4, 196, 55, 1952, 3309)
    ML_DSA_87 = _MldsaSpec("ML-DSA-87", 60, 256, 1 << 19, (_Q - 1) // 32, 8, 7, 2, 120, 75, 2592, 4627)

    @property
    def spec(self) -> _MldsaSpec:
        return self.value

    @property
    def param_name(self) -> str:
        return self.value.name

    @property
    def public_key_size(self) -> int:
        return self.value.pk_len

    @property
    def signature_size(self) -> int:
        return self.value.sig_len


def _mod_pm(a: int, alpha: int) -> int:
    r = a % alpha
    if r > (alpha >> 1):
        r -= alpha
    return r


def _ntt(poly: list[int]) -> list[int]:
    w = [c % _Q for c in poly]
    zetas = _ZETAS
    q = _Q
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            zeta = zetas[m]
            end = start + length
            for j in range(start, end):
                t = (zeta * w[j + length]) % q
                wj = w[j]
                w[j + length] = (wj - t) % q
                w[j] = (wj + t) % q
            start = end + length
        length >>= 1
    return w


def _ntt_inv(poly: list[int]) -> list[int]:
    w = poly.copy()
    zetas = _ZETAS
    q = _Q
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            zeta = q - zetas[m]
            end = start + length
            for j in range(start, end):
                t = w[j]
                wj_len = w[j + length]
                w[j] = (t + wj_len) % q
                w[j + length] = (zeta * (t - wj_len)) % q
            start = end + length
        length <<= 1
    inv_n = _INV_N
    return [(c * inv_n) % q for c in w]


def _poly_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    q = _Q
    return [(x * y) % q for x, y in zip(a, b)]


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    q = _Q
    return [(x + y) % q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    q = _Q
    return [(x - y) % q for x, y in zip(a, b)]


def _mat_vec_mul_ntt(mat: list[list[list[int]]], vec: list[list[int]]) -> list[list[int]]:
    q = _Q
    out: list[list[int]] = []
    for row in mat:
        acc = [0] * 256
        for a_ij, v_j in zip(row, vec):
            for idx in range(256):
                acc[idx] = (acc[idx] + a_ij[idx] * v_j[idx]) % q
        out.append(acc)
    return out


def _inf_norm_poly(poly: list[int]) -> int:
    q = _Q
    half = q >> 1
    best = 0
    for c in poly:
        r = c % q
        if r > half:
            r = q - r
        if r > best:
            best = r
    return best


def _inf_norm_vec(vec: list[list[int]]) -> int:
    return max(_inf_norm_poly(p) for p in vec)


def _power2round_poly(poly: list[int]) -> tuple[list[int], list[int]]:
    t1: list[int] = []
    t0: list[int] = []
    q = _Q
    mask = 1 << _D
    half = mask >> 1
    for c in poly:
        r = c % q
        r0 = r & (mask - 1)
        if r0 > half:
            r0 -= mask
        t1.append((r - r0) >> _D)
        t0.append(r0)
    return (t1, t0)


def _decompose(r: int, gamma2: int) -> tuple[int, int]:
    r_plus = r % _Q
    two_g2 = gamma2 << 1
    r0 = r_plus % two_g2
    if r0 > gamma2:
        r0 -= two_g2
    if r_plus - r0 == _Q - 1:
        return (0, r0 - 1)
    return ((r_plus - r0) // two_g2, r0)


def _high_bits_vec(vec: list[list[int]], gamma2: int) -> list[list[int]]:
    return [[_decompose(c, gamma2)[0] for c in p] for p in vec]


def _low_bits_vec(vec: list[list[int]], gamma2: int) -> list[list[int]]:
    return [[_decompose(c, gamma2)[1] for c in p] for p in vec]


def _make_hint_vec(z_vec: list[list[int]], r_vec: list[list[int]], gamma2: int) -> tuple[list[list[int]], int]:
    hints: list[list[int]] = []
    total = 0
    q = _Q
    for zp, rp in zip(z_vec, r_vec):
        hp = [0] * 256
        for i in range(256):
            r1 = _decompose(rp[i], gamma2)[0]
            v1 = _decompose((rp[i] + zp[i]) % q, gamma2)[0]
            if r1 != v1:
                hp[i] = 1
                total += 1
        hints.append(hp)
    return (hints, total)


def _use_hint_vec(h_vec: list[list[int]], r_vec: list[list[int]], gamma2: int) -> list[list[int]]:
    m = (_Q - 1) // (2 * gamma2)
    out: list[list[int]] = []
    for hp, rp in zip(h_vec, r_vec):
        wp = [0] * 256
        for i in range(256):
            r1, r0 = _decompose(rp[i], gamma2)
            if hp[i] == 1:
                wp[i] = (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
            else:
                wp[i] = r1
        out.append(wp)
    return out


def _rej_ntt_poly(rho: bytes, s: int, r: int) -> list[int]:
    # FIPS 204 Algorithm 30: SHAKE128(rho || IntegerToBytes(s, 1) || IntegerToBytes(r, 1))
    xof = hashlib.shake_128(rho + bytes([s, r]))
    buf = xof.digest(840)
    pos = 0
    poly: list[int] = []
    q = _Q
    while len(poly) < 256:
        if pos + 3 > len(buf):
            buf = xof.digest(len(buf) + 336)
        val = buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7F) << 16)
        pos += 3
        if val < q:
            poly.append(val)
    return poly


def _expand_a(rho: bytes, k: int, l: int) -> list[list[list[int]]]:
    return [[_rej_ntt_poly(rho, s, r) for s in range(l)] for r in range(k)]


def _rej_bounded_poly(rho_prime: bytes, nonce: int, eta: int) -> list[int]:
    # FIPS 204 Algorithm 31
    xof = hashlib.shake_256(rho_prime + nonce.to_bytes(2, "little"))
    buf = xof.digest(272)
    pos = 0
    poly: list[int] = []
    while len(poly) < 256:
        if pos >= len(buf):
            buf = xof.digest(len(buf) + 136)
        z = buf[pos]
        pos += 1
        z0 = z & 0x0F
        z1 = z >> 4
        if eta == 2:
            if z0 < 15:
                poly.append(2 - (z0 % 5))
            if z1 < 15 and len(poly) < 256:
                poly.append(2 - (z1 % 5))
        else:  # eta == 4
            if z0 < 9:
                poly.append(4 - z0)
            if z1 < 9 and len(poly) < 256:
                poly.append(4 - z1)
    return poly


def _expand_s(rho_prime: bytes, k: int, l: int, eta: int) -> tuple[list[list[int]], list[list[int]]]:
    s1 = [_rej_bounded_poly(rho_prime, r, eta) for r in range(l)]
    s2 = [_rej_bounded_poly(rho_prime, l + r, eta) for r in range(k)]
    return (s1, s2)


def _bit_pack_unsigned(coeffs: list[int], bit_width: int) -> bytes:
    total = 0
    shift = 0
    for c in coeffs:
        total |= c << shift
        shift += bit_width
    return total.to_bytes((shift + 7) // 8, "little")


def _bit_unpack_unsigned(data: bytes, bit_width: int, count: int = 256) -> list[int]:
    total = int.from_bytes(data, "little")
    mask = (1 << bit_width) - 1
    out: list[int] = []
    for _ in range(count):
        out.append(total & mask)
        total >>= bit_width
    return out


def _expand_mask(rho_pp: bytes, mu: int, spec: _MldsaSpec) -> list[list[int]]:
    c = spec.z_bits
    byte_len = 32 * c
    g1 = spec.gamma1
    out: list[list[int]] = []
    for r in range(spec.l):
        raw = hashlib.shake_256(rho_pp + (mu + r).to_bytes(2, "little")).digest(byte_len)
        unpacked = _bit_unpack_unsigned(raw, c, 256)
        out.append([(g1 - u) % _Q for u in unpacked])
    return out


def _sample_in_ball(c_tilde: bytes, tau: int) -> list[int]:
    xof = hashlib.shake_256(c_tilde)
    buf = xof.digest(272)
    signs = int.from_bytes(buf[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            if pos >= len(buf):
                buf = xof.digest(len(buf) + 136)
            j = buf[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (_Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def _pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    out = bytearray(rho)
    for poly in t1:
        out.extend(_bit_pack_unsigned(poly, 10))
    return bytes(out)


def _pk_decode(pk: bytes, spec: _MldsaSpec) -> tuple[bytes, list[list[int]]]:
    rho = pk[:32]
    t1: list[list[int]] = []
    offset = 32
    for _ in range(spec.k):
        t1.append(_bit_unpack_unsigned(pk[offset : offset + 320], 10, 256))
        offset += 320
    return (rho, t1)


def _w1_encode(w1: list[list[int]], spec: _MldsaSpec) -> bytes:
    bits = spec.w1_bits
    out = bytearray()
    for poly in w1:
        out.extend(_bit_pack_unsigned(poly, bits))
    return bytes(out)


def _hint_bit_pack(h: list[list[int]], spec: _MldsaSpec) -> bytes:
    y = bytearray(spec.omega + spec.k)
    index = 0
    for i in range(spec.k):
        hp = h[i]
        for j in range(256):
            if hp[j] != 0:
                y[index] = j
                index += 1
        y[spec.omega + i] = index
    return bytes(y)


def _hint_bit_unpack(y: bytes, spec: _MldsaSpec) -> list[list[int]] | None:
    if len(y) != spec.omega + spec.k:
        return None
    h = [[0] * 256 for _ in range(spec.k)]
    index = 0
    for i in range(spec.k):
        limit = y[spec.omega + i]
        if limit < index or limit > spec.omega:
            return None
        first = index
        while index < limit:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, spec.omega):
        if y[i] != 0:
            return None
    return h


def _sig_encode(c_tilde: bytes, z: list[list[int]], h: list[list[int]], spec: _MldsaSpec) -> bytes:
    out = bytearray(c_tilde)
    g1 = spec.gamma1
    bits = spec.z_bits
    q = _Q
    half = q >> 1
    for poly in z:
        shifted: list[int] = []
        for coeff in poly:
            r = coeff % q
            if r > half:
                r -= q
            shifted.append(g1 - r)
        out.extend(_bit_pack_unsigned(shifted, bits))
    out.extend(_hint_bit_pack(h, spec))
    return bytes(out)


def _sig_decode(sig: bytes, spec: _MldsaSpec) -> tuple[bytes, list[list[int]], list[list[int]] | None]:
    c_len = spec.c_tilde_len
    c_tilde = sig[:c_len]
    offset = c_len
    bits = spec.z_bits
    poly_bytes = 32 * bits
    g1 = spec.gamma1
    z: list[list[int]] = []
    for _ in range(spec.l):
        unpacked = _bit_unpack_unsigned(sig[offset : offset + poly_bytes], bits, 256)
        z.append([(g1 - u) % _Q for u in unpacked])
        offset += poly_bytes
    h = _hint_bit_unpack(sig[offset:], spec)
    return (c_tilde, z, h)


def _keygen_internal(
    spec: _MldsaSpec,
    seed: bytes,
) -> tuple[bytes, bytes, bytes, bytes, list[list[list[int]]], list[list[int]], list[list[int]], list[list[int]]]:
    expanded = hashlib.shake_256(seed + bytes([spec.k, spec.l])).digest(128)
    rho = expanded[:32]
    rho_prime = expanded[32:96]
    key_k = expanded[96:128]
    a_hat = _expand_a(rho, spec.k, spec.l)
    s1, s2 = _expand_s(rho_prime, spec.k, spec.l, spec.eta)
    s1_hat = [_ntt(p) for p in s1]
    t_ntt = _mat_vec_mul_ntt(a_hat, s1_hat)
    t = [_poly_add(_ntt_inv(t_ntt[i]), s2[i]) for i in range(spec.k)]
    t1: list[list[int]] = []
    t0: list[list[int]] = []
    for poly in t:
        p1, p0 = _power2round_poly(poly)
        t1.append(p1)
        t0.append(p0)
    pk = _pk_encode(rho, t1)
    tr = hashlib.shake_256(pk).digest(64)
    return (pk, rho, key_k, tr, a_hat, s1_hat, [_ntt(p) for p in s2], [_ntt(p) for p in t0])


def _domain_prefix(message: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise CoseError(f"ML-DSA context may be at most 255 bytes, got {len(context)}!")
    return b"\x00" + bytes([len(context)]) + context + message


def mldsa_public_key_for(param: MldsaParam, seed: bytes) -> bytes:
    """Derive ML-DSA public key bytes from a 32-byte seed."""
    if len(seed) != MLDSA_SEED_SIZE:
        raise CoseError(
            f"An ML-DSA private key seed must be {MLDSA_SEED_SIZE} bytes, got {len(seed)}!"
        )
    pk, *_ = _keygen_internal(param.spec, seed)
    return pk


def mldsa_sign(param: MldsaParam, message: bytes, seed: bytes, context: bytes = b"") -> bytes:
    """Deterministic FIPS 204 ML-DSA signing (rnd = 0^32) with optional context."""
    if len(seed) != MLDSA_SEED_SIZE:
        raise CoseError(
            f"An ML-DSA private key seed must be {MLDSA_SEED_SIZE} bytes, got {len(seed)}!"
        )
    spec = param.spec
    m_prime = _domain_prefix(message, context)
    _pk, _rho, key_k, tr, a_hat, s1_hat, s2_hat, t0_hat = _keygen_internal(spec, seed)

    mu = hashlib.shake_256(tr + m_prime).digest(64)
    rho_pp = hashlib.shake_256(key_k + (b"\x00" * 32) + mu).digest(64)
    kappa = 0
    z_bound = spec.gamma1 - spec.beta
    r0_bound = spec.gamma2 - spec.beta

    while True:
        y = _expand_mask(rho_pp, kappa, spec)
        y_hat = [_ntt(p) for p in y]
        w = [_ntt_inv(p) for p in _mat_vec_mul_ntt(a_hat, y_hat)]
        w1 = _high_bits_vec(w, spec.gamma2)
        c_tilde = hashlib.shake_256(mu + _w1_encode(w1, spec)).digest(spec.c_tilde_len)
        c = _sample_in_ball(c_tilde, spec.tau)
        c_hat = _ntt(c)

        cs1 = [_ntt_inv(_poly_mul_ntt(c_hat, p)) for p in s1_hat]
        cs2 = [_ntt_inv(_poly_mul_ntt(c_hat, p)) for p in s2_hat]
        z = [_poly_add(y[i], cs1[i]) for i in range(spec.l)]
        w_minus_cs2 = [_poly_sub(w[i], cs2[i]) for i in range(spec.k)]
        r0 = _low_bits_vec(w_minus_cs2, spec.gamma2)

        if _inf_norm_vec(z) >= z_bound or _inf_norm_vec(r0) >= r0_bound:
            kappa += spec.l
            continue

        ct0 = [_ntt_inv(_poly_mul_ntt(c_hat, p)) for p in t0_hat]
        if _inf_norm_vec(ct0) >= spec.gamma2:
            kappa += spec.l
            continue

        neg_ct0 = [[(_Q - c_val) % _Q for c_val in p] for p in ct0]
        w_cs2_ct0 = [_poly_add(w_minus_cs2[i], ct0[i]) for i in range(spec.k)]
        h, h_weight = _make_hint_vec(neg_ct0, w_cs2_ct0, spec.gamma2)
        if h_weight > spec.omega:
            kappa += spec.l
            continue

        return _sig_encode(c_tilde, z, h, spec)


def mldsa_verify(
    param: MldsaParam,
    signature: bytes,
    message: bytes,
    public_key: bytes,
    context: bytes = b"",
) -> bool:
    """Verify a FIPS 204 ML-DSA signature with optional context."""
    spec = param.spec
    if len(signature) != spec.sig_len:
        raise CoseError(
            f"An {spec.name} signature must be {spec.sig_len} bytes wide, but was {len(signature)} bytes wide!"
        )
    if len(public_key) != spec.pk_len:
        raise CoseError(
            f"An {spec.name} public key must be {spec.pk_len} bytes wide, but was {len(public_key)} bytes wide!"
        )
    m_prime = _domain_prefix(message, context)
    rho, t1 = _pk_decode(public_key, spec)
    c_tilde, z, h = _sig_decode(signature, spec)
    if h is None:
        return False
    if _inf_norm_vec(z) >= spec.gamma1 - spec.beta:
        return False

    a_hat = _expand_a(rho, spec.k, spec.l)
    tr = hashlib.shake_256(public_key).digest(64)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    c = _sample_in_ball(c_tilde, spec.tau)
    c_hat = _ntt(c)

    z_hat = [_ntt(p) for p in z]
    az_hat = _mat_vec_mul_ntt(a_hat, z_hat)
    t1_shifted_hat = [_ntt([(val << _D) % _Q for val in poly]) for poly in t1]
    w_approx = [
        _ntt_inv(_poly_sub(az_hat[i], _poly_mul_ntt(c_hat, t1_shifted_hat[i])))
        for i in range(spec.k)
    ]
    w1_prime = _use_hint_vec(h, w_approx, spec.gamma2)
    c_tilde_prime = hashlib.shake_256(mu + _w1_encode(w1_prime, spec)).digest(spec.c_tilde_len)
    return stdlib_hmac.compare_digest(c_tilde, c_tilde_prime)
