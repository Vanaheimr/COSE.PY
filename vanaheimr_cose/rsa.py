# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""RSA signatures for COSE (RFC 8230 / RFC 8812):
RSASSA-PSS (PS256/384/512) and RSASSA-PKCS1-v1_5 (RS256/384/512),
including two-prime and multi-prime CRT with Boneh-DeMillo-Lipton self-verification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .errors import CoseError
from .hash import DigestAlgorithm, digest, tags_equal

RSA_MINIMUM_MODULUS_BITS = 2048


class RsaScheme(Enum):
    PSS = "pss"
    PKCS1 = "pkcs1"


@dataclass(frozen=True)
class RsaPublicKey:
    n: bytes
    e: bytes


@dataclass(frozen=True)
class RsaOtherPrime:
    """A further prime factor. All three values are secret, and `repr` prints none."""

    r: bytes = field(repr=False)
    d: bytes = field(repr=False)
    t: bytes = field(repr=False)


@dataclass(frozen=True)
class RsaPrivateKey:
    """An RSA private key. `repr` prints the modulus and the public exponent only."""

    n: bytes
    e: bytes
    d: bytes = field(repr=False)
    p: bytes = field(repr=False)
    q: bytes = field(repr=False)
    dp: bytes = field(repr=False)
    dq: bytes = field(repr=False)
    q_inv: bytes = field(repr=False)
    other: tuple[RsaOtherPrime, ...] = field(default_factory=tuple, repr=False)

    def public_key(self) -> RsaPublicKey:
        return RsaPublicKey(self.n, self.e)


_DIGEST_INFO_PREFIX: dict[DigestAlgorithm, bytes] = {
    DigestAlgorithm.SHA256: bytes([
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ]),
    DigestAlgorithm.SHA384: bytes([
        0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
    ]),
    DigestAlgorithm.SHA512: bytes([
        0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
    ]),
}


def _modulus_of(n_bytes: bytes) -> tuple[int, int, int]:
    n = int.from_bytes(n_bytes, "big")
    bits = n.bit_length()
    if bits < RSA_MINIMUM_MODULUS_BITS:
        raise CoseError(
            f"An RSA key must have a modulus of at least {RSA_MINIMUM_MODULUS_BITS} bits [RFC 8230, Section 6.1], but this one has {bits} bits!"
        )
    octets = (bits + 7) // 8
    return (n, bits, octets)


def _i2osp(value: int, length: int) -> bytes | None:
    if value < 0 or value >= (1 << (8 * length)):
        return None
    return value.to_bytes(length, "big")


def _mgf1(alg: DigestAlgorithm, seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(digest(alg, seed + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:length])


def _pkcs1_encode(alg: DigestAlgorithm, message: bytes, em_len: int) -> bytes:
    prefix = _DIGEST_INFO_PREFIX[alg]
    m_hash = digest(alg, message)
    t_len = len(prefix) + len(m_hash)
    if em_len < t_len + 11:
        raise CoseError(
            f"An RSASSA-PKCS1-v1_5 signature with {alg.value} needs a larger modulus!"
        )
    ps_len = em_len - t_len - 3
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + prefix + m_hash


def _pss_encode(alg: DigestAlgorithm, message: bytes, salt: bytes, em_bits: int) -> bytes:
    em_len = (em_bits + 7) // 8
    m_hash = digest(alg, message)
    h_len = len(m_hash)
    if em_len < h_len + len(salt) + 2:
        raise CoseError(f"An RSASSA-PSS signature with {alg.value} needs a larger modulus!")
    h = digest(alg, (b"\x00" * 8) + m_hash + salt)
    db_len = em_len - h_len - 1
    db = bytearray(db_len)
    db[db_len - len(salt) - 1] = 0x01
    db[db_len - len(salt) :] = salt
    db_mask = _mgf1(alg, h, db_len)
    for i in range(db_len):
        db[i] ^= db_mask[i]
    unused = 8 * em_len - em_bits
    if unused > 0:
        db[0] &= 0xFF >> unused
    return bytes(db) + h + b"\xbc"


def _pss_verify(
    alg: DigestAlgorithm,
    message: bytes,
    em: bytes,
    salt_len: int,
    em_bits: int,
) -> bool:
    em_len = (em_bits + 7) // 8
    m_hash = digest(alg, message)
    h_len = len(m_hash)
    if len(em) != em_len or em_len < h_len + salt_len + 2:
        return False
    if em[-1] != 0xBC:
        return False
    db_len = em_len - h_len - 1
    masked_db = em[:db_len]
    h = em[db_len : em_len - 1]
    unused = 8 * em_len - em_bits
    if unused > 0 and (masked_db[0] & (~(0xFF >> unused) & 0xFF)) != 0:
        return False
    db_mask = _mgf1(alg, h, db_len)
    db = bytearray(masked_db[i] ^ db_mask[i] for i in range(db_len))
    if unused > 0:
        db[0] &= 0xFF >> unused
    ps_len = db_len - salt_len - 1
    if any(b != 0 for b in db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[ps_len + 1 :])
    h_prime = digest(alg, (b"\x00" * 8) + m_hash + salt)
    return tags_equal(h_prime, h)


def _crt_exponentiate(key: RsaPrivateKey, m: int, n: int) -> int:
    p = int.from_bytes(key.p, "big")
    q = int.from_bytes(key.q, "big")
    dp = int.from_bytes(key.dp, "big")
    dq = int.from_bytes(key.dq, "big")
    q_inv = int.from_bytes(key.q_inv, "big")
    if p == 0 or q == 0:
        raise CoseError("RSA prime factors must be non-zero!")
    product = p * q
    for other in key.other:
        r = int.from_bytes(other.r, "big")
        if r == 0:
            raise CoseError("Multi-prime RSA factor must be non-zero!")
        product *= r
    if product != n:
        raise CoseError(
            "The prime factors of this RSA private key do not multiply to its modulus!"
        )
    m1 = pow(m % p, dp, p)
    m2 = pow(m % q, dq, q)
    h = ((m1 - m2) * q_inv) % p
    s = m2 + q * h
    r_prod = p
    for idx, other in enumerate(key.other):
        ri = int.from_bytes(other.r, "big")
        di = int.from_bytes(other.d, "big")
        ti = int.from_bytes(other.t, "big")
        mi = pow(m % ri, di, ri)
        r_prod *= q if idx == 0 else int.from_bytes(key.other[idx - 1].r, "big")
        hi = ((mi - s) * ti) % ri
        s += r_prod * hi
    return s


def rsa_sign(
    alg: DigestAlgorithm,
    scheme: RsaScheme,
    key: RsaPrivateKey,
    message: bytes,
    salt: bytes | None = None,
) -> bytes:
    """Sign message with RSA (PSS or PKCS#1 v1.5). PSS defaults to hLen zero bytes when salt is None."""
    n, bits, octets = _modulus_of(key.n)
    h_len = alg.output_len
    if salt is not None and len(salt) != h_len:
        raise CoseError(
            f"The salt of an RSASSA-PSS signature with {alg.value} must be {h_len} bytes long [RFC 8230, Section 2], but a {len(salt)}-byte salt was given!"
        )
    if scheme is RsaScheme.PKCS1:
        em = _pkcs1_encode(alg, message, octets)
    else:
        actual_salt = salt if salt is not None else (b"\x00" * h_len)
        em = _pss_encode(alg, message, actual_salt, bits - 1)
    m = int.from_bytes(em, "big")
    s = _crt_exponentiate(key, m, n)
    sig = _i2osp(s, octets)
    if sig is None:
        raise CoseError("This RSA signature came out wider than its own modulus!")
    if not rsa_verify(alg, scheme, key.public_key(), message, sig):
        raise CoseError("This RSA signature does not verify under its own public key!")
    return sig


def rsa_verify(
    alg: DigestAlgorithm,
    scheme: RsaScheme,
    key: RsaPublicKey,
    message: bytes,
    signature: bytes,
) -> bool:
    n, bits, octets = _modulus_of(key.n)
    e = int.from_bytes(key.e, "big")
    if e <= 1 or e >= n:
        raise CoseError(
            "The public exponent of this RSA key must be greater than 1 and smaller than the modulus!"
        )
    if len(signature) != octets:
        return False
    s = int.from_bytes(signature, "big")
    if s == 0 or s >= n:
        return False
    em_len = octets if scheme is RsaScheme.PKCS1 else (bits - 1 + 7) // 8
    m = pow(s, e, n)
    em = _i2osp(m, em_len)
    if em is None:
        return False
    if scheme is RsaScheme.PKCS1:
        expected = _pkcs1_encode(alg, message, octets)
        return tags_equal(em, expected)
    return _pss_verify(alg, message, em, alg.output_len, bits - 1)
