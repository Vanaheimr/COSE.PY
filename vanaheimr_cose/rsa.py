# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""RSA signatures for COSE (RFC 8230 / RFC 8812):
RSASSA-PSS (PS256/384/512) and RSASSA-PKCS1-v1_5 (RS256/384/512),
with keys of two or more primes. Every signature is verified before it is returned.

OpenSSL does the arithmetic with the private key, through the `cryptography`
package. It is built to do so in constant time, which Python integers cannot.
Verification needs no secret and stays in Python.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import NoDigestInfo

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


_HASHES: dict[DigestAlgorithm, hashes.HashAlgorithm] = {
    DigestAlgorithm.SHA256: hashes.SHA256(),
    DigestAlgorithm.SHA384: hashes.SHA384(),
    DigestAlgorithm.SHA512: hashes.SHA512(),
}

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


def _public_exponent_of(e_bytes: bytes, n: int) -> int:
    e = int.from_bytes(e_bytes, "big")
    if e <= 1 or e >= n:
        raise CoseError(
            "The public exponent of this RSA key must be greater than 1 and smaller than the modulus!"
        )
    return e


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


def _openssl_key(key: RsaPrivateKey, n: int) -> rsa.RSAPrivateKey:
    """Hand the key to OpenSSL.

    `cryptography` takes two factors. A key with more primes is passed as its last
    prime r and the product of all the others. The Chinese remainder theorem needs
    coprime factors, not prime ones, and the key already holds the values that
    belong to this split: d_i is d mod (r - 1), and t_i is the inverse of that
    product mod r. For the product, d itself is the exponent.

    The validation of `cryptography` is skipped. It refuses such a split, and its
    primality tests take about a hundred times as long as a signature. OpenSSL
    checks each result with the public exponent, and so does `rsa_sign`.
    """
    primes = [int.from_bytes(f, "big") for f in (key.p, key.q, *(o.r for o in key.other))]
    if primes[0] == 0 or primes[1] == 0:
        raise CoseError("RSA prime factors must be non-zero!")
    if 0 in primes:
        raise CoseError("Multi-prime RSA factor must be non-zero!")
    others = 1
    for prime in primes[:-1]:
        others *= prime
    if others * primes[-1] != n:
        raise CoseError(
            "The prime factors of this RSA private key do not multiply to its modulus!"
        )
    d = int.from_bytes(key.d, "big")
    if key.other:
        last = key.other[-1]
        p, q = primes[-1], others
        dp, dq = int.from_bytes(last.d, "big"), d
        q_inv = int.from_bytes(last.t, "big")
    else:
        p, q = primes
        dp, dq = int.from_bytes(key.dp, "big"), int.from_bytes(key.dq, "big")
        q_inv = int.from_bytes(key.q_inv, "big")
    public = rsa.RSAPublicNumbers(_public_exponent_of(key.e, n), n)
    try:
        return rsa.RSAPrivateNumbers(p, q, d, dp, dq, q_inv, public).private_key(
            unsafe_skip_rsa_key_validation=True
        )
    except ValueError as error:
        raise CoseError(f"OpenSSL refuses this RSA private key: {error}") from error


def _as_quotient(m: int, n: int, low: int, width: int) -> tuple[int, int]:
    """Find x and y in [low, low + width) with x = m * y mod n.

    The pairs (u, v) with u = m * v mod n form a lattice. Euclid's algorithm on n
    and m walks through its bases: every remainder u comes with a v, and two
    neighbours always span the whole lattice. It stops as soon as both are short
    against `width`, after some 50 steps. Then the lattice point next to the centre
    of the square lies inside it.
    """
    (a0, a1), (b0, b1) = (n, 0), (m, 1)
    while b0 and a0 + b0 >= width // 4:
        k = a0 // b0
        a0, a1, b0, b1 = b0, b1, a0 - k * b0, a1 - k * b1
    centre = low + width // 2
    det = a0 * b1 - a1 * b0
    i = centre * (b1 - b0) // det
    j = centre * (a0 - a1) // det
    x, y = i * a0 + j * b0, i * a1 + j * b1
    if not (low <= x < low + width and low <= y < low + width):
        raise CoseError("This RSASSA-PSS signature cannot be computed!")
    return x, y


def _raw_private_operation(key: rsa.RSAPrivateKey, m: int, n: int, octets: int) -> int:
    """Compute m^d mod n for an encoded message m.

    `cryptography` offers no RSA operation without padding, and its RSASSA-PSS
    draws the salt itself, so a given salt is out of reach. What it does sign as it
    stands is a block 00 01 FF..FF 00 || D with any D of up to `octets - 11` bytes.
    So m is written as x / y mod n where both x and y are such blocks, and
    m^d = x^d / y^d. The values computed here depend on the message and the
    modulus. Only OpenSSL works with the private key.
    """
    size = octets - 11
    low = int.from_bytes(b"\x00\x01" + b"\xff" * 8 + b"\x00", "big") << (8 * size)
    x, y = _as_quotient(m, n, low, 1 << (8 * size))
    try:
        x_signed, y_signed = (
            int.from_bytes(
                key.sign((block - low).to_bytes(size, "big"), padding.PKCS1v15(), NoDigestInfo()),
                "big",
            )
            for block in (x, y)
        )
        return x_signed * pow(y_signed, -1, n) % n
    except ValueError as error:
        raise CoseError(f"OpenSSL cannot sign with this RSA private key: {error}") from error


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
    private_key = _openssl_key(key, n)
    if scheme is RsaScheme.PKCS1:
        try:
            sig = private_key.sign(message, padding.PKCS1v15(), _HASHES[alg])
        except ValueError as error:
            raise CoseError(f"OpenSSL cannot sign with this RSA private key: {error}") from error
    else:
        actual_salt = salt if salt is not None else (b"\x00" * h_len)
        em = _pss_encode(alg, message, actual_salt, bits - 1)
        m = int.from_bytes(em, "big")
        sig = _raw_private_operation(private_key, m, n, octets).to_bytes(octets, "big")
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
    e = _public_exponent_of(key.e, n)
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
