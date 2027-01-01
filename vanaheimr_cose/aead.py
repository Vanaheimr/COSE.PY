# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""AEAD content encryption (AES-128/192/256-GCM, ChaCha20/Poly1305) and AES Key Wrap (RFC 3394)."""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap as _crypto_unwrap,
    aes_key_wrap as _crypto_wrap,
)

from .errors import CoseError

AEAD_NONCE_SIZE = 12


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(nonce) != AEAD_NONCE_SIZE:
        raise CoseError(
            f"AES-GCM requires a {AEAD_NONCE_SIZE}-byte nonce, got {len(nonce)}!"
        )
    if len(key) not in (16, 24, 32):
        raise CoseError(
            f"AES-GCM requires a 16, 24, or 32-byte key, got {len(key)}!"
        )
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes | None:
    if len(nonce) != AEAD_NONCE_SIZE:
        raise CoseError(
            f"AES-GCM requires a {AEAD_NONCE_SIZE}-byte nonce, got {len(nonce)}!"
        )
    if len(key) not in (16, 24, 32):
        raise CoseError(
            f"AES-GCM requires a 16, 24, or 32-byte key, got {len(key)}!"
        )
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return None


def chacha_poly_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise CoseError(f"ChaCha20/Poly1305 requires a 32-byte key, got {len(key)}!")
    if len(nonce) != AEAD_NONCE_SIZE:
        raise CoseError(
            f"ChaCha20/Poly1305 requires a {AEAD_NONCE_SIZE}-byte nonce, got {len(nonce)}!"
        )
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def chacha_poly_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes | None:
    if len(key) != 32:
        raise CoseError(f"ChaCha20/Poly1305 requires a 32-byte key, got {len(key)}!")
    if len(nonce) != AEAD_NONCE_SIZE:
        raise CoseError(
            f"ChaCha20/Poly1305 requires a {AEAD_NONCE_SIZE}-byte nonce, got {len(nonce)}!"
        )
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return None


def aes_key_wrap(kek: bytes, plaintext_key: bytes) -> bytes:
    if len(plaintext_key) < 16 or len(plaintext_key) % 8 != 0:
        raise CoseError(
            f"AES key wrap requires plaintext to be a multiple of 8 bytes and at least 16 bytes, got {len(plaintext_key)}!"
        )
    if len(kek) not in (16, 24, 32):
        raise CoseError(
            f"AES key wrap requires a 16, 24, or 32-byte KEK, got {len(kek)}!"
        )
    return _crypto_wrap(kek, plaintext_key)


def aes_key_unwrap(kek: bytes, wrapped: bytes) -> bytes | None:
    if len(wrapped) < 24 or len(wrapped) % 8 != 0:
        return None
    if len(kek) not in (16, 24, 32):
        return None
    try:
        return _crypto_unwrap(kek, wrapped)
    except (InvalidUnwrap, ValueError):
        return None
