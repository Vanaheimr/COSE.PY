# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Registered COSE algorithms (RFC 9053, 8230, 8812, 9864, 9964, 10073) and dispatch."""

from __future__ import annotations

from enum import Enum
from typing import Any

from .cbor_bridge import cbor_as_int
from .composite import CompositeScheme, composite_sign, composite_verify
from .curve import CoseCurve
from .ecdsa import ecdsa_sign, ecdsa_verify
from .eddsa import eddsa_sign, eddsa_verify
from .errors import CoseError
from .hash import DigestAlgorithm, digest, mac_tag, tags_equal
from .mldsa import MLDSA_SEED_SIZE, MldsaParam, mldsa_sign, mldsa_verify
from .rsa import RsaPrivateKey, RsaPublicKey, RsaScheme, rsa_sign, rsa_verify


class AlgorithmFamily(Enum):
    ECDSA = "ecdsa"
    EDDSA = "eddsa"
    MLDSA = "mldsa"
    COMPOSITE = "composite"
    RSA_PSS = "rsa_pss"
    RSA_PKCS1 = "rsa_pkcs1"
    HMAC = "hmac"
    AES_GCM = "aes_gcm"
    CHACHA20_POLY1305 = "chacha20_poly1305"
    DIRECT = "direct"
    KEY_WRAP = "key_wrap"
    ECDH_DIRECT = "ecdh_direct"
    ECDH_KEY_WRAP = "ecdh_key_wrap"
    HASH = "hash"


_SIGNING_FAMILIES = frozenset({
    AlgorithmFamily.ECDSA,
    AlgorithmFamily.EDDSA,
    AlgorithmFamily.MLDSA,
    AlgorithmFamily.COMPOSITE,
    AlgorithmFamily.RSA_PSS,
    AlgorithmFamily.RSA_PKCS1,
})


class CoseAlgorithm(Enum):
    # ECDSA — curve-agnostic
    ES256 = (-7, "ES256", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA256, None, None, None)
    ES384 = (-35, "ES384", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA384, None, None, None)
    ES512 = (-36, "ES512", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA512, None, None, None)
    ES256K = (-47, "ES256K", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA256, CoseCurve.SECP256K1, None, None)
    # ECDSA — fully specified (RFC 9864)
    ESP256 = (-9, "ESP256", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA256, CoseCurve.P256, None, None)
    ESP384 = (-51, "ESP384", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA384, CoseCurve.P384, None, None)
    ESP512 = (-52, "ESP512", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA512, CoseCurve.P521, None, None)
    ESB256 = (-265, "ESB256", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA256, CoseCurve.BRAINPOOL_P256R1, None, None)
    ESB320 = (-266, "ESB320", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA384, CoseCurve.BRAINPOOL_P320R1, None, None)
    ESB384 = (-267, "ESB384", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA384, CoseCurve.BRAINPOOL_P384R1, None, None)
    ESB512 = (-268, "ESB512", AlgorithmFamily.ECDSA, DigestAlgorithm.SHA512, CoseCurve.BRAINPOOL_P512R1, None, None)
    # EdDSA
    EDDSA = (-8, "EdDSA", AlgorithmFamily.EDDSA, None, None, None, None)
    ED25519 = (-19, "Ed25519", AlgorithmFamily.EDDSA, None, CoseCurve.ED25519, None, None)
    ED448 = (-53, "Ed448", AlgorithmFamily.EDDSA, None, CoseCurve.ED448, None, None)
    # Post-Quantum ML-DSA (RFC 9964)
    ML_DSA_44 = (-48, "ML-DSA-44", AlgorithmFamily.MLDSA, None, None, None, None)
    ML_DSA_65 = (-49, "ML-DSA-65", AlgorithmFamily.MLDSA, None, None, None, None)
    ML_DSA_87 = (-50, "ML-DSA-87", AlgorithmFamily.MLDSA, None, None, None, None)
    # Hybrid Post-Quantum Composite (RFC 10073)
    ML_DSA_44_ED25519 = (-58, "ML-DSA-44-Ed25519", AlgorithmFamily.COMPOSITE, None, None, None, None)
    # RSA (RFC 8230, RFC 8812)
    PS256 = (-37, "PS256", AlgorithmFamily.RSA_PSS, DigestAlgorithm.SHA256, None, None, None)
    PS384 = (-38, "PS384", AlgorithmFamily.RSA_PSS, DigestAlgorithm.SHA384, None, None, None)
    PS512 = (-39, "PS512", AlgorithmFamily.RSA_PSS, DigestAlgorithm.SHA512, None, None, None)
    RS256 = (-257, "RS256", AlgorithmFamily.RSA_PKCS1, DigestAlgorithm.SHA256, None, None, None)
    RS384 = (-258, "RS384", AlgorithmFamily.RSA_PKCS1, DigestAlgorithm.SHA384, None, None, None)
    RS512 = (-259, "RS512", AlgorithmFamily.RSA_PKCS1, DigestAlgorithm.SHA512, None, None, None)
    # HMAC (RFC 9053 §3.1)
    HMAC_256_64 = (4, "HMAC 256/64", AlgorithmFamily.HMAC, DigestAlgorithm.SHA256, None, 8, None)
    HMAC_256_256 = (5, "HMAC 256/256", AlgorithmFamily.HMAC, DigestAlgorithm.SHA256, None, 32, None)
    HMAC_384_384 = (6, "HMAC 384/384", AlgorithmFamily.HMAC, DigestAlgorithm.SHA384, None, 48, None)
    HMAC_512_512 = (7, "HMAC 512/512", AlgorithmFamily.HMAC, DigestAlgorithm.SHA512, None, 64, None)
    # AEAD
    A128GCM = (1, "A128GCM", AlgorithmFamily.AES_GCM, None, None, None, 16)
    A192GCM = (2, "A192GCM", AlgorithmFamily.AES_GCM, None, None, None, 24)
    A256GCM = (3, "A256GCM", AlgorithmFamily.AES_GCM, None, None, None, 32)
    CHACHA20_POLY1305 = (24, "ChaCha20/Poly1305", AlgorithmFamily.CHACHA20_POLY1305, None, None, None, 32)
    # Direct & Key Wrap
    DIRECT = (-6, "direct", AlgorithmFamily.DIRECT, None, None, None, None)
    A128KW = (-3, "A128KW", AlgorithmFamily.KEY_WRAP, None, None, None, 16)
    A192KW = (-4, "A192KW", AlgorithmFamily.KEY_WRAP, None, None, None, 24)
    A256KW = (-5, "A256KW", AlgorithmFamily.KEY_WRAP, None, None, None, 32)
    # ECDH-ES
    ECDH_ES_HKDF_256 = (-25, "ECDH-ES + HKDF-256", AlgorithmFamily.ECDH_DIRECT, DigestAlgorithm.SHA256, None, None, None)
    ECDH_ES_HKDF_512 = (-26, "ECDH-ES + HKDF-512", AlgorithmFamily.ECDH_DIRECT, DigestAlgorithm.SHA512, None, None, None)
    ECDH_ES_A128KW = (-29, "ECDH-ES + A128KW", AlgorithmFamily.ECDH_KEY_WRAP, DigestAlgorithm.SHA256, None, None, 16)
    ECDH_ES_A192KW = (-30, "ECDH-ES + A192KW", AlgorithmFamily.ECDH_KEY_WRAP, DigestAlgorithm.SHA256, None, None, 24)
    ECDH_ES_A256KW = (-31, "ECDH-ES + A256KW", AlgorithmFamily.ECDH_KEY_WRAP, DigestAlgorithm.SHA256, None, None, 32)
    # Hash (RFC 9054) — SHA-1 intentionally has hash=None (Filter Only)
    SHA256 = (-16, "SHA-256", AlgorithmFamily.HASH, DigestAlgorithm.SHA256, None, None, None)
    SHA384 = (-43, "SHA-384", AlgorithmFamily.HASH, DigestAlgorithm.SHA384, None, None, None)
    SHA512 = (-44, "SHA-512", AlgorithmFamily.HASH, DigestAlgorithm.SHA512, None, None, None)
    SHA1 = (-14, "SHA-1", AlgorithmFamily.HASH, None, None, None, None)

    def __init__(
        self,
        alg_id: int,
        alg_name: str,
        family: AlgorithmFamily,
        hash_alg: DigestAlgorithm | None,
        curve: CoseCurve | None,
        tag_size: int | None,
        key_size: int | None,
    ) -> None:
        self.id = alg_id
        self.alg_name = alg_name
        self.family = family
        self.hash_alg = hash_alg
        self.curve = curve
        self.tag_size = tag_size
        self.key_size = key_size

    @property
    def is_signing(self) -> bool:
        return self.family in _SIGNING_FAMILIES

    @property
    def is_content_encryption(self) -> bool:
        return self.family in (AlgorithmFamily.AES_GCM, AlgorithmFamily.CHACHA20_POLY1305)

    @property
    def mldsa_param(self) -> MldsaParam | None:
        if self is CoseAlgorithm.ML_DSA_44:
            return MldsaParam.ML_DSA_44
        if self is CoseAlgorithm.ML_DSA_65:
            return MldsaParam.ML_DSA_65
        if self is CoseAlgorithm.ML_DSA_87:
            return MldsaParam.ML_DSA_87
        return None

    @property
    def composite_scheme(self) -> CompositeScheme | None:
        if self is CoseAlgorithm.ML_DSA_44_ED25519:
            return CompositeScheme.ML_DSA_44_ED25519
        return None

    @property
    def akp_sizes(self) -> tuple[int, int] | None:
        if self.mldsa_param is not None:
            return (self.mldsa_param.public_key_size, MLDSA_SEED_SIZE)
        if self.composite_scheme is not None:
            return (self.composite_scheme.public_key_size, self.composite_scheme.private_key_size)
        return None

    @classmethod
    def from_id(cls, alg_id: int) -> CoseAlgorithm | None:
        return _BY_ID.get(alg_id)

    @classmethod
    def from_name(cls, name: str) -> CoseAlgorithm | None:
        return _BY_NAME.get(name)

    @classmethod
    def from_cbor(cls, value: Any) -> CoseAlgorithm:
        alg_id = cbor_as_int(value)
        if alg_id is None:
            raise CoseError("The COSE algorithm identifier must be an integer!")
        alg = cls.from_id(alg_id)
        if alg is None:
            raise CoseError(f"The COSE algorithm {alg_id} is not registered!")
        return alg


ALL_ALGORITHMS: tuple[CoseAlgorithm, ...] = tuple(CoseAlgorithm)
_BY_ID: dict[int, CoseAlgorithm] = {a.id: a for a in ALL_ALGORITHMS}
_BY_NAME: dict[str, CoseAlgorithm] = {a.alg_name: a for a in ALL_ALGORITHMS}


def resolve_curve(algorithm: CoseAlgorithm, key_curve: CoseCurve | None) -> CoseCurve:
    if algorithm.curve is not None:
        if key_curve is not None and key_curve is not algorithm.curve:
            raise CoseError(
                f"The COSE algorithm '{algorithm.alg_name}' requires curve '{algorithm.curve.curve_name}', but the key is on '{key_curve.curve_name}'!"
            )
        return algorithm.curve
    if key_curve is None:
        raise CoseError(
            f"The COSE algorithm '{algorithm.alg_name}' requires an elliptic curve on the key!"
        )
    return key_curve


def sign_with(
    algorithm: CoseAlgorithm,
    key_curve: CoseCurve | None,
    to_be_signed: bytes,
    key: bytes | RsaPrivateKey,
    salt: bytes | None = None,
    deterministic: bool = False,
) -> bytes:
    fam = algorithm.family
    if fam is AlgorithmFamily.ECDSA:
        curve = resolve_curve(algorithm, key_curve)
        if not isinstance(key, bytes):
            raise CoseError("ECDSA requires an EC2 private scalar!")
        assert algorithm.hash_alg is not None
        return ecdsa_sign(curve, digest(algorithm.hash_alg, to_be_signed), key)
    if fam is AlgorithmFamily.EDDSA:
        curve = resolve_curve(algorithm, key_curve)
        if not isinstance(key, bytes):
            raise CoseError("EdDSA requires an OKP private key!")
        return eddsa_sign(curve, to_be_signed, key)
    if fam is AlgorithmFamily.MLDSA:
        assert algorithm.mldsa_param is not None
        if not isinstance(key, bytes):
            raise CoseError("ML-DSA requires an AKP seed!")
        return mldsa_sign(algorithm.mldsa_param, to_be_signed, key, b"", deterministic)
    if fam is AlgorithmFamily.COMPOSITE:
        assert algorithm.composite_scheme is not None
        if not isinstance(key, bytes):
            raise CoseError("Composite algorithm requires an AKP private key!")
        return composite_sign(algorithm.composite_scheme, to_be_signed, key, b"", deterministic)
    if fam is AlgorithmFamily.RSA_PSS:
        assert algorithm.hash_alg is not None
        if not isinstance(key, RsaPrivateKey):
            raise CoseError("RSASSA-PSS requires an RSA private key!")
        return rsa_sign(algorithm.hash_alg, RsaScheme.PSS, key, to_be_signed, salt)
    if fam is AlgorithmFamily.RSA_PKCS1:
        assert algorithm.hash_alg is not None
        if not isinstance(key, RsaPrivateKey):
            raise CoseError("RSASSA-PKCS1-v1_5 requires an RSA private key!")
        return rsa_sign(algorithm.hash_alg, RsaScheme.PKCS1, key, to_be_signed, None)
    raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not a signature algorithm!")


def verify_with(
    algorithm: CoseAlgorithm,
    key_curve: CoseCurve | None,
    to_be_signed: bytes,
    signature: bytes,
    key: bytes | RsaPublicKey,
) -> bool:
    fam = algorithm.family
    if fam is AlgorithmFamily.ECDSA:
        curve = resolve_curve(algorithm, key_curve)
        if not isinstance(key, bytes):
            raise CoseError("ECDSA requires an EC2 public key!")
        assert algorithm.hash_alg is not None
        return ecdsa_verify(curve, signature, digest(algorithm.hash_alg, to_be_signed), key)
    if fam is AlgorithmFamily.EDDSA:
        curve = resolve_curve(algorithm, key_curve)
        if not isinstance(key, bytes):
            raise CoseError("EdDSA requires an OKP public key!")
        return eddsa_verify(curve, signature, to_be_signed, key)
    if fam is AlgorithmFamily.MLDSA:
        assert algorithm.mldsa_param is not None
        if not isinstance(key, bytes):
            raise CoseError("ML-DSA requires an AKP public key!")
        return mldsa_verify(algorithm.mldsa_param, signature, to_be_signed, key, b"")
    if fam is AlgorithmFamily.COMPOSITE:
        assert algorithm.composite_scheme is not None
        if not isinstance(key, bytes):
            raise CoseError("Composite algorithm requires an AKP public key!")
        return composite_verify(algorithm.composite_scheme, signature, to_be_signed, key, b"")
    if fam is AlgorithmFamily.RSA_PSS:
        assert algorithm.hash_alg is not None
        if not isinstance(key, RsaPublicKey):
            raise CoseError("RSASSA-PSS requires an RSA public key!")
        return rsa_verify(algorithm.hash_alg, RsaScheme.PSS, key, to_be_signed, signature)
    if fam is AlgorithmFamily.RSA_PKCS1:
        assert algorithm.hash_alg is not None
        if not isinstance(key, RsaPublicKey):
            raise CoseError("RSASSA-PKCS1-v1_5 requires an RSA public key!")
        return rsa_verify(algorithm.hash_alg, RsaScheme.PKCS1, key, to_be_signed, signature)
    raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not a signature algorithm!")


def mac_with(algorithm: CoseAlgorithm, to_be_maced: bytes, key: bytes) -> bytes:
    if algorithm.family is not AlgorithmFamily.HMAC:
        raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not a MAC algorithm!")
    assert algorithm.hash_alg is not None and algorithm.tag_size is not None
    return mac_tag(algorithm.hash_alg, algorithm.tag_size, key, to_be_maced)


def verify_mac_with(
    algorithm: CoseAlgorithm,
    to_be_maced: bytes,
    tag: bytes,
    key: bytes,
) -> bool:
    expected = mac_with(algorithm, to_be_maced, key)
    return tags_equal(expected, tag)
