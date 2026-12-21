# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Vanaheimr COSE — CBOR Object Signing and Encryption for Python."""

from ._version import __version__
from .algorithm import ALL_ALGORITHMS, AlgorithmFamily, CoseAlgorithm
from .asn1 import UtcTimestamp
from .cbor_bridge import (
    DEFAULT_PARSE_LIMITS,
    CborMap,
    CborSimple,
    CborTag,
    CborUndefined,
    CoseParseLimits,
    canonicalize_payload,
    decode_lenient,
    encode_deterministic,
    encode_preserve,
    is_canonical_payload,
)
from .composite import CompositeScheme
from .curve import (
    ALL_CURVES,
    KEY_TYPE_AKP,
    KEY_TYPE_EC2,
    KEY_TYPE_OKP,
    KEY_TYPE_RSA,
    KEY_TYPE_SYMMETRIC,
    CoseCurve,
)
from .ecdh import KdfContextParts, PartyInfo, ecdh_shared_secret, kdf_context
from .encrypt import (
    COSE_ENCRYPT0_TAG,
    COSE_ENCRYPT_TAG,
    ENCRYPT0_CONTEXT,
    ENCRYPT_CONTEXT,
    CoseEncrypt,
    CoseEncrypt0,
    DecryptOptions,
    EncryptOptions,
    enc_structure,
)
from .errors import CoseError, Decryption, Verification
from .hash import DigestAlgorithm, digest, hkdf_derive, hmac_digest, mac_tag, tags_equal
from .headers import (
    CoseHeaders,
    verify_critical_header_parameters,
    verify_initialization_vectors,
)
from .key import CoseKey, CoseKeyOperation
from .labels import HeaderLabel, KeyLabel
from .mac import COSE_MAC_TAG, MAC_CONTEXT, CoseMac, MacOptions, MacVerifyOptions
from .mac0 import COSE_MAC0_TAG, MAC0_CONTEXT, CoseMac0, Mac0Options, Mac0VerifyOptions
from .mldsa import MLDSA_SEED_SIZE, MldsaParam
from .recipient import (
    AgreedRecipient,
    CoseRecipient,
    EcdhRecipientOptions,
    RecipientOptions,
    key_wrap_algorithm_for,
)
from .rsa import RSA_MINIMUM_MODULUS_BITS, RsaOtherPrime, RsaPrivateKey, RsaPublicKey, RsaScheme
from .sign import COSE_SIGN_TAG, CoseSign, KeyVerification, SignatureVerification
from .sign1 import (
    COSE_SIGN1_TAG,
    COUNTERSIGNATURE_CONTEXT,
    RFC8152_COUNTERSIGNATURE_CONTEXT,
    SIGNATURE_CONTEXT,
    CertificateChainVerification,
    CoseSign1,
    Sign1Options,
    VerifyOptions,
)
from .signature import CoseSignature
from .x509 import (
    BasicConstraints,
    GeneralName,
    KeyUsageBit,
    NameAttribute,
    NameConstraints,
    X509Certificate,
    X509Name,
)
from .x5chain import ChainValidationOptions, CoseCertificateChain, CoseCertificateHash

__all__ = [
    "ALL_ALGORITHMS",
    "ALL_CURVES",
    "COSE_ENCRYPT0_TAG",
    "COSE_ENCRYPT_TAG",
    "COSE_MAC0_TAG",
    "COSE_MAC_TAG",
    "COSE_SIGN1_TAG",
    "COSE_SIGN_TAG",
    "COUNTERSIGNATURE_CONTEXT",
    "DEFAULT_PARSE_LIMITS",
    "ENCRYPT0_CONTEXT",
    "ENCRYPT_CONTEXT",
    "KEY_TYPE_AKP",
    "KEY_TYPE_EC2",
    "KEY_TYPE_OKP",
    "KEY_TYPE_RSA",
    "KEY_TYPE_SYMMETRIC",
    "MAC0_CONTEXT",
    "MAC_CONTEXT",
    "MLDSA_SEED_SIZE",
    "RFC8152_COUNTERSIGNATURE_CONTEXT",
    "RSA_MINIMUM_MODULUS_BITS",
    "SIGNATURE_CONTEXT",
    "AgreedRecipient",
    "AlgorithmFamily",
    "BasicConstraints",
    "CborMap",
    "CborSimple",
    "CborTag",
    "CborUndefined",
    "CertificateChainVerification",
    "ChainValidationOptions",
    "CompositeScheme",
    "CoseAlgorithm",
    "CoseCertificateChain",
    "CoseCertificateHash",
    "CoseCurve",
    "CoseEncrypt",
    "CoseEncrypt0",
    "CoseError",
    "CoseHeaders",
    "CoseKey",
    "CoseKeyOperation",
    "CoseMac",
    "CoseMac0",
    "CoseParseLimits",
    "CoseRecipient",
    "CoseSign",
    "CoseSign1",
    "CoseSignature",
    "DecryptOptions",
    "Decryption",
    "DigestAlgorithm",
    "EcdhRecipientOptions",
    "EncryptOptions",
    "GeneralName",
    "HeaderLabel",
    "KdfContextParts",
    "KeyLabel",
    "KeyUsageBit",
    "Mac0Options",
    "Mac0VerifyOptions",
    "MacOptions",
    "MacVerifyOptions",
    "MldsaParam",
    "NameAttribute",
    "NameConstraints",
    "PartyInfo",
    "RecipientOptions",
    "RsaOtherPrime",
    "RsaPrivateKey",
    "RsaPublicKey",
    "RsaScheme",
    "Sign1Options",
    "UtcTimestamp",
    "KeyVerification",
    "SignatureVerification",
    "Verification",
    "VerifyOptions",
    "X509Certificate",
    "X509Name",
    "__version__",
    "canonicalize_payload",
    "decode_lenient",
    "digest",
    "ecdh_shared_secret",
    "enc_structure",
    "encode_deterministic",
    "encode_preserve",
    "hkdf_derive",
    "hmac_digest",
    "is_canonical_payload",
    "kdf_context",
    "key_wrap_algorithm_for",
    "mac_tag",
    "tags_equal",
    "verify_critical_header_parameters",
    "verify_initialization_vectors",
]
