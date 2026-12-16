# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE elliptic curve registry (IANA COSE Elliptic Curves) and Weierstrass parameters."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

KEY_TYPE_OKP = 1
KEY_TYPE_EC2 = 2
KEY_TYPE_RSA = 3
KEY_TYPE_SYMMETRIC = 4
KEY_TYPE_AKP = 7


@dataclass(frozen=True)
class WeierstrassParams:
    """Short Weierstrass curve parameters y^2 = x^3 + a*x + b (mod p)."""

    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int


class CoseCurve(Enum):
    P256 = (1, "P-256", KEY_TYPE_EC2, 32)
    P384 = (2, "P-384", KEY_TYPE_EC2, 48)
    P521 = (3, "P-521", KEY_TYPE_EC2, 66)
    X25519 = (4, "X25519", KEY_TYPE_OKP, 32)
    X448 = (5, "X448", KEY_TYPE_OKP, 56)
    ED25519 = (6, "Ed25519", KEY_TYPE_OKP, 32)
    ED448 = (7, "Ed448", KEY_TYPE_OKP, 57)
    SECP256K1 = (8, "secp256k1", KEY_TYPE_EC2, 32)
    BRAINPOOL_P256R1 = (256, "brainpoolP256r1", KEY_TYPE_EC2, 32)
    BRAINPOOL_P320R1 = (257, "brainpoolP320r1", KEY_TYPE_EC2, 40)
    BRAINPOOL_P384R1 = (258, "brainpoolP384r1", KEY_TYPE_EC2, 48)
    BRAINPOOL_P512R1 = (259, "brainpoolP512r1", KEY_TYPE_EC2, 64)

    def __init__(self, curve_id: int, curve_name: str, key_type: int, field_size: int) -> None:
        self.id = curve_id
        self.curve_name = curve_name
        self.key_type = key_type
        self.field_size = field_size

    @property
    def order_size(self) -> int:
        return self.field_size

    @property
    def is_ec2(self) -> bool:
        return self.key_type == KEY_TYPE_EC2

    @property
    def is_eddsa(self) -> bool:
        return self in (CoseCurve.ED25519, CoseCurve.ED448)

    @property
    def is_ecdh(self) -> bool:
        return self.is_ec2 or self in (CoseCurve.X25519, CoseCurve.X448)

    @property
    def oid(self) -> str | None:
        return _CURVE_TO_OID.get(self)

    @property
    def weierstrass_params(self) -> WeierstrassParams | None:
        return _WEIERSTRASS_PARAMS.get(self)

    @classmethod
    def from_id(cls, curve_id: int) -> CoseCurve | None:
        return _BY_ID.get(curve_id)

    @classmethod
    def from_name(cls, name: str) -> CoseCurve | None:
        return _BY_NAME.get(name)

    @classmethod
    def from_oid(cls, oid: str) -> CoseCurve | None:
        return _OID_TO_CURVE.get(oid)


ALL_CURVES: tuple[CoseCurve, ...] = tuple(CoseCurve)

_BY_ID: dict[int, CoseCurve] = {c.id: c for c in ALL_CURVES}
_BY_NAME: dict[str, CoseCurve] = {c.curve_name: c for c in ALL_CURVES}

_CURVE_TO_OID: dict[CoseCurve, str] = {
    CoseCurve.P256: "1.2.840.10045.3.1.7",
    CoseCurve.P384: "1.3.132.0.34",
    CoseCurve.P521: "1.3.132.0.35",
    CoseCurve.SECP256K1: "1.3.132.0.10",
    CoseCurve.BRAINPOOL_P256R1: "1.3.36.3.3.2.8.1.1.7",
    CoseCurve.BRAINPOOL_P320R1: "1.3.36.3.3.2.8.1.1.9",
    CoseCurve.BRAINPOOL_P384R1: "1.3.36.3.3.2.8.1.1.11",
    CoseCurve.BRAINPOOL_P512R1: "1.3.36.3.3.2.8.1.1.13",
}
_OID_TO_CURVE: dict[str, CoseCurve] = {v: k for k, v in _CURVE_TO_OID.items()}

_WEIERSTRASS_PARAMS: dict[CoseCurve, WeierstrassParams] = {
    CoseCurve.P256: WeierstrassParams(
        p=int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16),
        a=int("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16),
        b=int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16),
        gx=int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
        gy=int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16),
        n=int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16),
    ),
    CoseCurve.P384: WeierstrassParams(
        p=int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16),
        a=int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc", 16),
        b=int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16),
        gx=int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16),
        gy=int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16),
        n=int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16),
    ),
    CoseCurve.P521: WeierstrassParams(
        p=int("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16),
        a=int("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc", 16),
        b=int("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00", 16),
        gx=int("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", 16),
        gy=int("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650", 16),
        n=int("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16),
    ),
    CoseCurve.SECP256K1: WeierstrassParams(
        p=int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16),
        a=0,
        b=7,
        gx=int("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16),
        gy=int("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16),
        n=int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16),
    ),
    CoseCurve.BRAINPOOL_P256R1: WeierstrassParams(
        p=int("a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377", 16),
        a=int("7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9", 16),
        b=int("26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6", 16),
        gx=int("8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262", 16),
        gy=int("547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997", 16),
        n=int("a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7", 16),
    ),
    CoseCurve.BRAINPOOL_P320R1: WeierstrassParams(
        p=int("d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27", 16),
        a=int("3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4", 16),
        b=int("520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6", 16),
        gx=int("43bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611", 16),
        gy=int("14fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1", 16),
        n=int("d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311", 16),
    ),
    CoseCurve.BRAINPOOL_P384R1: WeierstrassParams(
        p=int("8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53", 16),
        a=int("7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826", 16),
        b=int("04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11", 16),
        gx=int("1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e", 16),
        gy=int("8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315", 16),
        n=int("8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565", 16),
    ),
    CoseCurve.BRAINPOOL_P512R1: WeierstrassParams(
        p=int("aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3", 16),
        a=int("7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca", 16),
        b=int("3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723", 16),
        gx=int("81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822", 16),
        gy=int("7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892", 16),
        n=int("aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069", 16),
    ),
}
