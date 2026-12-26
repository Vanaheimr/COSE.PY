# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""COSE_Key representation, validation, serialization, and RFC 9679 thumbprints.

Supports EC2 (kty=2), OKP (kty=1), RSA (kty=3, incl. multi-prime),
Symmetric (kty=4), and AKP (kty=7, ML-DSA & Composite).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, fields, replace
from enum import IntEnum
from typing import Any

from .algorithm import AlgorithmFamily, CoseAlgorithm, resolve_curve
from .cbor_bridge import (
    DEFAULT_PARSE_LIMITS,
    CoseParseLimits,
    CborMap,
    cbor_as_bytes,
    cbor_as_int,
    cbor_type_name,
    check_cbor_limits,
    decode_lenient,
    encode_deterministic,
    encode_preserve,
)
from .composite import composite_public_key_for
from .curve import (
    KEY_TYPE_AKP,
    KEY_TYPE_EC2,
    KEY_TYPE_OKP,
    KEY_TYPE_RSA,
    KEY_TYPE_SYMMETRIC,
    CoseCurve,
)
from .ecdsa import ec2_decompress_y, ec2_is_on_curve, ec2_public_key_for
from .eddsa import eddsa_public_key_for, montgomery_public_key_for
from .errors import CoseError
from .hash import DigestAlgorithm, digest
from .labels import KeyLabel, same_label
from .mldsa import MLDSA_SEED_SIZE, mldsa_public_key_for
from .rsa import RsaOtherPrime, RsaPrivateKey, RsaPublicKey


class CoseKeyOperation(IntEnum):
    SIGN = 1
    VERIFY = 2
    ENCRYPT = 3
    DECRYPT = 4
    WRAP_KEY = 5
    UNWRAP_KEY = 6
    DERIVE_KEY = 7
    DERIVE_BITS = 8
    MAC_CREATE = 9
    MAC_VERIFY = 10


def _padded(value: bytes, width: int, what: str) -> bytes:
    if len(value) == width:
        return bytes(value)
    if len(value) > width:
        excess = len(value) - width
        if any(b != 0 for b in value[:excess]):
            raise CoseError(
                f"The {what} of a COSE key must be {width} bytes wide, but a {len(value)}-byte value does not fit!"
            )
        return bytes(value[excess:])
    return (b"\x00" * (width - len(value))) + bytes(value)


def _minimal_rsa_int(value: bytes, what: str) -> bytes:
    for idx, b in enumerate(value):
        if b != 0:
            return bytes(value[idx:])
    raise CoseError(f"The {what} of an RSA key must not be zero!")


def _parse_rsa_int(value: Any, what: str) -> bytes:
    raw = cbor_as_bytes(value)
    if raw is None:
        raise CoseError(f"The {what} of an RSA key must be a byte string!")
    if not raw or raw[0] == 0:
        raise CoseError(
            f"The {what} of an RSA key must be encoded in the minimum number of octets without leading zeroes [RFC 8230, Section 4]!"
        )
    return raw


def _other_primes_to_cbor(other: Sequence[RsaOtherPrime]) -> list[CborMap] | None:
    if not other:
        return None
    arr: list[CborMap] = []
    for idx, p in enumerate(other):
        which = f"prime {idx + 3}"
        arr.append(
            CborMap((
                (KeyLabel.R_I, _minimal_rsa_int(p.r, f"factor r_i of {which}")),
                (KeyLabel.D_I, _minimal_rsa_int(p.d, f"exponent d_i of {which}")),
                (KeyLabel.T_I, _minimal_rsa_int(p.t, f"coefficient t_i of {which}")),
            ))
        )
    return arr


def _parse_other_primes(value: Any) -> tuple[RsaOtherPrime, ...]:
    if not isinstance(value, list):
        raise CoseError(
            "The further primes of a multi-prime RSA key must be an array of maps [RFC 8230, Section 4]!"
        )
    if not value:
        raise CoseError(
            "The further primes of a multi-prime RSA key must name at least one prime, or the field must be absent [RFC 8230, Section 4]!"
        )
    out: list[RsaOtherPrime] = []
    for idx, item in enumerate(value):
        if isinstance(item, CborMap):
            entries = item.entries
        elif isinstance(item, dict):
            entries = tuple(item.items())
        else:
            raise CoseError(f"Multi-prime RSA entry for prime {idx + 3} must be a CBOR map!")
        r: bytes | None = None
        d: bytes | None = None
        t: bytes | None = None
        for k, v in entries:
            kid = cbor_as_int(k)
            if kid == KeyLabel.R_I:
                r = _parse_rsa_int(v, "prime factor r_i")
            elif kid == KeyLabel.D_I:
                d = _parse_rsa_int(v, "CRT exponent d_i")
            elif kid == KeyLabel.T_I:
                t = _parse_rsa_int(v, "CRT coefficient t_i")
        if r is None:
            raise CoseError("Missing r_i in multi-prime RSA entry!")
        if d is None:
            raise CoseError("Missing d_i in multi-prime RSA entry!")
        if t is None:
            raise CoseError("Missing t_i in multi-prime RSA entry!")
        out.append(RsaOtherPrime(r, d, t))
    return tuple(out)


def _akp_public_key_for(algorithm: CoseAlgorithm, seed: bytes) -> bytes:
    if algorithm.mldsa_param is not None:
        return mldsa_public_key_for(algorithm.mldsa_param, seed)
    if algorithm.composite_scheme is not None:
        return composite_public_key_for(algorithm.composite_scheme, seed)
    raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not an AKP algorithm!")


# The fields of a CoseKey that `repr` may print. A field missing here is redacted.
_PRINTABLE_FIELDS = frozenset(
    {
        "key_type",
        "key_identifier",
        "algorithm",
        "key_operations",
        "curve_id",
        "x",
        "y",
        "pub_key",
        "n",
        "e",
    }
)


@dataclass(frozen=True)
class CoseKey:
    """A COSE_Key (RFC 9052 §7, RFC 8230, RFC 9053, RFC 9964, RFC 10073).

    `repr` and `str` never print secrets: they name the private fields that are
    set and show `<redacted>` for their values.
    """

    key_type: int
    key_identifier: bytes | None = None
    algorithm: CoseAlgorithm | None = None
    key_operations: Any | None = None
    curve_id: int | None = None
    x: bytes | None = None
    y: bytes | None = None
    d: bytes | None = None
    pub_key: bytes | None = None
    priv_key: bytes | None = None
    k: bytes | None = None
    n: bytes | None = None
    e: bytes | None = None
    p: bytes | None = None
    q: bytes | None = None
    dp: bytes | None = None
    dq: bytes | None = None
    q_inv: bytes | None = None
    other: Any | None = None
    additional: tuple[tuple[Any, Any], ...] = field(default_factory=tuple)

    def __repr__(self) -> str:
        shown = []
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name == "additional":
                # An unknown parameter may be private, so only its label is shown.
                text = "{" + ", ".join(f"{label!r}: <redacted>" for label, _ in value) + "}"
            elif value is None or item.name in _PRINTABLE_FIELDS:
                text = repr(value)
            else:
                text = "<redacted>"
            shown.append(f"{item.name}={text}")
        return f"CoseKey({', '.join(shown)})"

    def _has_agreement_curve(self) -> bool:
        c = self.curve
        return c is not None and c.key_type == self.key_type and c.is_ecdh

    def _validate_key_ops(self) -> None:
        ops = self.key_operations
        if ops is None:
            return
        if not isinstance(ops, list) or any(type(item) not in (int, str) for item in ops):
            raise CoseError("COSE key_ops must be an array of integer or text labels!")
        if not ops and (self.d is not None or not self._has_agreement_curve()):
            raise CoseError("Only a public key for key agreement may have empty key_ops!")

    @staticmethod
    def _ops_cbor(ops: Sequence[CoseKeyOperation | int | str] | None) -> list[int | str] | None:
        if ops is None:
            return None
        return [int(o) if isinstance(o, CoseKeyOperation) else o for o in ops]

    @classmethod
    def from_private_scalar(
        cls,
        curve: CoseCurve,
        d: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        if curve.key_type == KEY_TYPE_OKP:
            return cls.from_okp_private_key(
                curve,
                d,
                key_identifier=key_identifier,
                algorithm=algorithm,
                key_operations=key_operations,
            )
        scalar = _padded(d, curve.order_size, "private key")
        uncompressed = ec2_public_key_for(curve, scalar)
        fs = curve.field_size
        key = cls(
            key_type=KEY_TYPE_EC2,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            curve_id=curve.id,
            x=uncompressed[1 : 1 + fs],
            y=uncompressed[1 + fs :],
            d=scalar,
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_okp_private_key(
        cls,
        curve: CoseCurve,
        d: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        width = curve.order_size
        if len(d) != width:
            raise CoseError(
                f"The private key of a COSE key on '{curve.curve_name}' must be {width} bytes long, got {len(d)}!"
            )
        x = (
            montgomery_public_key_for(curve, d)
            if curve.is_ecdh
            else eddsa_public_key_for(curve, d)
        )
        key = cls(
            key_type=KEY_TYPE_OKP,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            curve_id=curve.id,
            x=x,
            d=bytes(d),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_okp_public_key(
        cls,
        curve: CoseCurve,
        x: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        key = cls(
            key_type=KEY_TYPE_OKP,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            curve_id=curve.id,
            x=bytes(x),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_coordinates(
        cls,
        curve: CoseCurve,
        x: bytes,
        y: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        width = curve.field_size
        key = cls(
            key_type=KEY_TYPE_EC2,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            curve_id=curve.id,
            x=_padded(x, width, "x coordinate"),
            y=_padded(y, width, "y coordinate"),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_akp_seed(
        cls,
        algorithm: CoseAlgorithm,
        seed: bytes,
        *,
        key_identifier: bytes | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        sizes = algorithm.akp_sizes
        if sizes is None:
            raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not an AKP algorithm!")
        _, expected_priv = sizes
        if len(seed) != expected_priv:
            raise CoseError(
                f"The private key of '{algorithm.alg_name}' must be {expected_priv} bytes long, got {len(seed)}!"
            )
        pub = _akp_public_key_for(algorithm, seed)
        key = cls(
            key_type=KEY_TYPE_AKP,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            pub_key=pub,
            priv_key=bytes(seed),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_akp_public_key(
        cls,
        algorithm: CoseAlgorithm,
        pub_key: bytes,
        *,
        key_identifier: bytes | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        sizes = algorithm.akp_sizes
        if sizes is None:
            raise CoseError(f"The COSE algorithm '{algorithm.alg_name}' is not an AKP algorithm!")
        expected_pub, _ = sizes
        if len(pub_key) != expected_pub:
            raise CoseError(
                f"The public key of '{algorithm.alg_name}' must be {expected_pub} bytes long, got {len(pub_key)}!"
            )
        key = cls(
            key_type=KEY_TYPE_AKP,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            pub_key=bytes(pub_key),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_symmetric_key(
        cls,
        k: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        if not k:
            raise CoseError("A symmetric COSE key must carry a key value!")
        key = cls(
            key_type=KEY_TYPE_SYMMETRIC,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            k=bytes(k),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_rsa_private_key(
        cls,
        rsa: RsaPrivateKey,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        key = cls(
            key_type=KEY_TYPE_RSA,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            n=_minimal_rsa_int(rsa.n, "modulus n"),
            e=_minimal_rsa_int(rsa.e, "public exponent e"),
            d=_minimal_rsa_int(rsa.d, "private exponent d"),
            p=_minimal_rsa_int(rsa.p, "prime factor p"),
            q=_minimal_rsa_int(rsa.q, "prime factor q"),
            dp=_minimal_rsa_int(rsa.dp, "CRT exponent dP"),
            dq=_minimal_rsa_int(rsa.dq, "CRT exponent dQ"),
            q_inv=_minimal_rsa_int(rsa.q_inv, "CRT coefficient qInv"),
            other=_other_primes_to_cbor(rsa.other),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def from_rsa_public_key(
        cls,
        n: bytes,
        e: bytes,
        *,
        key_identifier: bytes | None = None,
        algorithm: CoseAlgorithm | None = None,
        key_operations: Sequence[CoseKeyOperation | int | str] | None = None,
    ) -> CoseKey:
        key = cls(
            key_type=KEY_TYPE_RSA,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=cls._ops_cbor(key_operations),
            n=_minimal_rsa_int(n, "modulus n"),
            e=_minimal_rsa_int(e, "public exponent e"),
        )
        key._validate_key_ops()
        return key

    @classmethod
    def parse_bytes(
        cls, data: bytes, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseKey:
        val = decode_lenient(data, limits)
        return cls._parse_checked(val)

    @classmethod
    def parse_cbor(
        cls, value: Any, limits: CoseParseLimits = DEFAULT_PARSE_LIMITS,
    ) -> CoseKey:
        check_cbor_limits(value, limits)
        return cls._parse_checked(value)

    @classmethod
    def _parse_checked(cls, value: Any) -> CoseKey:
        if isinstance(value, CborMap):
            entries = value.entries
        elif isinstance(value, dict):
            entries = tuple(value.items())
        else:
            raise CoseError(
                f"A COSE key must be a CBOR map, but was a CBOR {cbor_type_name(value)}!"
            )

        for i, (label, _) in enumerate(entries):
            if type(label) not in (int, str):
                raise CoseError("A COSE key label must be an integer or text!")
            for prev_label, _ in entries[:i]:
                if same_label(prev_label, label):
                    raise CoseError("A COSE key label must not appear more than once!")

        key_type: int | None = None
        for k, v in entries:
            if cbor_as_int(k) == KeyLabel.KEY_TYPE:
                kt = cbor_as_int(v)
                if kt is None:
                    raise CoseError("The key type of a COSE key must be an integer!")
                key_type = kt
                break
        if key_type is None:
            raise CoseError("A COSE key must have a key type!")

        key_identifier: bytes | None = None
        algorithm: CoseAlgorithm | None = None
        key_operations: Any | None = None
        curve_id: int | None = None
        x: bytes | None = None
        y: bytes | None = None
        y_raw: Any | None = None
        d: bytes | None = None
        pub_key: bytes | None = None
        priv_key: bytes | None = None
        k_val: bytes | None = None
        n_val: bytes | None = None
        e_val: bytes | None = None
        p_val: bytes | None = None
        q_val: bytes | None = None
        dp_val: bytes | None = None
        dq_val: bytes | None = None
        q_inv_val: bytes | None = None
        other_val: Any | None = None
        additional: list[tuple[Any, Any]] = []

        for k, v in entries:
            lid = cbor_as_int(k)
            if lid is None:
                additional.append((k, v))
                continue
            if lid == KeyLabel.KEY_TYPE:
                continue
            if lid == KeyLabel.KEY_IDENTIFIER:
                raw = cbor_as_bytes(v)
                if raw is None:
                    raise CoseError("The key identifier of a COSE key must be a byte string!")
                key_identifier = raw
            elif lid == KeyLabel.ALGORITHM:
                algorithm = CoseAlgorithm.from_cbor(v)
            elif lid == KeyLabel.KEY_OPERATIONS:
                key_operations = v
            elif key_type == KEY_TYPE_AKP:
                if lid == KeyLabel.PUB:
                    raw = cbor_as_bytes(v)
                    if raw is None:
                        raise CoseError("AKP pub must be a byte string!")
                    pub_key = raw
                elif lid == KeyLabel.PRIV:
                    raw = cbor_as_bytes(v)
                    if raw is None:
                        raise CoseError("AKP priv must be a byte string!")
                    priv_key = raw
                else:
                    additional.append((k, v))
            elif key_type == KEY_TYPE_SYMMETRIC:
                if lid == KeyLabel.K:
                    raw = cbor_as_bytes(v)
                    if raw is None:
                        raise CoseError("Symmetric key value k must be a byte string!")
                    k_val = raw
                else:
                    additional.append((k, v))
            elif key_type == KEY_TYPE_RSA:
                if lid == KeyLabel.N:
                    n_val = _parse_rsa_int(v, "modulus n")
                elif lid == KeyLabel.E:
                    e_val = _parse_rsa_int(v, "public exponent e")
                elif lid == KeyLabel.RSA_D:
                    d = _parse_rsa_int(v, "private exponent d")
                elif lid == KeyLabel.P:
                    p_val = _parse_rsa_int(v, "prime factor p")
                elif lid == KeyLabel.Q:
                    q_val = _parse_rsa_int(v, "prime factor q")
                elif lid == KeyLabel.DP:
                    dp_val = _parse_rsa_int(v, "CRT exponent dP")
                elif lid == KeyLabel.DQ:
                    dq_val = _parse_rsa_int(v, "CRT exponent dQ")
                elif lid == KeyLabel.Q_INV:
                    q_inv_val = _parse_rsa_int(v, "CRT coefficient qInv")
                elif lid == KeyLabel.OTHER:
                    _parse_other_primes(v)
                    other_val = v
                else:
                    additional.append((k, v))
            else:
                if lid == KeyLabel.CURVE:
                    cid = cbor_as_int(v)
                    if cid is None:
                        raise CoseError("The curve of a COSE key must be an integer!")
                    curve_id = cid
                elif lid == KeyLabel.X:
                    raw = cbor_as_bytes(v)
                    if raw is None:
                        raise CoseError("The x coordinate must be a byte string!")
                    x = raw
                elif lid == KeyLabel.Y:
                    y_raw = v
                elif lid == KeyLabel.D:
                    raw = cbor_as_bytes(v)
                    if raw is None:
                        raise CoseError("The private scalar d must be a byte string!")
                    d = raw
                else:
                    additional.append((k, v))

        if key_type == KEY_TYPE_SYMMETRIC and k_val is None:
            raise CoseError(
                "A COSE key of key type Symmetric must carry its key value [RFC 9053, Section 7.3]!"
            )
        if key_type == KEY_TYPE_RSA and (n_val is None or e_val is None):
            raise CoseError(
                "A COSE key of key type RSA must carry its modulus n and public exponent e [RFC 8230, Section 4]!"
            )

        if y_raw is not None:
            if type(y_raw) is bool:
                crv = CoseCurve.from_id(curve_id) if curve_id is not None else None
                if crv is None:
                    raise CoseError(
                        "The y coordinate is a sign bit, which requires a known curve!"
                    )
                if x is None:
                    raise CoseError(
                        "The y coordinate is a sign bit, which requires the x coordinate!"
                    )
                y = ec2_decompress_y(crv, x, y_raw)
            else:
                raw_y = cbor_as_bytes(y_raw)
                if raw_y is None:
                    raise CoseError(
                        "The y coordinate of a COSE key must be a byte string or boolean sign bit!"
                    )
                y = raw_y

        key = cls(
            key_type=key_type,
            key_identifier=key_identifier,
            algorithm=algorithm,
            key_operations=key_operations,
            curve_id=curve_id,
            x=x,
            y=y,
            d=d,
            pub_key=pub_key,
            priv_key=priv_key,
            k=k_val,
            n=n_val,
            e=e_val,
            p=p_val,
            q=q_val,
            dp=dp_val,
            dq=dq_val,
            q_inv=q_inv_val,
            other=other_val,
            additional=tuple(additional),
        )
        key._validate_key_ops()
        return key

    @property
    def curve(self) -> CoseCurve | None:
        return CoseCurve.from_id(self.curve_id) if self.curve_id is not None else None

    @property
    def is_private(self) -> bool:
        return self.d is not None or self.priv_key is not None or self.k is not None

    def public_key(self) -> CoseKey:
        if self.key_type == KEY_TYPE_SYMMETRIC:
            raise CoseError(
                "A COSE key of key type Symmetric has no public half [RFC 9053, Section 7.3]!"
            )
        ops = self.key_operations
        if (
            isinstance(ops, list)
            and self._has_agreement_curve()
            and all(cbor_as_int(op) in (7, 8) for op in ops)
        ):
            ops = []
        pub = replace(
            self,
            key_operations=ops,
            d=None,
            priv_key=None,
            p=None,
            q=None,
            dp=None,
            dq=None,
            q_inv=None,
            other=None,
        )
        pub._validate_key_ops()
        return pub

    def with_algorithm(self, algorithm: CoseAlgorithm) -> CoseKey:
        return replace(self, algorithm=algorithm)

    def allows_operation(self, operation: CoseKeyOperation) -> bool:
        ops = self.key_operations
        if ops is None:
            return True
        if isinstance(ops, list):
            return any(cbor_as_int(item) == int(operation) for item in ops)
        return False

    def require_operation(self, operations: Sequence[CoseKeyOperation]) -> None:
        if not any(self.allows_operation(op) for op in operations):
            raise CoseError("COSE key_ops does not permit the requested operation!")

    def require_curve(self) -> CoseCurve:
        if self.key_type not in (KEY_TYPE_EC2, KEY_TYPE_OKP):
            raise CoseError(f"A COSE key of key type {self.key_type} has no elliptic curve!")
        crv = self.curve
        if crv is None:
            if self.curve_id is None:
                raise CoseError("This COSE key does not name an elliptic curve!")
            raise CoseError(
                f"The elliptic curve {self.curve_id} of this COSE key is not registered!"
            )
        return crv

    def require_algorithm(self, algorithm: CoseAlgorithm) -> None:
        if self.algorithm is not None and self.algorithm is not algorithm:
            raise CoseError(
                f"Requested '{algorithm.alg_name}', but the key names '{self.algorithm.alg_name}'!"
            )
        fam = algorithm.family
        if algorithm.is_signing:
            if fam in (AlgorithmFamily.RSA_PSS, AlgorithmFamily.RSA_PKCS1):
                if self.key_type != KEY_TYPE_RSA:
                    raise CoseError(
                        f"The COSE algorithm '{algorithm.alg_name}' needs an RSA key!"
                    )
                return
            if fam in (AlgorithmFamily.MLDSA, AlgorithmFamily.COMPOSITE):
                if self.key_type != KEY_TYPE_AKP or self.algorithm is None:
                    raise CoseError(
                        "A signature with an algorithm key pair needs an AKP key with an algorithm!"
                    )
                return
            if fam in (AlgorithmFamily.ECDSA, AlgorithmFamily.EDDSA):
                if self.key_type == KEY_TYPE_RSA:
                    raise CoseError(
                        f"The COSE algorithm '{algorithm.alg_name}' cannot use an RSA key!"
                    )
                crv = self.require_curve()
                expected_kty = KEY_TYPE_EC2 if fam is AlgorithmFamily.ECDSA else KEY_TYPE_OKP
                if crv.key_type != self.key_type or self.key_type != expected_kty:
                    raise CoseError(
                        f"The key type does not match '{algorithm.alg_name}' and '{crv.curve_name}'!"
                    )
                if fam is AlgorithmFamily.EDDSA and not crv.is_eddsa:
                    raise CoseError(f"'{crv.curve_name}' is not an EdDSA signature curve!")
                resolve_curve(algorithm, crv)
                return
        elif fam in (AlgorithmFamily.ECDH_DIRECT, AlgorithmFamily.ECDH_KEY_WRAP):
            crv = self.require_curve()
            if crv.key_type != self.key_type or not crv.is_ecdh:
                raise CoseError("ECDH requires a compatible EC2 or OKP key!")
            return
        elif self.key_type != KEY_TYPE_SYMMETRIC or fam is AlgorithmFamily.HASH:
            raise CoseError(f"Incompatible key type for '{algorithm.alg_name}'!")

    def public_key_bytes(self) -> bytes:
        if self.key_type == KEY_TYPE_SYMMETRIC:
            raise CoseError("A symmetric COSE key has no public key!")
        if self.key_type == KEY_TYPE_RSA:
            raise CoseError("RSA public keys use modulus n and exponent e!")
        if self.key_type == KEY_TYPE_AKP:
            if self.pub_key is None:
                raise CoseError("This AKP COSE key carries no public key!")
            return self.pub_key
        crv = self.require_curve()
        fs = crv.field_size
        if self.x is None:
            raise CoseError(f"A COSE key on '{crv.curve_name}' needs its public key!")
        if self.key_type == KEY_TYPE_OKP:
            if len(self.x) != fs:
                raise CoseError(
                    f"The public key on '{crv.curve_name}' must be {fs} bytes long, got {len(self.x)}!"
                )
            return self.x
        if self.y is None:
            raise CoseError(f"A COSE key on '{crv.curve_name}' needs both x and y coordinates!")
        if len(self.x) != fs or len(self.y) != fs:
            raise CoseError(
                f"Coordinates on '{crv.curve_name}' must be {fs} bytes wide, got {len(self.x)} and {len(self.y)}!"
            )
        uncompressed = b"\x04" + self.x + self.y
        if not ec2_is_on_curve(crv, uncompressed):
            raise CoseError(f"The public key does not lie on '{crv.curve_name}'!")
        return uncompressed

    def private_key_bytes(self) -> bytes:
        if self.key_type == KEY_TYPE_SYMMETRIC:
            if self.k is None:
                raise CoseError("This symmetric COSE key carries no key value!")
            return self.k
        if self.key_type == KEY_TYPE_RSA:
            raise CoseError(
                "RSA private keys use rsa_private_key() rather than private_key_bytes()!"
            )
        if self.key_type == KEY_TYPE_AKP:
            if self.priv_key is None:
                raise CoseError("This AKP COSE key carries no private key material!")
            sizes = self.algorithm.akp_sizes if self.algorithm is not None else None
            expected = sizes[1] if sizes is not None else MLDSA_SEED_SIZE
            if len(self.priv_key) != expected:
                raise CoseError(
                    f"The AKP private key must be {expected} bytes long, got {len(self.priv_key)}!"
                )
            if (
                self.algorithm is not None
                and self.algorithm.family is AlgorithmFamily.COMPOSITE
                and self.pub_key is not None
                and _akp_public_key_for(self.algorithm, self.priv_key) != self.pub_key
            ):
                raise CoseError(
                    "The private key of this composite COSE key does not match its public key!"
                )
            return self.priv_key
        crv = self.require_curve()
        osize = crv.order_size
        if self.d is None:
            raise CoseError("This COSE key carries no private key material!")
        if len(self.d) != osize:
            raise CoseError(
                f"The private key on '{crv.curve_name}' must be {osize} bytes wide, got {len(self.d)}!"
            )
        if self.key_type == KEY_TYPE_EC2 and all(b == 0 for b in self.d):
            raise CoseError(f"The private key is zero for '{crv.curve_name}'!")
        return self.d

    def rsa_private_key(self) -> RsaPrivateKey:
        if self.key_type != KEY_TYPE_RSA:
            raise CoseError("Not an RSA COSE key!")
        if self.n is None:
            raise CoseError("Missing RSA modulus n!")
        if self.e is None:
            raise CoseError("Missing RSA public exponent e!")
        if self.d is None:
            raise CoseError("Missing RSA private exponent d!")
        if self.p is None:
            raise CoseError("Missing RSA prime factor p!")
        if self.q is None:
            raise CoseError("Missing RSA prime factor q!")
        if self.dp is None:
            raise CoseError("Missing RSA CRT exponent dP!")
        if self.dq is None:
            raise CoseError("Missing RSA CRT exponent dQ!")
        if self.q_inv is None:
            raise CoseError("Missing RSA CRT coefficient qInv!")
        other = _parse_other_primes(self.other) if self.other is not None else ()
        return RsaPrivateKey(
            n=self.n,
            e=self.e,
            d=self.d,
            p=self.p,
            q=self.q,
            dp=self.dp,
            dq=self.dq,
            q_inv=self.q_inv,
            other=other,
        )

    def rsa_public_key(self) -> RsaPublicKey:
        if self.key_type != KEY_TYPE_RSA:
            raise CoseError("Not an RSA COSE key!")
        if self.n is None:
            raise CoseError("Missing RSA modulus n!")
        if self.e is None:
            raise CoseError("Missing RSA public exponent e!")
        return RsaPublicKey(self.n, self.e)

    def check_signing_key(self, algorithm: CoseAlgorithm) -> bytes | RsaPrivateKey:
        self.require_operation((CoseKeyOperation.SIGN,))
        if not algorithm.is_signing:
            raise CoseError(f"'{algorithm.alg_name}' is not a signature algorithm!")
        self.require_algorithm(algorithm)
        if self.key_type == KEY_TYPE_RSA:
            return self.rsa_private_key()
        return self.private_key_bytes()

    def check_verification_key(self, algorithm: CoseAlgorithm) -> bytes | RsaPublicKey:
        self.require_operation((CoseKeyOperation.VERIFY,))
        if not algorithm.is_signing:
            raise CoseError(f"'{algorithm.alg_name}' is not a signature algorithm!")
        self.require_algorithm(algorithm)
        if self.key_type == KEY_TYPE_RSA:
            return self.rsa_public_key()
        return self.public_key_bytes()

    def to_cbor(self) -> CborMap:
        entries: list[tuple[Any, Any]] = [(KeyLabel.KEY_TYPE, self.key_type)]
        if self.key_identifier is not None:
            entries.append((KeyLabel.KEY_IDENTIFIER, self.key_identifier))
        if self.algorithm is not None:
            entries.append((KeyLabel.ALGORITHM, self.algorithm.id))
        if self.key_operations is not None:
            entries.append((KeyLabel.KEY_OPERATIONS, self.key_operations))
        if self.key_type == KEY_TYPE_AKP:
            if self.pub_key is not None:
                entries.append((KeyLabel.PUB, self.pub_key))
            if self.priv_key is not None:
                entries.append((KeyLabel.PRIV, self.priv_key))
        elif self.key_type == KEY_TYPE_SYMMETRIC:
            if self.k is not None:
                entries.append((KeyLabel.K, self.k))
        elif self.key_type == KEY_TYPE_RSA:
            for lbl, val in (
                (KeyLabel.N, self.n),
                (KeyLabel.E, self.e),
                (KeyLabel.RSA_D, self.d),
                (KeyLabel.P, self.p),
                (KeyLabel.Q, self.q),
                (KeyLabel.DP, self.dp),
                (KeyLabel.DQ, self.dq),
                (KeyLabel.Q_INV, self.q_inv),
                (KeyLabel.OTHER, self.other),
            ):
                if val is not None:
                    entries.append((lbl, val))
        else:
            if self.curve_id is not None:
                entries.append((KeyLabel.CURVE, self.curve_id))
            if self.x is not None:
                entries.append((KeyLabel.X, self.x))
            if self.y is not None:
                entries.append((KeyLabel.Y, self.y))
            if self.d is not None:
                entries.append((KeyLabel.D, self.d))
        entries.extend(self.additional)
        return CborMap(tuple(entries))

    def to_bytes(self) -> bytes:
        return encode_preserve(self.to_cbor())

    def thumbprint_input(self) -> bytes:
        if self.key_type == KEY_TYPE_EC2:
            if self.curve_id is None or self.x is None or self.y is None:
                raise CoseError("EC2 thumbprint requires curve, x, and y!")
            entries: list[tuple[Any, Any]] = [
                (KeyLabel.KEY_TYPE, self.key_type),
                (KeyLabel.CURVE, self.curve_id),
                (KeyLabel.X, self.x),
                (KeyLabel.Y, self.y),
            ]
        elif self.key_type == KEY_TYPE_OKP:
            if self.curve_id is None or self.x is None:
                raise CoseError("OKP thumbprint requires curve and x!")
            entries = [
                (KeyLabel.KEY_TYPE, self.key_type),
                (KeyLabel.CURVE, self.curve_id),
                (KeyLabel.X, self.x),
            ]
        elif self.key_type == KEY_TYPE_AKP:
            if self.algorithm is None or self.pub_key is None:
                raise CoseError("AKP thumbprint requires algorithm and pub!")
            entries = [
                (KeyLabel.KEY_TYPE, self.key_type),
                (KeyLabel.ALGORITHM, self.algorithm.id),
                (KeyLabel.PUB, self.pub_key),
            ]
        elif self.key_type == KEY_TYPE_RSA:
            if self.n is None or self.e is None:
                raise CoseError("RSA thumbprint requires modulus n and public exponent e!")
            entries = [
                (KeyLabel.KEY_TYPE, self.key_type),
                (KeyLabel.N, self.n),
                (KeyLabel.E, self.e),
            ]
        elif self.key_type == KEY_TYPE_SYMMETRIC:
            if self.k is None:
                raise CoseError("Symmetric thumbprint requires key value k!")
            entries = [
                (KeyLabel.KEY_TYPE, self.key_type),
                (KeyLabel.K, self.k),
            ]
        else:
            raise CoseError(
                f"The thumbprint of a COSE key of key type {self.key_type} is not implemented!"
            )
        return encode_deterministic(CborMap(tuple(entries)))

    def thumbprint(self, hash_alg: DigestAlgorithm = DigestAlgorithm.SHA256) -> bytes:
        return digest(hash_alg, self.thumbprint_input())

    def thumbprint_key_identifier(
        self,
        length: int = 8,
        hash_alg: DigestAlgorithm = DigestAlgorithm.SHA256,
    ) -> bytes:
        full = self.thumbprint(hash_alg)
        if length <= 0 or length > len(full):
            raise CoseError(
                f"A thumbprint key identifier must be between 1 and {len(full)} bytes, got {length}!"
            )
        return full[:length]
