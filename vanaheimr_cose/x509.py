# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""X.509 v1/v2/v3 certificate parsing and signature verification (RFC 5280 / 4055 /
5480 / 5639 / 8410 / 9881 / 10073)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .algorithm import AlgorithmFamily, CoseAlgorithm, verify_with
from .asn1 import (
    Asn1Node,
    DerCursor,
    DerTag,
    UtcTimestamp,
    context_tag,
    der_bit_string,
    der_bit_string_raw,
    der_boolean,
    der_contents,
    der_integer,
    der_oid,
    der_string,
    der_time,
    der_unsigned_integer,
)
from .composite import CompositeScheme
from .curve import CoseCurve
from .ecdsa import ec2_decompress_y
from .errors import CoseError, Verification
from .hash import DigestAlgorithm, digest
from .key import CoseKey

_OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_OID_ED25519 = "1.3.101.112"
_OID_ED448 = "1.3.101.113"
_OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
_OID_RSASSA_PSS = "1.2.840.113549.1.1.10"
_OID_MGF1 = "1.2.840.113549.1.1.8"
_OID_MLDSA44 = "2.16.840.1.101.3.4.3.17"
_OID_MLDSA65 = "2.16.840.1.101.3.4.3.18"
_OID_MLDSA87 = "2.16.840.1.101.3.4.3.19"
_OID_MLDSA44_ED25519 = CompositeScheme.ML_DSA_44_ED25519.oid

_OID_BASIC_CONSTRAINTS = "2.5.29.19"
_OID_KEY_USAGE = "2.5.29.15"
_OID_SUBJECT_ALT_NAME = "2.5.29.17"
_OID_NAME_CONSTRAINTS = "2.5.29.30"
_OID_CERT_POLICIES = "2.5.29.32"
_OID_POLICY_MAPPINGS = "2.5.29.33"
_OID_POLICY_CONSTRAINTS = "2.5.29.36"
_OID_EXT_KEY_USAGE = "2.5.29.37"
_OID_INHIBIT_ANY_POLICY = "2.5.29.54"

_SIG_ALG_BY_OID: dict[str, CoseAlgorithm] = {
    "1.2.840.10045.4.3.2": CoseAlgorithm.ES256,
    "1.2.840.10045.4.3.3": CoseAlgorithm.ES384,
    "1.2.840.10045.4.3.4": CoseAlgorithm.ES512,
    "1.2.840.113549.1.1.11": CoseAlgorithm.RS256,
    "1.2.840.113549.1.1.12": CoseAlgorithm.RS384,
    "1.2.840.113549.1.1.13": CoseAlgorithm.RS512,
    _OID_ED25519: CoseAlgorithm.ED25519,
    _OID_ED448: CoseAlgorithm.ED448,
    _OID_MLDSA44: CoseAlgorithm.ML_DSA_44,
    _OID_MLDSA65: CoseAlgorithm.ML_DSA_65,
    _OID_MLDSA87: CoseAlgorithm.ML_DSA_87,
    _OID_MLDSA44_ED25519: CoseAlgorithm.ML_DSA_44_ED25519,
}

_PSS_HASH_BY_OID: dict[str, tuple[CoseAlgorithm, int]] = {
    "2.16.840.1.101.3.4.2.1": (CoseAlgorithm.PS256, 32),
    "2.16.840.1.101.3.4.2.2": (CoseAlgorithm.PS384, 48),
    "2.16.840.1.101.3.4.2.3": (CoseAlgorithm.PS512, 64),
}

_NAME_OID_SHORT: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "SERIALNUMBER",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "STREET",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "T",
    "2.5.4.42": "GIVENNAME",
    "1.2.840.113549.1.9.1": "E",
    "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}


class KeyUsageBit:
    DIGITAL_SIGNATURE = 0
    NON_REPUDIATION = 1
    KEY_ENCIPHERMENT = 2
    DATA_ENCIPHERMENT = 3
    KEY_AGREEMENT = 4
    KEY_CERT_SIGN = 5
    CRL_SIGN = 6
    ENCIPHER_ONLY = 7
    DECIPHER_ONLY = 8


@dataclass(frozen=True)
class NameAttribute:
    oid: str
    value: str


def _normalize_name_str(s: str) -> str:
    return " ".join(s.split()).lower()


@dataclass(frozen=True)
class X509Name:
    attributes: tuple[NameAttribute, ...]
    encoded: bytes
    _rdns: tuple[tuple[str, ...], ...]

    @classmethod
    def parse(cls, node: Asn1Node, what: str) -> X509Name:
        attributes: list[NameAttribute] = []
        rdns: list[tuple[str, ...]] = []
        relatives = der_contents(node, f"{what}: relative distinguished names")
        while not relatives.at_end:
            set_node = relatives.read_tag(DerTag.SET)
            members = der_contents(set_node, f"{what}: relative distinguished name")
            rdn: list[str] = []
            while not members.at_end:
                pair = der_contents(members.read_tag(DerTag.SEQUENCE), f"{what}: name attribute")
                oid = der_oid(pair.read_tag(DerTag.OBJECT_IDENTIFIER), f"{what}: attribute type")
                val_node = pair.read_any()
                pair.expect_end()
                text = der_string(val_node, f"{what}: attribute value {oid}")
                rdn.append(f"{oid}={_normalize_name_str(text)}")
                attributes.append(NameAttribute(oid, text))
            if not rdn:
                raise CoseError("A relative distinguished name cannot be empty!")
            rdn.sort()
            rdns.append(tuple(rdn))
        return cls(tuple(attributes), node.encoded, tuple(rdns))

    def equivalent_to(self, other: X509Name) -> bool:
        if self.encoded == other.encoded:
            return True
        return len(self._rdns) == len(other._rdns) and self.is_within(other)

    def is_within(self, base: X509Name) -> bool:
        if len(self._rdns) < len(base._rdns):
            return False
        return all(self._rdns[i] == rdn for i, rdn in enumerate(base._rdns))

    def format_dn(self) -> str:
        return ",".join(
            f"{_NAME_OID_SHORT.get(a.oid, a.oid)}={a.value}" for a in self.attributes
        )

    def __str__(self) -> str:
        return self.format_dn()


@dataclass(frozen=True)
class BasicConstraints:
    certificate_authority: bool
    path_length: int | None = None


@dataclass(frozen=True)
class GeneralName:
    kind: str  # "email" | "dns" | "uri" | "ip" | "directory"
    value: str | bytes | X509Name


@dataclass(frozen=True)
class NameConstraints:
    permitted: tuple[GeneralName, ...]
    excluded: tuple[GeneralName, ...]


@dataclass(frozen=True)
class _AlgId:
    oid: str
    parameters: Asn1Node | None


@dataclass
class _ParsedExtensions:
    basic_constraints: BasicConstraints | None = None
    key_usage: tuple[bool, ...] | None = None
    extended_key_usage: tuple[str, ...] | None = None
    certificate_policies: tuple[str, ...] | None = None
    subject_alt_names: list[GeneralName] = field(default_factory=list)
    has_subject_alt_name: bool = False
    name_constraints: NameConstraints | None = None
    unsupported_extensions: list[str] = field(default_factory=list)
    critical_extensions: list[str] = field(default_factory=list)


def _algorithm_identifier(node: Asn1Node, what: str) -> _AlgId:
    fields = der_contents(node, what)
    oid = der_oid(fields.read_tag(DerTag.OBJECT_IDENTIFIER), what)
    params = None if fields.at_end else fields.read_any()
    fields.expect_end()
    return _AlgId(oid, params)


def _expect_no_parameters(alg_id: _AlgId, what: str) -> None:
    if alg_id.parameters is not None and alg_id.parameters.tag != DerTag.NULL:
        raise CoseError(f"{what}: carries unexpected parameters beside '{alg_id.oid}'")


def _tagged_algorithm(node: Asn1Node, what: str) -> _AlgId:
    wrapper = der_contents(node, what)
    alg_id = _algorithm_identifier(wrapper.read_tag(DerTag.SEQUENCE), what)
    wrapper.expect_end()
    return alg_id


def _tagged_int(node: Asn1Node, what: str) -> int:
    wrapper = der_contents(node, what)
    val = der_integer(wrapper.read_tag(DerTag.INTEGER), what)
    wrapper.expect_end()
    return val


def _rsassa_pss_algorithm(params: Asn1Node | None, what: str, for_key: bool) -> CoseAlgorithm:
    where = f"{what}: RSASSA-PSS parameters"
    if params is None:
        raise CoseError(
            f"{what}: RSASSA-PSS signature parameters must be present [RFC 4055, Section 3.1]"
        )
    if params.tag != DerTag.SEQUENCE:
        raise CoseError(f"{where}: expected SEQUENCE")
    fields = der_contents(params, where)
    hash_node = fields.read_optional(context_tag(0))
    mgf_node = fields.read_optional(context_tag(1))
    salt_node = fields.read_optional(context_tag(2))
    trailer_node = fields.read_optional(context_tag(3))
    fields.expect_end()

    if hash_node is None:
        raise CoseError(f"{where}: missing hashAlgorithm (defaults to SHA-1)")
    if mgf_node is None:
        raise CoseError(f"{where}: missing maskGenAlgorithm (defaults to MGF1-SHA-1)")

    hash_id = _tagged_algorithm(hash_node, f"{where}: hashAlgorithm")
    _expect_no_parameters(hash_id, f"{where}: hashAlgorithm")
    pss_entry = _PSS_HASH_BY_OID.get(hash_id.oid)
    if pss_entry is None:
        raise CoseError(f"{where}: unsupported RSASSA-PSS hash '{hash_id.oid}'")
    alg, digest_size = pss_entry

    mgf = _tagged_algorithm(mgf_node, f"{where}: maskGenAlgorithm")
    if mgf.oid != _OID_MGF1:
        raise CoseError(f"{where}: unsupported MGF '{mgf.oid}'")
    if mgf.parameters is None or mgf.parameters.tag != DerTag.SEQUENCE:
        raise CoseError(f"{where}: MGF1 missing hash parameter")
    mgf_hash = _algorithm_identifier(mgf.parameters, f"{where}: MGF1 hash")
    _expect_no_parameters(mgf_hash, f"{where}: MGF1 hash")
    if mgf_hash.oid != hash_id.oid:
        raise CoseError(
            f"{where}: hashAlgorithm '{hash_id.oid}' differs from MGF1 hash '{mgf_hash.oid}'"
        )

    trailer = 1 if trailer_node is None else _tagged_int(trailer_node, f"{where}: trailerField")
    if trailer != 1:
        raise CoseError(f"{where}: trailerField must be 1, got {trailer}")

    salt_len = 20 if salt_node is None else _tagged_int(salt_node, f"{where}: saltLength")
    if not for_key and salt_len != digest_size:
        raise CoseError(
            f"{where}: signature saltLength {salt_len} must equal digest size {digest_size}"
        )
    if for_key and salt_len > digest_size:
        raise CoseError(
            f"{where}: key saltLength floor {salt_len} exceeds digest size {digest_size}"
        )
    return alg


def _signature_algorithm_of(alg_id: _AlgId, what: str) -> CoseAlgorithm:
    if alg_id.oid == _OID_RSASSA_PSS:
        return _rsassa_pss_algorithm(alg_id.parameters, what, for_key=False)
    alg = _SIG_ALG_BY_OID.get(alg_id.oid)
    if alg is None:
        raise CoseError(f"{what}: unsupported signature algorithm OID '{alg_id.oid}'")
    if alg.family is AlgorithmFamily.RSA_PKCS1:
        _expect_no_parameters(alg_id, f"{what}: signature algorithm")
    if alg.family is AlgorithmFamily.COMPOSITE and alg_id.parameters is not None:
        raise CoseError(
            f"{what}: composite signature algorithm '{alg.alg_name}' must have absent parameters [RFC 10073]"
        )
    return alg


def _rsa_spki_public_key(bits: bytes, what: str, algorithm: CoseAlgorithm | None) -> CoseKey:
    where = f"{what}: RSA public key"
    outer = DerCursor(bits, where)
    seq = outer.read_tag(DerTag.SEQUENCE)
    outer.expect_end()
    fields = der_contents(seq, where)
    n = der_unsigned_integer(fields.read_tag(DerTag.INTEGER), f"{where}: modulus")
    e = der_unsigned_integer(fields.read_tag(DerTag.INTEGER), f"{where}: publicExponent")
    fields.expect_end()
    return CoseKey.from_rsa_public_key(n, e, algorithm=algorithm)


def _ec_public_key(curve: CoseCurve, point: bytes, what: str) -> CoseKey:
    width = curve.field_size
    if not point:
        raise CoseError(f"{what}: empty EC public key point")
    if point[0] == 0x04:
        if len(point) != 1 + 2 * width:
            raise CoseError(
                f"{what}: uncompressed EC point must be {1 + 2 * width} bytes, got {len(point)}"
            )
        return CoseKey.from_coordinates(curve, point[1 : 1 + width], point[1 + width :])
    if point[0] in (0x02, 0x03):
        if len(point) != 1 + width:
            raise CoseError(
                f"{what}: compressed EC point must be {1 + width} bytes, got {len(point)}"
            )
        x = point[1:]
        y = ec2_decompress_y(curve, x, point[0] == 0x03)
        return CoseKey.from_coordinates(curve, x, y)
    raise CoseError(f"{what}: unsupported EC point prefix 0x{point[0]:02x}")


def _public_key_of(alg: _AlgId, bits: bytes, what: str) -> CoseKey:
    if alg.oid == _OID_EC_PUBLIC_KEY:
        if alg.parameters is None:
            raise CoseError(f"{what}: EC public key does not name its curve")
        if alg.parameters.tag != DerTag.OBJECT_IDENTIFIER:
            raise CoseError(f"{what}: EC public key parameters must be a named curve OID")
        oid = der_oid(alg.parameters, f"{what}: curve OID")
        curve = CoseCurve.from_oid(oid)
        if curve is None:
            raise CoseError(f"{what}: unsupported EC curve OID '{oid}'")
        return _ec_public_key(curve, bits, what)
    if alg.oid == _OID_RSA_ENCRYPTION:
        _expect_no_parameters(alg, f"{what}: RSA public key algorithm")
        return _rsa_spki_public_key(bits, what, None)
    if alg.oid == _OID_RSASSA_PSS:
        restricted_alg = (
            None
            if alg.parameters is None
            else _rsassa_pss_algorithm(alg.parameters, what, for_key=True)
        )
        return _rsa_spki_public_key(bits, what, restricted_alg)
    if alg.oid == _OID_ED25519:
        return CoseKey.from_okp_public_key(CoseCurve.ED25519, bits, algorithm=CoseAlgorithm.ED25519)
    if alg.oid == _OID_ED448:
        return CoseKey.from_okp_public_key(CoseCurve.ED448, bits, algorithm=CoseAlgorithm.ED448)
    if alg.oid == _OID_MLDSA44:
        return CoseKey.from_akp_public_key(CoseAlgorithm.ML_DSA_44, bits)
    if alg.oid == _OID_MLDSA65:
        return CoseKey.from_akp_public_key(CoseAlgorithm.ML_DSA_65, bits)
    if alg.oid == _OID_MLDSA87:
        return CoseKey.from_akp_public_key(CoseAlgorithm.ML_DSA_87, bits)
    if alg.oid == _OID_MLDSA44_ED25519:
        if alg.parameters is not None:
            raise CoseError(f"{what}: composite key must have absent parameters [RFC 10073]")
        return CoseKey.from_akp_public_key(CoseAlgorithm.ML_DSA_44_ED25519, bits)
    raise CoseError(f"{what}: unsupported public key type OID '{alg.oid}'")


def _subject_public_key(node: Asn1Node, what: str) -> tuple[CoseKey, bool]:
    fields = der_contents(node, f"{what}: subjectPublicKeyInfo")
    alg = _algorithm_identifier(fields.read_tag(DerTag.SEQUENCE), f"{what}: public key algorithm")
    bits = der_bit_string(fields.read_tag(DerTag.BIT_STRING), f"{what}: public key")
    fields.expect_end()
    return (_public_key_of(alg, bits, what), alg.oid == _OID_RSASSA_PSS)


def _raw_ecdsa_signature(der: bytes, curve: CoseCurve | None, subject: str) -> bytes:
    if curve is None:
        raise CoseError(f"Cannot decode ECDSA signature of '{subject}' without issuer curve!")
    width = curve.order_size
    what = f"ECDSA signature of '{subject}'"
    outer = DerCursor(der, what)
    seq = outer.read_tag(DerTag.SEQUENCE)
    outer.expect_end()
    fields = der_contents(seq, what)
    r = der_unsigned_integer(fields.read_tag(DerTag.INTEGER), f"{what}: r")
    s = der_unsigned_integer(fields.read_tag(DerTag.INTEGER), f"{what}: s")
    fields.expect_end()
    if len(r) > width or len(s) > width:
        raise CoseError(f"{what}: r or s exceeds order width {width}")
    return (b"\x00" * (width - len(r))) + r + (b"\x00" * (width - len(s))) + s


def _parse_basic_constraints(value: Asn1Node, what: str) -> BasicConstraints:
    where = f"{what}: basicConstraints"
    outer = der_contents(value, where)
    seq = der_contents(outer.read_tag(DerTag.SEQUENCE), where)
    outer.expect_end()
    ca_node = seq.read_optional(DerTag.BOOLEAN)
    ca = False if ca_node is None else der_boolean(ca_node, where)
    pl_node = seq.read_optional(DerTag.INTEGER)
    path_length: int | None = None
    if pl_node is not None:
        v = der_integer(pl_node, where)
        if not ca or v < 0:
            raise CoseError("Invalid pathLenConstraint in basicConstraints!")
        path_length = v
    seq.expect_end()
    return BasicConstraints(ca, path_length)


def _parse_key_usage(value: Asn1Node, what: str) -> tuple[bool, ...]:
    where = f"{what}: keyUsage"
    outer = der_contents(value, where)
    unused, raw = der_bit_string_raw(outer.read_tag(DerTag.BIT_STRING), where)
    outer.expect_end()
    # X.690 §11.2.2: a BIT STRING with a NamedBitList must omit trailing zero bits.
    if raw and (raw[-1] & (1 << unused)) == 0:
        raise CoseError(f"{where}: a named DER BIT STRING must omit trailing zero bits")
    total_bits = len(raw) * 8 - unused
    return tuple((raw[idx >> 3] & (0x80 >> (idx & 7))) != 0 for idx in range(total_bits))


def _parse_general_name(node: Asn1Node, is_constraint: bool) -> GeneralName | None:
    if node.tag == context_tag(4):
        inner = der_contents(node, "directoryName")
        name = X509Name.parse(inner.read_tag(DerTag.SEQUENCE), "directoryName")
        inner.expect_end()
        return GeneralName("directory", name)
    if node.tag == 0x87:
        sz = len(node.content)
        valid = sz in (8, 32) if is_constraint else sz in (4, 16)
        if not valid:
            raise CoseError("Invalid iPAddress length in GeneralName!")
        return GeneralName("ip", node.content)
    if node.tag not in (0x81, 0x82, 0x86):
        return None
    if not node.content or any(b < 33 or b > 126 for b in node.content):
        raise CoseError("Expected a non-empty ASCII GeneralName!")
    text = node.content.decode("ascii")
    kind = "email" if node.tag == 0x81 else ("dns" if node.tag == 0x82 else "uri")
    return GeneralName(kind, text)


def _parse_subtrees(node: Asn1Node | None) -> tuple[GeneralName, ...]:
    if node is None:
        return ()
    seq = der_contents(node, "GeneralSubtrees")
    names: list[GeneralName] = []
    while not seq.at_end:
        subtree = der_contents(seq.read_tag(DerTag.SEQUENCE), "GeneralSubtree")
        gn = _parse_general_name(subtree.read_any(), is_constraint=True)
        if gn is None:
            raise CoseError("Unsupported GeneralName in name constraints!")
        subtree.expect_end()
        names.append(gn)
    if not names:
        raise CoseError("Empty GeneralSubtrees in name constraints!")
    return tuple(names)


def _parse_path_extension(
    result: _ParsedExtensions,
    oid: str,
    value: Asn1Node,
    is_critical: bool,
) -> None:
    outer = der_contents(value, oid)
    seq = der_contents(outer.read_tag(DerTag.SEQUENCE), oid)
    outer.expect_end()
    if seq.at_end:
        raise CoseError(f"Empty X.509 extension '{oid}'!")
    if oid == _OID_NAME_CONSTRAINTS:
        permitted = _parse_subtrees(seq.read_optional(context_tag(0)))
        excluded = _parse_subtrees(seq.read_optional(context_tag(1)))
        seq.expect_end()
        result.name_constraints = NameConstraints(permitted, excluded)
    elif oid == _OID_SUBJECT_ALT_NAME:
        names: list[GeneralName] = []
        while not seq.at_end:
            gn = _parse_general_name(seq.read_any(), is_constraint=False)
            if gn is not None:
                names.append(gn)
            elif is_critical:
                result.unsupported_extensions.append(oid)
        result.subject_alt_names = names
        result.has_subject_alt_name = True
    elif oid in (_OID_CERT_POLICIES, _OID_EXT_KEY_USAGE):
        ids: list[str] = []
        seen: set[str] = set()
        while not seq.at_end:
            if oid == _OID_CERT_POLICIES:
                policy = der_contents(seq.read_tag(DerTag.SEQUENCE), oid)
                pid = der_oid(policy.read_tag(DerTag.OBJECT_IDENTIFIER), oid)
                if not policy.at_end:
                    policy.read_tag(DerTag.SEQUENCE)
                    policy.expect_end()
                    if is_critical:
                        result.unsupported_extensions.append(oid)
            else:
                pid = der_oid(seq.read_tag(DerTag.OBJECT_IDENTIFIER), oid)
            if pid in seen:
                raise CoseError(f"Duplicate identifier '{pid}' in '{oid}'!")
            seen.add(pid)
            ids.append(pid)
        if oid == _OID_CERT_POLICIES:
            result.certificate_policies = tuple(ids)
        else:
            result.extended_key_usage = tuple(ids)


def _parse_extensions(node: Asn1Node, what: str) -> _ParsedExtensions:
    wrapper = der_contents(node, f"{what}: extensions")
    ext_list = der_contents(wrapper.read_tag(DerTag.SEQUENCE), f"{what}: extensions")
    wrapper.expect_end()

    result = _ParsedExtensions()
    seen: set[str] = set()
    while not ext_list.at_end:
        ext = der_contents(ext_list.read_tag(DerTag.SEQUENCE), f"{what}: extension")
        oid = der_oid(ext.read_tag(DerTag.OBJECT_IDENTIFIER), f"{what}: extension OID")
        if oid in seen:
            raise CoseError(f"{what}: duplicate extension OID '{oid}' [RFC 5280]")
        seen.add(oid)
        crit_node = ext.read_optional(DerTag.BOOLEAN)
        is_critical = False if crit_node is None else der_boolean(
            crit_node, f"{what}: criticality of '{oid}'"
        )
        if is_critical:
            result.critical_extensions.append(oid)
        val_node = ext.read_tag(DerTag.OCTET_STRING)
        ext.expect_end()

        if oid == _OID_BASIC_CONSTRAINTS:
            result.basic_constraints = _parse_basic_constraints(val_node, what)
        elif oid == _OID_KEY_USAGE:
            result.key_usage = _parse_key_usage(val_node, what)
        elif oid in (
            _OID_EXT_KEY_USAGE,
            _OID_CERT_POLICIES,
            _OID_SUBJECT_ALT_NAME,
            _OID_NAME_CONSTRAINTS,
        ):
            _parse_path_extension(result, oid, val_node, is_critical)
        elif oid in (_OID_POLICY_MAPPINGS, _OID_POLICY_CONSTRAINTS, _OID_INHIBIT_ANY_POLICY):
            result.unsupported_extensions.append(oid)
        elif is_critical:
            result.unsupported_extensions.append(oid)
    return result


@dataclass(frozen=True)
class X509Certificate:
    encoded: bytes
    tbs_bytes: bytes
    version: int
    serial_number: int
    issuer: X509Name
    subject: X509Name
    not_before: UtcTimestamp
    not_after: UtcTimestamp
    public_key: CoseKey
    restricted_to_rsassa_pss: bool
    signature_algorithm: CoseAlgorithm
    signature_value: bytes
    basic_constraints: BasicConstraints | None
    key_usage: tuple[bool, ...] | None
    extended_key_usage: tuple[str, ...] | None
    certificate_policies: tuple[str, ...] | None
    subject_alt_names: tuple[GeneralName, ...]
    has_subject_alt_name: bool
    name_constraints: NameConstraints | None
    unsupported_extensions: tuple[str, ...]
    critical_extensions: tuple[str, ...]

    @classmethod
    def parse(cls, der: bytes) -> X509Certificate:
        what = "This X.509 certificate"
        outer = DerCursor(der, what)
        cert_node = outer.read_tag(DerTag.SEQUENCE)
        outer.expect_end()

        body = der_contents(cert_node, what)
        tbs = body.read_tag(DerTag.SEQUENCE)
        outer_alg_node = body.read_tag(DerTag.SEQUENCE)
        sig_node = body.read_tag(DerTag.BIT_STRING)
        body.expect_end()

        outer_alg = _algorithm_identifier(outer_alg_node, f"{what}: signature algorithm")
        fields = der_contents(tbs, f"{what}: tbsCertificate")

        version_node = fields.read_optional(context_tag(0))
        if version_node is None:
            version = 1
        else:
            vc = der_contents(version_node, f"{what}: version")
            v = der_integer(vc.read_tag(DerTag.INTEGER), f"{what}: version")
            vc.expect_end()
            if not (0 <= v <= 2):
                raise CoseError(f"{what}: version v{v + 1} is not defined by X.509")
            version = v + 1

        serial_number = der_integer(fields.read_tag(DerTag.INTEGER), f"{what}: serial number")
        inner_alg = _algorithm_identifier(
            fields.read_tag(DerTag.SEQUENCE), f"{what}: inner signature algorithm"
        )
        issuer = X509Name.parse(fields.read_tag(DerTag.SEQUENCE), f"{what}: issuer")

        validity = der_contents(fields.read_tag(DerTag.SEQUENCE), f"{what}: validity")
        not_before = der_time(validity.read_any(), f"{what}: notBefore")
        not_after = der_time(validity.read_any(), f"{what}: notAfter")
        validity.expect_end()

        subject = X509Name.parse(fields.read_tag(DerTag.SEQUENCE), f"{what}: subject")
        public_key, restricted = _subject_public_key(fields.read_tag(DerTag.SEQUENCE), what)

        if outer_alg.oid != inner_alg.oid:
            raise CoseError(
                f"{what}: outer signature algorithm '{outer_alg.oid}' disagrees with inner '{inner_alg.oid}'"
            )
        if outer_alg.oid == _OID_RSASSA_PSS:
            outer_p = outer_alg.parameters.encoded if outer_alg.parameters is not None else b""
            inner_p = inner_alg.parameters.encoded if inner_alg.parameters is not None else b""
            if outer_p != inner_p:
                raise CoseError(
                    f"{what}: outer RSASSA-PSS parameters disagree with inner parameters"
                )

        sig_alg = _signature_algorithm_of(outer_alg, what)

        # Optional v2 unique identifiers
        fields.read_optional(0x81)
        fields.read_optional(0x82)

        ext_node = fields.read_optional(context_tag(3))
        fields.expect_end()

        if ext_node is not None and version != 3:
            raise CoseError(f"{what}: carries extensions, which only a v3 certificate may")

        parsed_ext = _ParsedExtensions() if ext_node is None else _parse_extensions(ext_node, what)
        sig_value = der_bit_string(sig_node, f"{what}: signature")

        return cls(
            encoded=cert_node.encoded,
            tbs_bytes=tbs.encoded,
            version=version,
            serial_number=serial_number,
            issuer=issuer,
            subject=subject,
            not_before=not_before,
            not_after=not_after,
            public_key=public_key,
            restricted_to_rsassa_pss=restricted,
            signature_algorithm=sig_alg,
            signature_value=sig_value,
            basic_constraints=parsed_ext.basic_constraints,
            key_usage=parsed_ext.key_usage,
            extended_key_usage=parsed_ext.extended_key_usage,
            certificate_policies=parsed_ext.certificate_policies,
            subject_alt_names=tuple(parsed_ext.subject_alt_names),
            has_subject_alt_name=parsed_ext.has_subject_alt_name,
            name_constraints=parsed_ext.name_constraints,
            unsupported_extensions=tuple(parsed_ext.unsupported_extensions),
            critical_extensions=tuple(parsed_ext.critical_extensions),
        )

    def is_valid_at(self, at: UtcTimestamp) -> Verification:
        if at < self.not_before:
            return Verification.fail(
                f"The certificate '{self.subject}' is not valid before {self.not_before.to_iso_string()}, checked at {at.to_iso_string()}!"
            )
        if at > self.not_after:
            return Verification.fail(
                f"The certificate '{self.subject}' expired at {self.not_after.to_iso_string()}, checked at {at.to_iso_string()}!"
            )
        return Verification.ok()

    def allows(self, usage_bit: int) -> bool:
        if self.key_usage is None:
            return True
        return self.key_usage[usage_bit] if usage_bit < len(self.key_usage) else False

    @property
    def is_certificate_authority(self) -> bool:
        return self.basic_constraints is not None and self.basic_constraints.certificate_authority

    def verify_signed_by(self, issuer: X509Certificate) -> Verification:
        if not self.issuer.equivalent_to(issuer.subject):
            return Verification.fail(
                f"The certificate '{self.subject}' names issuer '{self.issuer}', which does not match '{issuer.subject}'!"
            )
        key = issuer.public_key
        if issuer.restricted_to_rsassa_pss:
            if self.signature_algorithm.family is not AlgorithmFamily.RSA_PSS:
                return Verification.fail(
                    f"The certificate '{self.subject}' is signed with '{self.signature_algorithm.alg_name}', but '{issuer.subject}' restricts its key to RSASSA-PSS!"
                )
            if key.algorithm is not None and key.algorithm is not self.signature_algorithm:
                return Verification.fail(
                    f"The certificate '{self.subject}' is signed with '{self.signature_algorithm.alg_name}', but '{issuer.subject}' restricts its key to '{key.algorithm.alg_name}'!"
                )
        try:
            sig_bytes = (
                _raw_ecdsa_signature(self.signature_value, key.curve, self.subject.format_dn())
                if self.signature_algorithm.family is AlgorithmFamily.ECDSA
                else self.signature_value
            )
            ver_mat = key.check_verification_key(self.signature_algorithm)
            ok = verify_with(self.signature_algorithm, key.curve, self.tbs_bytes, sig_bytes, ver_mat)
        except CoseError as exc:
            return Verification.fail(
                f"The certificate '{self.subject}' could not be checked against '{issuer.subject}': {exc.message}"
            )
        if ok:
            return Verification.ok()
        return Verification.fail(
            f"The certificate '{self.subject}' was not signed by '{issuer.subject}'!"
        )

    def thumbprint(self, hash_alg: DigestAlgorithm = DigestAlgorithm.SHA256) -> bytes:
        return digest(hash_alg, self.encoded)

    def equals(self, other: X509Certificate) -> bool:
        return self.encoded == other.encoded


def _extract_uri_hostname(uri: str) -> str | None:
    if "://" not in uri:
        return None
    rest = uri.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        rest = rest.split(sep, 1)[0]
    hostport = rest.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        return hostport
    host = hostport.split(":", 1)[0]
    return host if host else None


def _is_ipv4_literal(s: str) -> bool:
    return bool(s) and all(c.isdigit() or c == "." for c in s)


def _general_name_matches(name: GeneralName, base: GeneralName) -> bool:
    if name.kind != base.kind:
        return False
    if name.kind == "directory":
        assert isinstance(name.value, X509Name) and isinstance(base.value, X509Name)
        return name.value.is_within(base.value)
    if name.kind == "ip":
        assert isinstance(name.value, bytes) and isinstance(base.value, bytes)
        sz = len(name.value)
        return len(base.value) == sz * 2 and all(
            ((name.value[i] ^ base.value[i]) & base.value[sz + i]) == 0 for i in range(sz)
        )
    assert isinstance(name.value, str) and isinstance(base.value, str)
    if name.kind == "dns":
        host = name.value.lower().rstrip(".")
        constraint = base.value.lower()
        if constraint.startswith("."):
            return host.endswith(constraint)
        return host == constraint or host.endswith("." + constraint)
    if name.kind == "email":
        constraint = base.value.lower()
        lower = name.value.lower()
        if "@" not in lower:
            return False
        at = lower.rfind("@")
        if "@" in constraint:
            c_at = constraint.rfind("@")
            return name.value[:at] == base.value[:c_at] and lower[at:] == constraint[c_at:]
        domain = lower[at + 1 :].rstrip(".")
        if constraint.startswith("."):
            return domain.endswith(constraint)
        return domain == constraint
    if name.kind == "uri":
        host_opt = _extract_uri_hostname(name.value)
        if host_opt is None:
            return False
        host = host_opt.lower().rstrip(".")
        constraint = base.value.lower()
        if constraint.startswith("."):
            return host.endswith(constraint)
        return host == constraint
    return False


def permits_names(constraints: NameConstraints, cert: X509Certificate) -> bool:
    """Evaluate RFC 5280 NameConstraints against a subject certificate."""
    names: list[GeneralName] = list(cert.subject_alt_names)
    if cert.subject.attributes:
        names.append(GeneralName("directory", cert.subject))
    if not cert.has_subject_alt_name:
        for attr in cert.subject.attributes:
            if attr.oid == "1.2.840.113549.1.9.1":
                names.append(GeneralName("email", attr.value))

    for name in names:
        permitted = [b for b in constraints.permitted if b.kind == name.kind]
        excluded = [b for b in constraints.excluded if b.kind == name.kind]
        if not permitted and not excluded:
            continue
        if name.kind == "uri":
            assert isinstance(name.value, str)
            h = _extract_uri_hostname(name.value)
            if not h or h.startswith("[") or _is_ipv4_literal(h):
                return False
        if name.kind == "email":
            assert isinstance(name.value, str)
            parts = name.value.split("@")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                return False
        if any(_general_name_matches(name, b) for b in excluded):
            return False
        if permitted and not any(_general_name_matches(name, b) for b in permitted):
            return False
    return True
