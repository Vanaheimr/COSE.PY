# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Standalone unit and golden-vector tests for vanaheimr-cose."""

from __future__ import annotations

import unittest

from vanaheimr_cose import (
    CborMap,
    CoseAlgorithm,
    CoseCurve,
    CoseEncrypt,
    CoseEncrypt0,
    CoseError,
    CoseHeaders,
    CoseKey,
    CoseKeyOperation,
    CoseMac,
    CoseMac0,
    CoseParseLimits,
    CoseRecipient,
    CoseSign,
    CoseSign1,
    CoseSignature,
    KeyVerification,
    SignatureVerification,
    DecryptOptions,
    DigestAlgorithm,
    EcdhRecipientOptions,
    EncryptOptions,
    HeaderLabel,
    Mac0Options,
    Mac0VerifyOptions,
    PartyInfo,
    Sign1Options,
    UtcTimestamp,
    VerifyOptions,
    X509Certificate,
    decode_lenient,
    encode_deterministic,
    encode_preserve,
)
from vanaheimr_cose.algorithm import sign_with
from vanaheimr_cose.asn1 import DerCursor, DerTag, der_boolean, der_integer, der_oid
from vanaheimr_cose.eddsa import eddsa_verify

CONTENT = b"This is the content."

KEY_11_D = bytes.fromhex("57C92077664146E876760C9520D054AA93C3AFB04E306705DB6090308507B4D3")
KEY_11_X = bytes.fromhex("BAC5B11CAD8F99F9C72B05CF4B9E26D244DC189F745228255A219A86D6A09EFF")
KEY_11_Y = bytes.fromhex("20138BF82DC1B6D562BE0FA54AB7804A3A64B6D72CCFED6B6FB6ED28BBFC117E")

KEY_BILBO_D = bytes.fromhex(
    "00085138DDABF5CA975F5860F91A08E91D6D5F9A76AD4018766A476680B55CD3"
    "39E8AB6C72B5FACDB2A2A50AC25BD086647DD3E2E6E99E84CA2C3609FDF177FEB26D"
)
KEY_BILBO_X = bytes.fromhex(
    "0072992CB3AC08ECF3E5C63DEDEC0D51A8C1F79EF2F82F94F3C737BF5DE798667"
    "1EAC625FE8257BBD0394644CAAA3AAF8F27A4585FBBCAD0F2457620085E5C8F42AD"
)
KEY_BILBO_Y = bytes.fromhex(
    "01DCA6947BCE88BC5790485AC97427342BC35F887D86D65A089377E247E60BAA5"
    "5E4E8501E2ADA5724AC51D6909008033EBC10AC999B9D7F5CC2519F3FE1EA1D9475"
)


def key_11() -> CoseKey:
    return CoseKey.from_private_scalar(
        CoseCurve.P256, KEY_11_D, algorithm=CoseAlgorithm.ES256, key_identifier=b"11"
    )


def key_bilbo() -> CoseKey:
    return CoseKey.from_private_scalar(
        CoseCurve.P521,
        KEY_BILBO_D,
        algorithm=CoseAlgorithm.ES512,
        key_identifier=b"bilbo.baggins@hobbiton.example",
    )


class GoldenVectorTests(unittest.TestCase):
    def test_rfc9052_example_keys_and_leading_zeros(self) -> None:
        k11 = key_11()
        self.assertEqual(k11.x, KEY_11_X)
        self.assertEqual(k11.y, KEY_11_Y)

        bilbo = key_bilbo()
        assert bilbo.d is not None and bilbo.x is not None
        self.assertEqual(len(bilbo.d), 66)
        self.assertEqual(len(bilbo.x), 66)
        self.assertEqual(bilbo.d[0], 0)
        self.assertEqual(bilbo.x[0], 0)
        self.assertEqual(bilbo.x, KEY_BILBO_X)
        self.assertEqual(bilbo.y, KEY_BILBO_Y)

    def test_rfc9052_c21_sign1(self) -> None:
        c21 = bytes.fromhex(
            "D28443A10126A10442313154546869732069732074686520636F6E74656E742E"
            "58408EB33E4CA31D1C465AB05AAC34CC6B23D58FEF5C083106C4D25A91AEF0B0117E"
            "2AF9A291AA32E14AB834DC56ED2A223444547E01F11D3B0916E5A4C345CACB36"
        )
        c21_tbs = bytes.fromhex(
            "846A5369676E61747572653143A101264054546869732069732074686520636F6E74656E742E"
        )
        aad_msg_bytes = bytes.fromhex(
            "D28443A10126A10442313154546869732069732074686520636F6E74656E742E"
            "584010729CD711CB3813D8D8E944A8DA7111E7B258C9BDCA6135F7AE1ADBEE950989"
            "1267837E1E33BD36C150326AE62755C6BD8E540C3E8F92D7D225E8DB72B8820B"
        )
        aad = bytes.fromhex("11AA22BB33CC44DD55006699")
        pub11 = key_11().public_key()

        msg = CoseSign1.parse_bytes(c21)
        self.assertTrue(msg.is_tagged)
        self.assertEqual(msg.algorithm, CoseAlgorithm.ES256)
        self.assertEqual(msg.key_identifier, b"11")
        self.assertEqual(msg.payload, CONTENT)
        self.assertEqual(msg.to_be_signed(), c21_tbs)
        self.assertTrue(msg.verify(pub11).verified)
        self.assertEqual(msg.to_bytes(), c21)

        detached = msg.detach()
        self.assertTrue(detached.is_detached)
        self.assertTrue(detached.verify(pub11, VerifyOptions(detached_payload=CONTENT)).verified)
        self.assertFalse(detached.verify(pub11).verified)

        aad_msg = CoseSign1.parse_bytes(aad_msg_bytes)
        self.assertTrue(aad_msg.verify(pub11, VerifyOptions(external_aad=aad)).verified)
        self.assertFalse(aad_msg.verify(pub11).verified)

    def test_rfc9052_c11_c12_cose_sign(self) -> None:
        two_signers = bytes.fromhex(
            "D8628440A054546869732069732074686520636F6E74656E742E"
            "828343A10126A1044231315840E2AEAFD40D69D19DFE6E52077C5D7FF4E408282CBEFB5D06CBF414AF2E19D982"
            "AC45AC98B8544C908B4507DE1E90B717C3D34816FE926A2B98F53AFD2FA0F30A"
            "8344A1013823A104581E62696C626F2E62616767696E7340686F626269746F6E2E6578616D706C65"
            "588400A2D28A7C2BDB1587877420F65ADF7D0B9A06635DD1DE64BB62974C863F0B160"
            "DD2163734034E6AC003B01E8705524C5C4CA479A952F0247EE8CB0B4FB7397BA08D00"
            "9E0C8BF482270CC5771AA143966E5A469A09F613488030C5B07EC6D722E3835ADB5B2"
            "D8C44E95FFB13877DD2582866883535DE3BB03D01753F83AB87BB4F7A0297"
        )
        pub11 = key_11().public_key()
        pub_bilbo = key_bilbo().public_key()
        two = CoseSign.parse_bytes(two_signers)
        self.assertEqual(len(two.signatures), 2)
        self.assertTrue(two.verify_all([pub11, pub_bilbo]).verified)
        self.assertTrue(two.verify_threshold([pub11, pub_bilbo], 2).verified)
        keys = [pub11, pub_bilbo]
        self.assertTrue(two.verify_all(keys, VerifyOptions(max_verification_pairs=4)).verified)
        self.assertFalse(two.verify_all(keys, VerifyOptions(max_verification_pairs=3)).verified)
        self.assertFalse(two.verify_threshold(keys, 1, VerifyOptions(max_verification_pairs=3)).verified)
        self.assertFalse(two.verify_threshold([pub11] * 2049, 1).verified)
        self.assertFalse(two.verify_threshold([pub11], 2).verified)
        self.assertEqual(two.to_bytes(), two_signers)

    def test_verify_signatures_preserves_indices_aliases_and_reasons(self) -> None:
        first, second = key_11(), key_bilbo()
        signed = CoseSign.sign(CONTENT, first).add_signature(second)
        keys = [second.public_key(), first.public_key(), second.public_key()]
        rows = signed.verify_signatures(keys, VerifyOptions(max_verification_pairs=6))
        self.assertEqual([row.signature_index for row in rows], [0, 1])
        self.assertEqual([[r.verified for r in row.results] for row in rows],
                         [[False, True, False], [True, False, True]])
        for i, row in enumerate(rows):
            self.assertIsInstance(row, SignatureVerification)
            for j, cell in enumerate(row.results):
                outcome = signed.verify(signed.signatures[i], keys[j])
                self.assertEqual(cell, KeyVerification(j, outcome.verified, outcome.reason))
                self.assertEqual(bool(cell.reason), not cell.verified)
        self.assertEqual(signed.verify_signatures([], VerifyOptions(max_verification_pairs=0)),
                         (SignatureVerification(0, ()), SignatureVerification(1, ())))

    def test_verify_signatures_aad_payload_and_budget(self) -> None:
        first, second = key_11(), key_bilbo()
        signed = CoseSign.sign(CONTENT, first, Sign1Options(detach_payload=True, external_aad=b"one"))
        signed = signed.add_signature(second, Sign1Options(external_aad=b"two"), CONTENT)
        keys = [first.public_key(), second.public_key()]
        calls = []

        def aad(signature: CoseSignature, index: int) -> bytes:
            self.assertIs(signature, signed.signatures[index])
            calls.append(index)
            return (b"one", b"two")[index]

        for limit in (3, 0, -1):
            with self.assertRaisesRegex(CoseError, "max_verification_pairs"):
                signed.verify_signatures(keys, VerifyOptions(max_verification_pairs=limit),
                                         external_aad_for_signature=aad)
        self.assertEqual(calls, [])
        missing = signed.verify_signatures(keys)
        for row in missing:
            for cell in row.results:
                self.assertFalse(cell.verified)
                self.assertIn("detached", cell.reason or "")
        options = VerifyOptions(detached_payload=CONTENT, external_aad=b"one")
        self.assertFalse(signed.verify_signatures(keys, options)[1].results[1].verified)
        rows = signed.verify_signatures(keys, options, external_aad_for_signature=aad)
        self.assertEqual(calls, [0, 1])
        self.assertEqual([[r.verified for r in row.results] for row in rows],
                         [[True, False], [False, True]])

    def test_rfc6979_p256_deterministic_vectors(self) -> None:
        priv = bytes.fromhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
        vectors = [
            (
                b"sample",
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            ),
            (
                b"test",
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            ),
        ]
        for msg, exp_r, exp_s in vectors:
            sig = sign_with(CoseAlgorithm.ES256, CoseCurve.P256, msg, priv)
            self.assertEqual(sig[:32].hex().upper(), exp_r)
            self.assertEqual(sig[32:].hex().upper(), exp_s)

    def test_rfc9338_countersignature_v2(self) -> None:
        body_protected = bytes.fromhex("A201260300")
        cs_protected = bytes.fromhex("A1013823")
        body_sig = bytes.fromhex(
            "BB587D6B15F47BFD54D2CBFCECEF75451E92B08A514BD439FA3AA65C6AC92DF0"
            "D7328C4A47529B32ADD3DD1B4E940071C021E9A8F2641F1D8E3B053DDD65AE52"
        )
        cs_sig = bytes.fromhex(
            "01B1291B0E60A79C459A4A9184A0D393E034B34AF069A1CCA34F5A913AFFFF69"
            "8002295FA9F8FCBFB6FDFF59132FC0C406E98754A98F1FBFE81C03095F481856"
            "BC470170227206FA5BEE3C0431C56A66824E7AAF692985952E31271434B2BA2E"
            "47A335C658B5E995AEB5D63CF2D0CED367D3E4CC8FFFD53B70D115BAA9E86961"
            "FBD1A5CF"
        )
        cs = CoseSignature.create(cs_protected, None, cs_sig)
        unprotected = CoseHeaders.empty().with_param(HeaderLabel.COUNTER_SIGNATURE_V2, cs.to_cbor())
        msg = CoseSign1.create(body_protected, unprotected, CONTENT, body_sig, True)

        pub11 = key_11().public_key()
        pub_bilbo = key_bilbo().public_key()
        self.assertTrue(msg.verify(pub11).verified)
        countersigs = msg.countersignatures()
        self.assertEqual(len(countersigs), 1)
        self.assertTrue(msg.verify_countersignature(countersigs[0], pub_bilbo).verified)
        self.assertFalse(msg.verify_countersignature(countersigs[0], pub11).verified)

        # Roundtrip add_countersignature
        signed = CoseSign1.sign(CONTENT, key_11())
        cs_msg = signed.add_countersignature(key_bilbo())
        parsed = CoseSign1.parse_bytes(cs_msg.to_bytes())
        self.assertTrue(parsed.verify(pub11).verified)
        self.assertTrue(parsed.verify_countersignature(parsed.countersignatures()[0], pub_bilbo).verified)

    def test_pqc_mldsa_and_composite_sign1_roundtrip(self) -> None:
        for alg, seed_len in (
            (CoseAlgorithm.ML_DSA_44, 32),
            (CoseAlgorithm.ML_DSA_65, 32),
            (CoseAlgorithm.ML_DSA_87, 32),
            (CoseAlgorithm.ML_DSA_44_ED25519, 64),
        ):
            key = CoseKey.from_akp_seed(alg, bytes([0x33] * seed_len))
            msg = CoseSign1.sign(CONTENT, key)
            parsed = CoseSign1.parse_bytes(msg.to_bytes())
            self.assertTrue(parsed.verify(key.public_key()).verified, alg)
            tampered = CoseSign1.create(
                parsed.protected_header_bytes,
                parsed.unprotected_header,
                b"tampered",
                parsed.signature,
                parsed.is_tagged,
            )
            self.assertFalse(tampered.verify(key.public_key()).verified, alg)

    def test_eddsa_strict_rfc8032_rejects_non_canonical(self) -> None:
        # y = p + 1 on Ed25519 must be rejected strictly
        non_canon_pk = bytes([0xEE]) + bytes([0xFF] * 30) + bytes([0x7F])
        zero_sig = b"\x00" * 64
        self.assertFalse(eddsa_verify(CoseCurve.ED25519, zero_sig, CONTENT, non_canon_pk))
        # Neutral / identity point (y = 1, x = 0) must be rejected as weak
        identity_pk = b"\x01" + (b"\x00" * 31)
        self.assertFalse(eddsa_verify(CoseCurve.ED25519, zero_sig, CONTENT, identity_pk))

    def test_mac0_mac_and_encrypt_ecdh_roundtrips(self) -> None:
        mac_key = CoseKey.from_symmetric_key(bytes(range(32)), algorithm=CoseAlgorithm.HMAC_256_256)
        mac0 = CoseMac0.create(CONTENT, mac_key, Mac0Options())
        self.assertTrue(CoseMac0.parse_bytes(mac0.to_bytes()).verify(mac_key, Mac0VerifyOptions()).verified)

        kek = CoseKey.from_symmetric_key(bytes([0xAA] * 16), algorithm=CoseAlgorithm.A128KW)
        rec_kw = CoseRecipient.key_wrap(mac_key.private_key_bytes(), kek)
        mac = CoseMac.create(CONTENT, mac_key, [rec_kw])
        self.assertTrue(CoseMac.parse_bytes(mac.to_bytes()).verify(kek).verified)

        # Encrypt0 with ChaCha20/Poly1305
        enc_key = CoseKey.from_symmetric_key(bytes(range(32)), algorithm=CoseAlgorithm.CHACHA20_POLY1305)
        iv = bytes(range(12))
        e0 = CoseEncrypt0.encrypt(CONTENT, enc_key, EncryptOptions(iv=iv))
        dec = CoseEncrypt0.parse_bytes(e0.to_bytes()).decrypt(enc_key, DecryptOptions())
        self.assertTrue(dec.decrypted)
        self.assertEqual(dec.plaintext, CONTENT)

        # Encrypt with ECDH-ES + HKDF-256 on X25519 and BrainpoolP320r1
        for curve, eph_d, rec_d in (
            (CoseCurve.X25519, bytes([0x12] * 32), bytes([0x34] * 32)),
            (CoseCurve.BRAINPOOL_P320R1, bytes([0x00] + [0x12] * 39), bytes([0x00] + [0x34] * 39)),
        ):
            rec_priv = CoseKey.from_private_scalar(curve, rec_d)
            eph_priv = CoseKey.from_private_scalar(curve, eph_d)
            agreed = CoseRecipient.ecdh_direct(
                rec_priv.public_key(),
                eph_priv,
                CoseAlgorithm.A128GCM,
                CoseAlgorithm.ECDH_ES_HKDF_256,
                EcdhRecipientOptions(party_u=PartyInfo(identity=b"sender", nonce=7)),
            )
            env = CoseEncrypt.encrypt(
                CONTENT, agreed.content_key, [agreed.recipient], EncryptOptions(iv=iv)
            )
            opened = CoseEncrypt.parse_bytes(env.to_bytes()).decrypt(rec_priv)
            self.assertTrue(opened.decrypted, curve)
            self.assertEqual(opened.plaintext, CONTENT)

    def test_crit_headers_and_key_restrictions(self) -> None:
        key = key_11()
        pub = key.public_key()
        prot = CoseHeaders(((HeaderLabel.ALGORITHM, CoseAlgorithm.ES256.id), (HeaderLabel.CRITICAL, [999]), (999, b"x")))
        msg = CoseSign1.sign_with_headers(CONTENT, key, prot)
        self.assertFalse(msg.verify(pub).verified)
        self.assertTrue(msg.verify(pub, VerifyOptions(also_understood=(999,))).verified)

        sign_only = CoseKey.from_private_scalar(
            CoseCurve.P256,
            KEY_11_D,
            algorithm=CoseAlgorithm.ES256,
            key_operations=[CoseKeyOperation.SIGN],
        )
        m2 = CoseSign1.sign(CONTENT, sign_only)
        self.assertFalse(m2.verify(sign_only).verified)

    def test_strict_der_and_parse_limits(self) -> None:
        # Non-canonical BOOLEAN 0x01 rejected
        cur = DerCursor(bytes([DerTag.BOOLEAN, 0x01, 0x01]), "bool")
        with self.assertRaises(CoseError):
            der_boolean(cur.read_tag(DerTag.BOOLEAN), "bool")

        # Non-minimal INTEGER 0x00 0x01 rejected
        cur2 = DerCursor(bytes([DerTag.INTEGER, 0x02, 0x00, 0x01]), "int")
        with self.assertRaises(CoseError):
            der_integer(cur2.read_tag(DerTag.INTEGER), "int")

        # Non-minimal OID arc 0x80 rejected
        cur3 = DerCursor(bytes([DerTag.OBJECT_IDENTIFIER, 0x02, 0x2A, 0x80]), "oid")
        with self.assertRaises(CoseError):
            der_oid(cur3.read_tag(DerTag.OBJECT_IDENTIFIER), "oid")

        # Valid ISO timestamp & depth limit enforcement
        ts = UtcTimestamp.parse_iso8601("2026-06-01T00:00:00Z")
        self.assertEqual(ts.to_iso_string(), "2026-06-01T00:00:00Z")

        deep = b"\x81" * 10 + b"\x00"
        with self.assertRaises(CoseError):
            decode_lenient(deep, CoseParseLimits(max_depth=5))

        # Order-preserving vs deterministic CBOR map
        m = CborMap(((2, b"b"), (1, b"a")))
        self.assertNotEqual(encode_preserve(m), encode_deterministic(m))
        self.assertEqual(encode_deterministic(m), bytes.fromhex("A2014161024162"))


if __name__ == "__main__":
    unittest.main()
