# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Certificate chains: the work an untrusted one may cause, and those of several signers."""

from __future__ import annotations

import unittest
from collections.abc import Callable
from unittest import mock

from vanaheimr_cose import (
    ChainValidationOptions,
    CoseAlgorithm,
    CoseCertificateChain,
    CoseCertificateHash,
    CoseCurve,
    CoseHeaders,
    CoseKey,
    CoseSign,
    CoseSign1,
    CoseSignature,
    HeaderLabel,
    Sign1Options,
    UtcTimestamp,
    VerifyOptions,
    X509Certificate,
)
from vanaheimr_cose.algorithm import sign_with

# From the certificate corpus shared with COSE.TS.
METROLOGY_ROOT = X509Certificate.parse(
    bytes.fromhex(
        "3082014A3081F1A003020102020203E8300A06082A8648CE3D040302301C311A301806035504030C114D6574"
        "726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030"
        "305A301C311A301806035504030C114D6574726F6C6F677920526F6F742043413059301306072A8648CE3D02"
        "0106082A8648CE3D03010703420004A6F1465CB69471E09403B5B759B2D48BB53E90A409008F8FA7A7B3BE62"
        "41B8B1C269B21195D2F33F8F5C98E5549F1E7F7617C89A214A15284D68C01A375AE73CA3233021300F060355"
        "1D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D04030203480030"
        "4502200E9CE0CDBB01E4AC9A003E7142BA82BF78CEED0FBFDF49C1A156AE8F3DA1753C022100AC5D748DC29E"
        "9B533F738A874D0BB60C97B0B338FB99F78F7E8DB27463F22519"
    )
)
MANUFACTURER_CA = X509Certificate.parse(
    bytes.fromhex(
        "308201503081F6A003020102020203E9300A06082A8648CE3D040302301C311A301806035504030C114D6574"
        "726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030"
        "305A3020311E301C06035504030C154D65746572204D616E756661637475726572204341305A301406072A86"
        "48CE3D020106092B24030302080101070342000468FC1C5F78C52A1935DA8BB36DB491FF257F4CCA26F06BD1"
        "DF7E86CBE25D03C97BB809ACAD2649851074A04791F277BDD7106A0EF87E453AB1A630E866C2B6C8A3233021"
        "300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403"
        "020349003046022100C1F3D9B2C21CB5232F872EE344B80F55F3276A25AA11CA882EF30AAFF76E1B32022100"
        "80F46A35F36ED83BC75A3CEA954C2E7B607C865F8458582FD182A619E135E831"
    )
)
METER = X509Certificate.parse(
    bytes.fromhex(
        "3082014E3081F6A003020102020203EA300A06082A8648CE3D0403023020311E301C06035504030C154D6574"
        "6572204D616E756661637475726572204341301E170D3234303130313030303030305A170D33343031303130"
        "30303030305A301F311D301B06035504030C144D65746572203149534130303030303030303432305A301406"
        "072A8648CE3D020106092B240303020801010703420004A734FB1962C381113C746BDDBCBC774801E3B73FA7"
        "F73479615D290E91E488898A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678A3"
        "20301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D0403"
        "02034700304402207C4635DC69AA855FC801CAC839C037A7AAD659C144B7F3384DFC0DD5A22766BC02206D44"
        "9AF87697E243E3B9A4560B864C161DBF74D02B56C7921F217E1E97339A2E"
    )
)
EDWARDS_ROOT = X509Certificate.parse(
    bytes.fromhex(
        "308201063081B9A003020102020203F1300506032B6570301A3118301606035504030C0F4564776172647320"
        "526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301A311830"
        "1606035504030C0F4564776172647320526F6F74204341302A300506032B6570032100D75A980182B10AB7D5"
        "4BFED3C964073A0EE172F3DAA62325AF021A68F707511AA3233021300F0603551D130101FF040530030101FF"
        "300E0603551D0F0101FF040403020284300506032B657003410002DC91D1C60B9B2CF2B41924AB3352AB4435"
        "D4A857B3563B4FEFA7B6C0DACEE9A7C99A0E84CA1F221DC3B9A4ABDD44670B4EDB2A678A6D12AC904409C383"
        "4200"
    )
)
EDWARDS_METER = X509Certificate.parse(
    bytes.fromhex(
        "308201013081B4A003020102020203F2300506032B6570301A3118301606035504030C0F4564776172647320"
        "526F6F74204341301E170D3234303130313030303030305A170D3334303130313030303030305A3018311630"
        "1406035504030C0D4D657465722045643235353139302A300506032B65700321003D4017C3E843895A92B70A"
        "A74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660CA320301E300C0603551D130101FF04023000300E060355"
        "1D0F0101FF040403020780300506032B6570034100F82D59FEFD2E8346336EFA9DDDADCDF06AF43B888C1B43"
        "650F8DD123DB6B9304B0E4DD975E4A1A0A5D3CD81E42EBE93F04323B3B96EDE3A39583342AE2C11B02"
    )
)
OTHER_ROOT = X509Certificate.parse(
    bytes.fromhex(
        "308201423081E9A003020102020203F5300A06082A8648CE3D04030230183116301406035504030C0D4F7468"
        "657220526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A3018"
        "3116301406035504030C0D4F7468657220526F6F742043413059301306072A8648CE3D020106082A8648CE3D"
        "03010703420004160B0615159EBBDF7FD4B1194D42B2986C6B2CCCAD799521B8B326292B6419B393A20E124A"
        "D2A56ECEA74F8DAE84D8D91D0F5AC4A33F221226D1681CD12552CAA3233021300F0603551D130101FF040530"
        "030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020348003045022100ACC65854"
        "302BA507FC6CC563F8C5C259323297A34649C6A89EE01287C3F4921E022000AA1DF7929B62DB435A2A32F32D"
        "12DF2FC946E4FC66E5D427878DB1B10EEA7E"
    )
)

AT = UtcTimestamp.parse_iso8601("2026-06-15T12:00:00Z")
OPTIONS = ChainValidationOptions(at=AT)


def limited(maximum: int) -> ChainValidationOptions:
    return ChainValidationOptions(at=AT, max_certificates=maximum)


def repeated(count: int) -> CoseCertificateChain:
    """Every link of a repeated self-signed certificate is a valid one."""
    return CoseCertificateChain([METROLOGY_ROOT] * count)


def signature_checks(run: Callable[[], None]) -> int:
    with mock.patch.object(
        X509Certificate, "verify_signed_by", autospec=True, side_effect=X509Certificate.verify_signed_by
    ) as spy:
        run()
        return spy.call_count


class TestChainLimits(unittest.TestCase):
    def assert_refused(self, result: object, text: str) -> None:
        self.assertFalse(getattr(result, "verified"))
        self.assertIn(text, getattr(result, "reason"))

    def test_accepts_the_limit_and_refuses_one_more_before_any_signature(self) -> None:
        chain = CoseCertificateChain([METER, MANUFACTURER_CA])
        self.assertTrue(chain.validate([METROLOGY_ROOT], limited(2)).verified)
        for path, options in ((chain, limited(1)), (chain, limited(0)), (repeated(17), OPTIONS)):
            self.assertEqual(
                0,
                signature_checks(
                    lambda path=path, options=options: self.assert_refused(  # type: ignore[misc]
                        path.validate([METROLOGY_ROOT], options), "exceeds max_certificates"
                    )
                ),
            )
        # Sixteen pass the default. This path ends at a trusted certificate.
        self.assertTrue(repeated(16).validate([METROLOGY_ROOT], OPTIONS).verified)
        self.assertTrue(repeated(17).validate([METROLOGY_ROOT], limited(17)).verified)
        for maximum in (-1, 1.5, True):
            self.assert_refused(
                chain.validate([METROLOGY_ROOT], limited(maximum)),  # type: ignore[arg-type]
                "max_certificates must be a non-negative integer!",
            )

    def test_checks_links_from_the_trust_anchor_down(self) -> None:
        # No anchor of that name: nothing to verify against.
        self.assertEqual(
            0,
            signature_checks(
                lambda: self.assert_refused(
                    repeated(16).validate([OTHER_ROOT], OPTIONS), "neither a trust anchor"
                )
            ),
        )
        # A public anchor certificate appended to a chain it never issued.
        appended = CoseCertificateChain([*repeated(15).certificates, EDWARDS_ROOT])
        self.assertEqual(
            1,
            signature_checks(
                lambda: self.assert_refused(
                    appended.validate([EDWARDS_ROOT], OPTIONS), "'CN=Metrology Root CA' names issuer"
                )
            ),
        )
        # Neither link holds. The reported one is the one checked first.
        broken = CoseCertificateChain([METER, METROLOGY_ROOT, EDWARDS_ROOT])
        self.assert_refused(
            broken.validate([EDWARDS_ROOT], OPTIONS), "'CN=Metrology Root CA' names issuer"
        )

    def test_counts_the_certificates_of_a_message_before_reading_them(self) -> None:
        carrying = CoseHeaders(
            [(HeaderLabel.ALGORITHM, CoseAlgorithm.ES256.id), (HeaderLabel.X5_CHAIN, [b"\xff"] * 17)]
        )
        for message in (
            CoseSign1.create(carrying.to_protected_bytes(), None, b"content", bytes(64)),
            CoseSign1.create(b"", carrying, b"content", bytes(64)),
        ):
            self.assert_refused(
                message.verify_with_certificate_chain([METROLOGY_ROOT], VerifyOptions(), OPTIONS),
                "exceeds max_certificates (16)",
            )
            self.assert_refused(
                message.verify_with_certificate_chain([METROLOGY_ROOT], VerifyOptions(), limited(17)),
                "could not be read",
            )


CONTENT = b"This is the content."
METER_KEY = CoseKey.from_private_scalar(
    CoseCurve.BRAINPOOL_P256R1,
    bytes.fromhex("08F001BB03BEF4FBD1C59F10B50555CD37D2B53421331DBFA98815A581326FB3"),
    algorithm=CoseAlgorithm.ESB256,
)
EDWARDS_KEY = CoseKey.from_private_scalar(
    CoseCurve.ED25519,
    bytes.fromhex("4CCD089B28FF96DA9DB6C346EC114E0F5B8A319F35ABA624DA8CF6ED4FB8A6FB"),
    algorithm=CoseAlgorithm.ED25519,
)
METER_CHAIN = CoseCertificateChain([METER, MANUFACTURER_CA])
EDWARDS_CHAIN = CoseCertificateChain([EDWARDS_METER])
ANCHORS = [METROLOGY_ROOT, EDWARDS_ROOT]


def custom(
    signer: CoseHeaders,
    body: CoseHeaders = CoseHeaders.empty(),
    body_unprotected: CoseHeaders | None = None,
) -> CoseSign:
    """One signature by the Ed25519 meter, with arbitrary headers."""
    protected = signer.to_protected_bytes()
    signature = sign_with(
        CoseAlgorithm.ED25519,
        EDWARDS_KEY.curve,
        CoseSign.to_be_signed_bytes(body.to_protected_bytes(), protected, CONTENT),
        EDWARDS_KEY.check_signing_key(CoseAlgorithm.ED25519),
    )
    return CoseSign.create(
        body.to_protected_bytes(),
        body_unprotected,
        CONTENT,
        [CoseSignature.create(protected, None, signature)],
    )


def certified(message: CoseSign) -> list[CoseKey]:
    results = [
        message.verify_with_certificate_chain(signature, ANCHORS, chain_options=OPTIONS)
        for signature in message.signatures
    ]
    return [result.signer.public_key for result in results if result.signer is not None]


class TestSignerChains(unittest.TestCase):
    def setUp(self) -> None:
        self.message = CoseSign.parse_bytes(
            CoseSign.sign(CONTENT, METER_KEY, certificate_chain=METER_CHAIN)
            .add_signature(EDWARDS_KEY, certificate_chain=EDWARDS_CHAIN)
            .to_bytes()
        )
        self.headers = CoseHeaders.create(algorithm=CoseAlgorithm.ED25519)
        self.chained = self.headers.with_param(HeaderLabel.X5_CHAIN, EDWARDS_CHAIN.to_cbor())

    def verified(self, message: CoseSign, options: ChainValidationOptions = OPTIONS) -> bool:
        result = message.verify_with_certificate_chain(
            message.signatures[0], ANCHORS, chain_options=options
        )
        self.assertEqual(result.verified, result.reason is None)
        return result.verified

    def test_names_the_certified_signer_of_every_signature(self) -> None:
        signers = []
        for signature in self.message.signatures:
            self.assertTrue(signature.protected_header.has(HeaderLabel.X5_CHAIN))
            result = self.message.verify_with_certificate_chain(
                signature, ANCHORS, chain_options=OPTIONS
            )
            signers.append(result.signer)
        self.assertEqual([METER, EDWARDS_METER], signers)
        chain = self.message.signatures[0].certificate_chain()
        assert chain is not None
        self.assertEqual(2, len(chain.certificates))

    def test_certified_keys_count_as_distinct_signers(self) -> None:
        self.assertTrue(self.message.verify_all(certified(self.message)).verified)
        twice = CoseSign.create(b"", None, CONTENT, [self.message.signatures[1]] * 2)
        self.assertEqual(2, len(certified(twice)))
        self.assertFalse(twice.verify_threshold(certified(twice), 2).verified)

    def test_binds_each_chain_to_the_signature_that_carries_it(self) -> None:
        first, second = self.message.signatures
        swapped = CoseSignature.create(first.protected_header_bytes, None, second.signature)
        self.assertFalse(self.verified(CoseSign.create(b"", None, CONTENT, [swapped])))
        # A valid chain for somebody else's key.
        borrowed = CoseSign.sign(CONTENT, EDWARDS_KEY, certificate_chain=METER_CHAIN)
        self.assertFalse(self.verified(borrowed))
        foreign = self.message.verify_with_certificate_chain(
            borrowed.signatures[0], ANCHORS, chain_options=OPTIONS
        )
        self.assertIn("not one of the signatures", foreign.reason or "")

    def test_refuses_missing_malformed_untrusted_and_oversized_chains(self) -> None:
        bare = CoseSign.sign(CONTENT, METER_KEY)
        self.assertEqual(
            "This signature of a COSE_Sign message carries no certificate chain!",
            bare.verify_with_certificate_chain(bare.signatures[0], ANCHORS).reason,
        )
        malformed = custom(self.headers.with_param(HeaderLabel.X5_CHAIN, 1))
        self.assertFalse(self.verified(malformed))
        self.assertTrue(self.verified(self.message, limited(2)))
        self.assertFalse(self.verified(self.message, limited(1)))
        late = ChainValidationOptions(at=UtcTimestamp.parse_iso8601("2099-01-01T00:00:00Z"))
        self.assertFalse(self.verified(self.message, late))
        for anchors in ([], [OTHER_ROOT]):
            result = self.message.verify_with_certificate_chain(
                self.message.signatures[0], anchors, chain_options=OPTIONS
            )
            self.assertFalse(result.verified)

    def test_holds_a_thumbprint_to_the_certificate_that_travelled(self) -> None:
        for certificate, expected in ((EDWARDS_METER, True), (METER, False)):
            thumbprint = CoseCertificateHash.from_certificate(certificate)
            message = custom(self.chained.with_param(HeaderLabel.X5_T, thumbprint.to_cbor()))
            self.assertEqual(thumbprint, message.signatures[0].certificate_thumbprint())
            self.assertEqual(expected, self.verified(message))

    def test_ignores_a_chain_in_the_body(self) -> None:
        body = CoseHeaders([(HeaderLabel.X5_CHAIN, EDWARDS_CHAIN.to_cbor())])
        self.assertFalse(self.verified(custom(self.headers, body)))
        self.assertFalse(self.verified(custom(self.headers, CoseHeaders.empty(), body)))

    def test_understands_a_critical_chain_of_the_signature_but_not_of_the_body(self) -> None:
        crit = (HeaderLabel.CRITICAL, [HeaderLabel.X5_CHAIN])
        demanding = custom(self.chained.with_param(*crit))
        self.assertTrue(self.verified(demanding))
        self.assertFalse(demanding.verify(demanding.signatures[0], EDWARDS_METER.public_key).verified)
        body = CoseHeaders([(HeaderLabel.X5_CHAIN, EDWARDS_CHAIN.to_cbor()), crit])
        self.assertFalse(self.verified(custom(self.chained, body)))

    def test_can_require_a_protected_certificate(self) -> None:
        chain = CoseHeaders([(HeaderLabel.X5_CHAIN, EDWARDS_CHAIN.to_cbor())])
        thumbprint = CoseCertificateHash.from_certificate(EDWARDS_METER).to_cbor()
        printed = self.headers.with_param(HeaderLabel.X5_T, thumbprint)
        empty = CoseHeaders.empty()
        in_body = CoseHeaders([(HeaderLabel.X5_T, thumbprint)])
        for signer, unprotected, body, expected in (
            (self.chained, empty, empty, True),
            (printed, chain, empty, True),
            (self.headers, chain, empty, False),
            (self.headers, chain.with_param(HeaderLabel.X5_T, thumbprint), empty, False),
            (self.headers, chain, in_body, False),
        ):
            signed = custom(signer, body)
            signature = CoseSignature.create(
                signer.to_protected_bytes(), unprotected, signed.signatures[0].signature
            )
            many = CoseSign.create(body.to_protected_bytes(), None, CONTENT, [signature])
            one = CoseSign1.sign_with_headers(CONTENT, EDWARDS_KEY, signer, unprotected)
            for required in (False, True):
                results = {
                    "This COSE_Sign1 message": one.verify_with_certificate_chain(
                        ANCHORS, chain_options=OPTIONS, require_protected_certificate=required
                    ),
                    "This signature of a COSE_Sign message": many.verify_with_certificate_chain(
                        many.signatures[0],
                        ANCHORS,
                        chain_options=OPTIONS,
                        require_protected_certificate=required,
                    ),
                }
                for what, result in results.items():
                    self.assertEqual(expected or not required, result.verified, result.reason)
                    if not result.verified:
                        self.assertEqual(
                            f'{what} does not protect its end-entity certificate: neither "x5chain" '
                            'nor "x5t" is in its protected header [RFC 9360, Section 2]!',
                            result.reason,
                        )

    def test_passes_detached_payloads_and_external_data_through(self) -> None:
        detached = CoseSign.sign(
            CONTENT,
            METER_KEY,
            Sign1Options(detach_payload=True, external_aad=b"aad"),
            certificate_chain=METER_CHAIN,
        )
        for options, expected in (
            (VerifyOptions(detached_payload=CONTENT, external_aad=b"aad"), True),
            (VerifyOptions(detached_payload=CONTENT), False),
            (VerifyOptions(external_aad=b"aad"), False),
        ):
            result = detached.verify_with_certificate_chain(
                detached.signatures[0], ANCHORS, options, OPTIONS
            )
            self.assertEqual(expected, result.verified)

    def test_refuses_key_usage_with_trailing_zero_bits(self) -> None:
        from vanaheimr_cose import CoseError

        needle = bytes.fromhex(
            "A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780"
        )
        base = EDWARDS_METER.encoded
        pos = base.index(needle)

        def with_key_usage(bit_string_hex: str) -> bytes:
            replacement = bytes.fromhex(bit_string_hex)
            delta = len(replacement) - 4
            ext_block = bytes.fromhex(
                f"A3{0x20 + delta:02X}"
                f"30{0x1E + delta:02X}"
                "300C0603551D130101FF04023000"
                f"30{0x0E + delta:02X}"
                "0603551D0F0101FF"
                f"04{0x04 + delta:02X}"
                f"{bit_string_hex}"
            )
            out = bytearray(base[:pos] + ext_block + base[pos + len(needle) :])
            outer_len = ((out[2] << 8) | out[3]) + delta
            out[2] = (outer_len >> 8) & 0xFF
            out[3] = outer_len & 0xFF
            out[6] = (out[6] + delta) & 0xFF
            return bytes(out)

        for valid in ("03020780", "03020284", "0303078080", "030100"):
            X509Certificate.parse(with_key_usage(valid))

        for bad in ("03020680", "03020080", "0303008000", "0303078000", "03020700", "03020000"):
            with self.subTest(bit_string=bad):
                with self.assertRaisesRegex(CoseError, "trailing zero bits"):
                    X509Certificate.parse(with_key_usage(bad))


if __name__ == "__main__":
    unittest.main()
