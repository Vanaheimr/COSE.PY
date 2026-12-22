# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""The work an untrusted certificate chain may cause, and the order of its checks."""

from __future__ import annotations

import unittest
from collections.abc import Callable
from unittest import mock

from vanaheimr_cose import (
    ChainValidationOptions,
    CoseAlgorithm,
    CoseCertificateChain,
    CoseHeaders,
    CoseSign1,
    HeaderLabel,
    UtcTimestamp,
    VerifyOptions,
    X509Certificate,
)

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


if __name__ == "__main__":
    unittest.main()
