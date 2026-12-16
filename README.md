# Vanaheimr COSE (Python)

[![CI](https://github.com/Vanaheimr/COSE.PY/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/COSE.PY/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/COSE.PY/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/COSE.PY/actions/workflows/nightly.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Python implementation of **CBOR Object Signing and Encryption**
([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052),
[RFC 9053](https://www.rfc-editor.org/rfc/rfc9053),
[RFC 8230](https://www.rfc-editor.org/rfc/rfc8230),
[RFC 8812](https://www.rfc-editor.org/rfc/rfc8812),
[RFC 9338](https://www.rfc-editor.org/rfc/rfc9338),
[RFC 9360](https://www.rfc-editor.org/rfc/rfc9360),
[RFC 9679](https://www.rfc-editor.org/rfc/rfc9679),
[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864),
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964),
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)) — the Python counterpart of
[COSE.NET](https://github.com/Vanaheimr/COSE.NET),
[COSE.TS](https://github.com/Vanaheimr/COSE.TS), and
[COSE.RS](https://github.com/Vanaheimr/COSE.RS), continuously cross-verified via
[MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

## Features

- **COSE Envelopes**: `CoseSign1` (+ RFC 9338 v2 & RFC 8152 v1 countersignatures), `CoseSign` / `CoseSignature`, `CoseMac0`, `CoseMac`, `CoseEncrypt0`, `CoseEncrypt`, `CoseRecipient`, `CoseKey` (+ RFC 9679 thumbprints).
- **ECDSA (RFC 6979 deterministic, `lowS=False`)**: `ES256`/`384`/`512`, `ES256K`, `ESP256`/`384`/`512`, `ESB256`/`320`/`384`/`512` across all 8 COSE EC2 curves (`P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP320r1`, `brainpoolP384r1`, `brainpoolP512r1`).
- **EdDSA (strict RFC 8032)**: `EdDSA`, `Ed25519`, `Ed448`.
- **Post-Quantum ML-DSA (FIPS 204 / RFC 9964)**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.
- **Hybrid Post-Quantum Composite (RFC 10073)**: `ML-DSA-44-Ed25519`.
- **RSA (RFC 8230 / 8812, 2-prime & multi-prime CRT)**: `PS256`/`384`/`512`, `RS256`/`384`/`512`.
- **HMAC, AEAD, Key Wrap & ECDH-ES**: `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512`, `A128GCM`/`A192GCM`/`A256GCM`, `ChaCha20/Poly1305`, `direct`, `A128KW`/`A192KW`/`A256KW`, `ECDH-ES + HKDF-256/512`, `ECDH-ES + A128KW/A192KW/A256KW` on all EC2 curves plus `X25519` and `X448`.
- **Strict ASN.1 DER & X.509 (RFC 5280 / RFC 9360)**: `x5chain`, `x5t`, full path validation including Brainpool, EdDSA, ML-DSA, and composite certificates.

## Testing

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
