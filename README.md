# CBOR Object Signing and Encryption (COSE) for Python

[![CI](https://github.com/Vanaheimr/COSE.PY/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/COSE.PY/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/COSE.PY/actions/workflows/nightly.yml/badge.svg?branch=master&event=schedule)](https://github.com/Vanaheimr/COSE.PY/actions/workflows/nightly.yml?query=branch%3Amaster+event%3Aschedule)
[![Conformance CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Cross-signing](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MCBORConformanceTests/ci.yml?branch=master&event=push&label=cross-signing)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)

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
- **ECDSA (RFC 6979 deterministic, `lowS=False`)**: `ES256`/`384`/`512`, `ES256K`, `ESP256`/`384`/`512`, `ESB256`/`320`/`384`/`512` across all 8 COSE EC2 curves (`P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP320r1`, `brainpoolP384r1`, `brainpoolP512r1`). OpenSSL computes them, through `cryptography`, and is built to handle private keys in constant time.
- **EdDSA (strict RFC 8032)**: `EdDSA`, `Ed25519`, `Ed448`. Signing uses OpenSSL too. See the [security notes](#security-notes) for verification.
- **Post-Quantum ML-DSA (FIPS 204 / RFC 9964)**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, computed by OpenSSL. Signatures differ each time unless `Sign1Options(deterministic=True)` is given.
- **Hybrid Post-Quantum Composite (RFC 10073)**: `ML-DSA-44-Ed25519`.
- **RSA (RFC 8230 / 8812, 2-prime & multi-prime CRT)**: `PS256`/`384`/`512`, `RS256`/`384`/`512`. Signing uses OpenSSL.
- **HMAC, AEAD, Key Wrap & ECDH-ES**: `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512`, `A128GCM`/`A192GCM`/`A256GCM`, `ChaCha20/Poly1305`, `direct`, `A128KW`/`A192KW`/`A256KW`, `ECDH-ES + HKDF-256/512`, `ECDH-ES + A128KW/A192KW/A256KW` on all EC2 curves plus `X25519` and `X448`.
- **Strict ASN.1 DER & X.509 (RFC 5280 / RFC 9360)**: `x5chain`, `x5t`, full path validation including Brainpool, EdDSA, ML-DSA, and composite certificates.

## Installation

This package needs `cryptography` 51.0 or newer, the first release with
`brainpoolP320r1`. Packages of Linux distributions are often older. The wheels
on PyPI bring a suitable OpenSSL with them.

```bash
git clone https://github.com/Vanaheimr/COSE.PY.git
cd COSE.PY
python -m pip install -e .
```

The wheel includes a private copy of the [shared CBOR core](https://github.com/Vanaheimr/MetrologicalCBOR.PY/blob/master/metrological_cbor/_cbor_core.py).
COSE accepts indefinite lengths, keeps map entry order and retains the original
protected bytes. Installing the measurement package is optional.

## Security Notes

For ECDSA, EdDSA, RSA, ML-DSA and ECDH, OpenSSL does the arithmetic with private
keys. It is built to do so in constant time, which Python integers cannot.

There is one exception. `Sign1Options(deterministic=True)` makes ML-DSA signatures
the same bytes each time, also within `ML-DSA-44-Ed25519`. `cryptography` does not
offer that, so Python computes them, and how long that takes may depend on the
private key. Use it for tests and not where an attacker can measure such times.

EdDSA is verified with the equation without the cofactor, which RFC 8032 allows.
A signature whose `R` or public key holds a component of small order can
therefore be refused here and accepted by a library that uses the cofactor. Only
the owner of the key can make such a signature.

## Usage Examples

### 1. Signing and Verifying `COSE_Sign1` (ECDSA / Ed25519)

```python
from vanaheimr_cose import CoseAlgorithm, CoseCurve, CoseKey, CoseSign1, DigestAlgorithm

# Create a P-256 signing key (demo scalar — generate via CSPRNG in [1, n-1] in production)
private_scalar = bytes.fromhex(
    "57C92077664146E876760C9520D054AA93C3AFB04E306705DB6090308507B4D3"
)
key = CoseKey.from_private_scalar(
    CoseCurve.P256,
    private_scalar,
    algorithm=CoseAlgorithm.ES256,
    key_identifier=b"meter-01",
)
thumbprint = key.thumbprint(DigestAlgorithm.SHA256)

# Sign deterministically (RFC 6979) and serialize to CBOR tag 18
signed = CoseSign1.sign(b"Meter reading #42", key)
wire_bytes = signed.to_bytes()

# Parse and verify on the receiving side
parsed = CoseSign1.parse_bytes(wire_bytes)
result = parsed.verify(key.public_key())
assert result.verified, result.reason
assert parsed.payload == b"Meter reading #42"
```

### 2. Post-Quantum (`ML-DSA`) and Hybrid Composite (`ML-DSA-44-Ed25519`)

ML-DSA keys are expanded from a 32-byte seed (`CoseKeyType.AKP`); hybrid `ML-DSA-44-Ed25519` keys take a 64-byte seed (`32-byte ML-DSA-44 seed || 32-byte Ed25519 seed`).

```python
import secrets
from vanaheimr_cose import CoseAlgorithm, CoseKey, CoseSign1

payload = bytes.fromhex("D9ACDC83C48221186E0203")  # 1.10 kWh (Metrological CBOR tag 44252)

# Pure post-quantum signature (FIPS 204 / RFC 9964)
pqc_key = CoseKey.from_akp_seed(
    CoseAlgorithm.ML_DSA_65,
    secrets.token_bytes(32),
    key_identifier=b"meter-pqc-1",
)
pqc_signed = CoseSign1.sign(payload, pqc_key)
assert CoseSign1.parse_bytes(pqc_signed.to_bytes()).verify(pqc_key.public_key()).verified

# Hybrid post-quantum + classical composite signature (RFC 10073)
hybrid_key = CoseKey.from_akp_seed(
    CoseAlgorithm.ML_DSA_44_ED25519,
    secrets.token_bytes(64),
    key_identifier=b"meter-hybrid-1",
)
hybrid_signed = CoseSign1.sign(payload, hybrid_key)
assert CoseSign1.parse_bytes(hybrid_signed.to_bytes()).verify(hybrid_key.public_key()).verified
```

### 3. RFC 9338 v2 Countersignatures

```python
from vanaheimr_cose import CoseAlgorithm, CoseCurve, CoseKey, CoseSign1

meter_key = CoseKey.from_private_scalar(
    CoseCurve.BRAINPOOL_P256R1,
    bytes.fromhex("3B5A2C91E0F47D8216A39B4C0E75D1F8A24680CE13579BDF2468ACE013579BD1"),
    algorithm=CoseAlgorithm.ESB256,
    key_identifier=b"meter",
)
operator_key = CoseKey.from_private_scalar(
    CoseCurve.P384,
    bytes.fromhex(
        "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0"
        "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0"
    ),
    algorithm=CoseAlgorithm.ES384,
    key_identifier=b"operator",
)

# Meter signs the reading; operator countersigns both the payload and the meter's signature
signed = CoseSign1.sign(b"12.345 kWh", meter_key)
countersigned = signed.add_countersignature(operator_key)

received = CoseSign1.parse_bytes(countersigned.to_bytes())
assert received.verify(meter_key.public_key()).verified
assert received.verify_countersignature(received.countersignatures()[0], operator_key.public_key()).verified
```

### 4. Multi-Signer Messages (`COSE_Sign`, Tag 98) with Quorum Policies

```python
import secrets
from vanaheimr_cose import CoseAlgorithm, CoseCurve, CoseKey, CoseSign

k1 = CoseKey.from_private_scalar(
    CoseCurve.P256,
    bytes.fromhex("57C92077664146E876760C9520D054AA93C3AFB04E306705DB6090308507B4D3"),
    algorithm=CoseAlgorithm.ES256,
)
k2 = CoseKey.from_private_scalar(CoseCurve.ED25519, secrets.token_bytes(32), algorithm=CoseAlgorithm.ED25519)
k3 = CoseKey.from_akp_seed(CoseAlgorithm.ML_DSA_44, secrets.token_bytes(32))

msg = CoseSign.sign(b"Firmware release v2.0", k1).add_signature(k2)
received = CoseSign.parse_bytes(msg.to_bytes())

authorized = [k1.public_key(), k2.public_key(), k3.public_key()]
assert received.verify_threshold(authorized, 2).verified
assert not received.verify_all(authorized).verified

rows = received.verify_signatures(authorized)
assert [[cell.verified for cell in row.results] for row in rows] == [
    [True, False, False],
    [False, True, False],
]
```

`verify_signatures` returns immutable rows in wire order. Each row has a
`signature_index` and one result per supplied key, including duplicates.
Each result contains `key_index`, `verified` and `reason`, with no key material.
Indices start at zero. Pass `external_aad_for_signature=lambda sig, i: aad[i]`
to override the common AAD. Exceeding `max_verification_pairs` raises
`CoseError` before the callback runs. Use `verify_threshold` to count distinct signers.

### 5. Symmetric Authentication (`COSE_Mac0`, Tag 17)

```python
import secrets
from vanaheimr_cose import CoseAlgorithm, CoseKey, CoseMac0

mac_key = CoseKey.from_symmetric_key(
    secrets.token_bytes(32),
    algorithm=CoseAlgorithm.HMAC_256_256,
    key_identifier=b"link-key-1",
)

mac = CoseMac0.create(b"Telemetry frame", mac_key)
parsed = CoseMac0.parse_bytes(mac.to_bytes())
assert parsed.verify(mac_key).verified
```

### 6. Authenticated Encryption (`COSE_Encrypt0` & `COSE_Encrypt` with ECDH-ES X25519)

```python
import secrets
from vanaheimr_cose import (
    CoseAlgorithm,
    CoseCurve,
    CoseEncrypt,
    CoseEncrypt0,
    CoseKey,
    CoseRecipient,
    EncryptOptions,
)

plaintext = b"Confidential charging session data"

# Option A: Pre-shared symmetric key (COSE_Encrypt0, AES-256-GCM)
shared_key = CoseKey.from_symmetric_key(secrets.token_bytes(32), algorithm=CoseAlgorithm.A256GCM)
enc0 = CoseEncrypt0.encrypt(plaintext, shared_key, EncryptOptions(iv=secrets.token_bytes(12)))
dec0 = CoseEncrypt0.parse_bytes(enc0.to_bytes()).decrypt(shared_key)
assert dec0.decrypted and dec0.plaintext == plaintext

# Option B: Public-key encryption via ECDH-ES + HKDF-256 on X25519 (COSE_Encrypt)
recipient_priv = CoseKey.from_private_scalar(
    CoseCurve.X25519, secrets.token_bytes(32), key_identifier=b"recipient-1"
)
ephemeral = CoseKey.from_private_scalar(CoseCurve.X25519, secrets.token_bytes(32))

agreed = CoseRecipient.ecdh_direct(
    recipient_priv.public_key(),
    ephemeral,
    CoseAlgorithm.A128GCM,
    CoseAlgorithm.ECDH_ES_HKDF_256,
)
enc = CoseEncrypt.encrypt(
    plaintext,
    agreed.content_key,
    [agreed.recipient],
    EncryptOptions(iv=secrets.token_bytes(12)),
)
dec = CoseEncrypt.parse_bytes(enc.to_bytes()).decrypt(recipient_priv)
assert dec.decrypted and dec.plaintext == plaintext
```

### 7. X.509 Certificate Chains (`x5chain` & `x5t`, RFC 9360)

```python
from vanaheimr_cose import (
    ChainValidationOptions,
    CoseAlgorithm,
    CoseCertificateChain,
    CoseCertificateHash,
    CoseHeaders,
    CoseSign1,
    HeaderLabel,
    UtcTimestamp,
    VerifyOptions,
    X509Certificate,
)

# Parse DER-encoded certificates (strict RFC 5280 DER validation)
leaf = X509Certificate.parse(leaf_der_bytes)
intermediate = X509Certificate.parse(intermediate_der_bytes)
root_anchor = X509Certificate.parse(root_der_bytes)

chain = CoseCertificateChain([leaf, intermediate])
thumbprint = CoseCertificateHash.from_certificate(leaf, CoseAlgorithm.SHA256)

protected = CoseHeaders([
    (HeaderLabel.ALGORITHM, CoseAlgorithm.ES256.id),
    (HeaderLabel.X5_CHAIN, chain.to_cbor()),
    (HeaderLabel.X5_T, thumbprint.to_cbor()),
])

signed = CoseSign1.sign_with_headers(payload, leaf_private_key, protected)

# Atomically verify the COSE signature and validate the X.509 certificate path
parsed = CoseSign1.parse_bytes(signed.to_bytes())
result = parsed.verify_with_certificate_chain(
    [root_anchor],
    VerifyOptions(),
    ChainValidationOptions(at=UtcTimestamp.parse_iso8601("2026-08-15T12:00:00Z")),
)
assert result.verified and result.signer is not None
print("Trusted signer:", result.signer.subject.format_dn())
```

A chain may hold 16 certificates by default. Set `ChainValidationOptions.max_certificates` for another
limit. A trust anchor counts only when the chain includes it. A longer chain
fails before any of its certificates is read. Signatures are checked from the
trust anchor down to the signer.

RFC 9360 section 2 requires the end-entity certificate to be integrity
protected, for example by `x5chain` or `x5t` in the protected header. By default
a certificate that only the unprotected header names is accepted, because the
application may protect it through the external AAD instead, which the library cannot
see. Pass `require_protected_certificate=True` to
`verify_with_certificate_chain` to refuse it. Do so when a trusted CA may
issue certificates without proof of possession of the key. Otherwise somebody on
the path can swap in a certificate for the same key and another name.

In a `COSE_Sign` message every signer carries its own chain, in the header of its
signature. A chain in the header of the message body names no signer and is not
used. A verified chain vouches for one signature. To require several signers,
collect the certified keys and count them with `verify_threshold`, which counts each
key once.

```python
message = CoseSign.parse_bytes(
    CoseSign.sign(payload, meter_key, certificate_chain=meter_chain)
    .add_signature(operator_key, certificate_chain=operator_chain)
    .to_bytes()
)

certified = []
for signature in message.signatures:
    result = message.verify_with_certificate_chain(signature, [root_anchor])
    if result.signer is not None:
        certified.append(result.signer.public_key)

assert message.verify_threshold(certified, 2).verified
```

## Parsing limits

The per-string limit defaults to 16 MiB (16,777,216 bytes). It applies to each
byte string and each UTF-8 text string in the outer CBOR item, including map
keys. Chunks of one indefinite-length string count together. Separate strings
have separate budgets. Zero permits only empty strings. The whole-message
limit remains independent (32 MiB by default).

Decoded inputs use their re-encoded size. Each chunk counts towards the
65,536-item wire budget without adding a nesting level. CBOR depth starts
at zero and cannot exceed 64. The defaults allow 64 signatures, 128 recipients
and eight recipient levels. For multi-key verification, `VerifyOptions`
limits signatures times supplied keys to 4,096 via `max_verification_pairs`.

Pass `CoseParseLimits(max_string_bytes=4096)` as the `limits` argument
to `parse_bytes` or `parse_cbor` on any message or key for a 4 KiB limit.

## Testing

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python -m mypy vanaheimr_cose
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
