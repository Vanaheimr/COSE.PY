# Changelog

## [Unreleased]

- Share the private RFC 8949 reader and writer with MetrologicalCBOR.PY. The wheel
  bundles the core and retains the COSE map, header and indefinite-length rules.
  Invalid negative tag numbers and out-of-range simple values raise `CoseError`.

- A certificate whose `keyUsage` named BIT STRING contains trailing zero bits
  (such as `03 02 06 80` or `03 03 00 80 00`) is refused, as X.690 section
  11.2.2 requires.
- **Security.** ECDSA and ECDH on the EC2 curves now use OpenSSL through
  `cryptography`. The pure-Python arithmetic took longer or shorter depending
  on the private key and the nonce, which could reveal the key to someone who
  measures many signatures. Signatures are the same bytes as before.
- **Security.** Ed25519 and Ed448 now sign and derive public keys with OpenSSL,
  for the same reason. Signatures are the same bytes as before, and
  verification accepts and refuses the same signatures. Ed448 is still verified
  in Python, because OpenSSL accepts Ed448 signatures that this library refuses.
- **Security.** RSA signatures are now computed with OpenSSL, for the same
  reason, also for keys with more than two primes. Signatures are the same bytes
  as before. A key whose CRT values are wrong but whose `d` is right now signs
  correctly instead of raising `CoseError`. A key with a `d` that is not smaller
  than the modulus is refused, and so is a multi-prime key with a wrong `d`.
- **Changed.** ML-DSA and `ML-DSA-44-Ed25519` now use OpenSSL to sign, to verify
  and to derive public keys. Signing the same content twice gives two different
  signatures, as FIPS 204 recommends. Set the new `Sign1Options.deterministic` for
  the same bytes as before. Python still computes those. Verification accepts and
  refuses the same signatures.
- **Dependency.** `cryptography` 51.0 or newer is required, up from 41.0. It is
  the first release with `brainpoolP320r1`.
- `ecdsa_sign` and `ecdsa_verify` refuse a hash that is not 32, 48 or 64 bytes
  long. No COSE algorithm uses another length.
- **Security.** `repr` and `str` of `CoseKey`, `RsaPrivateKey` and
  `RsaOtherPrime` printed the private key, which could end up in a log. Secret
  values now appear as `<redacted>` or are left out. Of an unknown key
  parameter only the label is shown.
- Added `require_protected_certificate` to both `verify_with_certificate_chain` methods.
  It refuses a signer whose protected header holds neither `x5chain` nor `x5t`,
  as RFC 9360 section 2 asks for. The default still accepts such a message.
- Added `CoseSign.verify_with_certificate_chain`, which checks one signature
  against the `x5chain` of its signer. `CoseSign.sign` and `add_signature`
  write a chain given as `certificate_chain`. `CoseSignature` offers
  `certificate_chain()` and `certificate_thumbprint()`.
- Added `max_certificates` to the chain validation options. It limits the certificates
  in an `x5chain` and defaults to 16. Raise it explicitly for longer chains.
- **Security.** An untrusted `x5chain` could hold thousands of certificates, and
  validation checked every signature before looking for a trust anchor. One
  1 MiB message blocked `verify_with_certificate_chain` for seconds.
  Chains above `max_certificates` now fail before any signature check, and
  signatures are checked from the trust anchor down. When a chain has several
  defects, the reported reason can differ. Apart from chains above the limit,
  the verdict is the same.

- Added `CoseSign.verify_signatures`, `SignatureVerification` and
  `KeyVerification` for ordered per-key results and per-signature AAD.
  The pair budget is checked before invoking the AAD callback.

- Added `max_string_bytes` (16 MiB by default) for byte strings, UTF-8 text
  and map keys in wire and decoded input. Indefinite strings count their
  chunks together and require definite chunks of the same type.
- Enforced message size, depth and item budgets on decoded messages and keys.
  The maximum configurable CBOR depth is 64.
- Added `VerifyOptions.max_verification_pairs` (4,096 by default) to
  `verify_all` and `verify_threshold`. The budget counts all supplied keys
  and signatures before filtering duplicates.
- Invalid parse limits now raise `CoseError` when options are constructed.
