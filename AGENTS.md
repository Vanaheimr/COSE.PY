# Working on COSE.PY

These instructions apply to the whole repository. Read the
[security notes](README.md#security-notes) before you touch cryptography. Use
English for code, comments, documentation and commit messages.

## Find the right module

| Area | Modules in `vanaheimr_cose/` |
| --- | --- |
| Signed messages | `sign1.py` (one signer), `sign.py` (several signers), `signature.py` |
| MAC and encryption | `mac0.py`, `mac.py`, `encrypt.py`, `recipient.py`, `aead.py`, `ecdh.py` |
| Keys, headers and algorithms | `key.py`, `headers.py`, `labels.py`, `algorithm.py`, `curve.py` |
| Signature algorithms | `ecdsa.py`, `eddsa.py`, `rsa.py`, `mldsa.py`, `composite.py` |
| CBOR and parsing limits | `cbor_bridge.py` |
| Certificates | `asn1.py` (strict DER), `x509.py`, `x5chain.py` (path validation) |
| Errors and results | `errors.py` |

`__init__.py` defines the public API. The package reads CBOR itself and does
not depend on MetrologicalCBOR.PY.

## Rules to keep

- Do arithmetic with private keys and nonces in OpenSSL through `cryptography`.
  Python integers take longer or shorter depending on their value. The only
  exception is `Sign1Options(deterministic=True)` for ML-DSA, and the README
  warns about it. Do not add another.
- Some checks are stricter than those of OpenSSL and are therefore done in
  Python, for example the verification of Ed448. Do not replace them with a
  library call without comparing what both accept.
- Keep the protected header bytes exactly as received. `h''` and `h'A0'` are
  different on the wire, and header maps are not re-sorted. Use
  `encode_deterministic` only for thumbprints and payload canonicalization.
- Malformed input raises `CoseError`. Exceptions from `cryptography` or from
  Python itself must not escape. A signature that does not verify returns
  `Verification.fail(reason)`. A failed decryption returns no plaintext.
- Check key type, curve, `alg`, `key_ops` and `crit` at every entry point.
- Keep the limits of `CoseParseLimits` and test them at the boundary and one
  beyond it. New fields go to the end.
- Never put private key values into `repr`, messages or logs. See
  `tests/test_key_repr.py`.
- Do not loosen or tighten what is accepted without a test on both sides of the
  boundary. COSE.NET, COSE.TS and COSE.RS follow the same rules, and
  [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests)
  compares all four.

## Build and test

You need Python 3.10 or newer. `cryptography` 51.0 or newer is the only
dependency at run time.

```sh
python -m pip install -e ".[test]" build mypy
python -m unittest discover -s tests -v
python -m mypy vanaheimr_cose
python -m build
```

- Run one file with `python -m unittest discover -s tests -p test_ecdsa.py -v`.
- Tests use `unittest`. CI runs them on every supported Python version and
  once more against the installed wheel, so they must not import other files
  of the checkout.
- `mypy` must stay clean. The package ships type hints (`py.typed`).
- Do not edit or commit `build/`, `dist/` or `*.egg-info`.

## Prepare the change

- Add a test that fails without the change. A new refusal also needs a case
  that is still accepted. Prefer published vectors to values made by this library.
- New files start with the three-line SPDX header of the existing ones.
- Describe visible changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md)
  and update [README.md](README.md) if an example or a security note is affected.
- The version is in `vanaheimr_cose/_version.py`. Leave it to the maintainer.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
