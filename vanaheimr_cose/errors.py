# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Error and verification outcome types for Vanaheimr COSE."""

from __future__ import annotations

from dataclasses import dataclass


class CoseError(Exception):
    """Error raised while constructing, parsing, or encoding a COSE structure or X.509 certificate."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Verification:
    """Outcome of verifying a signature, MAC, or certificate chain."""

    verified: bool
    reason: str | None = None

    @staticmethod
    def ok() -> Verification:
        return Verification(True, None)

    @staticmethod
    def fail(reason: str) -> Verification:
        return Verification(False, reason)


@dataclass(frozen=True)
class Decryption:
    """Outcome of decrypting a COSE_Encrypt0 or COSE_Encrypt message."""

    decrypted: bool
    plaintext: bytes | None = None
    reason: str | None = None

    @staticmethod
    def ok(plaintext: bytes) -> Decryption:
        return Decryption(True, plaintext, None)

    @staticmethod
    def fail(reason: str) -> Decryption:
        return Decryption(False, None, reason)
