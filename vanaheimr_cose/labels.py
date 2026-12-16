# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.PY>
# SPDX-License-Identifier: Apache-2.0

"""Registered COSE header and key parameter labels (RFC 9052, 9053, 9338, 9360, 8230, 9964)."""

from __future__ import annotations

from typing import Any


class HeaderLabel:
    """Registered COSE header parameter integer labels."""

    ALGORITHM = 1
    CRITICAL = 2
    CONTENT_TYPE = 3
    KEY_IDENTIFIER = 4
    IV = 5
    PARTIAL_IV = 6
    COUNTER_SIGNATURE = 7
    COUNTER_SIGNATURE_V2 = 11
    X5_BAG = 32
    X5_CHAIN = 33
    X5_T = 34
    X5_U = 35

    # ECDH recipient header parameters (RFC 9053 §6.3, §5.2)
    EPHEMERAL_KEY = -1
    STATIC_KEY = -2
    STATIC_KEY_ID = -3
    SALT = -20
    PARTY_U_IDENTITY = -21
    PARTY_U_NONCE = -22
    PARTY_U_OTHER = -23
    PARTY_V_IDENTITY = -24
    PARTY_V_NONCE = -25
    PARTY_V_OTHER = -26


class KeyLabel:
    """Registered COSE key parameter integer labels."""

    KEY_TYPE = 1
    KEY_IDENTIFIER = 2
    ALGORITHM = 3
    KEY_OPERATIONS = 4

    # EC2 and OKP
    CURVE = -1
    X = -2
    Y = -3
    D = -4

    # AKP (RFC 9964)
    PUB = -1
    PRIV = -2

    # Symmetric (RFC 9053 §7.3)
    K = -1

    # RSA (RFC 8230 §4)
    N = -1
    E = -2
    RSA_D = -3
    P = -4
    Q = -5
    DP = -6
    DQ = -7
    Q_INV = -8
    OTHER = -9
    R_I = -10
    D_I = -11
    T_I = -12


_INTRINSICALLY_UNDERSTOOD: frozenset[int] = frozenset({
    HeaderLabel.ALGORITHM,
    HeaderLabel.CRITICAL,
    HeaderLabel.CONTENT_TYPE,
    HeaderLabel.KEY_IDENTIFIER,
    HeaderLabel.IV,
    HeaderLabel.COUNTER_SIGNATURE,
    HeaderLabel.COUNTER_SIGNATURE_V2,
})

_HEADER_NAMES: dict[int, str] = {
    HeaderLabel.ALGORITHM: "alg (1)",
    HeaderLabel.CRITICAL: "crit (2)",
    HeaderLabel.CONTENT_TYPE: "content type (3)",
    HeaderLabel.KEY_IDENTIFIER: "kid (4)",
    HeaderLabel.IV: "IV (5)",
    HeaderLabel.PARTIAL_IV: "Partial IV (6)",
    HeaderLabel.COUNTER_SIGNATURE: "counter signature (7)",
    HeaderLabel.COUNTER_SIGNATURE_V2: "countersign (11)",
    HeaderLabel.X5_BAG: "x5bag (32)",
    HeaderLabel.X5_CHAIN: "x5chain (33)",
    HeaderLabel.X5_T: "x5t (34)",
    HeaderLabel.X5_U: "x5u (35)",
}


def same_label(left: Any, right: Any) -> bool:
    """True when two COSE header/key labels represent the same int or str label."""
    if type(left) is int and type(right) is int:
        return left == right
    if type(left) is str and type(right) is str:
        return left == right
    return False


def is_understood(label: Any) -> bool:
    """Whether this library intrinsically understands `label` for RFC 9052 §3.1 `crit` checks.

    Note: `x5chain` (33) and `x5t` (34) are intentionally NOT in this set; they become
    understood only when verifying via `verify_with_certificate_chain`.
    """
    return type(label) is int and label in _INTRINSICALLY_UNDERSTOOD


def header_label_name(label: Any) -> str:
    if type(label) is int:
        return _HEADER_NAMES.get(label, str(label))
    if type(label) is str:
        return label
    return repr(label)
