#!/usr/bin/env python3
"""
Zero-dependency Python 3 stdlib SDK for Portico Portal BFF HMAC-SHA-256 v1
request authentication and trusted identity header parsing.

Intended for polyglot Python vertical slices proxied behind the Portico Axum BFF
(`/mfe/<slice_id>/*`). Uses only Python standard library modules (`dataclasses`,
`hashlib`, `hmac`, `os`, `time`, `typing`).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import time
from typing import Dict, Mapping, Optional, Union

DEFAULT_BFF_SIGNING_SECRET = "portico-portal-topology-2-5-hmac-secret-v1"
BFF_MAX_SKEW_SECS = 300

SecretLike = Union[bytes, bytearray, str]

__all__ = [
    "DEFAULT_BFF_SIGNING_SECRET",
    "BFF_MAX_SKEW_SECS",
    "PorticoIdentity",
    "bff_signing_secret",
    "bff_signature_required",
    "canonical_bff_message",
    "sign_bff_headers",
    "verify_bff_signature",
    "parse_portico_identity",
]


@dataclass(frozen=True)
class PorticoIdentity:
    """Trusted identity & Cedar authorization context injected by the Portico BFF."""

    principal: str
    display_name: str
    role: str
    rls_venue: str
    can_write: bool
    actor: str = ""
    subject: str = ""
    delegation: str = ""

    @property
    def role_badge(self) -> str:
        return self.role


def bff_signing_secret() -> bytes:
    """Returns the configured BFF HMAC signing secret as UTF-8 bytes."""
    raw = os.environ.get("PORTICO_BFF_SIGNING_SECRET", "").strip()
    return (raw or DEFAULT_BFF_SIGNING_SECRET).encode("utf-8")


def bff_signature_required() -> bool:
    """Returns True unless `PORTICO_VERIFY_BFF_SIGNATURE` explicitly disables verification."""
    raw = os.environ.get("PORTICO_VERIFY_BFF_SIGNATURE", "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _coerce_secret(secret: Optional[SecretLike]) -> bytes:
    if secret is None:
        return bff_signing_secret()
    if isinstance(secret, str):
        return secret.encode("utf-8")
    return bytes(secret)


def _header_ci_opt(headers: Mapping[str, str], name: str) -> Optional[str]:
    val = headers.get(name)
    if val is not None:
        return str(val).strip()
    lower = name.lower()
    for k, v in headers.items():
        if k.lower() == lower:
            return str(v).strip()
    return None


def _header_ci(headers: Mapping[str, str], name: str) -> str:
    val = _header_ci_opt(headers, name)
    return "" if val is None else val


def canonical_bff_message(
    *,
    timestamp: int,
    method: str,
    path: str,
    headers: Mapping[str, str],
) -> str:
    """Builds the canonical newline-delimited Portico BFF HMAC v1 signing payload."""
    path_only = path.split("?", 1)[0] or "/"
    can_write = "true" if _header_ci(headers, "X-Portico-Can-Write").lower() == "true" else "false"
    return "\n".join(
        [
            "v1",
            str(int(timestamp)),
            method.strip().upper(),
            path_only,
            _header_ci(headers, "X-Portico-Principal"),
            _header_ci(headers, "X-Portico-Display-Name"),
            _header_ci(headers, "X-Portico-Role"),
            _header_ci(headers, "X-Portico-Rls-Venue"),
            can_write,
            _header_ci(headers, "X-Portico-Actor"),
            _header_ci(headers, "X-Portico-Subject"),
            _header_ci(headers, "X-Portico-Delegation"),
        ]
    )


def sign_bff_headers(
    method: str,
    path: str,
    headers: Mapping[str, str],
    *,
    timestamp: Optional[int] = None,
    secret: Optional[SecretLike] = None,
) -> Dict[str, str]:
    """Signs a copy of `headers` with `X-Portico-Timestamp` and `X-Portico-Signature` (HMAC-SHA-256 v1)."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    key = _coerce_secret(secret)
    out = dict(headers)
    msg = canonical_bff_message(timestamp=ts, method=method, path=path, headers=out)
    digest = hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()
    out["X-Portico-Timestamp"] = str(ts)
    out["X-Portico-Signature"] = f"v1={digest}"
    return out


def verify_bff_signature(
    method: str,
    path: str,
    headers: Mapping[str, str],
    *,
    now_unix: Optional[int] = None,
    secret: Optional[SecretLike] = None,
) -> Optional[str]:
    """Returns `None` when the BFF HMAC signature is valid, or an error diagnostic string."""
    if not bff_signature_required():
        return None
    ts_raw = _header_ci(headers, "X-Portico-Timestamp")
    sig_raw = _header_ci(headers, "X-Portico-Signature")
    if not ts_raw or not sig_raw:
        return "missing X-Portico-Timestamp or X-Portico-Signature header (direct-to-slice bypass blocked)"
    try:
        presented = int(ts_raw)
    except ValueError:
        return f"invalid X-Portico-Timestamp header '{ts_raw}'"
    now = int(time.time()) if now_unix is None else int(now_unix)
    if abs(now - presented) > BFF_MAX_SKEW_SECS:
        return f"X-Portico-Timestamp {presented} outside +/-{BFF_MAX_SKEW_SECS}s window"
    if not sig_raw.startswith("v1="):
        return "X-Portico-Signature must use 'v1=' prefix"
    key = _coerce_secret(secret)
    msg = canonical_bff_message(timestamp=presented, method=method, path=path, headers=headers)
    expected = "v1=" + hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_raw):
        return "X-Portico-Signature HMAC-SHA-256 mismatch (header tampering detected)"
    return None


def parse_portico_identity(headers: Mapping[str, str]) -> PorticoIdentity:
    """Parses trusted `X-Portico-*` identity and delegation headers case-insensitively."""
    principal = _header_ci(headers, "X-Portico-Principal") or "anonymous"
    display_name = _header_ci(headers, "X-Portico-Display-Name") or principal
    role = _header_ci(headers, "X-Portico-Role") or "Data Owner"
    rls_venue = _header_ci(headers, "X-Portico-Rls-Venue")
    can_write_raw = _header_ci_opt(headers, "X-Portico-Can-Write")
    can_write = True if can_write_raw is None else (can_write_raw.lower() == "true")
    actor = _header_ci(headers, "X-Portico-Actor")
    subject = _header_ci(headers, "X-Portico-Subject")
    delegation = _header_ci(headers, "X-Portico-Delegation")
    return PorticoIdentity(
        principal=principal,
        display_name=display_name,
        role=role,
        rls_venue=rls_venue,
        can_write=can_write,
        actor=actor,
        subject=subject,
        delegation=delegation,
    )
