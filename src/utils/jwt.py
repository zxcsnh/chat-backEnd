"""Minimal JWT (HS256) utilities without external dependencies.
Base64url per RFC7515/7519, supports 'exp' claim.
Env:
  JWT_SECRET: HMAC secret (required for verification/issuing; default dev secret).
  JWT_EXPIRE_MINUTES: default expiration minutes (int), default 60.
"""

from __future__ import annotations

import os
import hmac
import json
import time
import base64
import hashlib
from typing import Any, Dict, Optional

ALG = "HS256"
_DEFAULT_SECRET = os.getenv("JWT_SECRET", "dev-secret-change-me")
_DEFAULT_EXPIRE_MIN = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def encode(
    payload: Dict[str, Any],
    *,
    secret: Optional[str] = None,
    exp_minutes: Optional[int] = None,
) -> str:
    secret = (secret or _DEFAULT_SECRET).encode("utf-8")
    header = {"alg": ALG, "typ": "JWT"}
    payload = dict(payload)
    if exp_minutes is None:
        exp_minutes = _DEFAULT_EXPIRE_MIN
    if exp_minutes:
        payload.setdefault("exp", int(time.time()) + exp_minutes * 60)
    header_b64 = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=False).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_and_verify(token: str, *, secret: Optional[str] = None) -> Dict[str, Any]:
    secret = (secret or _DEFAULT_SECRET).encode("utf-8")
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
    except ValueError:
        raise ValueError("invalid token format")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    try:
        got_sig = _b64url_decode(sig_b64)
    except Exception as e:
        raise ValueError("invalid signature encoding") from e
    if not hmac.compare_digest(expected_sig, got_sig):
        raise ValueError("signature mismatch")
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as e:
        raise ValueError("invalid payload") from e
    exp = payload.get("exp")
    if exp is not None and int(time.time()) > int(exp):
        raise ValueError("token expired")
    return payload


__all__ = ["encode", "decode_and_verify"]
