"""
密码哈希与校验工具（使用 cryptography PBKDF2-HMAC-SHA256）。

存储格式：
    pbkdf2_sha256$<iterations>$<salt_b64>$<dk_b64>

注意：
    - salt 使用 16 字节随机数；可根据需要提升到 32 字节。
    - iterations 可依据性能再调优（默认 120_000）。
    - verify_password 在登录/鉴权时使用。
"""
from __future__ import annotations

import os
import base64
from typing import Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import hmac

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = int(os.getenv("PASSWORD_HASH_ITERATIONS", "120000"))
SALT_LEN = 16  # 可调
DK_LEN = 32    # 256-bit


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(data: str) -> bytes:
    padding = '=' * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> str:
    if not password:
        raise ValueError("password empty")
    salt = os.urandom(SALT_LEN)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=DK_LEN,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    dk = kdf.derive(password.encode("utf-8"))
    return f"{ALGORITHM}${iterations}${_b64e(salt)}${_b64e(dk)}"


def _parse(stored: str) -> Tuple[str, int, bytes, bytes]:
    try:
        algo, iter_s, salt_b64, dk_b64 = stored.split("$")
        return algo, int(iter_s), _b64d(salt_b64), _b64d(dk_b64)
    except Exception as e:  # pragma: no cover
        raise ValueError("invalid stored password hash format") from e


def verify_password(password: str, stored: str) -> bool:
    algo, iterations, salt, dk_stored = _parse(stored)
    if algo != ALGORITHM:
        return False
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=len(dk_stored),
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    try:
        dk_new = kdf.derive(password.encode("utf-8"))
    except Exception:
        return False
    # 常量时间比较
    return hmac.compare_digest(dk_new, dk_stored)

__all__ = ["hash_password", "verify_password"]
