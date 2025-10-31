from __future__ import annotations

from typing import Tuple, Optional, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives import hashes

PRIV_PEM = """-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDsYWmVBtWeYgQNyEy3
4jnQAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQYQNIwZ8q4RAZ6Viv
ERUDrASBkJHceHyTz03p5lpLEpAlWbeTPmJ3btHW73Yar86imcCrA4oe4SfMlXuV
3emVBdgkzH5YNJp/+tmOdO9LT5q37dZ5YkrxDuEsaHgxL8s9fnBHZ/ytD2kklmEi
qwxy/NBg2/4nD8faQOz1bZpfOdtaj6AX4VaWm8EWDfdylSjdGjZ7QERAz/BV/sHn
vUvINoCa4Q==
-----END ENCRYPTED PRIVATE KEY----""".encode(
    "utf-8"
)

PUB_PEM = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnlJRz7cQte4pEcMMce3bQwsi+ldV
E1i6RujrutBHF7WEj9mvJJzDgM6Szn1qsIG3BREM9k8G+5isIvphVTKfmw==
-----END PUBLIC KEY-----""".encode(
    "utf-8"
)

# ---------------------------------------------------------------------------
# RSA 工具集（签名/验签，默认 PSS + SHA256）
# ---------------------------------------------------------------------------


def generate_rsa_keypair(
    key_size: int = 2048, public_exponent: int = 65537
) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """生成 RSA 私钥与公钥对象。"""
    priv = rsa.generate_private_key(public_exponent=public_exponent, key_size=key_size)
    pub = priv.public_key()
    return priv, pub


def rsa_private_key_to_pem(
    private_key: rsa.RSAPrivateKey, password: Optional[Union[str, bytes]] = None
) -> bytes:
    """将 RSA 私钥序列化为 PKCS8-PEM；可选密码加密。"""
    if isinstance(password, str):
        password = password.encode("utf-8")
    encryption_algo = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algo,
    )


def rsa_public_key_to_pem(public_key: rsa.RSAPublicKey) -> bytes:
    """将 RSA 公钥序列化为 SubjectPublicKeyInfo-PEM。"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_rsa_private_key(
    pem: Union[str, bytes], password: Optional[Union[str, bytes]] = None
) -> rsa.RSAPrivateKey:
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    if isinstance(password, str):
        password = password.encode("utf-8")
    key = serialization.load_pem_private_key(pem, password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("PEM is not an RSA private key")
    return key


def load_rsa_public_key(pem: Union[str, bytes]) -> rsa.RSAPublicKey:
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("PEM is not an RSA public key")
    return key


def rsa_sign(
    private_key: rsa.RSAPrivateKey, message: bytes, *, use_pss: bool = True
) -> bytes:
    """用 RSA 私钥签名（默认 PSS+SHA256；可切换 PKCS1v15）。"""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    message = bytes(message)
    if use_pss:
        pad = padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        )
    else:
        pad = padding.PKCS1v15()
    return private_key.sign(message, pad, hashes.SHA256())


def rsa_verify(
    public_key: rsa.RSAPublicKey,
    message: bytes,
    signature: bytes,
    *,
    use_pss: bool = True,
) -> bool:
    if not isinstance(message, (bytes, bytearray)):
        return False
    message = bytes(message)
    if use_pss:
        pad = padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        )
    else:
        pad = padding.PKCS1v15()
    try:
        public_key.verify(signature, message, pad, hashes.SHA256())
        return True
    except Exception:
        return False


def rsa_sign_with_pem(
    private_key_pem: Union[str, bytes],
    message: bytes,
    *,
    password: Optional[Union[str, bytes]] = None,
    use_pss: bool = True,
) -> bytes:
    priv = load_rsa_private_key(private_key_pem, password=password)
    return rsa_sign(priv, message, use_pss=use_pss)


def rsa_verify_with_pem(
    public_key_pem: Union[str, bytes],
    message: bytes,
    signature: bytes,
    *,
    use_pss: bool = True,
) -> bool:
    pub = load_rsa_public_key(public_key_pem)
    return rsa_verify(pub, message, signature, use_pss=use_pss)


# ---------------------------------------------------------------------------
# ECDSA（EC）工具集：默认曲线 P-256，签名算法 ECDSA + SHA256
# ---------------------------------------------------------------------------


def _curve_from_name(name: str) -> ec.EllipticCurve:
    n = (name or "").replace("_", "-").lower()
    if n in ("p-256", "secp256r1", "prime256v1"):
        return ec.SECP256R1()
    if n in ("p-384", "secp384r1"):
        return ec.SECP384R1()
    if n in ("p-521", "secp521r1"):
        return ec.SECP521R1()
    raise ValueError("unsupported curve name")


def _hash_from_name(name: Optional[str]) -> hashes.HashAlgorithm:
    n = (name or "sha256").lower()
    if n in ("sha256", "sha-256"):
        return hashes.SHA256()
    if n in ("sha384", "sha-384"):
        return hashes.SHA384()
    if n in ("sha512", "sha-512"):
        return hashes.SHA512()
    raise ValueError("unsupported hash algorithm")


def generate_ecdsa_keypair(
    curve: str = "P-256",
) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """生成 ECDSA 私钥/公钥；curve: P-256/P-384/P-521 或 secp256r1 等别名。"""
    c = _curve_from_name(curve)
    priv = ec.generate_private_key(c)
    return priv, priv.public_key()


def ecdsa_private_key_to_pem(
    private_key: ec.EllipticCurvePrivateKey,
    password: Optional[Union[str, bytes]] = None,
) -> bytes:
    if isinstance(password, str):
        password = password.encode("utf-8")
    encryption_algo = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algo,
    )


def ecdsa_public_key_to_pem(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_ecdsa_private_key(
    pem: Union[str, bytes], password: Optional[Union[str, bytes]] = None
) -> ec.EllipticCurvePrivateKey:
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    if isinstance(password, str):
        password = password.encode("utf-8")
    key = serialization.load_pem_private_key(pem, password=password)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError("PEM is not an EC private key")
    return key


def load_ecdsa_public_key(pem: Union[str, bytes]) -> ec.EllipticCurvePublicKey:
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise TypeError("PEM is not an EC public key")
    return key


def ecdsa_sign(
    private_key: ec.EllipticCurvePrivateKey,
    message: bytes,
    *,
    hash_name: str = "sha256",
) -> bytes:
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    digest = _hash_from_name(hash_name)
    return private_key.sign(bytes(message), ec.ECDSA(digest))


def ecdsa_verify(
    public_key: ec.EllipticCurvePublicKey,
    message: bytes,
    signature: bytes,
    *,
    hash_name: str = "sha256",
) -> bool:
    if not isinstance(message, (bytes, bytearray)):
        return False
    digest = _hash_from_name(hash_name)
    try:
        public_key.verify(signature, bytes(message), ec.ECDSA(digest))
        return True
    except Exception:
        return False


def ecdsa_sign_with_pem(
    private_key_pem: Union[str, bytes],
    message: bytes,
    *,
    password: Optional[Union[str, bytes]] = None,
    hash_name: str = "sha256",
) -> bytes:
    priv = load_ecdsa_private_key(private_key_pem, password=password)
    return ecdsa_sign(priv, message, hash_name=hash_name)


def ecdsa_verify_with_pem(
    public_key_pem: Union[str, bytes],
    message: bytes,
    signature: bytes,
    *,
    hash_name: str = "sha256",
) -> bool:
    pub = load_ecdsa_public_key(public_key_pem)
    return ecdsa_verify(pub, message, signature, hash_name=hash_name)


if __name__ == "__main__":
    # 示例：生成 ECDSA 密钥对并序列化
    priv, pub = generate_ecdsa_keypair()
    priv_pem = ecdsa_private_key_to_pem(priv, password="priv_secret")
    pub_pem = ecdsa_public_key_to_pem(pub)
    print(priv_pem.decode("utf-8"))
    print()
    print(pub_pem.decode("utf-8"))
    # msg = 'hello world'
    # signature = rsa_sign_with_pem(PRIV_PEM, msg.encode("utf-8"), password="priv_secret")
    # print("Signature:", signature.hex())
    # is_valid = rsa_verify_with_pem(PUB_PEM, msg.encode("utf-8"), signature)
    # print("Is valid:", is_valid)
