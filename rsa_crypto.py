#!/usr/bin/env python3
"""
RSA helpers
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path


CONSOLE_CERT_SIZE = 0x1A8
SHA1_DIGESTINFO_PREFIX = bytes.fromhex("3021300906052b0e03021a05000414")


@dataclass(frozen=True)
class RsaPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qi: int


def _read_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ValueError("Truncated DER length")

    first = data[pos]
    pos += 1

    if first < 0x80:
        return first, pos

    n = first & 0x7F
    if n == 0 or n > 4:
        raise ValueError("Unsupported DER length")
    if pos + n > len(data):
        raise ValueError("Truncated DER length")

    return int.from_bytes(data[pos:pos + n], "big"), pos + n


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("Truncated DER")

    tag = data[pos]
    length, body_pos = _read_len(data, pos + 1)
    end = body_pos + length

    if end > len(data):
        raise ValueError("Truncated DER value")

    return tag, data[body_pos:end], end


def _seq_children(seq_body: bytes) -> list[tuple[int, bytes]]:
    pos = 0
    out: list[tuple[int, bytes]] = []

    while pos < len(seq_body):
        tag, body, pos = _read_tlv(seq_body, pos)
        out.append((tag, body))

    return out


def _der_int(body: bytes) -> int:
    if not body:
        raise ValueError("Empty DER INTEGER")

    if body[0] == 0:
        body = body[1:]

    return int.from_bytes(body, "big")


def load_pkcs8_rsa_private(path: Path) -> RsaPrivateKey:
    """Load an unencrypted PKCS#8 RSA private key."""
    text = path.read_text(encoding="ascii")
    begin = "-----BEGIN PRIVATE KEY-----"
    end = "-----END PRIVATE KEY-----"

    if begin not in text or end not in text:
        raise ValueError(
            f"{path.name}: expected unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY)"
        )

    b64 = "".join(text.split(begin, 1)[1].split(end, 1)[0].split())

    try:
        der = base64.b64decode(b64, validate=True)
    except Exception as ex:
        raise ValueError(f"{path.name}: invalid PEM base64") from ex

    tag, top, final = _read_tlv(der, 0)
    if tag != 0x30 or final != len(der):
        raise ValueError(f"{path.name}: invalid PKCS#8 top-level SEQUENCE")

    kids = _seq_children(top)
    if len(kids) < 3 or kids[2][0] != 0x04:
        raise ValueError(f"{path.name}: invalid PKCS#8 structure")

    inner_der = kids[2][1]
    tag, inner, final = _read_tlv(inner_der, 0)
    if tag != 0x30 or final != len(inner_der):
        raise ValueError(f"{path.name}: invalid RSA private-key SEQUENCE")

    ints = _seq_children(inner)
    if len(ints) < 9 or any(tag != 0x02 for tag, _ in ints[:9]):
        raise ValueError(f"{path.name}: invalid PKCS#1 RSA private key")

    vals = [_der_int(body) for _, body in ints[:9]]
    _, n, e, d, p, q, dp, dq, qi = vals

    if p * q != n:
        raise ValueError(f"{path.name}: private-key factors do not match modulus")
    if dp != d % (p - 1) or dq != d % (q - 1):
        raise ValueError(f"{path.name}: private-key CRT exponents are inconsistent")
    if qi != pow(q, -1, p):
        raise ValueError(f"{path.name}: private-key CRT coefficient is inconsistent")

    return RsaPrivateKey(
        n=n,
        e=e,
        d=d,
        p=p,
        q=q,
        dp=dp,
        dq=dq,
        qi=qi,
    )


def xbox_qword_bignum_to_int(blob: bytes) -> int:
    """Decode an Xbox RSA bignum stored in reverse 64-bit-QWORD order."""
    if len(blob) % 8:
        raise ValueError("Xbox bignum length must be divisible by 8")

    normal = b"".join(
        blob[i:i + 8]
        for i in range(len(blob) - 8, -1, -8)
    )
    return int.from_bytes(normal, "big")


def console_cert_public_key(cert: bytes) -> tuple[int, int]:
    """Extract the RSA-1024 public key embedded in a console certificate."""
    if len(cert) != CONSOLE_CERT_SIZE:
        raise ValueError(
            f"console-cert.bin must be exactly 0x{CONSOLE_CERT_SIZE:X} bytes"
        )

    e = int.from_bytes(cert[0x24:0x28], "big")
    n = xbox_qword_bignum_to_int(cert[0x28:0xA8])
    return n, e


def emsa_pkcs1_v1_5_sha1(payload: bytes, modulus_len: int = 128) -> bytes:
    digest_info = SHA1_DIGESTINFO_PREFIX + hashlib.sha1(payload).digest()
    ps_len = modulus_len - len(digest_info) - 3

    if ps_len < 8:
        raise ValueError("RSA modulus too short")

    return b"\x00\x01" + (b"\xFF" * ps_len) + b"\x00" + digest_info


def sign_stored_sha1(payload: bytes, key: RsaPrivateKey) -> bytes:
    """
    Sign payload with RSA PKCS#1 v1.5 / SHA-1 and return Xbox stored bytes.

    The legacy USB config stores the normal RSA signature byte sequence reversed.
    """
    k = (key.n.bit_length() + 7) // 8
    em = emsa_pkcs1_v1_5_sha1(payload, k)
    normal_sig = pow(
        int.from_bytes(em, "big"),
        key.d,
        key.n,
    ).to_bytes(k, "big")
    return normal_sig[::-1]


def verify_stored_sha1(
    payload: bytes,
    stored_signature: bytes,
    n: int,
    e: int,
) -> bool:
    # Legacy configuration signatures use RSA-1024 exclusively.
    if n.bit_length() != 1024 or n % 2 == 0:
        return False
    if not (3 <= e < n) or e % 2 == 0:
        return False

    k = 128
    if len(stored_signature) != k:
        return False

    # The RSA signature representative must be in [0, n - 1].
    signature = int.from_bytes(stored_signature, "little")
    if signature >= n:
        return False

    recovered = pow(signature, e, n).to_bytes(k, "big")

    return recovered == emsa_pkcs1_v1_5_sha1(payload, k)
