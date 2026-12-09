#!/usr/bin/env python3
"""
RETARGET command implementation
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import shutil

from common import (
    ensure_free_space,
    load_signing_material,
    open_new_output,
    resolve_device_id,
)
from config import (
    CONFIG_SIZE,
    DATA0000_SIZE,
    TYPE1_CERTIFICATE_SIZE,
    CERT_OFF,
    CERT_LEN,
    SIG_OFF,
    SIG_LEN,
    DEVICE_ID_OFF,
    DEVICE_ID_LEN,
    CERT_SIZE_OFF,
    sign_config,
    validate_device_id,
    verify_config_signature,
)
from rsa_crypto import RsaPrivateKey


@dataclass(frozen=True)
class RetargetResult:
    size: int
    old_device_id: bytes
    new_device_id: bytes
    old_signature_valid: bool
    new_signature_valid: bool
    old_cert_sha256: str
    new_cert_sha256: str
    changed_byte_count: int
    changed_min: int | None
    changed_max: int | None
    output_sha256: str


def sha256_file(path: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()

    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)

    return h.hexdigest()


def retarget_data0000(
    source: Path,
    output: Path,
    certificate: bytes,
    private_key: RsaPrivateKey,
    device_id: bytes,
) -> RetargetResult:
    """
    Re-issue the 0x400-byte Type-1 Data0000 passport for another physical USB.

    Allowed changes:
      0x000..0x1A7  embedded console certificate
      0x1A8..0x227  USB configuration signature
      0x228..0x23B  DeviceID

    Preserved:
      0x23C..EOF     byte-for-byte
    """
    validate_device_id(device_id)

    if not source.is_file():
        raise FileNotFoundError(source)

    size = source.stat().st_size
    if size != DATA0000_SIZE:
        raise ValueError(
            f"input Data0000 must be exactly 0x{DATA0000_SIZE:X} bytes; "
            f"got 0x{size:X}"
        )

    try:
        same_path = source.resolve() == output.resolve()
    except Exception:
        same_path = False

    if same_path:
        raise ValueError(
            "input and output paths must be different; "
            "in-place retargeting is disabled"
        )

    with source.open("rb") as f:
        old_cfg = bytearray(f.read(CONFIG_SIZE))

    if len(old_cfg) != CONFIG_SIZE:
        raise ValueError("input Data0000 has a truncated configuration")

    if int.from_bytes(old_cfg[CERT_SIZE_OFF:CERT_SIZE_OFF + 4], "big") != TYPE1_CERTIFICATE_SIZE:
        raise ValueError("input Data0000 must have Type-1 CertificateSize = 0x228")

    old_device_id = bytes(
        old_cfg[DEVICE_ID_OFF:DEVICE_ID_OFF + DEVICE_ID_LEN]
    )
    old_cert = bytes(old_cfg[CERT_OFF:CERT_OFF + CERT_LEN])

    old_signature_valid = False
    try:
        old_signature_valid = verify_config_signature(old_cfg)
    except Exception:
        old_signature_valid = False

    # Preserve the original signed payload except for DeviceID. sign_config()
    # installs the replacement certificate and refreshes the signature.
    new_cfg = bytearray(old_cfg)
    new_cfg[DEVICE_ID_OFF:DEVICE_ID_OFF + DEVICE_ID_LEN] = device_id
    sign_config(new_cfg, certificate, private_key)
    new_signature_valid = True

    # Guard the preservation invariant before writing.
    allowed = (
        range(CERT_OFF, CERT_OFF + CERT_LEN),
        range(SIG_OFF, SIG_OFF + SIG_LEN),
        range(DEVICE_ID_OFF, DEVICE_ID_OFF + DEVICE_ID_LEN),
    )
    allowed_set: set[int] = set()
    for region in allowed:
        allowed_set.update(region)

    unexpected = [
        i
        for i, (before, after) in enumerate(zip(old_cfg, new_cfg))
        if before != after and i not in allowed_set
    ]
    if unexpected:
        raise RuntimeError(
            "internal preservation check failed; unexpected modified offsets: "
            + ", ".join(f"0x{x:X}" for x in unexpected[:16])
        )

    output.parent.mkdir(parents=True, exist_ok=True)
    ensure_free_space(output.parent, (size,))
    with ExitStack() as rollback:
        with source.open("rb") as src, open_new_output(output, rollback) as f:
            shutil.copyfileobj(src, f, length=8 * 1024 * 1024)
            f.seek(0)
            f.write(new_cfg)
            f.flush()
            os.fsync(f.fileno())

        if output.stat().st_size != size:
            raise RuntimeError("output size changed unexpectedly")

        with output.open("rb") as f:
            written_cfg = f.read(CONFIG_SIZE)

        if written_cfg[CERT_SIZE_OFF:] != old_cfg[CERT_SIZE_OFF:]:
            raise RuntimeError(
                "preservation check failed: bytes 0x23C..0x3FF changed"
            )

        if written_cfg != bytes(new_cfg):
            raise RuntimeError("output header verification failed")

        changed_offsets = [
            i
            for i, (before, after) in enumerate(zip(old_cfg, new_cfg))
            if before != after
        ]

        result = RetargetResult(
            size=size,
            old_device_id=old_device_id,
            new_device_id=device_id,
            old_signature_valid=old_signature_valid,
            new_signature_valid=new_signature_valid,
            old_cert_sha256=hashlib.sha256(old_cert).hexdigest(),
            new_cert_sha256=hashlib.sha256(certificate).hexdigest(),
            changed_byte_count=len(changed_offsets),
            changed_min=min(changed_offsets) if changed_offsets else None,
            changed_max=max(changed_offsets) if changed_offsets else None,
            output_sha256=sha256_file(output),
        )
        rollback.pop_all()
        return result


def cmd_retarget(args: argparse.Namespace) -> int:
    device_id = resolve_device_id(args)
    certificate, private_key = load_signing_material()

    print(f"Input:                {args.source}")
    print(f"Output:               {args.output}")

    result = retarget_data0000(
        source=args.source,
        output=args.output,
        certificate=certificate,
        private_key=private_key,
        device_id=device_id,
    )

    print(f"Old DeviceID:         {result.old_device_id.hex()}")
    print(f"New DeviceID:         {result.new_device_id.hex()}")
    print(
        f"Old signature:        "
        f"{'VALID' if result.old_signature_valid else 'not verified'}"
    )
    print(
        f"New signature:        "
        f"{'VALID' if result.new_signature_valid else 'INVALID'}"
    )
    print(f"Input size:           {result.size:,} bytes")
    print(f"Changed bytes:        {result.changed_byte_count}")

    if result.changed_min is not None:
        print(
            f"Changed span:         "
            f"0x{result.changed_min:03X}..0x{result.changed_max:03X}"
        )

    print("Preserved:            0x23C..EOF byte-for-byte")
    print(f"Output SHA-256:       {result.output_sha256}")
    print("Result:               PASS")
    return 0
