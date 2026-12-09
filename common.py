#!/usr/bin/env python3
"""
Shared helpers
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
import shutil
import sys
from typing import BinaryIO
from pathlib import Path

from rsa_crypto import RsaPrivateKey, load_pkcs8_rsa_private
from usb_ident import identify_usb


def resource_path(name: str) -> Path:
    """Resolve a bundled resource relative to the 360mu scripts."""
    return Path(__file__).resolve().parent / name


def resolve_device_id(args: argparse.Namespace) -> bytes:
    """Resolve --target or --device-id into the 20-byte legacy DeviceID."""
    if args.target is not None:
        identity = identify_usb(args.target)
        print(f"Target DeviceID:      {identity.device_id.hex()}")
        return identity.device_id

    return bytes.fromhex(args.device_id)


def load_signing_material() -> tuple[bytes, RsaPrivateKey]:
    """Load bundled console-cert.bin and private.pem from beside the scripts."""
    private_key_path = resource_path("cert/private.pem")
    console_cert_path = resource_path("cert/console-cert.bin")

    if not private_key_path.is_file():
        raise FileNotFoundError(
            f"required signing key not found: {private_key_path}"
        )
    if not console_cert_path.is_file():
        raise FileNotFoundError(
            f"required console certificate not found: {console_cert_path}"
        )

    private_key = load_pkcs8_rsa_private(private_key_path)
    certificate = console_cert_path.read_bytes()
    return certificate, private_key


def ensure_free_space(directory: Path, required: int) -> None:
    """Require enough free space for the logical output size."""
    available = shutil.disk_usage(directory).free
    if available < required:
        raise OSError(
            f"insufficient free space on destination: {directory}; "
            f"required {required:,} bytes, available {available:,} bytes "
            f"(short by {required - available:,} bytes)"
        )


def open_new_output(path: Path, rollback: ExitStack) -> BinaryIO:
    """Exclusively create a file and register its removal on transaction failure."""
    f = path.open("xb")
    # Record the identity so cleanup does not intentionally delete a replacement.
    try:
        identity = os.fstat(f.fileno())
    except BaseException:
        f.close()
        # Do not delete an unverified path if its identity could not be read.
        raise

    def remove_created_file() -> None:
        try:
            if os.path.samestat(identity, path.lstat()):
                path.unlink()
            else:
                print(f"360mu: warning: cleanup skipped replaced file: {path}",
                      file=sys.stderr)
        except FileNotFoundError:
            pass
        except OSError as ex:
            print(f"360mu: warning: could not clean up {path}: {ex}",
                  file=sys.stderr)

    rollback.callback(remove_created_file)
    return f
