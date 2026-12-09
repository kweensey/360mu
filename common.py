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


def get_destination_space(directory: Path) -> tuple[int, int]:
    """Return available bytes and the host allocation/accounting unit."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        volume = ctypes.create_unicode_buffer(32768)
        get_volume = kernel32.GetVolumePathNameW
        get_volume.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get_volume.restype = wintypes.BOOL
        if not get_volume(str(directory.resolve(strict=True)), volume, len(volume)):
            raise ctypes.WinError(ctypes.get_last_error())

        get_space = kernel32.GetDiskFreeSpaceW
        get_space.argtypes = [wintypes.LPCWSTR] + [wintypes.LPDWORD] * 4
        get_space.restype = wintypes.BOOL
        sectors, sector_size, free_clusters, total_clusters = (
            wintypes.DWORD() for _ in range(4)
        )
        if not get_space(volume.value, ctypes.byref(sectors),
                         ctypes.byref(sector_size), ctypes.byref(free_clusters),
                         ctypes.byref(total_clusters)):
            raise ctypes.WinError(ctypes.get_last_error())
        allocation_unit = sectors.value * sector_size.value
        # disk_usage uses the caller-available byte count, not the DWORD
        # free-cluster count returned by GetDiskFreeSpaceW.
        available = shutil.disk_usage(directory).free
    else:
        stats = os.statvfs(directory)
        allocation_unit = stats.f_frsize
        available = stats.f_bavail * allocation_unit

    if allocation_unit <= 0 or available < 0:
        raise OSError(f"invalid destination space information: {directory}")
    return available, allocation_unit


def allocated_output_size(file_sizes: tuple[int, ...], allocation_unit: int) -> int:
    """Estimate fully allocated file space plus a metadata allowance."""
    if allocation_unit <= 0:
        raise ValueError("allocation unit must be positive")
    if not file_sizes or any(size < 0 for size in file_sizes):
        raise ValueError("output file sizes must be nonempty and nonnegative")

    def rounded(size: int) -> int:
        return ((size + allocation_unit - 1) // allocation_unit) * allocation_unit

    file_space = sum(rounded(size) for size in file_sizes)
    # The destination directory already exists. Allow for one 32-byte FAT
    # short-name entry per file, an end marker and one extra allocation unit.
    # Long names and other filesystems may need more; this is an estimate.
    directory_space = rounded((len(file_sizes) + 1) * 32)
    return file_space + directory_space + allocation_unit


def ensure_free_space(directory: Path, file_sizes: tuple[int, ...]) -> None:
    """Check the allocation-aware output estimate against current free space."""
    available, allocation_unit = get_destination_space(directory)
    required = allocated_output_size(file_sizes, allocation_unit)
    if available < required:
        raise OSError(
            f"insufficient free space on destination: {directory}; "
            f"required {required:,} bytes (estimated), available {available:,} bytes "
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
