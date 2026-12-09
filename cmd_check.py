#!/usr/bin/env python3
"""
CHECK command implementation
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import stat
import struct
from typing import BinaryIO

from cmd_create import (
    BACKING_CHUNK_SIZE,
    DATA_FAT_ENTRY_SIZE,
    DATA_HEADER_SIZE,
    DATA_SECTORS_PER_CLUSTER,
    SECTOR_SIZE,
    SYS_AUX_START, SYS_AUX_SIZE,
    SYS_CACHE_START, SYS_CACHE_SIZE,
    SYS_EXT_START, SYS_EXT_SIZE,
    derive_data_layout,
    derive_system_layout,
)
from config import (
    CERT_SIZE_OFF,
    CONFIG_SIZE,
    CONFIGURED_SIZE_OFF,
    DATA0000_SIZE,
    DEVICE_ID_LEN,
    DEVICE_ID_OFF,
    TYPE1_CERTIFICATE_SIZE,
    verify_config_signature,
)
from usb_ident import get_volume_filesystem, identify_usb, normalize_windows_drive


def report(label: str, passed: bool, detail: str = "") -> bool:
    status = "PASS" if passed else "FAIL"
    print(f"{label + ':':22} {status}" + (f" - {detail}" if detail else ""))
    return passed


def check_fat_root(
    f: BinaryIO, fat_offset: int, entry_size: int, cluster_count: int,
) -> None:
    """Check only FAT[0] and the root's first link, not the whole chain."""
    f.seek(fat_offset)
    raw = f.read(2 * entry_size)
    if len(raw) != 2 * entry_size:
        raise ValueError("truncated FAT")
    reserved = int.from_bytes(raw[:entry_size], "big")
    root = int.from_bytes(raw[entry_size:], "big")
    end_marker = (1 << (8 * entry_size)) - 8
    if reserved != end_marker:
        raise ValueError("unexpected FAT[0] marker")
    if not (2 <= root <= cluster_count or end_marker <= root <= end_marker + 7):
        raise ValueError("invalid root FAT entry")


def check_system_partition(
    f: BinaryIO, label: str, offset: int, slot_size: int,
) -> bool:
    f.seek(offset)
    header = f.read(16)
    if len(header) != 16:
        return report(label, False, "truncated header")
    if header[:4] != b"XTAF":
        print(f"{label + ':':22} disabled (no XTAF header)")
        return True
    try:
        _, _, sectors, root = struct.unpack(">4sIII", header)
        cluster_bytes = sectors * SECTOR_SIZE
        if root != 1 or cluster_bytes % 1024:
            raise ValueError("unsupported XTAF geometry")
        layout = derive_system_layout(slot_size, cluster_bytes // 1024)
        clusters = (slot_size - layout.data_start_rel) // layout.cluster_size
        check_fat_root(f, offset + layout.fat_start_rel, layout.fat_entry_size, clusters)
    except (OSError, ValueError) as ex:
        return report(label, False, str(ex))
    return report(label, True, f"{layout.cluster_kib} KiB clusters, FAT{layout.fat_bits}")


def check_container(directory: Path, device_id: bytes | None) -> bool:
    """Inspect an existing container without needing local signing credentials."""
    files: dict[int, Path] = {}
    duplicates: list[str] = []
    for path in directory.iterdir():
        if re.fullmatch(r"Data[0-9]{4}", path.name, re.IGNORECASE | re.ASCII):
            index = int(path.name[4:])
            if index in files:
                duplicates.append(path.name)
            else:
                files[index] = path
    if not report("MU present", bool(files), str(directory)):
        return False
    if duplicates:
        return report("File names", False, "duplicate indices: " + ", ".join(duplicates))

    try:
        path = files[0]
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != DATA0000_SIZE:
            raise ValueError(f"expected regular 0x{DATA0000_SIZE:X}-byte file")
        with path.open("rb") as f:
            cfg = f.read(CONFIG_SIZE)
            if len(cfg) != CONFIG_SIZE:
                raise ValueError("truncated configuration")
            cert_size = int.from_bytes(cfg[CERT_SIZE_OFF:CERT_SIZE_OFF + 4], "big")
            if cert_size != TYPE1_CERTIFICATE_SIZE:
                raise ValueError(f"unsupported CertificateSize 0x{cert_size:X}")
            report("Data0000", True, "Type-1 configuration, 512 MiB")
            try:
                valid = verify_config_signature(cfg)
            except (ValueError, OverflowError):
                valid = False
            ok = report("Config signature", valid, "embedded RSA key; trust not checked")
            stored_id = cfg[DEVICE_ID_OFF:DEVICE_ID_OFF + DEVICE_ID_LEN]
            print(f"{'Stored DeviceID:':22} {stored_id.hex()}")
            if device_id is None:
                ok &= report("DeviceID match", False, "physical identity unavailable")
            else:
                print(f"{'Physical DeviceID:':22} {device_id.hex()}")
                ok &= report("DeviceID match", stored_id == device_id)

            for label, offset, size in (
                ("System Aux", SYS_AUX_START, SYS_AUX_SIZE),
                ("System Cache", SYS_CACHE_START, SYS_CACHE_SIZE),
                ("System Ext", SYS_EXT_START, SYS_EXT_SIZE),
            ):
                ok &= check_system_partition(f, label, offset, size)
    except (KeyError, OSError, ValueError) as ex:
        return report("Data0000", False, "missing" if isinstance(ex, KeyError) else str(ex))

    size = int.from_bytes(cfg[CONFIGURED_SIZE_OFF:CONFIGURED_SIZE_OFF + 8], "big")
    print(f"{'Configured Data:':22} {size:,} bytes")
    try:
        layout = derive_data_layout(size)
    except ValueError as ex:
        return report("Data geometry", False, f"outside supported profile: {ex}")

    try:
        path = files[1]
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != layout.data0001_size:
            raise ValueError(f"expected regular 0x{layout.data0001_size:X}-byte file")
        with path.open("rb") as f:
            header = f.read(16)
            if len(header) != 16:
                raise ValueError("truncated XTAF header")
            magic, _, sectors, root = struct.unpack(">4sIII", header)
            if (magic, sectors, root) != (b"XTAF", DATA_SECTORS_PER_CLUSTER, 1):
                raise ValueError("unexpected XTAF geometry")
            check_fat_root(f, DATA_HEADER_SIZE, DATA_FAT_ENTRY_SIZE, layout.cluster_count)
        report("Data0001", True, f"0x{layout.data0001_size:X} bytes, 16 KiB clusters, FAT32")
    except (KeyError, OSError, ValueError) as ex:
        ok &= report("Data0001", False, "missing" if isinstance(ex, KeyError) else str(ex))

    expected = set(range(2, 2 + layout.backing_file_count))
    actual = set(files) - {0, 1}
    problems = [f"missing Data{i:04d}" for i in sorted(expected - actual)]
    problems += [f"unexpected {files[i].name}" for i in sorted(actual - expected)]
    for i in sorted(expected & actual):
        path = files[i]
        required = min(BACKING_CHUNK_SIZE, size - (i - 2) * BACKING_CHUNK_SIZE)
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != required:
                problems.append(f"{path.name}: expected regular {required:,}-byte file")
        except OSError as ex:
            problems.append(f"{path.name}: {ex}")
    ok &= report("Backing store", not problems,
                 f"{layout.backing_file_count} files, {size:,} bytes" if not problems else "")
    for problem in problems:
        print(f"  {problem}")
    return ok


def cmd_check(args: argparse.Namespace) -> int:
    drive = normalize_windows_drive(args.target)
    print(f"{'Target:':22} {drive}")
    filesystem = get_volume_filesystem(drive)
    ok = report("Filesystem", filesystem.upper() == "FAT32", filesystem)
    directory = Path(drive + "\\") / "Xbox360"
    if not directory.is_dir():
        report("MU present", False, f"directory not found: {directory}")
        print("Result:                FAIL")
        return 1
    try:
        device_id = identify_usb(drive).device_id
    except (OSError, RuntimeError, ValueError) as ex:
        print(f"{'Physical DeviceID:':22} unavailable - {ex}")
        device_id = None
    ok &= check_container(directory, device_id)
    print(f"Result:                {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1
