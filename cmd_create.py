#!/usr/bin/env python3
"""
CREATE command implementation
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
import struct

from common import (
    allocated_output_size,
    ensure_free_space,
    get_destination_space,
    load_signing_material,
    open_new_output,
    resolve_device_id,
)
from config import (
    CONFIG_SIZE,
    DATA0000_SIZE,
    DEVICE_ID_OFF,
    DEVICE_ID_LEN,
    CERT_SIZE_OFF,
    CONFIGURED_SIZE_OFF,
    READ_SPEED_OFF,
    WRITE_SPEED_OFF,
    TYPE1_CERTIFICATE_SIZE,
    DEFAULT_READ_SPEED,
    DEFAULT_WRITE_SPEED,
    sign_config,
    validate_device_id,
)
from rsa_crypto import RsaPrivateKey


GIB = 0x40000000
SECTOR_SIZE = 0x200

CREATE_SIZE_MAX_BYTES = 32 * GIB
CREATE_SIZE_DEFAULT_BYTES = CREATE_SIZE_MAX_BYTES
SYSTEM_CLUSTER_KIB_CHOICES = (1, 2, 4, 8, 16, 32, 64)

BACKING_CHUNK_SIZE = GIB

DATA_SECTORS_PER_CLUSTER = 0x20
DATA_CLUSTER_SIZE = DATA_SECTORS_PER_CLUSTER * SECTOR_SIZE
CREATE_SIZE_MIN_BYTES = DATA_CLUSTER_SIZE
DATA_HEADER_SIZE = 0x1000
DATA_FAT_ENTRY_SIZE = 4
DATA_FAT_ALIGN = 0x1000

SYS_AUX_START = 0x00000400
SYS_AUX_SIZE = 0x08000000
SYS_CACHE_START = 0x08000400
SYS_CACHE_SIZE = 0x04000000
SYS_EXT_START = 0x12000400
SYS_EXT_SIZE = 0x0CE30000

SYSTEM_HEADER_SIZE = 0x1000
SYSTEM_FAT_ALIGN = 0x1000
SYSTEM_ROOT_CLUSTER = 1
FAT16_CLUSTER_LIMIT = 0xFFF0


@dataclass(frozen=True)
class DataLayout:
    data_size: int
    cluster_count: int
    fat_size: int
    data0001_size: int
    backing_file_count: int


@dataclass(frozen=True)
class SystemPartitionLayout:
    cluster_kib: int
    cluster_size: int
    sectors_per_cluster: int
    fat_entry_size: int
    fat_size: int
    fat_start_rel: int
    data_start_rel: int

    @property
    def fat_bits(self) -> int:
        return self.fat_entry_size * 8


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("alignment must be a positive power of two")
    return (value + alignment - 1) & ~(alignment - 1)


def derive_data_layout(data_size: int) -> DataLayout:
    if type(data_size) is not int:
        raise ValueError("configured size must be an integer number of bytes")
    if not (CREATE_SIZE_MIN_BYTES <= data_size <= CREATE_SIZE_MAX_BYTES):
        raise ValueError("size must be between 16 KiB and 32 GiB")
    if data_size % DATA_CLUSTER_SIZE:
        raise ValueError("size must be a multiple of 16 KiB")

    cluster_count = data_size // DATA_CLUSTER_SIZE
    fat_raw_size = (cluster_count + 1) * DATA_FAT_ENTRY_SIZE
    fat_size = align_up(fat_raw_size, DATA_FAT_ALIGN)

    return DataLayout(
        data_size=data_size,
        cluster_count=cluster_count,
        fat_size=fat_size,
        data0001_size=DATA_HEADER_SIZE + fat_size,
        backing_file_count=(data_size + BACKING_CHUNK_SIZE - 1) // BACKING_CHUNK_SIZE,
    )


def container_file_sizes(layout: DataLayout) -> tuple[int, ...]:
    """Return the logical length of each file in the MU container."""
    full, tail = divmod(layout.data_size, BACKING_CHUNK_SIZE)
    sizes = (DATA0000_SIZE, layout.data0001_size) + (BACKING_CHUNK_SIZE,) * full
    return sizes + (tail,) if tail else sizes


def allocated_container_size(layout: DataLayout, allocation_unit: int) -> int:
    return allocated_output_size(container_file_sizes(layout), allocation_unit)


def derive_auto_layout(available: int, allocation_unit: int) -> DataLayout:
    """Find the largest supported cluster-aligned capacity that fits the estimate."""
    minimum = derive_data_layout(CREATE_SIZE_MIN_BYTES)
    required = allocated_container_size(minimum, allocation_unit)
    if available < required:
        raise OSError(
            f"insufficient free space for minimum MU: required {required:,} bytes "
            f"(estimated), available {available:,} bytes "
            f"(short by {required - available:,} bytes)"
        )

    low = minimum.cluster_count
    high = CREATE_SIZE_MAX_BYTES // DATA_CLUSTER_SIZE
    while low < high:
        middle = (low + high + 1) // 2
        candidate = derive_data_layout(middle * DATA_CLUSTER_SIZE)
        if allocated_container_size(candidate, allocation_unit) <= available:
            low = middle
        else:
            high = middle - 1
    return derive_data_layout(low * DATA_CLUSTER_SIZE)


def derive_system_layout(
    slot_size: int,
    cluster_kib: int,
) -> SystemPartitionLayout:
    if cluster_kib not in SYSTEM_CLUSTER_KIB_CHOICES:
        raise ValueError(
            "system partition cluster size must be one of: "
            + ", ".join(str(x) for x in SYSTEM_CLUSTER_KIB_CHOICES)
            + " KiB"
        )

    cluster_size = cluster_kib * 1024
    sectors_per_cluster = cluster_size // SECTOR_SIZE
    clusters_for_fat = slot_size // cluster_size

    # The known 4/16/32-KiB specimens use FAT16. Smaller clusters can exceed
    # the FAT16 cluster range, so use 32-bit entries when required.
    fat_entry_size = 2 if clusters_for_fat < FAT16_CLUSTER_LIMIT else 4
    fat_raw_size = (clusters_for_fat + 1) * fat_entry_size
    fat_size = align_up(fat_raw_size, SYSTEM_FAT_ALIGN)
    data_start_rel = SYSTEM_HEADER_SIZE + fat_size

    if data_start_rel + cluster_size > slot_size:
        raise ValueError("derived system-partition geometry does not fit in fixed slot")

    return SystemPartitionLayout(
        cluster_kib=cluster_kib,
        cluster_size=cluster_size,
        sectors_per_cluster=sectors_per_cluster,
        fat_entry_size=fat_entry_size,
        fat_size=fat_size,
        fat_start_rel=SYSTEM_HEADER_SIZE,
        data_start_rel=data_start_rel,
    )



def make_xtaf_header(
    sectors_per_cluster: int,
    root_cluster: int,
) -> bytes:
    page = bytearray(b"\xFF" * 0x1000)
    page[0:4] = b"XTAF"
    page[4:8] = b"\x00\x00\x00\x00"
    page[8:12] = struct.pack(">I", sectors_per_cluster)
    page[12:16] = struct.pack(">I", root_cluster)
    page[0x10:0x14] = b"\x00\x00\xFF\xFF"
    return bytes(page)


def build_config(
    certificate: bytes,
    private_key: RsaPrivateKey,
    device_id: bytes,
    configured_size: int,
) -> bytes:
    """Build a fresh signed Type-1 0x400-byte USB configuration block."""
    validate_device_id(device_id)

    config = bytearray(CONFIG_SIZE)
    config[DEVICE_ID_OFF:DEVICE_ID_OFF + DEVICE_ID_LEN] = device_id
    config[CERT_SIZE_OFF:CERT_SIZE_OFF + 4] = struct.pack(
        ">I", TYPE1_CERTIFICATE_SIZE
    )
    config[CONFIGURED_SIZE_OFF:CONFIGURED_SIZE_OFF + 8] = struct.pack(
        ">Q", configured_size
    )
    config[READ_SPEED_OFF:READ_SPEED_OFF + 2] = struct.pack(
        ">H", DEFAULT_READ_SPEED
    )
    config[WRITE_SPEED_OFF:WRITE_SPEED_OFF + 2] = struct.pack(
        ">H", DEFAULT_WRITE_SPEED
    )

    sign_config(config, certificate, private_key)
    return bytes(config)


def write_system_partition(
    f,
    *,
    slot_start: int,
    slot_size: int,
    cluster_kib: int,
) -> SystemPartitionLayout:
    layout = derive_system_layout(slot_size, cluster_kib)

    f.seek(slot_start)
    f.write(make_xtaf_header(
        layout.sectors_per_cluster,
        SYSTEM_ROOT_CLUSTER,
    ))

    f.seek(slot_start + layout.fat_start_rel)
    if layout.fat_entry_size == 2:
        f.write(struct.pack(">HH", 0xFFF8, 0xFFFF))
    else:
        f.write(struct.pack(">II", 0xFFFFFFF8, 0xFFFFFFFF))

    f.seek(slot_start + layout.data_start_rel)
    f.write(b"\xFF" * layout.cluster_size)
    return layout


def create_data0000(
    path: Path,
    config: bytes,
    *,
    rollback: ExitStack,
    aux_cluster_kib: int | None,
    cache_cluster_kib: int | None,
    ext_cluster_kib: int | None,
) -> tuple[
    SystemPartitionLayout | None,
    SystemPartitionLayout | None,
    SystemPartitionLayout | None,
]:
    with open_new_output(path, rollback) as f:
        f.truncate(DATA0000_SIZE)
        f.seek(0)
        f.write(config)

        aux_layout = None
        cache_layout = None
        ext_layout = None

        if aux_cluster_kib is not None:
            aux_layout = write_system_partition(
                f,
                slot_start=SYS_AUX_START,
                slot_size=SYS_AUX_SIZE,
                cluster_kib=aux_cluster_kib,
            )

        if cache_cluster_kib is not None:
            cache_layout = write_system_partition(
                f,
                slot_start=SYS_CACHE_START,
                slot_size=SYS_CACHE_SIZE,
                cluster_kib=cache_cluster_kib,
            )

        if ext_cluster_kib is not None:
            ext_layout = write_system_partition(
                f,
                slot_start=SYS_EXT_START,
                slot_size=SYS_EXT_SIZE,
                cluster_kib=ext_cluster_kib,
            )

    return aux_layout, cache_layout, ext_layout


def create_data0001(
    path: Path,
    layout: DataLayout,
    rollback: ExitStack,
) -> None:
    with open_new_output(path, rollback) as f:
        f.truncate(layout.data0001_size)
        f.seek(0)
        f.write(make_xtaf_header(
            DATA_SECTORS_PER_CLUSTER,
            1,
        ))

        f.seek(DATA_HEADER_SIZE)
        f.write(struct.pack(">II", 0xFFFFFFF8, 0xFFFFFFFF))


def create_backing_store(
    output_dir: Path, layout: DataLayout, rollback: ExitStack,
) -> Path:
    created_total = 0
    last_path: Path | None = None

    for i in range(layout.backing_file_count):
        path = output_dir / f"Data{i + 2:04d}"
        last_path = path
        file_size = min(BACKING_CHUNK_SIZE, layout.data_size - created_total)

        print(
            f"  [{i + 1:02d}/{layout.backing_file_count:02d}] "
            f"{path.name}    {file_size:,} bytes"
        )

        with open_new_output(path, rollback) as f:
            f.truncate(file_size)
            if i == 0:
                f.seek(0)
                f.write(b"\xFF" * DATA_CLUSTER_SIZE)

        actual = path.stat().st_size
        if actual != file_size:
            raise RuntimeError(
                f"{path.name}: expected 0x{file_size:X} bytes, "
                f"got 0x{actual:X}"
            )
        created_total += actual

    if created_total != layout.data_size:
        raise RuntimeError(
            f"backing-store size mismatch: expected {layout.data_size:,}, "
            f"created {created_total:,}"
        )
    if last_path is None:
        raise RuntimeError("backing store contains no files")

    return last_path


def ensure_output_is_clean(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    existing = sorted(
        p.name
        for p in output_dir.iterdir()
        if p.is_file()
        and len(p.name) == 8
        and p.name.lower().startswith("data")
        and p.name[4:].isdigit()
    )
    if existing:
        preview = ", ".join(existing[:5])
        if len(existing) > 5:
            preview += ", ..."
        raise FileExistsError(
            f"output directory already contains MU data files: {preview}"
        )


def print_system_layout(
    label: str,
    layout: SystemPartitionLayout | None,
) -> None:
    if layout is None:
        print(f"{label + ':':21} disabled")
        return

    print(
        f"{label + ':':21} enabled, {layout.cluster_kib} KiB clusters, "
        f"FAT{layout.fat_bits}"
    )
    print(
        f"{label + ' layout:':21} FAT +0x{layout.fat_start_rel:X}, "
        f"root +0x{layout.data_start_rel:X}"
    )


def cmd_create(args: argparse.Namespace) -> int:
    device_id = resolve_device_id(args)
    certificate, private_key = load_signing_material()
    ensure_output_is_clean(args.output)
    if args.size is None:
        available, allocation_unit = get_destination_space(args.output)
        layout = derive_auto_layout(available, allocation_unit)
        required = allocated_container_size(layout, allocation_unit)
        print(f"Available space:      {available:,} bytes")
        print(f"Host allocation unit: {allocation_unit:,} bytes")
        print(f"Auto required space:  {required:,} bytes (estimated)")
    else:
        layout = derive_data_layout(args.size)

    config = build_config(
        certificate,
        private_key,
        device_id,
        layout.data_size,
    )

    ensure_free_space(args.output, container_file_sizes(layout))

    print(f"Output:               {args.output}")
    print(f"Configured Data:      {layout.data_size:,} bytes ({layout.data_size // 1024:,} KiB)")
    print(f"Data clusters:        {layout.cluster_count:,} × 16 KiB")
    print(f"Data0001 size:        0x{layout.data0001_size:X} bytes")
    print(f"Backing files:        {layout.backing_file_count} (up to 1 GiB each)")

    data0000 = args.output / "Data0000"
    data0001 = args.output / "Data0001"

    with ExitStack() as rollback:
        print(f"Creating:             {data0000}")
        aux_layout, cache_layout, ext_layout = create_data0000(
            data0000,
            config,
            rollback=rollback,
            aux_cluster_kib=args.aux,
            cache_cluster_kib=args.cache,
            ext_cluster_kib=args.ext,
        )

        print(f"Creating:             {data0001}")
        create_data0001(data0001, layout, rollback)

        print("Creating backing store:")
        last_backing = create_backing_store(args.output, layout, rollback)
        rollback.pop_all()

    print_system_layout("System Aux", aux_layout)
    print_system_layout("System Cache", cache_layout)
    print_system_layout("System Ext", ext_layout)

    print(f"Created:              Data0000..{last_backing.name}")
    print("Result:               PASS")
    return 0
