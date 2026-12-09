#!/usr/bin/env python3
"""
  ████████   ████████     █████                              
 ███░░░░███ ███░░░░███  ███░░░███                            
░░░    ░███░███   ░░░  ███   ░░███ █████████████   █████ ████
   ██████░ ░█████████ ░███    ░███░░███░░███░░███ ░░███ ░███ 
  ░░░░░░███░███░░░░███░███    ░███ ░███ ░███ ░███  ░███ ░███ 
 ███   ░███░███   ░███░░███   ███  ░███ ░███ ░███  ░███ ░███ 
░░████████ ░░████████  ░░░█████░   █████░███ █████ ░░████████
 ░░░░░░░░   ░░░░░░░░     ░░░░░░   ░░░░░ ░░░ ░░░░░   ░░░░░░░░ 

Xbox 360 Legacy USB Memory Unit Tool
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from cmd_check import cmd_check
from cmd_create import (
    CREATE_SIZE_DEFAULT_BYTES,
    GIB,
    derive_data_layout,
    SYSTEM_CLUSTER_KIB_CHOICES,
    cmd_create,
)
from cmd_deviceid import cmd_deviceid
from cmd_retarget import cmd_retarget


VERSION = "0.6.0"



def parse_device_id(value: str) -> str:
    """Validate and normalize a 20-byte DeviceID written as 40 hex characters."""
    if not re.fullmatch(r"[0-9a-fA-F]{40}", value):
        raise argparse.ArgumentTypeError(
            "DeviceID must be exactly 40 hexadecimal characters"
        )

    return value.lower()


def parse_create_size(value: str) -> int | None:
    if value.lower() == "auto":
        return None

    match = re.fullmatch(r"([0-9]+)(KiB|MiB|GiB)?", value, re.IGNORECASE)
    if not match:
        raise argparse.ArgumentTypeError(
            "size must be auto or an integer with optional KiB, MiB or GiB suffix"
        )

    unit = (match.group(2) or "GiB").lower()
    multiplier = {"kib": 1024, "mib": 1024**2, "gib": GIB}[unit]
    try:
        data_size = int(match.group(1)) * multiplier
        return derive_data_layout(data_size).data_size
    except ValueError as ex:
        raise argparse.ArgumentTypeError(str(ex)) from ex


def add_usb_identity_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--target",
        metavar="DRIVE",
        help="detect DeviceID from a Windows USB drive, e.g. E:",
    )
    group.add_argument(
        "--device-id",
        metavar="HEX",
        type=parse_device_id,
        help="use an explicit 20-byte DeviceID (40 hexadecimal characters)",
    )



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="360mu",
        description="Create and manipulate Xbox 360 legacy configured USB storage.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )

    sub = parser.add_subparsers(
        dest="command",
        metavar="COMMAND",
        required=True,
    )

    # ==================================================================
    # deviceid
    # ==================================================================
    deviceid = sub.add_parser(
        "deviceid",
        help="calculate the legacy DeviceID of a physical USB device",
        description="Calculate the Xbox 360 legacy USB DeviceID.",
    )
    deviceid.add_argument(
        "target",
        metavar="TARGET",
        help="Windows drive containing the target USB device, e.g. E:",
    )
    deviceid.add_argument(
        "--expect",
        metavar="HEX",
        type=parse_device_id,
        help="compare against an expected DeviceID",
    )
    deviceid.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show USB, geometry, and hash diagnostics",
    )
    deviceid.set_defaults(func=cmd_deviceid)

    # ==================================================================
    # create
    # ==================================================================
    create = sub.add_parser(
        "create",
        help="create a blank legacy USB memory unit",
        description="Create a blank Xbox 360 legacy configured USB memory unit.",
    )
    create.add_argument(
        "output",
        metavar="OUTPUT",
        type=Path,
        help="output directory for Data0000, Data0001, Data0002...",
    )
    add_usb_identity_arguments(create)
    create.add_argument(
        "--size",
        metavar="SIZE",
        type=parse_create_size,
        default=CREATE_SIZE_DEFAULT_BYTES,
        help=(
            "configured Data capacity (16 KiB..32 GiB, 16 KiB aligned); "
            "bare integers mean GiB; suffix KiB, MiB or GiB; "
            "auto: maximum fitting capacity; default: 32 GiB"
        ),
    )

    system = create.add_argument_group("system partitions")
    system.add_argument(
        "--aux",
        type=int,
        choices=SYSTEM_CLUSTER_KIB_CHOICES,
        metavar="KIB",
        help="enable System Auxiliary using this cluster size in KiB",
    )
    system.add_argument(
        "--cache",
        type=int,
        choices=SYSTEM_CLUSTER_KIB_CHOICES,
        metavar="KIB",
        help="enable System Cache using this cluster size in KiB",
    )
    system.add_argument(
        "--ext",
        type=int,
        choices=SYSTEM_CLUSTER_KIB_CHOICES,
        metavar="KIB",
        help="enable System Extended using this cluster size in KiB",
    )
    create.set_defaults(func=cmd_create)

    # ==================================================================
    # retarget
    # ==================================================================
    retarget = sub.add_parser(
        "retarget",
        help="retarget an existing Data0000 to another USB device",
        description=(
            "Retarget an existing Data0000 to another USB device while "
            "preserving the existing container data."
        ),
    )
    retarget.add_argument(
        "source",
        metavar="SOURCE",
        type=Path,
        help="source Data0000",
    )
    retarget.add_argument(
        "output",
        metavar="OUTPUT",
        type=Path,
        help="destination Data0000",
    )
    add_usb_identity_arguments(retarget)
    retarget.set_defaults(func=cmd_retarget)

    # ==================================================================
    # check
    # ==================================================================
    check = sub.add_parser(
        "check",
        help="inspect a legacy USB memory unit on a Windows drive",
        description="Read-only checks of a legacy configured USB memory unit.",
    )
    check.add_argument(
        "target",
        metavar="TARGET",
        help="Windows USB drive, e.g. E:",
    )
    check.set_defaults(func=cmd_check)

    return parser


def main() -> int:
    try:
        parser = build_parser()
        args = parser.parse_args()
        return args.func(args)
    except KeyboardInterrupt:
        print("\n360mu: interrupted", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError) as ex:
        print(f"360mu: error: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
