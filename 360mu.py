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
import sys
from pathlib import Path

from cmd_create import (
    CREATE_SIZE_DEFAULT_GIB,
    CREATE_SIZE_MAX_GIB,
    CREATE_SIZE_MIN_GIB,
    SYSTEM_CLUSTER_KIB_CHOICES,
    cmd_create,
)
from cmd_deviceid import cmd_deviceid
from cmd_retarget import cmd_retarget


VERSION = "0.1.0-dev"



def parse_device_id(value: str) -> str:
    """Validate and normalize a 20-byte DeviceID written as 40 hex characters."""
    text = value.strip().lower()

    if len(text) != 40:
        raise argparse.ArgumentTypeError(
            "DeviceID must be exactly 40 hexadecimal characters"
        )

    try:
        bytes.fromhex(text)
    except ValueError as ex:
        raise argparse.ArgumentTypeError(
            "DeviceID must contain only hexadecimal characters"
        ) from ex

    return text


def parse_create_size_gib(value: str) -> int:
    try:
        size = int(value, 10)
    except ValueError as ex:
        raise argparse.ArgumentTypeError("size must be an integer number of GiB") from ex

    if not (CREATE_SIZE_MIN_GIB <= size <= CREATE_SIZE_MAX_GIB):
        raise argparse.ArgumentTypeError(
            f"size must be between {CREATE_SIZE_MIN_GIB} and "
            f"{CREATE_SIZE_MAX_GIB} GiB"
        )

    return size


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
        metavar="GIB",
        type=parse_create_size_gib,
        default=CREATE_SIZE_DEFAULT_GIB,
        help=(
            f"configured Data capacity in GiB "
            f"({CREATE_SIZE_MIN_GIB}..{CREATE_SIZE_MAX_GIB}; "
            f"default: {CREATE_SIZE_DEFAULT_GIB})"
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

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        return args.func(args)
    except (OSError, RuntimeError, ValueError) as ex:
        print(f"360mu: error: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
