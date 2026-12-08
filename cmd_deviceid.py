#!/usr/bin/env python3
"""
DEVICEID command implementation
"""

from __future__ import annotations

import argparse

from usb_ident import identify_usb


def cmd_deviceid(args: argparse.Namespace) -> int:
    identity = identify_usb(args.target)
    actual = identity.device_id.hex()

    if args.verbose:
        print(f"Target:              {identity.drive}")
        print(f"Physical disk:       PhysicalDrive{identity.disk_number}")
        print(f"Disk size:           {identity.disk_size:,} bytes")
        print(f"Geometry source:     {identity.geometry_source}")
        print(f"Bytes/sector:        {identity.bytes_per_sector}")
        print(f"Total sectors:       {identity.total_sectors}")
        print(f"USB VID:PID:         {identity.vid:04X}:{identity.pid:04X}")
        print(f"USB bcdUSB:          0x{identity.bcd_usb:04X}")
        print(f"USB bcdDevice:       0x{identity.bcd_device:04X}")
        print(f"Hub port:            {identity.connection_index}")
        print(f"Manufacturer:        {identity.manufacturer!r}")
        print(f"Product:             {identity.product!r}")
        print(f"Serial:              {identity.serial!r}")
        print(f"Device descriptor:   {identity.device_descriptor.hex()}")
        print(f"Manufacturer desc:   {identity.manufacturer_descriptor.hex()}")
        print(f"Product desc:        {identity.product_descriptor.hex()}")
        print(f"Serial desc:         {identity.serial_descriptor.hex()}")
        print(f"SHA-1 input:         {identity.sha1_input.hex()}")
        print("PnP ancestry:")
        for node in identity.pnp_chain:
            print(f"  {node}")

    if args.verbose:
        print(f"DeviceID:            {actual}")
    else:
        print(f"{actual}")

    if args.expect is not None:
        print(f"Expected DeviceID:   {args.expect}")
        print(f"Match:               {'YES' if actual == args.expect else 'NO'}")

    if args.expect is not None and actual != args.expect:
        return 1
    
    return 0
