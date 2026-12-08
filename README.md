# 360mu

`360mu` is a Python CLI for creating and retargeting legacy Xbox 360
"Configure Now" USB Memory Unit containers.

It implements the legacy `Xbox360\Data0000`, `Data0001`, `Data0002+`
layout used by Xbox 360 USB storage.

This project is based on reverse engineering of old configured drives and
testing on retail Xbox 360 hardware.

## Requirements

- Python 3
- Windows is currently required for automatic physical USB DeviceID detection
- a matching Xbox 360 console certificate and RSA private key for signing

No third-party Python packages are required.

## Signing material

Place the signing files under:

```text
cert/
├── console-cert.bin
└── private.pem
```

`console-cert.bin` is the 0x1A8-byte console certificate body.

`private.pem` must contain the RSA-1024 private key matching the public key
embedded in the console certificate.

## Usage

### DeviceID

Compute the DeviceID for a physical USB target:

```text
360mu deviceid D:
```

Verbose USB descriptor/debug information:

```text
360mu deviceid D: --verbose
```

Compare against a known DeviceID:

```text
360mu deviceid D: --expect 0123456789abcdef0123456789abcdef01234567
```

The DeviceID is derived from the physical disk geometry and raw USB
descriptors. It does not depend on FAT32 volume metadata.

### Create

Create a fresh legacy MU:

```text
360mu create --target D: --size 1 Xbox360
```

Or supply a DeviceID manually:

```text
360mu create \
    --device-id 0123456789abcdef0123456789abcdef01234567 \
    --size 1 \
    Xbox360
```

Optional system XTAF partitions:

```text
--aux KIB
--cache KIB
--ext KIB
```

Accepted cluster-size values:

```text
1, 2, 4, 8, 16, 32, 64 KiB
```

Example:

```text
360mu create --target D: --size 1 --aux 32 --cache 32 Xbox360
```

The creator currently supports whole-GiB Data profiles from 1 through 32 GiB.

Generated layout:

```text
Xbox360/
├── Data0000
├── Data0001
├── Data0002
├── Data0003
└── ...
```

`Data0000` is always 512 MiB.

`Data0001` contains the user Data XTAF header and FAT.

`Data0002+` currently use 1 GiB backing files.

### Retarget

Retarget an existing `Data0000` for another physical USB device:

```text
360mu retarget old/Data0000 new/Data0000 --target D:
```

Or use a manually supplied DeviceID:

```text
360mu retarget old/Data0000 new/Data0000 \
    --device-id 0123456789abcdef0123456789abcdef01234567
```

Retargeting changes only:

```text
0x000..0x1A7   console certificate
0x1A8..0x227   USB configuration signature
0x228..0x23B   DeviceID
```

Bytes `0x23C..EOF` are preserved byte-for-byte.

This retargeting method has been confirmed on retail Xbox 360 hardware.

## Disclaimer

This is an independent reverse-engineering project and is not affiliated with
or endorsed by Microsoft or the Xbox team.

Use it on copies of important storage data while the format and tooling are
still being researched.
