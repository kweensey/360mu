# 360mu

**Xbox 360 Legacy USB Memory Unit Tool**

`360mu` is a dependency-free Python CLI for creating, retargeting and checking
legacy Xbox 360 "Configure Now" USB Memory Unit (MU) containers.

It implements the file-based `Xbox360/Data0000`, `Data0001`, `Data0002+`
storage layout, based on reverse engineering of existing containers and
experiments on retail Xbox 360 hardware.

## Features

- Calculate the DeviceID of a physical USB device.
- Create blank Type-1 legacy MUs from 16 KiB to 32 GiB, in 16 KiB increments.
- Select the largest fitting capacity automatically with `--size auto`.
- Enable optional Auxiliary, Cache and Extended system XTAF partitions.
- Retarget an existing MU to another USB device without modifying its content.
- Check filesystem compatibility, device binding, configuration signature and
  container geometry.
- Protect existing output files, check destination free space and roll back
  incomplete output on handled failures or interruptions.

## Requirements

- Python 3.10 or newer recommended. No third-party Python packages required.
- Windows for physical USB identification (`deviceid`, `check` and `--target`).
- A matching console certificate and private key for `create` and `retarget`.
- A FAT32 USB volume for deployment on a retail Xbox 360 that supports the
  legacy configured USB format.

Creation and retargeting can also be performed on non-Windows systems using
an explicit DeviceID. Output may be generated on a local staging filesystem;
FAT32 is a deployment requirement, not a restriction on the output directory.

Run from the source directory:

```powershell
python 360mu.py --version
python 360mu.py --help
```

## Signing material

Place the following files in `cert/` beside `360mu.py`:

```text
cert/
├── console-cert.bin
└── private.pem
```

- `console-cert.bin`: the 0x1A8-byte Xbox 360 console certificate body.
- `private.pem`: the matching RSA-1024 private key, in unencrypted PKCS#8 PEM
  format (`BEGIN PRIVATE KEY`).

A separate public key file is not required. The public key is extracted from
the embedded certificate.

`deviceid` and `check` do not require local signing material.

Use only signing material you are authorized to use. Keep private keys out of
public repositories and release archives unless their redistribution is
explicitly authorized. A matching RSA key and certificate are necessary for
local signing, but do not by themselves establish retail certificate trust.

## Usage

All examples use the Python source entry point. Replace `D:` with your actual
USB drive letter and choose output paths appropriate to your system.

### DeviceID

Calculate the legacy DeviceID of a physical USB device:

```powershell
python 360mu.py deviceid D:
```

Show USB descriptors, physical disk geometry and hash diagnostics:

```powershell
python 360mu.py deviceid D: --verbose
```

Compare against an expected identity:

```powershell
python 360mu.py deviceid D: --expect 0123456789abcdef0123456789abcdef01234567
```

The DeviceID is a 20-byte SHA-1 digest derived from physical disk geometry and
raw USB descriptors, not FAT32 volume metadata. Without `--verbose` or
`--expect`, the command prints only the 40-character hexadecimal DeviceID.

### Create

Create a fresh 1 GiB MU directly on the target USB drive:

```powershell
python 360mu.py create --target D: --size 1 D:\Xbox360
```

Alternatively, generate a container in a local staging directory, using a
known DeviceID (the value below is an example, not a real target identity):

```powershell
python 360mu.py create --device-id 0123456789abcdef0123456789abcdef01234567 --size 512MiB Xbox360
```

Exactly one of `--target DRIVE` and `--device-id HEX` is required. `--target`
selects the device identity; the positional output directory selects where the
files are written. It is not necessary for these to be on the same volume.

#### Capacity

`--size` specifies the configured user Data capacity, not the total space used
by the container on the host filesystem.

| Argument | Configured Data capacity |
| --- | --- |
| omitted | 32 GiB (default) |
| `--size 1` | 1 GiB |
| `--size 16KiB` | 16 KiB |
| `--size 64MiB` | 64 MiB |
| `--size 512MiB` | 512 MiB |
| `--size 1536MiB` | 1.5 GiB |
| `--size 32GiB` | 32 GiB |
| `--size auto` | Largest estimated fitting capacity, up to 32 GiB |

Sizes must be integer values with an optional `KiB`, `MiB` or `GiB` suffix
(case-insensitive). Bare integers mean GiB. The resulting byte count must be
between 16 KiB and 32 GiB and divisible by 16 KiB. Fractional numbers such as
`1.5GiB` are not accepted; use `1536MiB` instead.

To use the available destination space automatically:

```powershell
python 360mu.py create --target D: --size auto D:\Xbox360
```

Automatic sizing accounts for the fixed 512 MiB `Data0000`, the variable
`Data0001` metadata file, all backing files, host allocation-unit rounding and
an estimated directory metadata allowance. It uses free space on the output
volume, not the physical DeviceID target's capacity. Explicit sizes are never
silently reduced.

The smallest 16 KiB MU contains only the root cluster and has no free Data
clusters for ordinary content. Host storage requirements always exceed the
configured Data capacity; reported usable space on the console may be smaller.

#### Optional system partitions

| Option | System partition |
| --- | --- |
| `--aux KIB` | Auxiliary |
| `--cache KIB` | Cache |
| `--ext KIB` | Extended |

Each option accepts a cluster size of `1`, `2`, `4`, `8`, `16`, `32` or `64`
KiB. Omitted partitions are disabled. System FAT entry width is selected from
partition geometry; the user Data partition uses 16 KiB clusters and a 32-bit
FAT. Enabling system partitions does not increase the fixed `Data0000` size.

Example of a retail-tested configuration:

```powershell
python 360mu.py create --target D: --size 1 --aux 32 --cache 32 D:\Xbox360
```

### Retarget

Rebind an existing legacy MU to a different physical USB device by creating a
new `Data0000`:

```powershell
python 360mu.py retarget old/Data0000 new/Data0000 --target D:
```

Or supply the new DeviceID explicitly:

```powershell
python 360mu.py retarget old/Data0000 new/Data0000 --device-id 0123456789abcdef0123456789abcdef01234567
```

Retargeting accepts a 512 MiB Type-1 `Data0000` and changes only the following
regions:

| Byte range (inclusive) | Field |
| --- | --- |
| `0x000..0x1A7` | Console certificate |
| `0x1A8..0x227` | Configuration signature |
| `0x228..0x23B` | DeviceID |

Bytes `0x23C..EOF` are preserved by the retarget operation. The original source
is not modified, and in-place retargeting or overwriting an existing output
file is not permitted. An invalid original signature does not prevent
retargeting, provided the supported input structure is present.

To deploy the retargeted MU, keep a backup of the original container, copy its
`Data0001` and all `Data0002+` files unchanged to `Xbox360/` on the new FAT32
USB volume, and use the newly generated `Data0000` in that directory. Retarget
only writes the replacement `Data0000`; it does not copy the other files.

### Check

Inspect an existing MU on its intended physical USB drive:

```powershell
python 360mu.py check D:
```

The command is read-only and looks for `Xbox360/` at the drive root. It checks:

- Host filesystem (FAT32) and MU presence.
- Fixed `Data0000` size and supported Type-1 configuration.
- Configuration signature against the embedded RSA public key.
- Stored DeviceID versus the physical USB DeviceID.
- Enabled system partition XTAF headers and FAT geometry.
- User Data capacity, `Data0001` geometry and initial FAT entries.
- Expected backing file sequence, individual lengths and unexpected files.

Both blank and populated MUs can be checked. `Result: PASS` means the supported
container-level checks passed; it is not a full FATX integrity scan, a
verification of Microsoft's certificate signature, or a guarantee of retail
acceptance or content integrity. The command does not repair files.

## Container layout

For a 1.5 GiB configured Data partition:

```text
Xbox360/
├── Data0000    512 MiB  (signed configuration and system partitions)
├── Data0001    392 KiB  (user Data XTAF header and FAT)
├── Data0002      1 GiB  (user Data backing file)
└── Data0003    512 MiB  (partial final backing file)
```

`Data0000` is always 512 MiB. `Data0001` grows with the configured capacity.
User Data is segmented into files of up to 1 GiB, with a shorter final file
when required. The first backing file can itself be shorter than 1 GiB.

The implementation currently supports the Type-1 configuration profile
(`CertificateSize = 0x228`). Other configuration types, capacities above
32 GiB and alternative user Data cluster sizes are outside the current scope.

## Output safety and exit codes

`create` refuses output directories containing existing MU data files, and
both writing commands create their output files exclusively. Free-space
preflight uses the same allocation-aware estimate for explicit creation,
automatic creation and retargeting. The estimate assumes fully allocated
files; sparse storage, filesystem metadata, quotas and concurrent writes can
affect actual space usage.

Incomplete files created by the current operation are removed on handled
failures and Ctrl+C where possible. Cleanup is best-effort; hard process
termination, power loss or drive disconnection may leave incomplete output.
Newly created directories may remain after a failed operation.

| Exit code | Meaning |
| --- | --- |
| `0` | Success; requested comparison or checks passed |
| `1` | Operational error, failed comparison or failed check |
| `2` | Invalid command-line arguments |
| `130` | Keyboard interruption |

## Project status

Version **0.6.0** is the feature-freeze milestone. Previous milestones have
been tested on retail hardware, including creation, retargeting original
console-configured MUs, and read-only diagnostics.

Retail-tested Data capacities include 16 KiB, 64 MiB, 512 MiB, 1 GiB minus
16 KiB, 1 GiB, 1 GiB plus 16 KiB and 1.5 GiB. A 1.5 GiB MU was filled with
DLC, saves and installers to approximately 2 MiB remaining; the console
storage browser enumerated the content without reporting corruption.

Hardware validation of v0.6.0 automatic sizing and unified allocation-aware
preflight is in progress. Not every supported capacity or system partition
combination has been exhaustively tested on retail hardware.

## Disclaimer

This is an independent reverse-engineering project and is not affiliated with
or endorsed by Microsoft or the Xbox team. Always keep backups of important
storage data and use the tool on copies until you have verified the result.
