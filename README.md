# 360mu

Command-line tool for creating, retargeting and checking legacy Xbox 360 USB Memory Units (the original **Configure Now** storage format).

## Requirements

- Python 3.10 or newer. No additional packages required.
- Windows for automatic USB device identification and `check`.
- A FAT32-formatted USB drive for use on the Xbox 360.
- A matching console certificate and private key for `create` and `retarget`:
  - `cert/console-cert.bin` — 424-byte console certificate.
  - `cert/private.pem` — unencrypted RSA-1024 private key in PKCS#8 PEM format.

Place the `cert` directory alongside `360mu.py`. Use only signing material you are authorized to use. `deviceid` and `check` do not require these files.

## Usage

Run the following commands from the project directory. Replace `D:` with your USB drive letter.

### Create

Create a new 1 GiB Memory Unit:

```powershell
python 360mu.py create --target D: --size 1 D:\Xbox360
```

Use the maximum available space (up to 32 GiB):

```powershell
python 360mu.py create --target D: --size auto D:\Xbox360
```

| Option | Description |
| --- | --- |
| `--size SIZE` | 16 KiB to 32 GiB, in 16 KiB increments. Default: 32 GiB. |
| `--aux KIB` | Enable the Auxiliary partition. |
| `--cache KIB` | Enable the Cache partition. |
| `--ext KIB` | Enable the Extended partition. |

Sizes accept whole numbers with optional `KiB`, `MiB` or `GiB` suffixes (e.g. `512MiB` or `1536MiB`). Without a suffix, the unit is GiB. System partition options accept cluster sizes of `1`, `2`, `4`, `8`, `16`, `32` or `64` KiB; omitted partitions are disabled.

Allow at least 512 MiB of additional space plus metadata. Automatic sizing accounts for estimated filesystem allocation overhead.

### Retarget

Move an existing legacy Memory Unit to another USB drive without losing its contents:

```powershell
python 360mu.py retarget backup\Data0000 D:\Xbox360\Data0000 --target D:
```

Copy `Data0001` and all remaining `Data####` files from the backup into `D:\Xbox360` unchanged. The command creates only a replacement `Data0000`; it does not modify the source.

### Check

```powershell
python 360mu.py check D:
```

Read-only checks of the host filesystem, MU presence, container structure, configuration signature and DeviceID match. `PASS` does not guarantee certificate trust, content integrity or console compatibility.

### DeviceID

```powershell
python 360mu.py deviceid D:
```

Use `--verbose` (`-v`) for detailed diagnostics or `--expect HEX` to compare against a known DeviceID.

## Staging and manual DeviceID

The output path is independent of `--target`. Files can be generated in a local directory and copied to the target drive later. For `create` and `retarget`, use `--device-id HEX` instead of `--target D:` to supply a known 40-character hexadecimal DeviceID, including on non-Windows systems.

## Notes

- Supports the legacy Type-1 format, not newer Xbox 360 USB storage formats.
- Existing MU output files are not overwritten. Insufficient space is checked before writing; incomplete output is cleaned up where possible on failure or interruption.
- The tool does not format drives. Back up existing data before use.

Run `python 360mu.py --help` or `python 360mu.py <command> --help` for all command-line options.
