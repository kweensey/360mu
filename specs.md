# Xbox 360 Legacy USB Memory Unit File Format

**Scope:** Legacy USB Memory Units (original Configure Now format), Type-1 configuration.  
**Byte order:** Big-endian unless specified otherwise.  
**Revision:** 2026-12-10.

```text
FAT32 volume
└── Xbox360\
    ├── Data0000   Signed configuration and system partitions
    ├── Data0001   User Data XTAF header and FAT
    ├── Data0002   User Data cluster payload
    ├── Data0003   Additional payload, if required
    └── ...
```

Offsets are byte offsets. Ranges written `[start:end]` exclude `end`.
KiB, MiB and GiB are binary units. `align_up(x, a) = ceil(x / a) * a`.

This specification describes observed specimens and the profile implemented by
`360mu` v0.6.0/v0.7.0. Retail-confirmed observations are identified where relevant;
implementation limits are not necessarily format limits.

## 1. Data0000

Fixed size: `0x20000000` bytes (512 MiB), independent of user Data capacity.

| Region | Start | Size | End (exclusive) |
|---|---:|---:|---:|
| Signed configuration | `0x00000000` | `0x00000400` | `0x00000400` |
| System Auxiliary | `0x00000400` | `0x08000000` | `0x08000400` |
| System Cache | `0x08000400` | `0x04000000` | `0x0C000400` |
| Reserved gap | `0x0C000400` | `0x06000000` | `0x12000400` |
| System Extended | `0x12000400` | `0x0CE30000` | `0x1EE30400` |
| Reserved tail | `0x1EE30400` | `0x011CFC00` | `0x20000000` |

## 2. Signed USB configuration

### 2.1 Type-1 layout

| Offset | Size | Field |
|---:|---:|---|
| `0x000` | `0x1A8` | Console certificate body |
| `0x1A8` | `0x080` | USB configuration RSA signature |
| `0x228` | `0x014` | DeviceID |
| `0x23C` | `0x004` | CertificateSize |
| `0x240` | `0x008` | ConfiguredSize |
| `0x248` | `0x002` | ReadSpeed |
| `0x24A` | `0x002` | WriteSpeed |
| `0x24C` | `0x1B4` | Reserved (zero in fresh `360mu` configurations) |
| `0x400` | — | End |

`CertificateSize = 0x228` for Type-1. `ConfiguredSize` is the total byte length
of the user Data payload (`Data0002+`), including its root cluster. It excludes
both `Data0000` and `Data0001`.

`ReadSpeed = WriteSpeed = 0xFFFF` in known FATXplorer specimens and fresh
`360mu` configurations. These are observed values, not established requirements.

### 2.2 Console certificate body

Offsets relative to `Data0000[0x000:0x1A8]`:

| Offset | Size | Field |
|---:|---:|---|
| `0x000` | `0x002` | Certificate body size |
| `0x002` | `0x005` | Console ID |
| `0x007` | `0x00B` | Console part number |
| `0x012` | `0x004` | Reserved |
| `0x016` | `0x002` | Privileges |
| `0x018` | `0x004` | Console type |
| `0x01C` | `0x008` | Certificate generation date |
| `0x024` | `0x004` | RSA public exponent |
| `0x028` | `0x080` | RSA-1024 public modulus |
| `0x0A8` | `0x100` | Microsoft certificate signature |

The exponent is a big-endian integer (commonly `0x00010001`). The modulus
consists of sixteen big-endian 64-bit words stored least-significant word
first. Reverse the order of the words, preserving byte order within each
word, then interpret the result as a big-endian integer.

```text
n = BE_integer(Q15 || Q14 || ... || Q0)
```

Here `Q0` is the first eight stored modulus bytes. This is not a full byte reversal.

### 2.3 USB configuration signature

```text
payload = Data0000[0x228:0x400]          # 0x1D8 bytes
signature = RSA-1024 PKCS#1 v1.5 / SHA-1(payload, private_key)
Data0000[0x1A8:0x228] = reverse_bytes(signature)
```

The stored signature reverses all 128 bytes of the standard RSA signature,
not just the order of its 64-bit words. Verification uses the public key in
the embedded console certificate and the complete payload above, including
reserved bytes. The certificate body itself is outside this signed payload.

Local verification in v0.7.0 requires a 1024-bit odd modulus, an odd exponent
`3 <= e < n`, a 128-byte signature and a signature representative `< n`,
followed by exact PKCS#1 v1.5 SHA-1 encoded-message verification. These are
local verifier checks, not a reconstruction of the retail trust policy.

### 2.4 Certificate acceptance

| Signing identity | Retail mount |
|---|---|
| Known-working console certificate with matching private key | Accepted |
| Synthetic certificate and matching synthetic key; Microsoft signature zeroed | Rejected |
| Known certificate with public exponent/modulus replaced by a synthetic key, original Microsoft signature retained | Rejected |

Both rejected variants used newly signed configurations. These observations
show that a locally valid configuration signature is not sufficient for
retail acceptance. They are consistent with certificate authentication or
other certificate checks; the exact validation sequence and trust policy
are not established. The Microsoft certificate signature was not isolated
as the sole changed variable in a retail test.

### 2.5 DeviceID

20 bytes, calculated from the physical USB device:

```text
DeviceID = SHA1(
    BE32(total_physical_sectors)
 || BE32(bytes_per_sector)
 || raw USB_DEVICE_DESCRIPTOR
 || raw manufacturer string descriptor   [if present]
 || raw product string descriptor        [if present]
 || raw serial string descriptor         [if present]
)
```

The sector count is for the physical device, not the FAT32 volume. The
18-byte USB device descriptor is included without re-encoding. USB string
descriptors include their descriptor header and UTF-16LE payload; absent
strings contribute no bytes. FAT32 metadata is not part of this hash.

### 2.6 Retargeting

To rebind an existing Type-1 MU, replace the DeviceID and sign the resulting
payload with the key matching the embedded certificate. A replacement
matching certificate/key pair can also be installed.

| Range | Retarget operation |
|---|---|
| `Data0000[0x000:0x1A8]` | Console certificate (may be replaced) |
| `Data0000[0x1A8:0x228]` | Recomputed configuration signature |
| `Data0000[0x228:0x23C]` | Destination DeviceID |
| `Data0000[0x23C:0x20000000]` | Preserve byte-for-byte |
| `Data0001+` | Preserve byte-for-byte |

A genuine console-configured MU copied to a different physical USB device
was ignored on retail before retargeting and detected after retargeting.

## 3. XTAF system partitions

Auxiliary, Cache and Extended occupy the fixed slots in §1. A slot is active
when its start contains an `XTAF` header in the supported layout. A disabled
slot has no active XTAF header; a fresh formatter may zero the entire slot.

### 3.1 Common XTAF header

Offsets relative to the system slot start, or to the start of `Data0001` for
the user Data partition:

| Offset | Size | Field |
|---:|---:|---|
| `0x0000` | `4` | ASCII `XTAF` |
| `0x0004` | `4` | PartitionID |
| `0x0008` | `4` | SectorsPerCluster |
| `0x000C` | `4` | RootDirectoryCluster |
| `0x0010` | `4` | `00 00 FF FF` in known formatters |
| `0x0014` | `0xFEC` | Formatter/reserved header bytes |
| `0x1000` | — | FAT starts |

The supported profile uses 512-byte XTAF sectors (`cluster_size =
SectorsPerCluster * 0x200`) and `RootDirectoryCluster = 1`. This logical
sector unit is separate from the physical sector size in DeviceID.

Zero PartitionIDs for all four partitions have been accepted on retail;
nonzero, unique or timestamp-derived IDs are not required for mounting in
those tests. The system PartitionID offsets are `0x00000404`, `0x08000404`
and `0x12000404`; the Data PartitionID is at `Data0001 + 0x4`.

Both custom formatter text and a header with `0x0014..0x0FFF` entirely `FF`
(no banner) have been accepted on retail. The exact reserved-byte semantics
are not established.

### 3.2 System FAT geometry

The implementation supports system cluster sizes of 1, 2, 4, 8, 16, 32 and
64 KiB. Known FATXplorer specimens include 4, 16 and 32 KiB clusters; retail
mounting has also been confirmed with all three slots using 32 KiB clusters.
The complete expanded matrix below is implementation-derived; not every
cluster-size/slot combination has been independently confirmed on retail.

```text
clusters_for_FAT  = floor(slot_size / cluster_size)
FAT_entry_size    = 2 if clusters_for_FAT < 0xFFF0 else 4
raw_FAT_bytes     = (clusters_for_FAT + 1) * FAT_entry_size
FAT_storage_bytes = align_up(raw_FAT_bytes, 0x1000)
FAT_start         = slot_start + 0x1000
root_data_start   = FAT_start + FAT_storage_bytes
payload_clusters  = floor((slot_size - 0x1000 - FAT_storage_bytes) / cluster_size)
```

`clusters_for_FAT` is a sizing input, not the number of usable payload
clusters. The header and FAT also occupy space in the slot. The `0xFFF0`
width-selection threshold is the implementation rule; the expanded FAT32
system-slot cases are not all retail-confirmed.

FAT entries are big-endian. Fresh initialization:

| Entry | FAT16 | FAT32 |
|---|---|---|
| FAT[0] | `FFF8` | `FFFFFFF8` |
| FAT[1] (root, end of chain) | `FFFF` | `FFFFFFFF` |
| FAT[2+] (free) | `0000` | `00000000` |

The fresh root directory occupies one cluster filled with `FF`. Once used,
its FAT entry may link to additional clusters. An observed initialized Cache
partition contains a `Cache/` directory.

### 3.3 System geometry reference

All offsets and sizes in the following table are hexadecimal except the
cluster size (KiB) and FAT width (bits). Root relative offsets are measured
from the slot start; absolute offsets are in `Data0000`.

| Slot | KiB | FAT sizing clusters | FAT bits | Raw FAT | Padded FAT | Root relative | Root absolute |
|---|---:|---:|---:|---:|---:|---:|---:|
| Auxiliary | 1 | `0x20000` | 32 | `0x80004` | `0x81000` | `0x82000` | `0x00082400` |
| Auxiliary | 2 | `0x10000` | 32 | `0x40004` | `0x41000` | `0x42000` | `0x00042400` |
| Auxiliary | 4 | `0x8000` | 16 | `0x10002` | `0x11000` | `0x12000` | `0x00012400` |
| Auxiliary | 8 | `0x4000` | 16 | `0x8002` | `0x9000` | `0xA000` | `0x0000A400` |
| Auxiliary | 16 | `0x2000` | 16 | `0x4002` | `0x5000` | `0x6000` | `0x00006400` |
| Auxiliary | 32 | `0x1000` | 16 | `0x2002` | `0x3000` | `0x4000` | `0x00004400` |
| Auxiliary | 64 | `0x800` | 16 | `0x1002` | `0x2000` | `0x3000` | `0x00003400` |
| Cache | 1 | `0x10000` | 32 | `0x40004` | `0x41000` | `0x42000` | `0x08042400` |
| Cache | 2 | `0x8000` | 16 | `0x10002` | `0x11000` | `0x12000` | `0x08012400` |
| Cache | 4 | `0x4000` | 16 | `0x8002` | `0x9000` | `0xA000` | `0x0800A400` |
| Cache | 8 | `0x2000` | 16 | `0x4002` | `0x5000` | `0x6000` | `0x08006400` |
| Cache | 16 | `0x1000` | 16 | `0x2002` | `0x3000` | `0x4000` | `0x08004400` |
| Cache | 32 | `0x800` | 16 | `0x1002` | `0x2000` | `0x3000` | `0x08003400` |
| Cache | 64 | `0x400` | 16 | `0x802` | `0x1000` | `0x2000` | `0x08002400` |
| Extended | 1 | `0x338C0` | 32 | `0xCE304` | `0xCF000` | `0xD0000` | `0x120D0400` |
| Extended | 2 | `0x19C60` | 32 | `0x67184` | `0x68000` | `0x69000` | `0x12069400` |
| Extended | 4 | `0xCE30` | 16 | `0x19C62` | `0x1A000` | `0x1B000` | `0x1201B400` |
| Extended | 8 | `0x6718` | 16 | `0xCE32` | `0xD000` | `0xE000` | `0x1200E400` |
| Extended | 16 | `0x338C` | 16 | `0x671A` | `0x7000` | `0x8000` | `0x12008400` |
| Extended | 32 | `0x19C6` | 16 | `0x338E` | `0x4000` | `0x5000` | `0x12005400` |
| Extended | 64 | `0xCE3` | 16 | `0x19C8` | `0x2000` | `0x3000` | `0x12003400` |

## 4. Data0001

Contains the user Data XTAF header and FAT only, with no cluster payload.
The header follows §3.1 with the following fixed values in the tested profile:

```text
SectorsPerCluster    = 0x20
cluster_size         = 0x4000 (16 KiB)
RootDirectoryCluster = 1
FAT_entry_size       = 4
```

Unlike the system FAT selection rule, the Data FAT uses 32-bit entries even
at sub-GiB capacities. This layout has mounted on retail down to one cluster.

### 4.1 Data FAT

```text
FAT_entry_offset(C) = 0x1000 + C * 4
```

| Value | Meaning |
|---|---|
| `00000000` | Free |
| `FFFFFFF8` | Reserved marker in FAT[0] |
| `FFFFFFFF` | End of chain (fresh root) |
| Valid next cluster number | Next cluster in chain |

Fresh FAT: `FAT[0] = FFFFFFF8`, `FAT[1] = FFFFFFFF`, `FAT[2+] = 0`.

### 4.2 Data FAT geometry

For configured capacity `S` in bytes:

```text
cluster_count     = S / 0x4000              # exact integer division
FAT_entry_count   = cluster_count + 1
raw_FAT_bytes     = FAT_entry_count * 4
FAT_storage_bytes = align_up(raw_FAT_bytes, 0x1000)
Data0001_size     = 0x1000 + FAT_storage_bytes
```

`S` must be positive and cluster-aligned in the supported profile. The
current implementation supports `0x4000 <= S <= 0x800000000` (16 KiB–32 GiB).
The minimum has been mounted on retail; the ceiling is a tool limit, not a
proven format maximum. Capacity granularity is one 16 KiB cluster, not 1 GiB.

## 5. Data0002+

These files contain only the user Data cluster payload, with no additional
XTAF headers or PartitionIDs. The first file begins with cluster 1.

### 5.1 Backing-file segmentation

```text
chunk_size = 0x40000000                       # 1 GiB
file_count = ceil(S / chunk_size)
file_size(i) = min(chunk_size, S - i * chunk_size)
file_name(i) = Data{2 + i:04d}                 # i = 0 .. file_count - 1
```

All files except the final one are exactly 1 GiB. The final file is between
16 KiB and 1 GiB inclusive, aligned to 16 KiB. No empty trailing file is
created at an exact GiB boundary. The sum of backing-file lengths is `S`.

A single partial backing file and a mixture of full files followed by a
partial tail are both supported by the tested layout. The 1.5 GiB and
1 GiB + 16 KiB mixed layouts have mounted on retail.

### 5.2 Cluster-to-file mapping

For cluster `C` with `1 <= C <= S / 0x4000`:

```text
virtual_offset     = (C - 1) * 0x4000
file_number        = 2 + floor(virtual_offset / 0x40000000)
offset_inside_file = virtual_offset % 0x40000000
```

| Cluster | File | Offset |
|---:|---|---:|
| `0x1` | Data0002 | `0x00000000` |
| `0x2` | Data0002 | `0x00004000` |
| `0x10000` | Data0002 | `0x3FFFC000` |
| `0x10001` | Data0003 | `0x00000000` |
| `0x200000` | Data0033 | `0x3FFFC000` |

A free cluster is determined by its FAT entry, not by its payload bytes.
Known FATXplorer specimens may retain stale bytes in free clusters.

### 5.3 Capacity reference and retail results

Calculated geometry for the listed capacities, with retail mounting results
reported during development:

| ConfiguredSize | Bytes (hex) | Clusters | Data0001 size | Backing file lengths | Retail mount |
|---|---:|---:|---:|---|---|
| 16 KiB | `0x4000` | `0x1` | `0x2000` | 16 KiB | Yes |
| 64 MiB | `0x4000000` | `0x1000` | `0x6000` | 64 MiB | Yes |
| 512 MiB | `0x20000000` | `0x8000` | `0x22000` | 512 MiB | Yes |
| 1 GiB − 16 KiB | `0x3FFFC000` | `0xFFFF` | `0x41000` | 1 GiB − 16 KiB | Yes |
| 1 GiB | `0x40000000` | `0x10000` | `0x42000` | 1 GiB | Yes |
| 1 GiB + 16 KiB | `0x40004000` | `0x10001` | `0x42000` | 1 GiB + 16 KiB | Yes |
| 1.5 GiB | `0x60000000` | `0x18000` | `0x62000` | 1 GiB + 512 MiB | Yes |
| 2 GiB | `0x80000000` | `0x20000` | `0x82000` | 2 × 1 GiB | Yes (earlier tests) |
| 4 GiB | `0x100000000` | `0x40000` | `0x102000` | 4 × 1 GiB | Yes (earlier tests) |
| 16 GiB | `0x400000000` | `0x100000` | `0x402000` | 16 × 1 GiB | Yes (earlier tests) |
| 32 GiB | `0x800000000` | `0x200000` | `0x802000` | 32 × 1 GiB | Yes (earlier tests) |

The 16 KiB specimen was originally observed in FATXplorer and subsequently
reproduced on retail with `360mu`. Its only cluster is the root directory;
there are no free Data clusters.

The 1.5 GiB MU was filled with DLC, saves and installers until approximately
2 MB remained. All content appeared in the console storage browser without
reported corruption. This exercises allocation beyond the first 1 GiB
backing file. It is not a full payload readback or checksum comparison.

## 6. Fresh blank state

The following deterministic initialization is used by `360mu`. It is not a
requirement that existing or populated MUs retain this blank state.

- `Data0000`: fixed 512 MiB; signed Type-1 configuration; optional system
  headers, FAT markers and root clusters per §3; disabled slots and other
  unused bytes zeroed.
- All active XTAF headers: `PartitionID = 0`, `RootDirectoryCluster = 1`,
  bytes `0x10..0x13 = 00 00 FF FF`, bytes `0x14..0xFFF = FF`.
- `Data0001`: Data header and FAT per §4; unused FAT entries and alignment
  padding zeroed.
- `Data0002+`: lengths per §5; first `0x4000` bytes of `Data0002` filled
  with `FF` (root directory); remaining free payload zeroed.

## 7. Cross-file invariants and scope

For the supported Type-1 profile:

```text
S = Data0000.ConfiguredSize
S = sum(file lengths of Data0002+)
S / 0x4000 + 1 = number of FAT entries required before padding
Data0001_size = 0x1000 + align_up((S / 0x4000 + 1) * 4, 0x1000)
logical_container_size = 0x20000000 + Data0001_size + S
```

Backing file indices are contiguous, starting at 2; Data cluster 1 begins
at `Data0002 + 0`. System partition enablement and geometry are determined
by their fixed-slot headers, not additional configuration fields.

The logical container size excludes host filesystem allocation rounding and
metadata. Free-space estimation and automatic capacity selection do not
introduce additional on-disk fields.

Local structural and RSA verification do not establish Microsoft certificate
trust, full FATX chain/content integrity or retail acceptance of untested
variants. Type-2 configurations, capacities above 32 GiB, alternative user
Data cluster sizes and other system slot arrangements are outside this
specification's established profile.
