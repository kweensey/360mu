# 360mu regression suite

Tested against the tagged v0.6.0 source with the v0.7.0 RSA validation fix. The tests use Python's built-in
`unittest` and `unittest.mock`; no third-party packages, actual console
credentials, connected Xbox or physical USB drive are required.

Extract the `tests/` directory into the repository root beside `360mu.py`.
From the repository root run:

```sh
python -m unittest discover -s tests -v
```

Allow at least 2 GiB of free space on the system temporary-file volume.
Some tests create real 512 MiB Data0000 files and a 1 GiB backing file;
filesystems that do not support sparse allocation may allocate their full
length. Temporary files are cleaned up on normal completion, including
simulated errors. Do not run these tests against a real MU or drive root.

The fixture is a newly generated, deliberately public, **test-only** RSA-1024
PKCS#8 private key. The synthetic certificate is assembled in memory and has
no valid Microsoft certificate signature. Never use the fixture as a retail
signing identity. No runtime `cert/` files are read, replaced or included.
OpenSSL was used once to generate the fixture; it is not needed to run tests.

## Coverage

- CLI parsing, defaults, help, dispatch and exit codes.
- DeviceID serialization, fixed SHA-1 vector and drive normalization.
- Configuration field offsets, independent RSA recovery, tampering and key loading.
- All 32 whole-GiB geometries, boundary and sub-GiB sizes, 21 system geometries.
- Deterministic automatic-sizing maximality checks across ten allocation units.
- Real destination-space query, preflight rejection and stale-space recheck.
- Exclusive writes, simulated disk-full and interruption rollback.
- Minimum MU creation, full/partial backing, synthetic populated FAT/root,
  complete small-container binary comparison and checker diagnostics.
- Full 512 MiB retarget, original file SHA-256, byte-for-byte comparison of
  0x23C..EOF, old signature repair, malformed inputs and output protection.

Windows USB discovery and filesystem identification are mocked at the command
boundary. The real destination-space query runs on the current host platform.
The synthetic populated FAT/root test is not a full FATX content-integrity test.
This suite cannot establish Microsoft certificate trust or replace retail tests.

## RSA validation regression

The v0.6.0 expected failure has been converted into a normal regression test.
Malformed RSA-1024 public parameters, an exponent of 1, and out-of-range
signature representatives must be rejected. This validates local signature
verification only; Microsoft certificate trust remains outside the scope.

The corrected suite contains 29 tests, with no expected failures.
