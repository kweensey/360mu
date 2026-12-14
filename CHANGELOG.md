# Changelog

## v0.9.0

- Added license
- Added changelog

## v0.8.0

- Updated README
- Added `specs.md` with current format geometry and hardware findings

## v0.7.0

- Added a regression suite
- Fixed RSA signature verification to reject malformed public parameters and out-of-range signature values

## v0.6.0

- Added `--size auto` for maximum fitting capacity up to 32 GiB
- Unified allocation-aware free-space checks for creation and retargeting

## v0.5.0

- Added the read-only `check` command for filesystem, container, signature and DeviceID validation

## v0.4.0

- Added destination free-space checks before creation and retargeting

## v0.3.0

- Added capacities from 16 KiB to 32 GiB in 16 KiB increments
- Added explicit KiB, MiB and GiB size suffixes
- Supported sub-GiB and partial trailing backing files

## v0.2.0

- Prevented existing output files from being overwritten
- Added rollback of incomplete output on failure or interruption
- Tightened DeviceID and retarget input validation
- Added graceful Ctrl+C handling

## v0.1.0

- Initial release: `deviceid`, `create` and `retarget` commands
- Supported legacy Type-1 configuration signing, whole-GiB capacities and optional system partitions
