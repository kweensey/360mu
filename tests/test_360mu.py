"""Offline regression tests for the supported Type-1 legacy MU profile."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import errno
import hashlib
import importlib
import io
from pathlib import Path
import random
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cmd_check as check
import cmd_create as create
import cmd_deviceid as deviceid
import cmd_retarget as retarget
import common
import config
import rsa_crypto as rsa
import usb_ident as usb

cli = importlib.import_module("360mu")
KIB = 1024
MIB = 1024**2
GIB = 1024**3
CLUSTER = 16384
ID = bytes(range(20))
NEW_ID = b"\xA5" * 20
FIXTURE = Path(__file__).parent / "fixtures" / "test-only-private.pem"


def synthetic_identity():
    key = rsa.load_pkcs8_rsa_private(FIXTURE)
    cert = bytearray(424)
    # Only the public key fields are meaningful; no Microsoft signature.
    cert[36:40] = key.e.to_bytes(4, "big")
    modulus = key.n.to_bytes(128, "big")
    cert[40:168] = b"".join(modulus[i:i+8] for i in range(120, -1, -8))
    return bytes(cert), key


def expected_file_sizes(size):
    clusters = size // CLUSTER
    fat_pages = ((clusters + 1) * 4 + 4095) // 4096
    full, tail = divmod(size, GIB)
    return (512*MIB, (1+fat_pages)*4096) + (GIB,)*full + ((tail,) if tail else ())


def expected_allocation(sizes, unit):
    return sum(-(-length // unit) * unit for length in (*sizes, 32*(len(sizes)+1))) + unit


class CliTests(unittest.TestCase):
    def test_device_id_parser(self):
        self.assertEqual(cli.parse_device_id("aB"*20), "ab"*20)
        for value in ("", "a"*39, "a"*41, "a"*38+"  ", "0x"+"a"*38, "g"*40, "ａ"*40):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                cli.parse_device_id(value)

    def test_capacity_parser(self):
        for n in range(1, 33):
            self.assertEqual(cli.parse_create_size(str(n)), n*GIB)
        for text, size in [("16KiB", CLUSTER), ("64mib", 64*MIB), ("1536MiB", 1536*MIB), ("2GiB", 2*GIB), ("AUTO", None)]:
            self.assertEqual(cli.parse_create_size(text), size)
        for text in ("0", "33", "1.5GiB", "15KiB", "17KiB", "-1", "1GB", " 1", ""):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                cli.parse_create_size(text)

    def test_dispatch_defaults_and_help(self):
        parser = cli.build_parser()
        args = parser.parse_args(["create", "out", "--device-id", ID.hex()])
        self.assertEqual(args.size, 32*GIB)
        self.assertIs(args.func, create.cmd_create)
        for name in ("create", "retarget", "check", "deviceid"):
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ex:
                parser.parse_args([name, "--help"])
            self.assertEqual(ex.exception.code, 0)
        for argv in (["create", "out"], ["create", "out", "--target", "D:", "--device-id", ID.hex()]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ex:
                parser.parse_args(argv)
            self.assertEqual(ex.exception.code, 2)

    def test_main_dispatch_and_version(self):
        with patch.object(sys, "argv", ["360mu.py", "--version"]), redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as ex:
            cli.main()
        self.assertEqual(ex.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"360mu {cli.VERSION}")
        with patch.object(deviceid, "identify_usb", return_value=SimpleNamespace(device_id=ID)), patch.object(sys, "argv", ["360mu.py", "deviceid", "D:", "--expect", ID.hex()]), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(), 0)

    def test_main_exit_codes(self):
        for error, code in ((KeyboardInterrupt(), 130), (OSError("test"), 1), (ValueError("test"), 1), (RuntimeError("test"), 1)):
            with patch.object(cli, "build_parser", side_effect=error), redirect_stderr(io.StringIO()) as out:
                self.assertEqual(cli.main(), code)
                self.assertNotIn("Traceback", out.getvalue())


class IdentityTests(unittest.TestCase):
    def test_known_device_id_vector(self):
        descriptor = bytes.fromhex("120100020000004034127856000101020301")
        strings = tuple(bytes.fromhex(s) for s in ("04034100", "04034200", "04034300"))
        expected = bytes.fromhex("0012345600000200120100020000004034127856000101020301040341000403420004034300")
        self.assertEqual(usb.build_device_id_input(0x123456, 512, descriptor, *strings), expected)
        self.assertEqual(usb.construct_device_id(0x123456, 512, descriptor, *strings).hex(), "150f982ec3305f0def2a9c1c7507ddf0273845d2")
        self.assertEqual(usb.build_device_id_input(0x123456, 512, descriptor), expected[:26])
        for args in ((-1, 512, descriptor), (2**32, 512, descriptor), (1, 2**32, descriptor), (1, 512, descriptor[:-1]), (1, 512, b"\0"*18)):
            with self.assertRaises(ValueError):
                usb.build_device_id_input(*args)

    def test_drive_normalization(self):
        for target in ("d:", "D:\\", " d:/ "):
            self.assertEqual(usb.normalize_windows_drive(target), "D:")
        for target in ("D", "D:\\Xbox360", "PhysicalDrive1", "1:"):
            with self.assertRaises(ValueError):
                usb.normalize_windows_drive(target)

    def test_deviceid_command_match(self):
        with patch.object(deviceid, "identify_usb", return_value=SimpleNamespace(device_id=ID)):
            for expected, code in ((None, 0), (ID.hex(), 0), (NEW_ID.hex(), 1)):
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(deviceid.cmd_deviceid(argparse.Namespace(target="D:", verbose=False, expect=expected)), code)
                self.assertIn(ID.hex(), out.getvalue())


class GeometryTests(unittest.TestCase):
    def test_data_geometry(self):
        sizes = [n*GIB for n in range(1, 33)] + [CLUSTER, 64*MIB, 512*MIB, GIB-CLUSTER, GIB+CLUSTER, 1536*MIB, 1023*CLUSTER, 1024*CLUSTER]
        for size in sizes:
            with self.subTest(size=size):
                layout = create.derive_data_layout(size)
                expected = expected_file_sizes(size)
                self.assertEqual(create.container_file_sizes(layout), expected)
                self.assertEqual(layout.cluster_count, size//CLUSTER)
                self.assertEqual(layout.fat_size, expected[1]-4096)
                self.assertEqual(layout.backing_file_count, len(expected)-2)
        for size in (0, -CLUSTER, CLUSTER-1, CLUSTER+1, 32*GIB+CLUSTER, True, 16384.0):
            with self.assertRaises(ValueError):
                create.derive_data_layout(size)

    def test_all_system_geometries(self):
        for slot in (128*MIB, 64*MIB, 0x0CE30000):
            for kib in (1, 2, 4, 8, 16, 32, 64):
                with self.subTest(slot=slot, kib=kib):
                    layout = create.derive_system_layout(slot, kib)
                    clusters = slot//(kib*KIB)
                    width = 2 if clusters < 65520 else 4
                    fat = -(-((clusters+1)*width)//4096)*4096
                    self.assertEqual((layout.fat_entry_size, layout.fat_size, layout.data_start_rel), (width, fat, 4096+fat))
                    self.assertEqual(layout.sectors_per_cluster, 2*kib)
        with self.assertRaises(ValueError):
            create.derive_system_layout(128*MIB, 3)

    def test_allocation_and_auto_maximality(self):
        rng = random.Random(360)
        sizes = [CLUSTER, 64*MIB, 512*MIB, GIB-CLUSTER, GIB, GIB+CLUSTER, 1536*MIB, 32*GIB]
        sizes += [rng.randint(1, 32*GIB//CLUSTER)*CLUSTER for _ in range(40)]
        for unit in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 2097152):
            for size in sizes:
                with self.subTest(unit=unit, size=size):
                    requirement = expected_allocation(expected_file_sizes(size), unit)
                    self.assertEqual(create.allocated_container_size(create.derive_data_layout(size), unit), requirement)
                    for free in (requirement-1, requirement, requirement+unit):
                        if free < expected_allocation(expected_file_sizes(CLUSTER), unit):
                            with self.assertRaises(OSError):
                                create.derive_auto_layout(free, unit)
                            continue
                        result = create.derive_auto_layout(free, unit).data_size
                        self.assertLessEqual(expected_allocation(expected_file_sizes(result), unit), free)
                        self.assertEqual(result % CLUSTER, 0)
                        if result < 32*GIB:
                            self.assertGreater(expected_allocation(expected_file_sizes(result+CLUSTER), unit), free)
                        else:
                            self.assertEqual(result, 32*GIB)

    def test_preflight_rounding(self):
        sizes = (512*MIB, 8192, CLUSTER)
        need = expected_allocation(sizes, 32768)
        for available in (need-1, need):
            with patch.object(common, "get_destination_space", return_value=(available, 32768)):
                if available < need:
                    with self.assertRaises(OSError):
                        common.ensure_free_space(Path("unused"), sizes)
                else:
                    common.ensure_free_space(Path("unused"), sizes)
        for sizes, unit in (((), 4096), ((-1,), 4096), ((1,), 0)):
            with self.assertRaises(ValueError):
                common.allocated_output_size(sizes, unit)

    def test_exclusive_file_creation_and_transaction(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"out"
            path.write_bytes(b"existing")
            with ExitStack() as stack, self.assertRaises(FileExistsError):
                common.open_new_output(path, stack)
            self.assertEqual(path.read_bytes(), b"existing")
            path.unlink()
            with ExitStack() as stack:
                with common.open_new_output(path, stack) as f:
                    f.write(b"completed")
                stack.pop_all()
            self.assertEqual(path.read_bytes(), b"completed")
            path.unlink()
            with ExitStack() as stack:
                with common.open_new_output(path, stack) as f:
                    f.write(b"partial")
            self.assertFalse(path.exists())

    def test_real_destination_query(self):
        with tempfile.TemporaryDirectory() as root:
            available, unit = common.get_destination_space(Path(root))
            self.assertGreaterEqual(available, 0)
            self.assertGreater(unit, 0)


class ConfigTests(unittest.TestCase):
    def test_signing_and_independent_rsa_recovery(self):
        cert, key = synthetic_identity()
        self.assertEqual(rsa.console_cert_public_key(cert), (key.n, key.e))
        cfg = create.build_config(cert, key, ID, 1536*MIB)
        self.assertEqual(len(cfg), 1024)
        self.assertEqual(cfg[:424], cert)
        self.assertEqual(cfg[552:572], ID)
        self.assertEqual(struct.unpack_from(">IQHH", cfg, 572), (552, 1536*MIB, 65535, 65535))
        digest_info = bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(cfg[552:]).digest()
        expected = b"\0\1" + b"\xff"*(125-len(digest_info)) + b"\0" + digest_info
        recovered = pow(int.from_bytes(cfg[424:552], "little"), key.e, key.n).to_bytes(128, "big")
        self.assertEqual(recovered, expected)
        self.assertTrue(config.verify_config_signature(cfg))
        for offset in (424, 552, 576, 1023):
            changed = bytearray(cfg)
            changed[offset] ^= 1
            self.assertFalse(config.verify_config_signature(changed))

    def test_invalid_rsa_exponent_rejected(self):
        # An exponent of 1 must not pass local RSA verification.
        cert, key = synthetic_identity()
        cfg = bytearray(create.build_config(cert, key, ID, CLUSTER))
        cfg[36:40] = (1).to_bytes(4, "big")
        cfg[424:552] = rsa.emsa_pkcs1_v1_5_sha1(bytes(cfg[552:]))[::-1]
        self.assertFalse(config.verify_config_signature(cfg))
        for exponent in (-1, 0, 1, 2, key.n - 1, key.n):
            with self.subTest(exponent=exponent):
                self.assertFalse(rsa.verify_stored_sha1(
                    bytes(cfg[552:]), bytes(cfg[424:552]), key.n, exponent))

    def test_invalid_rsa_modulus_rejected(self):
        _, key = synthetic_identity()
        for modulus in (0, 1, -key.n, key.n >> 1, key.n - 1, (key.n << 1) | 1):
            with self.subTest(modulus=modulus):
                # Reject invalid keys before modular exponentiation.
                with patch.object(rsa, "pow", create=True, side_effect=AssertionError("invalid key reached RSA operation")):
                    self.assertFalse(rsa.verify_stored_sha1(b"test", bytes(128), modulus, key.e))

    def test_rsa_signature_range(self):
        _, key = synthetic_identity()
        payload = b"RSA range regression 1"
        signature = rsa.sign_stored_sha1(payload, key)
        self.assertTrue(rsa.verify_stored_sha1(payload, signature, key.n, key.e))
        # A noncanonical representative of the same residue is not a valid signature.
        out_of_range = int.from_bytes(signature, "little") + key.n
        self.assertLess(out_of_range, 2**1024)
        for invalid in (out_of_range.to_bytes(128, "little"), key.n.to_bytes(128, "little"), signature[:-1], signature + b"\0"):
            with self.subTest(length=len(invalid)):
                self.assertFalse(rsa.verify_stored_sha1(payload, invalid, key.n, key.e))

    def test_signing_material_loading(self):
        cert, key = synthetic_identity()
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root/"cert").mkdir()
            with patch.object(common, "resource_path", side_effect=lambda name: root/name):
                with self.assertRaises(FileNotFoundError):
                    common.load_signing_material()
                (root/"cert/private.pem").write_bytes(FIXTURE.read_bytes())
                with self.assertRaises(FileNotFoundError):
                    common.load_signing_material()
                (root/"cert/console-cert.bin").write_bytes(cert)
                self.assertEqual(common.load_signing_material(), (cert, key))

    def test_invalid_identity_and_key(self):
        cert, key = synthetic_identity()
        with self.assertRaises(ValueError):
            config.validate_signing_identity(cert[:-1], key)
        changed = bytearray(cert)
        changed[39] ^= 1
        with self.assertRaises(ValueError):
            config.validate_signing_identity(changed, key)
        with self.assertRaises(ValueError):
            create.build_config(cert, key, ID[:-1], CLUSTER)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"invalid.pem"
            for content in ("invalid", "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----"):
                path.write_text(content, encoding="ascii")
                with self.assertRaises(ValueError):
                    rsa.load_pkcs8_rsa_private(path)


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.cert, self.key = synthetic_identity()
        self.output = io.StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(redirect_stdout(self.output))
        stack.enter_context(patch.object(create, "load_signing_material", return_value=(self.cert, self.key)))

    def make_mu(self, size=CLUSTER, name="Xbox360", aux=32, cache=32, ext=None):
        path = self.root/name
        args = argparse.Namespace(output=path, target=None, device_id=ID.hex(), size=size, aux=aux, cache=cache, ext=ext)
        self.assertEqual(create.cmd_create(args), 0)
        return path

    def test_minimum_mu_and_system_bytes(self):
        path = self.make_mu(aux=1, cache=32, ext=4)
        self.assertEqual(tuple(p.stat().st_size for p in sorted(path.iterdir())), (512*MIB, 8192, CLUSTER))
        with (path/"Data0000").open("rb") as f:
            cfg = f.read(1024)
            self.assertTrue(config.verify_config_signature(cfg))
            for offset, slot, kib in ((0x400, 128*MIB, 1), (0x08000400, 64*MIB, 32), (0x12000400, 0x0CE30000, 4)):
                layout = create.derive_system_layout(slot, kib)
                f.seek(offset)
                self.assertEqual(f.read(20), struct.pack(">4sIII", b"XTAF", 0, kib*2, 1)+b"\0\0\xff\xff")
                self.assertEqual(f.read(4096-20), b"\xff"*(4096-20))
                self.assertEqual(f.read(2*layout.fat_entry_size), b"\xff"*(layout.fat_entry_size-1)+b"\xf8"+b"\xff"*layout.fat_entry_size)
                f.seek(offset+layout.data_start_rel)
                self.assertEqual(f.read(kib*KIB), b"\xff"*(kib*KIB))
        fat = (path/"Data0001").read_bytes()
        self.assertEqual(fat[:20], struct.pack(">4sIII", b"XTAF", 0, 32, 1)+b"\0\0\xff\xff")
        self.assertEqual(fat[4096:4104], bytes.fromhex("fffffff8ffffffff"))
        self.assertEqual(fat[4104:], b"\0"*(8192-4104))
        self.assertEqual((path/"Data0002").read_bytes(), b"\xff"*CLUSTER)
        self.assertTrue(check.check_container(path, ID))

    def test_partial_tail_and_populated_check(self):
        # Actual file lengths; allow for non-sparse files on Windows.
        path = self.make_mu(GIB+CLUSTER, aux=None, cache=None)
        self.assertEqual(tuple(p.stat().st_size for p in sorted(path.iterdir())), expected_file_sizes(GIB+CLUSTER))
        with (path/"Data0001").open("r+b") as f:
            f.seek(4100)
            f.write(struct.pack(">II", 2, 0xffffffff))
        with (path/"Data0002").open("r+b") as f:
            f.write(b"synthetic occupied directory bytes")
        with (path/"Data0003").open("r+b") as f:
            f.write(b"tail contents")
        before = {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in path.iterdir()}
        self.assertTrue(check.check_container(path, ID))
        self.assertEqual(before, {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in path.iterdir()})

    def test_auto_and_explicit_identical_small_mu(self):
        need = expected_allocation(expected_file_sizes(CLUSTER), 4096)
        with patch.object(create, "get_destination_space", return_value=(need, 4096)), patch.object(common, "get_destination_space", return_value=(need, 4096)):
            a = self.make_mu(None, "auto")
            b = self.make_mu(CLUSTER, "explicit")
        for file in sorted(a.iterdir()):
            with file.open("rb") as left, (b/file.name).open("rb") as right:
                while True:
                    chunk = left.read(8*MIB)
                    self.assertEqual(chunk, right.read(8*MIB))
                    if not chunk:
                        break

    def test_output_protection_and_rollback(self):
        path = self.root/"existing"
        path.mkdir()
        sentinel = path/"data0033"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.make_mu(name="existing")
        self.assertEqual(sentinel.read_bytes(), b"keep")
        for failure in (OSError(errno.ENOSPC, "disk full"), KeyboardInterrupt()):
            path = self.root/"rollback"
            path.mkdir(exist_ok=True)
            unrelated = path/"keep.txt"
            unrelated.write_bytes(b"keep")
            def fail(directory, layout, rollback):
                with common.open_new_output(directory/"Data0002", rollback) as f:
                    f.write(b"partial")
                    raise failure
            with patch.object(create, "create_backing_store", side_effect=fail), self.assertRaises(type(failure)):
                self.make_mu(name="rollback")
            self.assertEqual(list(path.iterdir()), [unrelated])
            self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_no_output_on_insufficient_space_and_auto_recheck(self):
        need = expected_allocation(expected_file_sizes(CLUSTER), 4096)
        with patch.object(create, "get_destination_space", return_value=(need, 4096)), patch.object(common, "get_destination_space", return_value=(need-1, 4096)):
            for size in (CLUSTER, None):
                with self.assertRaises(OSError):
                    self.make_mu(size)
                self.assertEqual(list((self.root/"Xbox360").iterdir()), [])

    def test_check_detects_mutations(self):
        path = self.make_mu()
        self.assertFalse(check.check_container(path, NEW_ID))
        self.assertFalse(check.check_container(path, None))
        for name, offset, replacement in (("Data0000", 424, b"\0"), ("Data0000", 572, b"\0\0\0\0"), ("Data0001", 0, b"BAD!"), ("Data0001", 4096, b"\0"*4)):
            with self.subTest(name=name, offset=offset), (path/name).open("r+b") as f:
                f.seek(offset)
                original = f.read(len(replacement))
                # Guarantee that even a one-byte mutation changes the input.
                if original == replacement:
                    replacement = bytes([original[0]^1])+original[1:]
                f.seek(offset); f.write(replacement); f.flush()
                try:
                    self.assertFalse(check.check_container(path, ID))
                finally:
                    f.seek(offset); f.write(original); f.flush()
        extra = path/"Data0003"
        extra.touch()
        self.assertFalse(check.check_container(path, ID))
        extra.unlink()
        backing = path/"Data0002"
        backing.unlink()
        self.assertFalse(check.check_container(path, ID))
        backing.write_bytes(b"wrong size")
        self.assertFalse(check.check_container(path, ID))

    def test_check_command_mocked_windows(self):
        path = self.make_mu()
        # Replace only the drive-root constructor; real container reads remain.
        with patch.object(check, "Path", return_value=path.parent), patch.object(check, "identify_usb", return_value=SimpleNamespace(device_id=ID)), patch.object(check, "get_volume_filesystem", return_value="FAT32") as filesystem:
            self.assertEqual(check.cmd_check(argparse.Namespace(target="d:")), 0)
            filesystem.return_value = "NTFS"
            self.assertEqual(check.cmd_check(argparse.Namespace(target="d:")), 1)

    def test_retarget_full_preservation(self):
        source = self.make_mu()/"Data0000"
        target = self.root/"new.bin"
        with source.open("r+b") as f:
            f.seek(1023); f.write(b"\xA1")  # Invalid old signature is repairable.
            f.seek(512*MIB-4); f.write(b"tail")
        original_digest = retarget.sha256_file(source)
        result = retarget.retarget_data0000(source, target, self.cert, self.key, NEW_ID)
        self.assertFalse(result.old_signature_valid)
        self.assertTrue(result.new_signature_valid)
        self.assertEqual(result.new_device_id, NEW_ID)
        self.assertEqual(retarget.sha256_file(source), original_digest)
        with source.open("rb") as old, target.open("rb") as new:
            cfg = new.read(1024)
            self.assertTrue(config.verify_config_signature(cfg))
            self.assertEqual(cfg[552:572], NEW_ID)
            old.seek(572); new.seek(572)
            while True:
                chunk = old.read(8*MIB)
                self.assertEqual(chunk, new.read(8*MIB))
                if not chunk:
                    break
        self.assertEqual(result.output_sha256, retarget.sha256_file(target))
        with self.assertRaises(FileExistsError):
            retarget.retarget_data0000(source, target, self.cert, self.key, ID)
        self.assertEqual(result.output_sha256, retarget.sha256_file(target))

    def test_retarget_rejects_bad_inputs_and_rolls_back(self):
        source = self.root/"short.bin"; source.write_bytes(b"\0"*1024)
        output = self.root/"new.bin"
        def run(src=source, dst=output):
            return retarget.retarget_data0000(src, dst, self.cert, self.key, NEW_ID)
        with self.assertRaises(ValueError):
            run()
        self.assertFalse(output.exists())
        source = self.make_mu()/"Data0000"
        with self.assertRaises(ValueError):
            run(source, source)
        with patch.object(common, "get_destination_space", return_value=(0, 4096)), self.assertRaises(OSError):
            run(source)
        self.assertFalse(output.exists())
        def interrupted(src, dst, **kwargs):
            dst.write(src.read(1024))
            raise KeyboardInterrupt()
        with patch.object(retarget.shutil, "copyfileobj", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            run(source)
        self.assertFalse(output.exists())
        def disk_full(src, dst, **kwargs):
            dst.write(src.read(1024))
            raise OSError(errno.ENOSPC, "disk full")
        with patch.object(retarget.shutil, "copyfileobj", side_effect=disk_full), self.assertRaises(OSError):
            run(source)
        self.assertFalse(output.exists())
        self.assertEqual(source.stat().st_size, 512*MIB)
        with source.open("r+b") as f:
            f.seek(572); f.write(b"\0"*4)
        with self.assertRaises(ValueError):
            run(source)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
