#!/usr/bin/env python3
"""
USB identity discovery helpers
"""

from __future__ import annotations

from dataclasses import dataclass
import ctypes
import hashlib
import os
import re
import struct
import subprocess


USB_DEVICE_DESCRIPTOR_TYPE = 0x01
USB_STRING_DESCRIPTOR_TYPE = 0x03
USB_LANG_EN_US = 0x0409


@dataclass(frozen=True)
class UsbIdentity:
    """Physical USB identity and the exact bytes used to derive DeviceID."""

    drive: str
    disk_number: int
    disk_size: int
    bytes_per_sector: int
    geometry_source: str
    total_sectors: int

    usb_instance_id: str
    pnp_chain: tuple[str, ...]
    hub_path: str
    connection_index: int

    device_descriptor: bytes
    manufacturer_descriptor: bytes
    product_descriptor: bytes
    serial_descriptor: bytes

    manufacturer: str
    product: str
    serial: str

    sha1_input: bytes
    device_id: bytes

    @property
    def vid(self) -> int:
        return int.from_bytes(self.device_descriptor[8:10], "little")

    @property
    def pid(self) -> int:
        return int.from_bytes(self.device_descriptor[10:12], "little")

    @property
    def bcd_usb(self) -> int:
        return int.from_bytes(self.device_descriptor[2:4], "little")

    @property
    def bcd_device(self) -> int:
        return int.from_bytes(self.device_descriptor[12:14], "little")


def build_device_id_input(
    total_sectors: int,
    bytes_per_sector: int,
    device_descriptor: bytes,
    manufacturer_descriptor: bytes = b"",
    product_descriptor: bytes = b"",
    serial_descriptor: bytes = b"",
) -> bytes:
    """Build the exact byte string hashed for a legacy Xbox 360 DeviceID."""
    if not (0 <= total_sectors <= 0xFFFFFFFF):
        raise ValueError("total_sectors must fit in uint32")
    if not (0 <= bytes_per_sector <= 0xFFFFFFFF):
        raise ValueError("bytes_per_sector must fit in uint32")
    if len(device_descriptor) != 18:
        raise ValueError("USB_DEVICE_DESCRIPTOR must be exactly 18 bytes")
    if device_descriptor[0] != 18 or device_descriptor[1] != USB_DEVICE_DESCRIPTOR_TYPE:
        raise ValueError("invalid USB_DEVICE_DESCRIPTOR header")

    return (
        struct.pack(">I", total_sectors)
        + struct.pack(">I", bytes_per_sector)
        + device_descriptor
        + manufacturer_descriptor
        + product_descriptor
        + serial_descriptor
    )


def construct_device_id(
    total_sectors: int,
    bytes_per_sector: int,
    device_descriptor: bytes,
    manufacturer_descriptor: bytes = b"",
    product_descriptor: bytes = b"",
    serial_descriptor: bytes = b"",
) -> bytes:
    """Construct the 20-byte legacy Xbox 360 USB DeviceID."""
    blob = build_device_id_input(
        total_sectors,
        bytes_per_sector,
        device_descriptor,
        manufacturer_descriptor,
        product_descriptor,
        serial_descriptor,
    )
    return hashlib.sha1(blob).digest()


def _decode_usb_string_descriptor(raw: bytes) -> str:
    if not raw:
        return ""
    if len(raw) < 2 or raw[1] != USB_STRING_DESCRIPTOR_TYPE:
        return "<invalid>"
    n = min(raw[0], len(raw))
    return raw[2:n].decode("utf-16le", errors="replace")


def normalize_windows_drive(target: str) -> str:
    t = target.strip().replace("/", "\\")
    m = re.fullmatch(r"([A-Za-z]):(?:\\)?", t)
    if not m:
        raise ValueError("target must be a drive letter such as E: or E:\\\\")
    return m.group(1).upper() + ":"


if os.name == "nt":
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    cfgmgr32 = ctypes.WinDLL("cfgmgr32", use_last_error=True)

    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    OPEN_EXISTING = 3
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    GENERIC_WRITE = 0x40000000

    DIGCF_PRESENT = 0x00000002
    DIGCF_DEVICEINTERFACE = 0x00000010
    ERROR_NO_MORE_ITEMS = 259
    ERROR_INSUFFICIENT_BUFFER = 122

    CR_SUCCESS = 0x00000000
    MAX_DEVICE_ID_LEN = 512

    IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0

    # usbioctl.h / CTL_CODE(FILE_DEVICE_USB=0x22, function, METHOD_BUFFERED,
    # FILE_ANY_ACCESS)
    IOCTL_USB_GET_NODE_INFORMATION = 0x00220408
    IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410
    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

        @classmethod
        def from_string(cls, text: str):
            import uuid

            u = uuid.UUID(text)
            raw = u.bytes_le
            g = cls()
            g.Data1 = int.from_bytes(raw[0:4], "little")
            g.Data2 = int.from_bytes(raw[4:6], "little")
            g.Data3 = int.from_bytes(raw[6:8], "little")
            for i, b in enumerate(raw[8:16]):
                g.Data4[i] = b
            return g

    GUID_DEVINTERFACE_DISK = GUID.from_string(
        "53f56307-b6bf-11d0-94f2-00a0c91efb8b"
    )
    GUID_DEVINTERFACE_USB_HUB = GUID.from_string(
        "f18a0e88-c30c-11d0-8815-00a0c906bed8"
    )

    class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("InterfaceClassGuid", GUID),
            ("Flags", wintypes.DWORD),
            ("Reserved", ctypes.c_void_p),
        ]

    class SP_DEVINFO_DATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("ClassGuid", GUID),
            ("DevInst", wintypes.DWORD),
            ("Reserved", ctypes.c_void_p),
        ]

    class STORAGE_DEVICE_NUMBER(ctypes.Structure):
        _fields_ = [
            ("DeviceType", wintypes.DWORD),
            ("DeviceNumber", wintypes.DWORD),
            ("PartitionNumber", wintypes.DWORD),
        ]

    class DISK_GEOMETRY(ctypes.Structure):
        _fields_ = [
            ("Cylinders", ctypes.c_longlong),
            ("MediaType", wintypes.DWORD),
            ("TracksPerCylinder", wintypes.DWORD),
            ("SectorsPerTrack", wintypes.DWORD),
            ("BytesPerSector", wintypes.DWORD),
        ]

    class DISK_GEOMETRY_EX_HEAD(ctypes.Structure):
        _fields_ = [
            ("Geometry", DISK_GEOMETRY),
            ("DiskSize", ctypes.c_longlong),
        ]

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL

    setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(GUID),
        wintypes.LPCWSTR,
        wintypes.HWND,
        wintypes.DWORD,
    ]
    setupapi.SetupDiGetClassDevsW.restype = wintypes.HANDLE
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wintypes.HANDLE]
    setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(GUID),
        wintypes.DWORD,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(SP_DEVINFO_DATA),
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL

    cfgmgr32.CM_Get_Parent.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Parent.restype = wintypes.DWORD
    cfgmgr32.CM_Get_Device_IDW.argtypes = [
        wintypes.DWORD,
        wintypes.LPWSTR,
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Device_IDW.restype = wintypes.DWORD


def _require_windows() -> None:
    if os.name != "nt":
        raise RuntimeError("automatic DeviceID discovery currently requires Windows")


def _win_error(prefix: str) -> OSError:
    err = ctypes.get_last_error()
    return OSError(err, f"{prefix}: {ctypes.FormatError(err).strip()}")


def _win_open(path: str, access: int = 0):
    _require_windows()
    h = kernel32.CreateFileW(
        path,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if h == INVALID_HANDLE_VALUE:
        raise _win_error(f"CreateFileW({path})")
    return h


def _win_open_usb_hub(path: str):
    """Open a USB hub the same way Microsoft's USBView sample does."""
    _require_windows()
    h = kernel32.CreateFileW(
        path,
        GENERIC_WRITE,
        FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if h == INVALID_HANDLE_VALUE:
        raise _win_error(f"CreateFileW({path})")
    return h


def _win_ioctl(handle, code: int, in_buf, in_len: int, out_buf, out_len: int) -> int:
    returned = wintypes.DWORD(0)
    ok = kernel32.DeviceIoControl(
        handle,
        code,
        in_buf,
        in_len,
        out_buf,
        out_len,
        ctypes.byref(returned),
        None,
    )
    if not ok:
        raise _win_error(f"DeviceIoControl(0x{code:08X})")
    return int(returned.value)


def _volume_disk_number(target: str) -> int:
    drive = normalize_windows_drive(target)
    h = _win_open(rf"\\.\{drive}")
    try:
        info = STORAGE_DEVICE_NUMBER()
        _win_ioctl(
            h,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            None,
            0,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        return int(info.DeviceNumber)
    finally:
        kernel32.CloseHandle(h)


def _physical_disk_geometry_wmi(disk_number: int) -> tuple[int, int]:
    """Diagnostic-only legacy fallback; never used as DeviceID hash input."""
    ps = (
        "$d=Get-WmiObject Win32_DiskDrive -Filter 'Index="
        + str(disk_number)
        + "'; if($null -eq $d){exit 3}; "
        "Write-Output ($d.Size.ToString() + '|' + $d.BytesPerSector.ToString())"
    )
    cp = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if cp.returncode != 0:
        raise RuntimeError((cp.stderr or cp.stdout).strip())

    line = next(
        (x.strip() for x in reversed(cp.stdout.splitlines()) if "|" in x),
        "",
    )
    if not line:
        raise RuntimeError(f"WMI returned no Size|BytesPerSector: {cp.stdout!r}")
    a, b = line.split("|", 1)
    return int(a), int(b)


def _physical_disk_geometry(disk_number: int) -> tuple[int, int, str]:
    """Obtain the exact physical disk capacity used by the DeviceID hash."""
    path = rf"\\.\PhysicalDrive{disk_number}"
    h = _win_open(path)
    try:
        buf = ctypes.create_string_buffer(1024)
        returned = _win_ioctl(
            h,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            buf,
            ctypes.sizeof(buf),
        )
        if returned < ctypes.sizeof(DISK_GEOMETRY_EX_HEAD):
            raise RuntimeError(
                "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX returned only "
                f"{returned} bytes"
            )

        head = DISK_GEOMETRY_EX_HEAD.from_buffer_copy(
            buf.raw[: ctypes.sizeof(DISK_GEOMETRY_EX_HEAD)]
        )
        size = int(head.DiskSize)
        bps = int(head.Geometry.BytesPerSector)

        if bps <= 0 or size <= 0 or (size % bps):
            raise RuntimeError(
                f"invalid extended geometry: size={size}, bytes_per_sector={bps}"
            )

        return size, bps, "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX"

    except OSError as ex:
        try:
            wmi_size, wmi_bps = _physical_disk_geometry_wmi(disk_number)
            diag = (
                f"; WMI CHS estimate={wmi_size:,} bytes, "
                f"bytes/sector={wmi_bps}"
            )
        except Exception:
            diag = ""

        raise RuntimeError(
            "Could not obtain exact physical disk capacity with "
            "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX. Refusing to compute a DeviceID "
            f"from an inexact CHS/WMI size{diag}. Original error: {ex}"
        ) from ex
    finally:
        kernel32.CloseHandle(h)


def _enumerate_device_interfaces(guid) -> list[tuple[str, int]]:
    _require_windows()
    hdev = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    )
    if hdev == INVALID_HANDLE_VALUE:
        raise _win_error("SetupDiGetClassDevsW")

    results: list[tuple[str, int]] = []
    try:
        index = 0
        while True:
            iface = SP_DEVICE_INTERFACE_DATA()
            iface.cbSize = ctypes.sizeof(iface)

            ctypes.set_last_error(0)
            ok = setupapi.SetupDiEnumDeviceInterfaces(
                hdev, None, ctypes.byref(guid), index, ctypes.byref(iface)
            )
            if not ok:
                err = ctypes.get_last_error()
                if err == ERROR_NO_MORE_ITEMS:
                    break
                raise _win_error("SetupDiEnumDeviceInterfaces")

            needed = wintypes.DWORD(0)
            devinfo = SP_DEVINFO_DATA()
            devinfo.cbSize = ctypes.sizeof(devinfo)

            ctypes.set_last_error(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev,
                ctypes.byref(iface),
                None,
                0,
                ctypes.byref(needed),
                ctypes.byref(devinfo),
            )
            err = ctypes.get_last_error()
            if needed.value == 0 or err != ERROR_INSUFFICIENT_BUFFER:
                raise _win_error("SetupDiGetDeviceInterfaceDetailW(size)")

            detail = ctypes.create_string_buffer(needed.value)
            ctypes.c_uint32.from_buffer(detail).value = (
                8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            )

            devinfo = SP_DEVINFO_DATA()
            devinfo.cbSize = ctypes.sizeof(devinfo)

            ok = setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev,
                ctypes.byref(iface),
                detail,
                needed.value,
                None,
                ctypes.byref(devinfo),
            )
            if not ok:
                raise _win_error("SetupDiGetDeviceInterfaceDetailW")

            # SP_DEVICE_INTERFACE_DETAIL_DATA_W.DevicePath begins at byte +4.
            path = ctypes.wstring_at(ctypes.addressof(detail) + 4)
            results.append((path, int(devinfo.DevInst)))
            index += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)

    return results


def _disk_devinst_for_number(disk_number: int) -> int:
    for path, devinst in _enumerate_device_interfaces(GUID_DEVINTERFACE_DISK):
        try:
            h = _win_open(path)
        except OSError:
            continue

        try:
            info = STORAGE_DEVICE_NUMBER()
            _win_ioctl(
                h,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                None,
                0,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if int(info.DeviceNumber) == disk_number:
                return devinst
        except OSError:
            pass
        finally:
            kernel32.CloseHandle(h)

    raise RuntimeError(
        f"could not map PhysicalDrive{disk_number} to its PnP disk node"
    )


def _cm_device_id(devinst: int) -> str:
    buf = ctypes.create_unicode_buffer(MAX_DEVICE_ID_LEN)
    cr = cfgmgr32.CM_Get_Device_IDW(devinst, buf, MAX_DEVICE_ID_LEN, 0)
    if cr != CR_SUCCESS:
        raise RuntimeError(f"CM_Get_Device_IDW failed: CR=0x{cr:X}")
    return buf.value


def _cm_parent(devinst: int) -> int:
    parent = wintypes.DWORD()
    cr = cfgmgr32.CM_Get_Parent(ctypes.byref(parent), devinst, 0)
    if cr != CR_SUCCESS:
        raise RuntimeError(f"CM_Get_Parent failed: CR=0x{cr:X}")
    return int(parent.value)


def _find_usb_ancestor(disk_devinst: int) -> tuple[int, str, list[str]]:
    cur = disk_devinst
    chain: list[str] = []
    for _ in range(16):
        instance_id = _cm_device_id(cur)
        chain.append(instance_id)
        if instance_id.upper().startswith("USB\\VID_"):
            return cur, instance_id, chain
        cur = _cm_parent(cur)
    raise RuntimeError(
        "could not find USB\\VID_xxxx&PID_xxxx ancestor for target disk"
    )


def _hub_interface_for_devinst(hub_devinst: int) -> str:
    for path, devinst in _enumerate_device_interfaces(GUID_DEVINTERFACE_USB_HUB):
        if devinst == hub_devinst:
            return path
    raise RuntimeError(
        "could not find a GUID_DEVINTERFACE_USB_HUB path for parent hub"
    )


def _usb_hub_port_count(hub_handle) -> int:
    buf = ctypes.create_string_buffer(128)
    struct.pack_into("<I", buf, 0, 0)  # UsbHub
    _win_ioctl(
        hub_handle,
        IOCTL_USB_GET_NODE_INFORMATION,
        buf,
        ctypes.sizeof(buf),
        buf,
        ctypes.sizeof(buf),
    )
    ports = int(buf.raw[6])
    if ports <= 0:
        raise RuntimeError("USB hub reports zero ports")
    return ports


def _usb_device_descriptor(hub_handle, port: int) -> bytes:
    buf = ctypes.create_string_buffer(64)
    struct.pack_into("<I", buf, 0, port)
    _win_ioctl(
        hub_handle,
        IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
        buf,
        ctypes.sizeof(buf),
        buf,
        ctypes.sizeof(buf),
    )
    desc = bytes(buf.raw[4:22])
    if (
        len(desc) != 18
        or desc[0] != 18
        or desc[1] != USB_DEVICE_DESCRIPTOR_TYPE
    ):
        raise RuntimeError(f"port {port}: no valid USB device descriptor")
    return desc


def _usb_descriptor_request(
    hub_handle,
    port: int,
    descriptor_type: int,
    descriptor_index: int,
    lang_id: int,
    max_desc: int = 255,
) -> bytes:
    """Issue USB_DESCRIPTOR_REQUEST in the same form as the working POC."""
    request_size = 12
    total = request_size + max_desc
    buf = ctypes.create_string_buffer(total)

    struct.pack_into("<I", buf, 0, port)
    struct.pack_into(
        "<H",
        buf,
        6,
        ((descriptor_type & 0xFF) << 8) | (descriptor_index & 0xFF),
    )
    struct.pack_into("<H", buf, 8, lang_id & 0xFFFF)
    struct.pack_into("<H", buf, 10, max_desc & 0xFFFF)

    returned = _win_ioctl(
        hub_handle,
        IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
        buf,
        total,
        buf,
        total,
    )

    if returned < request_size + 2:
        raise RuntimeError(f"descriptor request returned only {returned} bytes")

    data_len = returned - request_size
    raw = bytes(buf.raw[request_size : request_size + data_len])
    if len(raw) < 2:
        raise RuntimeError("descriptor request returned no descriptor data")

    n = raw[0]
    if n < 2 or n > len(raw):
        raise RuntimeError(
            f"malformed descriptor: bLength={n}, returned_data={len(raw)}, "
            f"raw={raw[:32].hex()}"
        )
    return raw[:n]


def _usb_supported_languages(hub_handle, port: int) -> list[int]:
    raw = _usb_descriptor_request(
        hub_handle,
        port,
        USB_STRING_DESCRIPTOR_TYPE,
        0,
        0,
        255,
    )
    if raw[1] != USB_STRING_DESCRIPTOR_TYPE or raw[0] < 4:
        return []
    payload = raw[2 : raw[0]]
    return [
        int.from_bytes(payload[i : i + 2], "little")
        for i in range(0, len(payload) - 1, 2)
    ]


def _usb_string_descriptor(
    hub_handle,
    port: int,
    index: int,
    lang_id: int = USB_LANG_EN_US,
) -> bytes:
    if index == 0:
        return b""

    try:
        raw = _usb_descriptor_request(
            hub_handle,
            port,
            USB_STRING_DESCRIPTOR_TYPE,
            index,
            lang_id,
            255,
        )
    except OSError as ex:
        try:
            langs = _usb_supported_languages(hub_handle, port)
            lang_text = ", ".join(f"0x{x:04X}" for x in langs) or "<none returned>"
        except Exception as lang_ex:
            lang_text = f"<could not query LANGIDs: {lang_ex}>"
        raise RuntimeError(
            f"USB string descriptor {index} request for LANGID "
            f"0x{lang_id:04X} failed: {ex}; supported LANGIDs: {lang_text}"
        ) from ex

    if raw[1] != USB_STRING_DESCRIPTOR_TYPE:
        raise RuntimeError(
            f"USB string descriptor {index}: wrong descriptor type "
            f"0x{raw[1]:02X}"
        )
    if raw[0] % 2:
        raise RuntimeError(
            f"USB string descriptor {index}: odd bLength {raw[0]}"
        )
    return raw


def _vid_pid_from_instance_id(instance_id: str) -> tuple[int, int]:
    m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", instance_id)
    if not m:
        raise RuntimeError(f"could not parse VID/PID from {instance_id}")
    return int(m.group(1), 16), int(m.group(2), 16)


def _usb_instance_serial(instance_id: str) -> str:
    return instance_id.rsplit("\\", 1)[1] if "\\" in instance_id else ""


def get_volume_filesystem(target: str) -> str:
    """Return the filesystem name of a Windows drive using GetVolumeInformationW."""
    if os.name != "nt":
        raise RuntimeError("volume filesystem detection requires Windows")
    root = normalize_windows_drive(target) + "\\"
    filesystem = ctypes.create_unicode_buffer(256)
    query = kernel32.GetVolumeInformationW
    query.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
        wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD,
        wintypes.LPWSTR, wintypes.DWORD,
    ]
    query.restype = wintypes.BOOL
    if not query(root, None, 0, None, None, None, filesystem, len(filesystem)):
        raise _win_error(f"GetVolumeInformationW({root})")
    return filesystem.value


def identify_usb(target: str) -> UsbIdentity:
    """Discover a physical USB device and calculate its legacy DeviceID."""
    _require_windows()
    drive = normalize_windows_drive(target)

    disk_number = _volume_disk_number(drive)
    disk_size, bytes_per_sector, geometry_source = _physical_disk_geometry(
        disk_number
    )
    total_sectors = disk_size // bytes_per_sector
    if total_sectors > 0xFFFFFFFF:
        raise RuntimeError(
            f"physical sector count {total_sectors} exceeds the uint32 DeviceID input"
        )

    disk_devinst = _disk_devinst_for_number(disk_number)
    usb_devinst, usb_instance_id, pnp_chain = _find_usb_ancestor(disk_devinst)
    vid, pid = _vid_pid_from_instance_id(usb_instance_id)
    pnp_serial = _usb_instance_serial(usb_instance_id)

    hub_devinst = _cm_parent(usb_devinst)
    hub_path = _hub_interface_for_devinst(hub_devinst)
    hub = _win_open_usb_hub(hub_path)
    try:
        port_count = _usb_hub_port_count(hub)
        matches: list[tuple[int, bytes, bytes, str]] = []

        for port in range(1, port_count + 1):
            try:
                desc = _usb_device_descriptor(hub, port)
            except Exception:
                continue

            d_vid = int.from_bytes(desc[8:10], "little")
            d_pid = int.from_bytes(desc[10:12], "little")
            if (d_vid, d_pid) != (vid, pid):
                continue

            serial_raw = b""
            serial_text = ""
            if desc[16]:
                try:
                    serial_raw = _usb_string_descriptor(hub, port, desc[16])
                    serial_text = _decode_usb_string_descriptor(serial_raw)
                except Exception:
                    # Keep the VID/PID candidate; exact descriptor retrieval below
                    # will provide the useful error if this becomes the selected port.
                    pass

            matches.append((port, desc, serial_raw, serial_text))

        selected = None
        if pnp_serial:
            exact = [
                match
                for match in matches
                if match[3].casefold() == pnp_serial.casefold()
            ]
            if len(exact) == 1:
                selected = exact[0]

        if selected is None and len(matches) == 1:
            selected = matches[0]

        if selected is None:
            detail = ", ".join(
                f"port {port}: serial={serial!r}"
                for port, _, _, serial in matches
            ) or "none"
            raise RuntimeError(
                "could not uniquely identify target USB port on its parent hub; "
                f"VID:PID {vid:04X}:{pid:04X}, PnP serial {pnp_serial!r}, "
                f"candidates: {detail}"
            )

        port, desc, _, _ = selected
        manufacturer = (
            _usb_string_descriptor(hub, port, desc[14]) if desc[14] else b""
        )
        product = _usb_string_descriptor(hub, port, desc[15]) if desc[15] else b""
        serial = _usb_string_descriptor(hub, port, desc[16]) if desc[16] else b""
    finally:
        kernel32.CloseHandle(hub)

    sha1_input = build_device_id_input(
        total_sectors,
        bytes_per_sector,
        desc,
        manufacturer,
        product,
        serial,
    )
    device_id = hashlib.sha1(sha1_input).digest()

    return UsbIdentity(
        drive=drive,
        disk_number=disk_number,
        disk_size=disk_size,
        bytes_per_sector=bytes_per_sector,
        geometry_source=geometry_source,
        total_sectors=total_sectors,
        usb_instance_id=usb_instance_id,
        pnp_chain=tuple(pnp_chain),
        hub_path=hub_path,
        connection_index=port,
        device_descriptor=desc,
        manufacturer_descriptor=manufacturer,
        product_descriptor=product,
        serial_descriptor=serial,
        manufacturer=_decode_usb_string_descriptor(manufacturer),
        product=_decode_usb_string_descriptor(product),
        serial=_decode_usb_string_descriptor(serial),
        sha1_input=sha1_input,
        device_id=device_id,
    )
