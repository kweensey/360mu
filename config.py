#!/usr/bin/env python3
"""
Signed 0x400-byte Data0000 configuration helpers
"""

from __future__ import annotations

from rsa_crypto import (
    CONSOLE_CERT_SIZE,
    RsaPrivateKey,
    console_cert_public_key,
    sign_stored_sha1,
    verify_stored_sha1,
)


DATA0000_SIZE = 0x20000000
CONFIG_SIZE = 0x400

CERT_OFF = 0x000
CERT_LEN = CONSOLE_CERT_SIZE

SIG_OFF = 0x1A8
SIG_LEN = 0x80

DEVICE_ID_OFF = 0x228
DEVICE_ID_LEN = 0x14

CERT_SIZE_OFF = 0x23C
CONFIGURED_SIZE_OFF = 0x240
READ_SPEED_OFF = 0x248
WRITE_SPEED_OFF = 0x24A

SIGNED_START = 0x228
SIGNED_END = 0x400

TYPE1_CERTIFICATE_SIZE = 0x228
DEFAULT_READ_SPEED = 0xFFFF
DEFAULT_WRITE_SPEED = 0xFFFF


def validate_signing_identity(
    certificate: bytes,
    private_key: RsaPrivateKey,
) -> None:
    """Require a 0x1A8-byte console certificate matching the RSA private key."""
    if len(certificate) != CERT_LEN:
        raise ValueError(
            f"console-cert.bin must be exactly 0x{CERT_LEN:X} bytes"
        )

    cert_n, cert_e = console_cert_public_key(certificate)
    if cert_n != private_key.n or cert_e != private_key.e:
        raise ValueError("console-cert.bin does not match private.pem")


def validate_device_id(device_id: bytes) -> None:
    """Require a legacy 20-byte physical USB DeviceID."""
    if len(device_id) != DEVICE_ID_LEN:
        raise ValueError("DeviceID must be exactly 20 bytes")


def verify_config_signature(config: bytes | bytearray) -> bool:
    """Verify the stored RSA/SHA-1 signature of one complete 0x400-byte config."""
    if len(config) != CONFIG_SIZE:
        raise ValueError(
            f"USB config must be exactly 0x{CONFIG_SIZE:X} bytes"
        )

    certificate = bytes(config[CERT_OFF:CERT_OFF + CERT_LEN])
    signature = bytes(config[SIG_OFF:SIG_OFF + SIG_LEN])
    n, e = console_cert_public_key(certificate)

    return verify_stored_sha1(
        bytes(config[SIGNED_START:SIGNED_END]),
        signature,
        n,
        e,
    )


def sign_config(
    config: bytearray,
    certificate: bytes,
    private_key: RsaPrivateKey,
) -> None:
    """
    Install the console certificate and sign one mutable 0x400-byte config.

    Callers are responsible for populating DeviceID and any command-specific
    signed fields before calling this function.
    """
    if len(config) != CONFIG_SIZE:
        raise ValueError(
            f"USB config must be exactly 0x{CONFIG_SIZE:X} bytes"
        )

    validate_signing_identity(certificate, private_key)

    config[CERT_OFF:CERT_OFF + CERT_LEN] = certificate

    payload = bytes(config[SIGNED_START:SIGNED_END])
    signature = sign_stored_sha1(payload, private_key)
    if len(signature) != SIG_LEN:
        raise ValueError("signing key must be RSA-1024")

    config[SIG_OFF:SIG_OFF + SIG_LEN] = signature

    if not verify_config_signature(config):
        raise RuntimeError("internal signature verification failed")
