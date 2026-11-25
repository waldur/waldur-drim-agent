"""Signed validation evidence (Ed25519).

A validation report is written next to the package it validated as three
objects: ``report.json``, ``report.json.sig`` (the raw 64-byte Ed25519
signature over the exact bytes of ``report.json``) and ``report.json.pub``
(the public key, PEM). Anyone holding the package can check the report
without Waldur, and the key's fingerprint, which Waldur shows, says whose
key signed it.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALGORITHM = "ed25519"


class SigningKeyError(Exception):
    """The configured key is missing or not an Ed25519 private key."""


class Signer:
    """Signs with one Ed25519 private key."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        """Keep the key."""
        self.key = key

    @classmethod
    def load(cls, path: str) -> Signer:
        """Read a PEM private key; refuses anything but Ed25519."""
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            msg = f"cannot read the signing key: {e.strerror}"
            raise SigningKeyError(msg) from e
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError) as e:
            msg = "the signing key is not an unencrypted PEM private key"
            raise SigningKeyError(msg) from e
        if not isinstance(key, Ed25519PrivateKey):
            msg = "the signing key is not an Ed25519 key"
            raise SigningKeyError(msg)
        return cls(key)

    def sign(self, data: bytes) -> bytes:
        """The detached signature of ``data``."""
        return self.key.sign(data)

    def public_pem(self) -> bytes:
        """The public key as PEM (SubjectPublicKeyInfo)."""
        return self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def fingerprint(self) -> str:
        """``SHA256:`` and the hex SHA-256 of the raw 32-byte public key."""
        return fingerprint(self.key.public_key())


def fingerprint(public_key: Ed25519PublicKey) -> str:
    """A public key's fingerprint, as reports and Waldur show it."""
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "SHA256:" + hashlib.sha256(raw).hexdigest()


def pem_fingerprint(public_pem: bytes) -> Optional[str]:
    """The fingerprint of a PEM public key; None when it is not Ed25519."""
    try:
        key = serialization.load_pem_public_key(public_pem)
    except (ValueError, TypeError):
        return None
    return fingerprint(key) if isinstance(key, Ed25519PublicKey) else None


def verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Whether ``signature`` is the key's signature of ``data``."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415

    key = serialization.load_pem_public_key(public_pem)
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(signature, data)
    except InvalidSignature:
        return False
    return True
