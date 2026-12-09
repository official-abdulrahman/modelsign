"""Key pair: the private pen (signs) and the public checker (verifies)."""
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_keypair(private_path, public_path):
    """Make a new ECDSA P-256 key pair and save both halves to files."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _write_new_file(private_path, private_pem, 0o600)  # only owner can read
    _write_new_file(public_path, public_pem, 0o644)    # anyone can read


def _write_new_file(path, data, mode):
    """Create a NEW file with these permissions. Refuse to overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def load_private_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path):
    return serialization.load_pem_public_key(Path(path).read_bytes())
