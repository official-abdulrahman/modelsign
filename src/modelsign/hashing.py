"""SHA-256 fingerprint of a model file."""
import hashlib
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # read 1 MiB at a time


def sha256_file(path) -> str:
    """Return the SHA-256 digest of a file as a 64-char hex string."""
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()
