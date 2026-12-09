"""Tests for modelsign.hashing."""
import hashlib

from modelsign.hashing import CHUNK_SIZE, sha256_file


def test_known_value(tmp_path):
    f = tmp_path / "m.bin"
    f.write_bytes(b"hello")
    assert sha256_file(f) == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_empty_file(tmp_path):
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")
    assert sha256_file(f) == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_one_byte_change_changes_digest(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"model-weights-v1")
    b.write_bytes(b"model-weights-v2")
    assert sha256_file(a) != sha256_file(b)


def test_multi_chunk_file_matches_whole_read(tmp_path):
    data = b"x" * (CHUNK_SIZE * 3 + 123)  # bigger than one chunk
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    assert sha256_file(f) == hashlib.sha256(data).hexdigest()
