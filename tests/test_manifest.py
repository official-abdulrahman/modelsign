"""Tests for modelsign.manifest."""
import pytest

from modelsign.manifest import (
    REQUIRED_FIELDS, build_manifest, manifest_from_bytes, manifest_to_bytes,
)


def make_model(tmp_path):
    f = tmp_path / "model.bin"
    f.write_bytes(b"hello")
    return f


def test_build_has_all_fields(tmp_path):
    m = build_manifest(make_model(tmp_path), "sara", "v1", "ecdsa-p256-sha256")
    for field in REQUIRED_FIELDS:
        assert field in m
    assert m["algorithm"] == "ecdsa-p256-sha256"
    assert m["sha256"] == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_same_note_gives_same_bytes():
    a = {"trainer": "sara", "algorithm": "x"}
    b = {"algorithm": "x", "trainer": "sara"}  # same note, different order
    assert manifest_to_bytes(a) == manifest_to_bytes(b)


def test_round_trip(tmp_path):
    m = build_manifest(make_model(tmp_path), "sara", "v1", "ecdsa-p256-sha256")
    assert manifest_from_bytes(manifest_to_bytes(m)) == m


def test_missing_field_rejected(tmp_path):
    m = build_manifest(make_model(tmp_path), "sara", "v1", "ecdsa-p256-sha256")
    del m["algorithm"]
    with pytest.raises(ValueError):
        manifest_from_bytes(manifest_to_bytes(m))


def test_not_an_object_rejected():
    with pytest.raises(ValueError):
        manifest_from_bytes(b'["not", "a", "note"]')
