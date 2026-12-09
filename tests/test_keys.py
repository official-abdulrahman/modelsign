"""Tests for modelsign.keys."""
import stat

import pytest

from modelsign.keys import generate_keypair, load_private_key, load_public_key


def make_pair(tmp_path, name="k"):
    priv = tmp_path / f"{name}-private.pem"
    pub = tmp_path / f"{name}-public.pem"
    generate_keypair(priv, pub)
    return priv, pub


def test_private_key_is_owner_only(tmp_path):
    priv, pub = make_pair(tmp_path)
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    assert stat.S_IMODE(pub.stat().st_mode) == 0o644


def test_refuses_to_overwrite(tmp_path):
    priv, pub = make_pair(tmp_path)
    with pytest.raises(FileExistsError):
        generate_keypair(priv, pub)


def test_pen_and_checker_match(tmp_path):
    priv, pub = make_pair(tmp_path)
    from_private = load_private_key(priv).public_key().public_numbers()
    from_public = load_public_key(pub).public_numbers()
    assert from_private == from_public


def test_two_pairs_are_different(tmp_path):
    _, pub_a = make_pair(tmp_path, "a")
    _, pub_b = make_pair(tmp_path, "b")
    assert pub_a.read_bytes() != pub_b.read_bytes()
