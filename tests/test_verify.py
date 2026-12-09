"""End-to-end tests: sign a model, then try to break it."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from modelsign import signing
from modelsign.keys import generate_keypair
from modelsign.verify import manifest_path_for, sig_path_for, sign_model, verify_model


def setup(tmp_path):
    """Sara makes keys, trains a model, and signs it."""
    priv, pub = tmp_path / "sara-private.pem", tmp_path / "sara-public.pem"
    generate_keypair(priv, pub)
    model = tmp_path / "model.bin"
    model.write_bytes(b"real model weights")
    sign_model(model, priv, "sara", "v1")
    return model, pub


def test_good_model_accepted(tmp_path):
    model, pub = setup(tmp_path)
    result = verify_model(model, pub)
    assert result.accepted, result.reason


def test_changed_model_rejected(tmp_path):
    model, pub = setup(tmp_path)
    model.write_bytes(b"real model weightZ")  # Bob changes 1 byte
    result = verify_model(model, pub)
    assert not result.accepted
    assert "changed" in result.reason


def test_edited_manifest_rejected(tmp_path):
    model, pub = setup(tmp_path)
    m = manifest_path_for(model)
    m.write_bytes(m.read_bytes().replace(b'"sara"', b'"bob!"'))
    assert not verify_model(model, pub).accepted


def test_swapped_model_and_new_note_rejected(tmp_path):
    """Bob swaps the model AND writes a matching note with his own pen."""
    model, pub = setup(tmp_path)
    bob_priv, bob_pub = tmp_path / "bob-private.pem", tmp_path / "bob-public.pem"
    generate_keypair(bob_priv, bob_pub)
    model.write_bytes(b"evil model weights")
    sign_model(model, bob_priv, "sara", "v1")  # Bob pretends to be Sara
    result = verify_model(model, pub)          # Server uses SARA's checker
    assert not result.accepted
    assert "signature" in result.reason


def test_unknown_algorithm_rejected(tmp_path):
    """Required PQ test (a)."""
    model, pub = setup(tmp_path)
    m = manifest_path_for(model)
    m.write_bytes(m.read_bytes().replace(b"ecdsa-p256-sha256", b"md5-magic"))
    result = verify_model(model, pub)
    assert not result.accepted
    assert "not allowed" in result.reason


def test_algorithm_edited_to_another_allowed_one_rejected(tmp_path, monkeypatch):
    """Required PQ test (b): the algorithm name is inside the signed part.

    We add a second, allowed algorithm just for this test. Bob changes the
    name to it. The name is part of the signed bytes, so the signature breaks.
    """
    def verify_sha384(public_key, data, signature):
        try:
            public_key.verify(signature, data, ec.ECDSA(hashes.SHA384()))
            return True
        except InvalidSignature:
            return False

    monkeypatch.setitem(signing.ALGORITHMS, "ecdsa-p256-sha384", (None, verify_sha384))
    model, pub = setup(tmp_path)
    m = manifest_path_for(model)
    m.write_bytes(m.read_bytes().replace(b"ecdsa-p256-sha256", b"ecdsa-p256-sha384"))
    result = verify_model(model, pub)
    assert not result.accepted
    assert "signature" in result.reason


def test_missing_signature_rejected(tmp_path):
    model, pub = setup(tmp_path)
    sig_path_for(model).unlink()
    assert not verify_model(model, pub).accepted


def test_renamed_model_rejected(tmp_path):
    model, pub = setup(tmp_path)
    other = tmp_path / "other.bin"
    other.write_bytes(model.read_bytes())
    manifest_path_for(other).write_bytes(manifest_path_for(model).read_bytes())
    sig_path_for(other).write_bytes(sig_path_for(model).read_bytes())
    result = verify_model(other, pub)
    assert not result.accepted
    assert "different file" in result.reason
