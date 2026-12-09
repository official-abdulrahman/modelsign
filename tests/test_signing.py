"""Tests for modelsign.signing."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from modelsign.signing import ECDSA_P256_SHA256, UnknownAlgorithm, sign, verify

NOTE = b"color: purple"


def new_pen():
    return ec.generate_private_key(ec.SECP256R1())


def test_good_signature_passes():
    pen = new_pen()
    sig = sign(ECDSA_P256_SHA256, pen, NOTE)
    assert verify(ECDSA_P256_SHA256, pen.public_key(), NOTE, sig) is True


def test_changed_note_fails():
    pen = new_pen()
    sig = sign(ECDSA_P256_SHA256, pen, NOTE)
    assert verify(ECDSA_P256_SHA256, pen.public_key(), b"color: green", sig) is False


def test_wrong_checker_fails():
    sara, bob = new_pen(), new_pen()
    sig = sign(ECDSA_P256_SHA256, bob, NOTE)            # Bob signs
    assert verify(ECDSA_P256_SHA256, sara.public_key(), NOTE, sig) is False


def test_unknown_algorithm_rejected():
    pen = new_pen()
    with pytest.raises(UnknownAlgorithm):
        sign("md5-magic", pen, NOTE)
    with pytest.raises(UnknownAlgorithm):
        verify("md5-magic", pen.public_key(), NOTE, b"anything")


def test_wrong_key_type_cannot_verify():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert verify(ECDSA_P256_SHA256, rsa_key.public_key(), NOTE, b"x" * 71) is False


def test_wrong_key_type_cannot_sign():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ValueError):
        sign(ECDSA_P256_SHA256, rsa_key, NOTE)


def test_two_signatures_differ_but_both_valid():
    pen = new_pen()
    a = sign(ECDSA_P256_SHA256, pen, NOTE)
    b = sign(ECDSA_P256_SHA256, pen, NOTE)
    assert a != b
    assert verify(ECDSA_P256_SHA256, pen.public_key(), NOTE, a)
    assert verify(ECDSA_P256_SHA256, pen.public_key(), NOTE, b)
