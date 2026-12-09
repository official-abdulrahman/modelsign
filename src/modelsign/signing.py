"""Sign and verify bytes. One sign/verify pair per algorithm, picked by name."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ECDSA_P256_SHA256 = "ecdsa-p256-sha256"


class UnknownAlgorithm(Exception):
    """The algorithm name is not on the allow-list."""


def _is_p256(key):
    return (
        isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey))
        and isinstance(key.curve, ec.SECP256R1)
    )


def _ecdsa_p256_sign(private_key, data):
    if not _is_p256(private_key):
        raise ValueError("key is not an ECDSA P-256 private key")
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def _ecdsa_p256_verify(public_key, data, signature):
    if not _is_p256(public_key):
        return False  # wrong kind of checker -> reject
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# THE ALLOW-LIST. Adding ML-DSA later = one new line here.
ALGORITHMS = {
    ECDSA_P256_SHA256: (_ecdsa_p256_sign, _ecdsa_p256_verify),
}


def sign(algorithm, private_key, data):
    if algorithm not in ALGORITHMS:
        raise UnknownAlgorithm(algorithm)
    sign_fn, _ = ALGORITHMS[algorithm]
    return sign_fn(private_key, data)


def verify(algorithm, public_key, data, signature):
    """Return True only if the signature is good. Unknown algorithm -> error."""
    if algorithm not in ALGORITHMS:
        raise UnknownAlgorithm(algorithm)
    _, verify_fn = ALGORITHMS[algorithm]
    return verify_fn(public_key, data, signature)
