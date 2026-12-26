"""Sign a model, and check it before use. The checker answers ACCEPT or REJECT."""
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm

from modelsign.hashing import sha256_file
from modelsign.keys import load_private_key, load_public_key
from modelsign.manifest import build_manifest, manifest_from_bytes, manifest_to_bytes
from modelsign.signing import ALGORITHMS, ECDSA_P256_SHA256, sign, verify


def manifest_path_for(model_path):
    return Path(f"{model_path}.manifest.json")


def sig_path_for(model_path):
    return Path(f"{model_path}.sig")


def sign_model(model_path, private_key_path, trainer, data_version,
               algorithm=ECDSA_P256_SHA256):
    """Trainer side: write the note (manifest) and its signature next to the model."""
    model_path = Path(model_path)
    manifest = build_manifest(model_path, trainer, data_version, algorithm)
    data = manifest_to_bytes(manifest)
    signature = sign(algorithm, load_private_key(private_key_path), data)
    manifest_path_for(model_path).write_bytes(data)
    sig_path_for(model_path).write_bytes(signature)
    return manifest


@dataclass
class Check:
    """One line of evidence behind the answer."""
    name: str
    passed: bool
    detail: str


@dataclass
class Result:
    accepted: bool
    reason: str
    checks: list[Check] = field(default_factory=list)

    def __str__(self):
        return ("ACCEPT" if self.accepted else "REJECT") + ": " + self.reason


def _clean(text, limit=60):
    """Manifest text may come from an attacker: keep it from controlling the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def _fingerprint_check(digest, manifest):
    if digest == manifest["sha256"]:
        return Check("fingerprint", True, f"{digest[:16]} matches the manifest")
    return Check("fingerprint", False,
                 f"manifest {_clean(manifest['sha256'], 16)}, this file {digest[:16]}")


def verify_model(model_path, public_key_path):
    """Server side: check everything, in order. Any problem -> REJECT."""
    model_path = Path(model_path)

    # 1. Read the note, the signature and the checker.
    try:
        data = manifest_path_for(model_path).read_bytes()
        signature = sig_path_for(model_path).read_bytes()
        public_key = load_public_key(public_key_path)
    except (OSError, ValueError, UnsupportedAlgorithm) as e:
        return Result(False, f"cannot read files ({type(e).__name__})")

    # 2. Is the note readable and complete?
    try:
        manifest = manifest_from_bytes(data)
    except ValueError:
        return Result(False, "manifest is not valid")

    # 3. Is the algorithm on the allow-list?
    algorithm = manifest["algorithm"]
    if not isinstance(algorithm, str) or algorithm not in ALGORITHMS:
        return Result(False, f"algorithm not allowed: {algorithm!r}")

    # 4. Did the real trainer sign these exact bytes?
    trainer = _clean(manifest["trainer"])
    if not verify(algorithm, public_key, data, signature):
        checks = [Check("signature", False,
                        f"says {trainer}, but not signed with this public key")]
        # The answer is already REJECT. This only shows what a checksum would say.
        try:
            checks.append(_fingerprint_check(sha256_file(model_path), manifest))
        except OSError:
            pass
        return Result(False, "bad signature", checks)
    checks = [Check("signature", True, f"signed by {trainer}")]

    # 5. Is this note about this file?
    if manifest["model_file"] != model_path.name:
        checks.append(Check("file name", False,
                            f"signed as {_clean(manifest['model_file'])}"))
        return Result(False, "manifest is for a different file", checks)

    # 6. Does the model still give the same fingerprint?
    try:
        digest = sha256_file(model_path)
    except OSError:
        return Result(False, "cannot read model file", checks)
    checks.append(_fingerprint_check(digest, manifest))
    if digest != manifest["sha256"]:
        return Result(False, "model file has been changed", checks)

    return Result(True, f"signed by {trainer} with {algorithm}", checks)
