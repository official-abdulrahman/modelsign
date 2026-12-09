"""Manifest: the note that describes a model. This is what gets signed."""
import json
from datetime import datetime, timezone
from pathlib import Path

from modelsign.hashing import sha256_file

REQUIRED_FIELDS = (
    "algorithm", "created", "data_version", "model_file", "sha256", "trainer",
)


def build_manifest(model_path, trainer, data_version, algorithm):
    """Make the note for a model file."""
    model_path = Path(model_path)
    return {
        "algorithm": algorithm,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data_version": data_version,
        "model_file": model_path.name,
        "sha256": sha256_file(model_path),
        "trainer": trainer,
    }


def manifest_to_bytes(manifest):
    """Turn the note into exact bytes. Same note -> same bytes, every time."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


def manifest_from_bytes(data):
    """Read the note back and make sure nothing is missing."""
    manifest = json.loads(data.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    missing = [k for k in REQUIRED_FIELDS if k not in manifest]
    if missing:
        raise ValueError(f"manifest missing fields: {missing}")
    return manifest
