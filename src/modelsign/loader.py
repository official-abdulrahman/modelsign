"""Verify first, load second. A model that fails the check is never loaded."""

import pickle
import shutil
import tempfile
from pathlib import Path

from modelsign.verify import manifest_path_for, sig_path_for, verify_model


class ModelRejected(Exception):
    """The model failed verification, so it was not loaded."""


def _load_pickle(path):
    with open(path, "rb") as f:
        return pickle.load(f)


def load_verified(model_path, public_key_path, loader=_load_pickle):
    """Return the loaded model, or raise ModelRejected without loading it.

    The files are copied to a private folder first. We verify that copy and
    load that same copy, so nobody can swap the model between check and load.
    """
    model_path = Path(model_path)
    with tempfile.TemporaryDirectory(prefix="modelsign-") as private_dir:
        copy = Path(private_dir) / model_path.name
        try:
            shutil.copyfile(model_path, copy)
            shutil.copyfile(manifest_path_for(model_path), manifest_path_for(copy))
            shutil.copyfile(sig_path_for(model_path), sig_path_for(copy))
        except OSError as exc:
            raise ModelRejected(f"cannot read inputs: {exc}") from exc

        try:
            result = verify_model(copy, public_key_path)
        except Exception as exc:
            raise ModelRejected(f"verifier error: {exc}") from exc
        if not result.accepted:
            raise ModelRejected(result.reason)

        return loader(copy)
