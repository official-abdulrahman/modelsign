"""modelsign demo: sign a model, verify it, then try three attacks.

Run from the repo root:  python scripts/demo.py
Uses keys/dev-private.pem and keys/dev-public.pem. Writes only to a temp folder.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from modelsign.verify import manifest_path_for, sign_model, verify_model  # noqa: E402

PRIVATE = Path("keys/dev-private.pem")
PUBLIC = Path("keys/dev-public.pem")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        model = Path(tmp) / "fraud-model.bin"
        model.write_bytes(b"pretend these are model weights " * 1000)

        print("[1/5] Sign the model (trainer side)")
        m = sign_model(model, PRIVATE, "abdulrahman", "dataset-v1")
        print(f"      sha256    : {m['sha256']}")
        print(f"      algorithm : {m['algorithm']}")
        print(f"      files     : {model.name}, .manifest.json, .sig\n")

        print("[2/5] Verify the untouched model (server side)")
        print(f"      {verify_model(model, PUBLIC)}\n")

        print("[3/5] Attack: change 1 byte of the model")
        original = model.read_bytes()
        model.write_bytes(original[:-1] + b"X")
        print(f"      {verify_model(model, PUBLIC)}")
        model.write_bytes(original)
        print()

        print("[4/5] Attack: change the algorithm name in the manifest")
        mpath = manifest_path_for(model)
        good_manifest = mpath.read_bytes()
        mpath.write_bytes(good_manifest.replace(b"ecdsa-p256-sha256", b"md5-magic"))
        print(f"      {verify_model(model, PUBLIC)}")
        mpath.write_bytes(good_manifest)
        print()

        print("[5/5] Attack: change the trainer name in the manifest")
        mpath.write_bytes(good_manifest.replace(b"abdulrahman", b"bob-the-bad"))
        print(f"      {verify_model(model, PUBLIC)}")
        mpath.write_bytes(good_manifest)
        print()

        print("SUMMARY")
        print("  untouched model    -> ACCEPT")
        print("  any change at all  -> REJECT, with the reason")


if __name__ == "__main__":
    main()
