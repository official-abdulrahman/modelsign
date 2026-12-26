"""Demo: a real scikit-learn model, then an attacker swaps the file.

Run:  python scripts/demo_real_model.py
Everything happens in a temporary folder. The "attack" only creates an
empty file called HACKED, to prove that code ran.
"""

import pickle
import tempfile
from pathlib import Path

from sklearn.datasets import load_iris
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

from modelsign.keys import generate_keypair
from modelsign.loader import ModelRejected, load_verified
from modelsign.verify import sign_model


class FakeModel:
    """Not a model. Opening this pickle runs Path.touch(marker)."""

    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        return (Path.touch, (self.marker,))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        model_file = tmp / "iris.pkl"
        marker = tmp / "HACKED"
        private, public = tmp / "private.pem", tmp / "public.pem"

        print("[1/5] Train a real model (iris flowers)")
        x, y = load_iris(return_X_y=True)
        x_train, x_test, y_train, y_test = train_test_split(x, y, random_state=0)
        model = LogisticRegression(max_iter=1000).fit(x_train, y_train)
        model_file.write_bytes(pickle.dumps(model))
        print(f"      saved {model_file.name}, {model_file.stat().st_size} bytes")

        print("[2/5] Trainer signs it")
        generate_keypair(private, public)
        sign_model(model_file, private, "Abdulrahman", "iris-v1")
        print("      manifest and signature written")

        print("[3/5] Server verifies, then loads")
        loaded = load_verified(model_file, public)
        print(f"      ACCEPT: accuracy {loaded.score(x_test, y_test):.2f}")

        print("[4/5] Attacker swaps the file. Server opens it with NO check")
        model_file.write_bytes(pickle.dumps(FakeModel(marker)))
        with open(model_file, "rb") as f:
            pickle.load(f)
        unsafe_ran = marker.exists()
        print(f"      attacker code ran: {'YES' if unsafe_ran else 'NO'}")
        marker.unlink(missing_ok=True)

        print("[5/5] Same swapped file, opened through modelsign")
        rejected = False
        try:
            load_verified(model_file, public)
            print("      ACCEPT (this should never happen)")
        except ModelRejected as exc:
            rejected = True
            print(f"      REJECT: {exc}")
        safe_ran = marker.exists()
        print(f"      attacker code ran: {'YES' if safe_ran else 'NO'}")

        ok = unsafe_ran and rejected and not safe_ran
        print(f"\nRESULT: {'PASS, the attack was blocked' if ok else 'FAIL'}")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
