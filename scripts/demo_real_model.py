"""Demo: a real scikit-learn model, and two ways to fake it.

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
from modelsign.report import format_report
from modelsign.verify import sign_model, verify_model

PUBLISHER = "Noor Shop"


class FakeModel:
    """Not a model. Opening this pickle runs Path.touch(marker)."""

    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        return (Path.touch, (self.marker,))


def try_to_load(model_file, public, marker):
    """Show the report, then load through modelsign. Return True if it was blocked."""
    print(format_report(verify_model(model_file, public)))
    try:
        load_verified(model_file, public)
        blocked = False
    except ModelRejected:
        blocked = True
    ran = marker.exists()
    marker.unlink(missing_ok=True)
    print(f"  attacker code ran: {'YES' if ran else 'NO'}\n")
    return blocked and not ran


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        model_file, marker = tmp / "iris.pkl", tmp / "HACKED"
        private, public = tmp / "private.pem", tmp / "public.pem"

        print("[1/4] The publisher trains a model and signs it. The user verifies and loads it.")
        x, y = load_iris(return_X_y=True)
        x_train, x_test, y_train, y_test = train_test_split(x, y, random_state=0)
        model = LogisticRegression(max_iter=1000).fit(x_train, y_train)
        model_file.write_bytes(pickle.dumps(model))
        generate_keypair(private, public)
        sign_model(model_file, private, PUBLISHER, "iris-v1")
        print(format_report(verify_model(model_file, public)))
        loaded = load_verified(model_file, public)
        print(f"  model works: accuracy {loaded.score(x_test, y_test):.2f}\n")

        print("[2/4] An attacker swaps the file. The user opens it with no check.")
        model_file.write_bytes(pickle.dumps(FakeModel(marker)))
        with open(model_file, "rb") as f:
            pickle.load(f)
        unsafe_ran = marker.exists()
        marker.unlink(missing_ok=True)
        print(f"  attacker code ran: {'YES' if unsafe_ran else 'NO'}\n")

        print("[3/4] Same swapped file, with the publisher's signature copied next to it.")
        copied_blocked = try_to_load(model_file, public, marker)

        print("[4/4] The attacker signs the swapped file with their own key, using the same name.")
        generate_keypair(tmp / "attacker-private.pem", tmp / "attacker-public.pem")
        sign_model(model_file, tmp / "attacker-private.pem", PUBLISHER, "iris-v1")
        resigned_blocked = try_to_load(model_file, public, marker)

        ok = unsafe_ran and copied_blocked and resigned_blocked
        print(f"RESULT: {'PASS, both attacks were blocked' if ok else 'FAIL'}")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
