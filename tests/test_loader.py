import pickle
from pathlib import Path

import pytest

from modelsign import loader
from modelsign.keys import generate_keypair
from modelsign.loader import ModelRejected, load_verified
from modelsign.verify import sign_model


class RunsCodeOnLoad:
    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        return (Path.touch, (self.marker,))


@pytest.fixture
def signed(tmp_path):
    model, private, public = (tmp_path / n for n in ("m.pkl", "private.pem", "public.pem"))
    model.write_bytes(pickle.dumps({"weights": [1, 2, 3]}))
    generate_keypair(private, public)
    sign_model(model, private, "Tester", "v1")
    return model, public


def test_good_model_loads(signed):
    assert load_verified(*signed) == {"weights": [1, 2, 3]}


def test_malicious_pickle_never_runs(signed, tmp_path):
    model, public = signed
    marker = tmp_path / "HACKED"
    evil = pickle.dumps(RunsCodeOnLoad(marker))

    pickle.loads(evil)  # prove the attack is real
    assert marker.exists()
    marker.unlink()

    model.write_bytes(evil)
    with pytest.raises(ModelRejected):
        load_verified(model, public)
    assert not marker.exists()


def test_loader_not_called_on_reject(signed):
    model, public = signed
    model.write_bytes(b"changed")
    calls = []
    with pytest.raises(ModelRejected):
        load_verified(model, public, loader=calls.append)
    assert calls == []


@pytest.mark.parametrize("suffix", ["", ".manifest.json", ".sig"])
def test_missing_file_rejected(signed, suffix):
    model, public = signed
    Path(f"{model}{suffix}").unlink()
    with pytest.raises(ModelRejected):
        load_verified(model, public)


def test_swap_after_check_does_not_matter(signed, monkeypatch):
    """The attacker replaces the file right after it passes the check."""
    model, public = signed
    real_verify = loader.verify_model

    def verify_then_swap(path, key):
        result = real_verify(path, key)
        model.write_bytes(pickle.dumps("swapped"))
        return result

    monkeypatch.setattr(loader, "verify_model", verify_then_swap)
    assert load_verified(model, public) == {"weights": [1, 2, 3]}


def test_real_sklearn_model(tmp_path):
    pytest.importorskip("sklearn")
    from sklearn.datasets import load_iris
    from sklearn.linear_model import LogisticRegression

    x, y = load_iris(return_X_y=True)
    trained = LogisticRegression(max_iter=1000).fit(x, y)
    model, private, public = (tmp_path / n for n in ("iris.pkl", "a.pem", "b.pem"))
    model.write_bytes(pickle.dumps(trained))
    generate_keypair(private, public)
    sign_model(model, private, "Tester", "iris-v1")
    assert (load_verified(model, public).predict(x) == trained.predict(x)).all()
