import stat

import pytest

from modelsign import cli


@pytest.fixture
def signed(tmp_path):
    model = tmp_path / "model.bin"
    model.write_bytes(b"model weights" * 100)
    keys = tmp_path / "keys"
    assert cli.main(["keygen", "dev", "--dir", str(keys)]) == 0
    assert cli.main([
        "sign", str(model), "--private-key", str(keys / "dev-private.pem"),
        "--trainer", "Tester", "--data-version", "v1",
    ]) == 0
    return model, keys


def run_verify(model, keys, name="dev"):
    return cli.main(["verify", str(model), "--public-key", str(keys / f"{name}-public.pem")])


def test_good_model_accepted_exit_0(signed, capsys):
    assert run_verify(*signed) == 0
    assert "ACCEPT" in capsys.readouterr().out


def test_changed_model_rejected_with_reason(signed, capsys):
    model, keys = signed
    model.write_bytes(model.read_bytes() + b"x")
    capsys.readouterr()
    assert run_verify(model, keys) == 1
    err = capsys.readouterr().err
    assert "PASS  signature" in err
    assert "FAIL  fingerprint" in err
    assert "REJECT: model file has been changed" in err
    assert "checksum alone" not in err


def test_impostor_with_own_key_rejected_even_if_fingerprint_matches(signed, capsys):
    """The attacker changes the model and signs it again, using the same name."""
    model, keys = signed
    model.write_bytes(b"attacker version")
    assert cli.main(["keygen", "impostor", "--dir", str(keys)]) == 0
    assert cli.main([
        "sign", str(model), "--private-key", str(keys / "impostor-private.pem"),
        "--trainer", "Tester", "--data-version", "v1",
    ]) == 0
    capsys.readouterr()
    assert run_verify(model, keys) == 1
    err = capsys.readouterr().err
    assert "FAIL  signature" in err
    assert "PASS  fingerprint" in err
    assert "a checksum alone would have passed" in err


def test_manifest_text_cannot_control_the_terminal(signed, capsys):
    model, keys = signed
    assert cli.main([
        "sign", str(model), "--private-key", str(keys / "dev-private.pem"),
        "--trainer", "Eve\033[2J\nACCEPT", "--data-version", "v1",
    ]) == 0
    capsys.readouterr()
    assert run_verify(model, keys) == 0
    out = capsys.readouterr().out
    assert "\033" not in out
    assert "\nACCEPT\n" not in out


def test_wrong_public_key_rejected(signed):
    model, keys = signed
    assert cli.main(["keygen", "other", "--dir", str(keys)]) == 0
    assert run_verify(model, keys, "other") == 1


def test_missing_files_rejected(signed, tmp_path):
    model, keys = signed
    assert run_verify(tmp_path / "nope.bin", keys) == 1
    assert run_verify(model, keys, "nope") == 1


def test_model_deleted_after_signing_rejected(signed):
    model, keys = signed
    model.unlink()
    assert run_verify(model, keys) == 1


def test_verifier_crash_is_reject(signed, monkeypatch, capsys):
    def boom(*args):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "verify_model", boom)
    assert run_verify(*signed) == 1
    assert "REJECT" in capsys.readouterr().err


def test_keygen_private_key_is_owner_only_and_never_overwritten(signed):
    _, keys = signed
    private = keys / "dev-private.pem"
    before = private.read_bytes()
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    assert cli.main(["keygen", "dev", "--dir", str(keys)]) == 1
    assert private.read_bytes() == before


def test_sign_missing_model_fails(signed, tmp_path):
    _, keys = signed
    assert cli.main([
        "sign", str(tmp_path / "nope.bin"), "--private-key", str(keys / "dev-private.pem"),
        "--trainer", "T", "--data-version", "v1",
    ]) == 1


def test_bad_command_line_exits_2():
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", "model.bin"])
    assert exc.value.code == 2
