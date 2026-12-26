# modelsign

Sign a machine learning model when you publish it. Verify it before you load it.

modelsign is a small command-line tool and Python library. It answers two
questions about a model file: **who signed it**, and **has it changed since?**

## Why

Models are shared as plain files. Search a model hub for a popular model and
you will find the same name under many publishers. The name does not prove who
made the file, and neither does its size. Some formats, such as Python pickle,
can even run code the moment they are opened.

A checksum helps, but only if you trust whoever wrote it down. An attacker who
publishes a changed model can publish a matching checksum too:

| What the attacker does | Checksum published with the file | modelsign |
|---|---|---|
| Changes the model only | Caught | Caught |
| Changes the model and updates the checksum | **Missed** | Caught |
| Signs the changed model with their own key, using your name | **Missed** | Caught |

## Example

A publisher signs a model. The user has the publisher's public key.

```text
$ modelsign verify model.pkl --public-key publisher-public.pem
  PASS  signature    signed by Noor Shop
  PASS  fingerprint  0e10088fdecb416f matches the manifest
ACCEPT: signed by Noor Shop with ecdsa-p256-sha256
```

An attacker changes the model, then signs it again under the same name:

```text
$ modelsign verify model.pkl --public-key publisher-public.pem
  FAIL  signature    says Noor Shop, but not signed with this public key
  PASS  fingerprint  5d9a792ef4012dd8 matches the manifest
REJECT: bad signature
  The fingerprint matches, so a checksum alone would have passed this file.
```

To see both attacks run against a real scikit-learn model:

```bash
git clone https://github.com/official-abdulrahman/modelsign.git
cd modelsign
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python scripts/demo_real_model.py
```

## Install

Python 3.11 or newer.

```bash
pip install git+https://github.com/official-abdulrahman/modelsign.git
```

## Use

**Publisher**

```bash
modelsign keygen mykey
modelsign sign model.gguf --private-key keys/mykey-private.pem \
    --trainer "Your Name" --data-version v1
```

This writes `model.gguf.manifest.json` and `model.gguf.sig` next to the model.
Publish all three files. Share the public key somewhere people already trust,
such as your own website. Never share the private key.

**User**

```bash
modelsign verify model.gguf --public-key mykey-public.pem
```

The exit code is 0 for ACCEPT, 1 for REJECT and 2 for a wrong command, so a
script or pipeline can stop on failure.

**Python**, for pickle models. The model is loaded only if it passes:

```python
from modelsign.loader import load_verified

model = load_verified("model.pkl", "mykey-public.pem")  # raises ModelRejected
```

## How it works

Signing hashes the model with SHA-256, writes the hash into a small manifest
with the publisher's name and the date, and signs the manifest with ECDSA P-256.

Verifying runs these checks in order. The first failure means REJECT.

1. The manifest, signature and public key can be read.
2. The manifest is valid and complete.
3. The algorithm is on the allow-list.
4. The signature matches the manifest.
5. The file name matches the manifest.
6. The SHA-256 of the model matches the manifest.

Design choices:

- The algorithm name is inside the signed manifest, so it cannot be swapped,
  and a new algorithm can be added without changing the file format.
- `load_verified` checks a private copy and loads that same copy, so the file
  cannot be swapped between the check and the load.
- If the verifier itself fails, the answer is REJECT.

## Limits

- It proves who signed a model and that it did not change. It does not prove
  that the model is good or safe.
- It only helps if the publisher signed the model, and if you got the public
  key from a source you trust.
- The private key file is readable only by its owner, but it is not encrypted.
- An older model with a valid signature is still accepted.
- One file per model. Model folders are not supported.

This is a student project and has not had a security audit. For production use,
see [Sigstore model signing](https://github.com/sigstore/model-transparency).

## Next

- Run the verifier as a locked-down Linux service (systemd, SELinux).
- Encrypted private keys, key IDs and protection against old versions.
- Post-quantum signatures (ML-DSA).

## Tests

```bash
python -m pytest
```

## License

[MIT](LICENSE)
