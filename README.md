# modelsign

Sign a machine learning model when you train it. Verify it before you load it.

## The problem

ML models are shared as plain files. Nothing in the file proves who made it,
or that nobody changed it on the way. Some formats are worse: a Python pickle
can run code the moment it is opened.

## What modelsign does

1. The trainer signs the model with a private key.
2. The model travels with two small files: a manifest and a signature.
3. The server checks everything with the public key.
4. If anything is wrong, the model is rejected and never loaded.

## See it work

```bash
git clone https://github.com/official-abdulrahman/modelsign.git
cd modelsign
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python scripts/demo_real_model.py
```

The demo trains a scikit-learn model, signs it, and loads it safely. Then an
attacker swaps the file for one that runs code. Without a check, the code runs.
Through modelsign, the file is rejected and the code never runs.

## Use it

```bash
modelsign keygen dev
modelsign sign model.pkl --private-key keys/dev-private.pem --trainer "Your Name" --data-version v1
modelsign verify model.pkl --public-key keys/dev-public.pem
```

| Exit code | Meaning |
|---|---|
| 0 | Success. For `verify`: ACCEPT |
| 1 | Failure. For `verify`: REJECT, with the reason |
| 2 | Wrong command line |

A pipeline can stop on any code that is not 0.

From Python:

```python
from modelsign.loader import load_verified

model = load_verified("model.pkl", "keys/dev-public.pem")  # raises ModelRejected
```

## How the check works

The first problem found means REJECT.

1. Read the manifest, the signature and the public key.
2. The manifest must be valid and complete.
3. The algorithm must be on the allow-list.
4. The signature must match the manifest.
5. The file name must match the manifest.
6. The SHA-256 of the model must match the manifest.

## Design choices

- **SHA-256** detects any change. MD5 and SHA-1 have known collisions.
- **ECDSA P-256** signatures prove who signed. A hash alone cannot do that.
- **The algorithm name is signed too**, so an attacker cannot change it, and a
  new algorithm can be added later without changing the file format.
- **The loader checks a private copy and loads that same copy**, so the file
  cannot be swapped between the check and the load.
- **If the verifier breaks, the answer is REJECT.**

## Limits

- It proves who signed the model and that it did not change. It does not prove
  the model is good or safe. A trainer can sign a bad model.
- You must get the public key from a source you trust.
- Anyone who steals the private key can sign as you. The key file is readable
  only by its owner, but it is not encrypted.
- An old model with a valid signature is still accepted.
- One file per model. Model folders are not supported.

This is a student project and has not had a security audit. For production, look
at Sigstore and the OpenSSF model signing project.

## Future work

- Run the verifier as a locked-down Linux service (systemd, SELinux).
- Encrypted private keys, key IDs and protection against old versions.
- Post-quantum signatures (ML-DSA).

## Tests

```bash
python -m pytest
```
