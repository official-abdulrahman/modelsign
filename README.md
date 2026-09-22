# modelsign

Hashing, signing, and verification for ML model artifacts.

## Purpose

Detect tampering of a model artifact between training and deployment.
A hash proves the file has not changed; a digital signature proves who
produced it.

## Status

Milestone 1 — Environment ready: CentOS Stream 10 VM, Python 3.12, git,
repository scaffolded.

## Layout

- `src/modelsign/` — package code
- `tests/` — test suite
- `keys/` — key material at runtime (never committed)
- `docs/` — notes and write-ups

## Environment

- CentOS Stream 10 (aarch64), VMware Fusion on Apple Silicon
- Python 3.12.14, git 2.52.0
