"""Command line for modelsign: keygen, sign, verify.

Exit codes (so scripts and pipelines can stop on failure):
    0  success. For `verify` this means ACCEPT.
    1  failure. For `verify` this means REJECT (the reason is printed).
    2  bad command line (wrong or missing arguments).
"""

import argparse
import json
import os
import sys
from pathlib import Path

from modelsign.keys import generate_keypair
from modelsign.report import format_report
from modelsign.verify import manifest_path_for, sig_path_for, sign_model, verify_model

EXIT_OK = 0
EXIT_FAIL = 1


def cmd_keygen(args):
    key_dir = Path(args.dir)
    # If we have to create the folder, only the owner may enter it.
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_path = key_dir / f"{args.name}-private.pem"
    public_path = key_dir / f"{args.name}-public.pem"
    generate_keypair(private_path, public_path)
    print(f"private key: {private_path}  (secret, mode 600)")
    print(f"public key:  {public_path}  (safe to share)")
    return EXIT_OK


def cmd_sign(args):
    model = Path(args.model)
    sign_model(model, args.private_key, args.trainer, args.data_version)
    manifest_path = manifest_path_for(model)
    sig_path = sig_path_for(model)
    digest = json.loads(manifest_path.read_bytes()).get("sha256", "?")
    print(f"signed:    {model}")
    print(f"sha256:    {digest}")
    print(f"manifest:  {manifest_path}")
    print(f"signature: {sig_path}")
    return EXIT_OK


def cmd_verify(args):
    # Fail closed: if the verifier itself breaks, that is a REJECT, never an ACCEPT.
    try:
        result = verify_model(args.model, args.public_key)
    except Exception as exc:
        print(f"REJECT: verifier error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAIL
    stream = sys.stdout if result.accepted else sys.stderr
    color = stream.isatty() and "NO_COLOR" not in os.environ
    print(format_report(result, color), file=stream)
    return EXIT_OK if result.accepted else EXIT_FAIL


def build_parser():
    parser = argparse.ArgumentParser(
        prog="modelsign",
        description="Sign ML model files and verify them before use.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="make a new ECDSA P-256 key pair")
    p.add_argument("name", help="key name, e.g. 'dev' makes dev-private.pem and dev-public.pem")
    p.add_argument("--dir", default="keys", help="folder for the key files (default: keys)")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("sign", help="sign a model (trainer side)")
    p.add_argument("model", help="path to the model file")
    p.add_argument("--private-key", required=True, help="path to the trainer's private key")
    p.add_argument("--trainer", required=True, help="who trained the model")
    p.add_argument("--data-version", required=True, help="version of the training data")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="verify a model (server side). Exit 0 = ACCEPT")
    p.add_argument("model", help="path to the model file")
    p.add_argument("--public-key", required=True, help="path to the trainer's public key")
    p.set_defaults(func=cmd_verify)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileExistsError as exc:
        print(f"error: refusing to overwrite existing file: {exc.filename}", file=sys.stderr)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
    return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
