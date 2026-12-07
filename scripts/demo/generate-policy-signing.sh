#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set +x
set -euo pipefail
umask 077

exec python3 -I - "${BASH_SOURCE[0]}" "$@" <<'PY'
import argparse
import base64
import ctypes
import errno
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PEM = "policy-signing.pem"
JWKS = "policy-trust.jwks.json"
KID_FORMAT = re.compile(r"cp-policy-[0-9]{4}(?:0[1-9]|1[0-2])-[1-9][0-9]*")
# RFC 8410 SubjectPublicKeyInfo for Ed25519: OID 1.3.101.112, no parameters,
# and a BIT STRING containing 32 octets with zero unused bits.
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


class BootstrapError(Exception):
    pass


def openssl(*args):
    try:
        return subprocess.check_output(
            [os.environ.get("OPENSSL", "openssl"), *args],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        raise BootstrapError(
            "OpenSSL with Ed25519 support is required and must be able to process the signer. "
            "On macOS, set OPENSSL to the Homebrew OpenSSL binary."
        ) from None


def public_x(key):
    pem = key.read_bytes()
    if not re.fullmatch(
        rb"-----BEGIN PRIVATE KEY-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+"
        rb"-----END PRIVATE KEY-----\r?\n?",
        pem,
    ):
        raise BootstrapError("Signer must be an unencrypted PKCS#8 PEM.")
    der = openssl("pkey", "-in", key, "-passin", "pass:", "-pubout", "-outform", "DER")
    if len(der) != len(ED25519_SPKI) + 32 or not der.startswith(ED25519_SPKI):
        raise BootstrapError("Signer must be an Ed25519 key.")
    return base64.urlsafe_b64encode(der[len(ED25519_SPKI):]).rstrip(b"=").decode("ascii")


def trust_set(kid, x):
    return {"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": kid, "x": x}]}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON fields")
    return fields


def validate_existing(output, info):
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise BootstrapError("Existing output must be an owned mode-0700 directory without symlinks.")
    if {entry.name for entry in output.iterdir()} != {PEM, JWKS}:
        raise BootstrapError("Existing output must contain exactly the signer and its JWKS.")
    for path in (output / PEM, output / JWKS):
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
        ):
            raise BootstrapError("Existing files must be owned mode-0600 regular files without links.")
    try:
        document = json.loads((output / JWKS).read_bytes(), object_pairs_hook=unique_fields)
        kid = document["keys"][0]["kid"]
        if not KID_FORMAT.fullmatch(kid):
            raise ValueError("Invalid kid")
    except (IndexError, KeyError, TypeError, ValueError, RecursionError):
        raise BootstrapError("Existing JWKS is invalid.") from None
    if document != trust_set(kid, public_x(output / PEM)):
        raise BootstrapError("Existing JWKS must contain only the matching public Ed25519 key.")
    return kid


def install(stage, output):
    # A plain rename can replace an existing empty directory. Use an exclusive
    # rename so concurrent bootstraps and existing partial installs are safe.
    libc = ctypes.CDLL(None, use_errno=True)
    source, target = os.fsencode(stage), os.fsencode(output)
    if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        result = libc.renamex_np(source, target, 4)  # RENAME_EXCL
    elif sys.platform == "linux" and hasattr(libc, "renameat2"):
        result = libc.renameat2(-100, source, -100, target, 1)  # AT_FDCWD, RENAME_NOREPLACE
    else:
        raise BootstrapError("This platform does not provide an exclusive directory rename.")
    if result == 0:
        return True
    if ctypes.get_errno() in (errno.EEXIST, errno.ENOTEMPTY):
        return False
    raise BootstrapError("Cannot install the signer with an exclusive directory rename on this filesystem.")


def bootstrap(output, checkout):
    if not output.is_absolute() or ".." in output.parts:
        raise BootstrapError("Use an explicit absolute output directory without '..'.")
    output = Path("/" + str(output).lstrip("/"))
    if output == checkout:
        raise BootstrapError("Choose an output directory outside the checkout.")
    checkout_info = checkout.stat()
    for parent in reversed(output.parents):
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode):
            raise BootstrapError("Output parents must be existing directories without symlinks.")
        if os.path.samestat(parent_info, checkout_info):
            raise BootstrapError("Choose an output directory outside the checkout.")

    try:
        existing = output.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if os.path.samestat(existing, checkout_info):
            raise BootstrapError("Choose an output directory outside the checkout.")
        return validate_existing(output, existing)

    kid = f"cp-policy-{datetime.now(timezone.utc):%Y%m}-1"
    with tempfile.TemporaryDirectory(prefix=".policy-signing.", dir=output.parent) as stage_name:
        stage = Path(stage_name)
        key = stage / PEM
        openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        key.chmod(0o600)
        (stage / JWKS).write_text(json.dumps(trust_set(kid, public_x(key))) + "\n", encoding="ascii")
        if install(stage, output):
            return kid
    return validate_existing(output, output.lstat())


parser = argparse.ArgumentParser(
    prog="generate-policy-signing.sh",
    description="Bootstrap a local demo policy signer. Prints the public kid on success.",
    epilog="Requires Python 3 and an Ed25519-capable OpenSSL (executable override: OPENSSL).",
)
parser.add_argument(
    "--output-dir", required=True, type=Path,
    help="absolute directory outside the checkout, with existing non-symlink parents",
)
args = parser.parse_args(sys.argv[2:])
try:
    print(bootstrap(args.output_dir, Path(sys.argv[1]).resolve().parents[2]))
except BootstrapError as error:
    sys.exit(f"Policy signing bootstrap: {error}")
except OSError:
    sys.exit("Policy signing bootstrap: cannot access the output directory or its files.")
PY
