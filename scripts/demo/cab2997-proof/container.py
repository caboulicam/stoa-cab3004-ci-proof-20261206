"""Small one-shot helpers executed with the pinned Control Plane API image."""

import base64
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def generate_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sys.stdout.buffer.write(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def provision_key(kid):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem = sys.stdin.buffer.read(4096)
    key = serialization.load_pem_private_key(pem, password=None)
    if not pem.startswith(b"-----BEGIN PRIVATE KEY-----\n") or not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Expected an unencrypted PKCS#8 Ed25519 temporary key")

    os.umask(0o077)
    directory = Path("/policy-key")
    with (directory / "signing.pem").open("xb") as file:
        file.write(pem)
        os.fchmod(file.fileno(), 0o600)
        os.fchown(file.fileno(), 1000, 1000)
    directory.chmod(0o700)
    os.chown(directory, 1000, 1000)

    # Keep the same kid in both sets so the negative case tests the signature itself.
    for private_key in (key, Ed25519PrivateKey.generate()):
        raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        x = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        print(
            json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid, "x": x}]})
        )


def post_token(url):
    data = sys.stdin.buffer.read(16384)
    request = urllib.request.Request(url, data, {"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            print(response.status)
            sys.stdout.buffer.write(response.read(65536))
    except urllib.error.HTTPError as error:
        print(error.code)


def check_key():
    path = Path("/policy-key/signing.pem")
    stat = path.stat()
    if (os.getuid(), stat.st_uid, stat.st_mode & 0o777) != (1000, 1000, 0o600):
        raise SystemExit("Unexpected signing key permissions")
    with path.open("rb") as file:
        if file.readline() != b"-----BEGIN PRIVATE KEY-----\n":
            raise SystemExit("Unexpected signing key format")


if __name__ == "__main__":
    commands = {
        "generate-key": generate_key,
        "provision-key": provision_key,
        "post-token": post_token,
        "check-key": check_key,
    }
    commands[sys.argv[1]](*sys.argv[2:])
