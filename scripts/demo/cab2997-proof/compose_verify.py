# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
"""Verify the live CAB-2997 artifact and MCP calls on the disposable stack."""

import http.client
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import probe

REALM_PATH = "/realms/stoa"
TOKEN_PATH = f"{REALM_PATH}/protocol/openid-connect/token"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def prepare_trust(work, variant):
    trust = (work / "signer/policy-trust.jwks.json").read_bytes()
    if variant == "wrong":
        document = json.loads(trust)
        (key,) = document["keys"]
        openssl = os.environ.get("OPENSSL", "openssl")
        # Keep the second private key in memory. Only its public JWKS is
        # written, with the original kid and other JWK fields preserved.
        generated = subprocess.run(
            [openssl, "genpkey", "-algorithm", "Ed25519"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
        )
        public = subprocess.run(
            [openssl, "pkey", "-pubout", "-outform", "DER"],
            input=generated.stdout,
            capture_output=True,
            check=True,
        ).stdout
        probe.require(
            public.startswith(ED25519_SPKI) and len(public) == len(ED25519_SPKI) + 32,
            "The replacement public key is not Ed25519",
        )
        public_x = public[len(ED25519_SPKI) :]
        probe.require(public_x != probe.decode(key["x"]), "The replacement key matches the signer")
        key["x"] = probe.b64(public_x).decode("ascii")
        trust = probe.compact(document) + b"\n"
    destination = work / f"{variant}-trust.jwks.json"
    with destination.open("xb") as output:
        output.write(trust)
    # Container UID 1000 must be able to read this public file. The temporary
    # host directory and the signer and identity files keep their private modes.
    destination.chmod(0o644)
    return destination


def signature_refused(lines):
    refused = False
    for line in lines:
        try:
            record = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(record, dict):
            continue
        fields = record.get("fields")
        if (
            record.get("level") == "WARN"
            and record.get("target") == "stoa_gateway::control_plane::tool_permissions"
            and isinstance(fields, dict)
            and fields.get("message") == "Signed tool policy refused"
            and fields.get("tenant_id") == probe.TENANT
            and fields.get("reason") == "artifact signature does not verify"
        ):
            refused = True
    # Drain the log pipe so a successful match never causes Docker to get SIGPIPE.
    return refused


def assertion_form(port, key, client, scope=""):
    return probe.token_form(client, str(key), f"http://localhost:{port}{TOKEN_PATH}", scope)


def service_token(raw, issuer, client, audience, scopes):
    token = probe.access_token(raw, issuer, client, audience, scopes)
    claims = json.loads(probe.decode(token.split(".")[1]))
    probe.require(
        not any(resource.get("roles") for resource in claims.get("resource_access", {}).values()),
        "Unexpected Keycloak client roles",
    )
    return token


def verify_artifact(raw, jwks, kid, server_id):
    protected, payload, signature = raw.decode("ascii").split(".")
    probe.require(
        json.loads(probe.decode(protected))
        == {"alg": "EdDSA", "typ": "stoa-tool-policy+jws", "kid": kid},
        "Unexpected Control Plane JWS header",
    )
    (public_key,) = json.loads(jwks.read_bytes())["keys"]
    public_x = probe.decode(public_key["x"])
    probe.require(
        public_key["kid"] == kid
        and public_key["kty"] == "OKP"
        and public_key["crv"] == "Ed25519"
        and len(public_x) == 32,
        "Unexpected policy trust key",
    )
    with tempfile.TemporaryDirectory(dir=jwks.parent.parent) as tmp:
        root = Path(tmp)
        key, message, sig = (root / name for name in ("public.der", "message", "signature"))
        key.write_bytes(ED25519_SPKI + public_x)
        message.write_bytes(f"{protected}.{payload}".encode("ascii"))
        sig.write_bytes(probe.decode(signature))
        result = subprocess.run(
            [
                os.environ.get("OPENSSL", "openssl"),
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(key),
                "-rawin",
                "-in",
                str(message),
                "-sigfile",
                str(sig),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    probe.require(result.returncode == 0, "Control Plane artifact signature did not verify")
    policy = json.loads(probe.decode(payload))
    probe.require(
        policy.get("tenant_id") == probe.TENANT
        and policy.get("iss") == "stoa-control-plane"
        and policy.get("aud") == "stoa-gateway",
        "Unexpected signed policy identity",
    )
    probe.require(
        policy.get("permissions")
        == [{"mcp_server": server_id, "tool": probe.ALLOWED, "allowed": True}],
        "Signed policy did not contain exactly the allow for the seeded server UUID",
    )


def verify(work, keycloak_port, api_port, gateway_port, server_id, signer_kid):
    issuer = f"http://localhost:{keycloak_port}{REALM_PATH}"
    status, _, raw = probe.request_http(
        keycloak_port, f"{REALM_PATH}/.well-known/openid-configuration"
    )
    probe.require(
        status == 200 and json.loads(raw).get("issuer") == issuer,
        "Unexpected public Keycloak issuer",
    )
    status, _, raw = probe.request_http(api_port, "/health")
    probe.require(
        status == 200 and json.loads(raw).get("version", "").lstrip("v") == "1.19.0",
        "Control Plane API did not report release 1.19.0",
    )
    reader_response = sys.stdin.buffer
    status_line = reader_response.readline(32).strip()
    probe.require(
        status_line == b"200", "Public-audience assertion on the Keycloak backchannel failed"
    )
    reader_token = service_token(
        reader_response.read(65536), issuer, probe.READER, probe.API_AUD, set()
    )
    path = f"/v1/tenants/{probe.TENANT}/tool-permissions/artifact"
    status, _, _ = probe.request_http(api_port, path)
    probe.require(status == 401, f"Unauthenticated policy request returned HTTP {status}")
    status, headers, raw = probe.request_http(
        api_port, path, headers={"Authorization": f"Bearer {reader_token}"}
    )
    probe.require(status == 200, f"Authenticated policy artifact request returned HTTP {status}")
    probe.require(
        headers.get_content_type() == "application/jose",
        "Control Plane did not issue a compact JWS",
    )
    verify_artifact(raw, work / "signer/policy-trust.jwks.json", signer_kid, server_id)
    print("Control Plane 1.19.0 artifact signature verified for the seeded server.", flush=True)

    probe.wait(gateway_port, "/health", "200", 30)
    probe.wait(gateway_port, "/ready", "200", 90)
    invoker_key = work / "identities" / f"{probe.INVOKER}.pem"
    status, _, raw = probe.request_http(
        keycloak_port,
        TOKEN_PATH,
        data=assertion_form(keycloak_port, invoker_key, probe.INVOKER, probe.SCOPE),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    probe.require(status == 200, f"Invoker token request returned HTTP {status}")
    invoker_token = service_token(raw, issuer, probe.INVOKER, probe.MCP_AUD, {probe.SCOPE})
    token_path = work / "invoker.token"
    with token_path.open("x", encoding="ascii") as token_file:
        token_file.write(invoker_token)
    probe.prove_mcp(gateway_port, token_path, "valid")
    print(
        "Valid trust: /health 200, /ready 200, native stoa_tools response and stoa_catalog denied.",
        flush=True,
    )


def verify_wrong(work, gateway_port):
    probe.wait(gateway_port, "/health", "200", 30)
    status, _, body = probe.request_http(gateway_port, "/ready")
    probe.require(
        status == 503 and body == b"NOT READY: tool policy unavailable",
        "Gateway did not return the exact policy readiness response",
    )
    token_path = work / "invoker.token"
    probe.prove_mcp(gateway_port, token_path, "wrong")
    token_path.unlink()
    print("Wrong trust: /health 200, /ready 503, MCP list empty and stoa_tools denied.", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        mode = sys.argv[1]
        if mode == "reader-form":
            sys.stdout.buffer.write(assertion_form(sys.argv[2], Path(sys.argv[3]), probe.READER))
        elif mode == "verify":
            verify(Path(sys.argv[2]), *sys.argv[3:])
        elif mode == "verify-wrong":
            verify_wrong(Path(sys.argv[2]), sys.argv[3])
        elif mode == "startup-log":
            sys.exit(0 if signature_refused(sys.stdin.buffer) else 1)
        elif mode in ("prepare-valid", "prepare-wrong"):
            prepare_trust(Path(sys.argv[2]), mode.removeprefix("prepare-"))
        else:
            sys.exit("Unknown Compose proof command.")
    except probe.ProofFailure as failure:
        sys.exit(f"Proof failed: {failure}")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ):
        sys.exit("Proof failed to process the live response or verify the signature.")
