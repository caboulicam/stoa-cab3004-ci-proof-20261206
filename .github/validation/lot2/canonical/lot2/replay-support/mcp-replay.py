#!/usr/bin/env python3
"""Exercise the local demo without printing credentials or MCP session IDs."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent / "reuse"))
import probe


def issue_token(keycloak_port, key, *, reader=False):
    client = probe.READER if reader else probe.INVOKER
    scope = "" if reader else probe.SCOPE
    audience = probe.API_AUD if reader else probe.MCP_AUD
    public_base = f"http://localhost:{keycloak_port}"
    status, _, response = probe.request_http(
        keycloak_port,
        probe.TOKEN_PATH,
        data=probe.token_form(client, key, public_base + probe.TOKEN_PATH, scope),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    probe.require(status == 200, f"Keycloak rejected the selected client (HTTP {status})")
    return probe.access_token(response, f"{public_base}/realms/{probe.REALM}", client, audience,
                              {scope} if scope else set())


def check_artifact(port, token, server, jwks):
    path = f"/v1/tenants/{probe.TENANT}/tool-permissions/artifact"
    no_auth, _, _ = probe.request_http(port, path)
    probe.require(no_auth == 401, f"The policy artifact did not require a reader token (HTTP {no_auth})")
    status, headers, raw = probe.request_http(port, path, headers={"Authorization": f"Bearer {token}"})
    probe.require(status == 200 and headers.get_content_type() == "application/jose",
                  f"The authenticated policy artifact was unavailable (HTTP {status})")
    protected, payload, signature = raw.decode().split(".")
    key = json.loads(jwks.read_bytes())["keys"][0]
    probe.require(json.loads(probe.decode(protected)) ==
                  {"alg": "EdDSA", "typ": "stoa-tool-policy+jws", "kid": key["kid"]},
                  "Artifact kid or signature algorithm differs from trust configuration")
    policy = json.loads(probe.decode(payload))
    probe.require(policy["iss"] == "stoa-control-plane" and policy["aud"] == "stoa-gateway" and
                  policy["tenant_id"] == probe.TENANT and policy["permissions"] ==
                  [{"mcp_server": server, "tool": probe.ALLOWED, "allowed": True}],
                  "Signed artifact identity or permission differs from the seeded contract")
    with tempfile.TemporaryDirectory() as tmp:
        public_key, signed_input, sig = (Path(tmp) / name for name in ("public.der", "input", "sig"))
        public_key.write_bytes(bytes.fromhex("302a300506032b6570032100") + probe.decode(key["x"]))
        signed_input.write_bytes(f"{protected}.{payload}".encode())
        sig.write_bytes(probe.decode(signature))
        probe.openssl("pkeyutl", "-verify", "-pubin", "-inkey", public_key, "-keyform", "DER",
                      "-rawin", "-in", signed_input, "-sigfile", sig)
    print("API JWS: verified Ed25519 signature, matching kid/audience/tenant/server, one stoa_tools allow")


def check_rejected(port, token=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, _, _ = probe.request_http(port, "/mcp", headers=headers, data=probe.compact({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": probe.ALLOWED, "arguments": {"action": "list"}},
    }))
    identity = "foreign installation token" if token else "without auth"
    probe.require(status in (401, 403), f"MCP tools/call {identity} returned HTTP {status}, expected refusal")
    print(f"MCP tools/call {identity}: HTTP {status}")


def check_tool(port, token, valid):
    mcp = probe.MCP(port, token)
    mcp.initialize()
    listed, _ = mcp.request("tools/list")
    tools = [item["name"] for item in listed["result"]["tools"]]
    probe.require(tools == ([probe.ALLOWED] if valid else []), "Unexpected signed tool discovery")
    response, _ = mcp.request("tools/call", {"name": probe.ALLOWED, "arguments": {"action": "list"}})
    if valid:
        call = response.get("result", {})
        probe.require(not call.get("isError") and bool(call.get("content")), "Native MCP call failed")
        catalog = json.loads(call["content"][0]["text"])
        probe.require(catalog.get("count") == 1 and
                      [item["name"] for item in catalog.get("tools", [])] == [probe.ALLOWED],
                      "The native catalog differs from the signed permission")
        print("MCP tools/list and tools/call: stoa_tools only, native result count=1")
        denial, _ = mcp.request("tools/call", {"name": probe.DENIED, "arguments": {}})
    else:
        denial = response
    error = denial.get("error", {})
    probe.require(error.get("code") == -32001 and error.get("data", {}).get("httpStatus") == 403,
                  "Signed tool permission did not fail closed")
    print(f"MCP permission denied: {probe.DENIED if valid else probe.ALLOWED}, result status 403")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jwks", type=Path)
    parser.add_argument("--gateway", type=int)
    parser.add_argument("--keycloak", type=int)
    parser.add_argument("--api-port", type=int)
    parser.add_argument("--reader-key", type=Path)
    parser.add_argument("--reader", default="stoa-demo-policy-reader")
    parser.add_argument("--server-id")
    parser.add_argument("--invoker-key", type=Path)
    parser.add_argument("--foreign-keycloak", type=int)
    parser.add_argument("--foreign-invoker-key", type=Path)
    parser.add_argument("--tenant", default="demo-tenant")
    parser.add_argument("--invoker", default="stoa-demo-mcp-invoker")
    parser.add_argument("--audience", default="stoa-demo-mcp")
    parser.add_argument("--wrong-trust", action="store_true")
    parser.add_argument("--ready-only", action="store_true")
    args = parser.parse_args()
    if args.jwks:
        document = json.loads(args.jwks.read_bytes())
        probe.require(list(document) == ["keys"] and len(document["keys"]) == 1, "Expected one public key")
        key = document["keys"][0]
        probe.require(set(key) == {"alg", "crv", "kid", "kty", "x"} and
                      (key["alg"], key["crv"], key["kty"]) == ("EdDSA", "Ed25519", "OKP"),
                      "The trust document must contain only an Ed25519 public key")
        thumbprint = json.dumps({claim: key[claim] for claim in ("crv", "kty", "x")},
                               sort_keys=True, separators=(",", ":")).encode()
        print(f"JWKS RFC7638 SHA256: {hashlib.sha256(thumbprint).hexdigest()}")
    if args.gateway is None:
        return
    ready = "503" if args.wrong_trust else "200"
    probe.wait(args.gateway, "/health", "200", 30)
    print("GET /health: 200")
    probe.wait(args.gateway, "/ready", ready, 45)
    print(f"GET /ready: {ready}" + (" (tool policy unavailable)" if args.wrong_trust else ""))
    if args.ready_only:
        return
    probe.TENANT, probe.REALM, probe.INVOKER, probe.MCP_AUD = args.tenant, "stoa", args.invoker, args.audience
    probe.TOKEN_PATH = "/realms/stoa/protocol/openid-connect/token"
    probe.READER = args.reader
    check_rejected(args.gateway)
    if args.api_port and not args.wrong_trust:
        check_artifact(args.api_port, issue_token(args.keycloak, args.reader_key, reader=True),
                       args.server_id, args.jwks)
    token = issue_token(args.keycloak, args.invoker_key)
    print(f"Keycloak identity verified: {args.invoker}, aud={args.audience}, tenant={args.tenant}, scope=stoa:read")
    if args.foreign_keycloak:
        check_rejected(args.gateway, issue_token(args.foreign_keycloak, args.foreign_invoker_key))
    check_tool(args.gateway, token, not args.wrong_trust)


if __name__ == "__main__":
    try:
        main()
    except probe.ProofFailure as exc:
        sys.exit(f"FAIL: {exc}")
    except Exception as exc:
        sys.exit(f"FAIL: {type(exc).__name__} (request details withheld)")
