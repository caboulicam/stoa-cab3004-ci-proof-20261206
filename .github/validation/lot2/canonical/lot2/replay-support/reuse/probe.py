"""Generate disposable Keycloak fixtures and check real HTTP proof responses."""

import base64
import contextlib
import http.client
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
import uuid
from pathlib import Path

TENANT = REALM = "cab2997-proof"
READER = "cab2997-policy-reader"
INVOKER = "cab2997-mcp-invoker"
API_AUD = "control-plane-api"
MCP_AUD = "cab2997-mcp"
ALLOWED = "stoa_tools"
DENIED = "stoa_catalog"
SCOPE = "stoa:read"
TOKEN_PATH = f"/realms/{REALM}/protocol/openid-connect/token"


class ProofFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ProofFailure(message)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def compact(data):
    return json.dumps(data, separators=(",", ":")).encode()


def openssl(*args, data=None):
    return subprocess.run(
        ["openssl", *args],
        input=data,
        capture_output=True,
        check=True,
    ).stdout


def client(client_id, audience, certificate, optional_scopes=()):
    return {
        "clientId": client_id,
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True,
        "clientAuthenticatorType": "client-jwt",
        "fullScopeAllowed": False,
        "defaultClientScopes": [],
        "optionalClientScopes": list(optional_scopes),
        "attributes": {"jwt.credential.certificate": certificate},
        "protocolMappers": [
            {
                "name": "service-account-subject",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-sub-mapper",
                "config": {"access.token.claim": "true"},
            },
            {
                "name": "exact-tenant",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-hardcoded-claim-mapper",
                "config": {
                    "claim.name": "tenant_id",
                    "claim.value": TENANT,
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                    "userinfo.token.claim": "false",
                },
            },
            {
                "name": "resource-audience",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.custom.audience": audience,
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                },
            },
        ],
    }


def fixtures(directory):
    root = Path(directory)
    clients = []
    for client_id, audience, scopes in ((READER, API_AUD, ()), (INVOKER, MCP_AUD, (SCOPE,))):
        key = root / f"{client_id}.pem"
        key.write_bytes(openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"))
        certificate = openssl(
            "req",
            "-new",
            "-x509",
            "-key",
            str(key),
            "-subj",
            f"/CN={client_id}",
            "-days",
            "1",
            "-sha256",
            "-outform",
            "DER",
        )
        clients.append(client(client_id, audience, base64.b64encode(certificate).decode(), scopes))
    realm = {
        "realm": REALM,
        "enabled": True,
        "sslRequired": "none",
        "accessTokenLifespan": 900,
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "defaultDefaultClientScopes": [],
        "defaultOptionalClientScopes": [],
        "clientScopes": [
            {
                "name": SCOPE,
                "protocol": "openid-connect",
                "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
            }
        ],
        "clients": clients,
    }
    file = root / f"{REALM}-realm.json"
    file.write_bytes(compact(realm))
    file.chmod(0o644)  # Only the public certificates are mounted into Keycloak.


def assertion(client_id, private_key, audience):
    now = int(time.time())
    unsigned = b".".join(
        (
            b64(compact({"alg": "RS256", "typ": "JWT"})),
            b64(
                compact(
                    {
                        "iss": client_id,
                        "sub": client_id,
                        "aud": audience,
                        "iat": now,
                        "exp": now + 60,
                        "jti": str(uuid.uuid4()),
                    }
                )
            ),
        )
    )
    return (unsigned + b"." + b64(openssl("dgst", "-sha256", "-sign", private_key, data=unsigned))).decode()


def token_form(client_id, key, audience, scope=""):
    form = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion(client_id, key, audience),
    }
    if scope:
        form["scope"] = scope
    return urllib.parse.urlencode(form).encode()


def claim_set(value):
    return set(value if isinstance(value, list) else value.split() if isinstance(value, str) else ())


def access_token(raw, issuer, client_id, audience, scopes):
    token = json.loads(raw)["access_token"]
    claims = json.loads(decode(token.split(".")[1]))
    require(claims.get("iss") == issuer, "Unexpected Keycloak token issuer")
    require(
        claims.get("tenant_id") == TENANT and claims.get("azp") == client_id and bool(claims.get("sub")),
        "Unexpected Keycloak tenant or client identity",
    )
    require(claim_set(claims.get("aud")) == {audience}, "Unexpected Keycloak resource audience")
    require(claim_set(claims.get("scope")) == scopes, "Unexpected Keycloak OAuth scopes")
    require(not claims.get("realm_access", {}).get("roles"), "Unexpected Keycloak realm roles")
    return token


def request_http(port, path, *, data=None, headers=None):
    # Literal IP and HTTPConnection keep these requests on IPv4 loopback without
    # environment proxy configuration or redirects.
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
    try:
        conn.request("GET" if data is None else "POST", path, body=data, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.headers, response.read(2 * 1024 * 1024)
    finally:
        conn.close()


def wait(port, path, expected, seconds):
    deadline = time.monotonic() + int(seconds)
    last = "unreachable"
    while time.monotonic() < deadline:
        try:
            status, _, body = request_http(port, path)
            last = str(status)
            if status == int(expected):
                if path == "/ready" and expected == "503":
                    require(
                        body.strip() == b"NOT READY: tool policy unavailable",
                        "Negative readiness failed for a different reason",
                    )
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise ProofFailure(f"{path} expected HTTP {expected}, last result {last}")


def allocate_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(int(count))]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def ports(count):
    print(*allocate_ports(count))


def extract_reader(path, keycloak_port, status_path):
    with Path(path).open("rb") as file:
        status = file.readline().strip()
        require(status == b"200", "Public-audience assertion on the Keycloak backchannel must return 200")
        token = access_token(file.read(), f"http://localhost:{keycloak_port}/realms/{REALM}", READER, API_AUD, set())
    Path(status_path).write_text(token)


def invoker(keycloak_port, key, token_path):
    issuer = f"http://localhost:{keycloak_port}/realms/{REALM}"
    audience = f"http://localhost:{keycloak_port}{TOKEN_PATH}"
    status, _, raw = request_http(
        keycloak_port,
        TOKEN_PATH,
        data=token_form(INVOKER, key, audience, SCOPE),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    require(status == 200, f"Invoker token request returned HTTP {status}")
    Path(token_path).write_text(access_token(raw, issuer, INVOKER, MCP_AUD, {SCOPE}))


def artifact(api_port, keycloak_port, token_path, server_id, signing_kid):
    token = Path(token_path).read_text()
    require(bool(token), "Missing reader token")
    status, _, raw = request_http(api_port, "/health")
    require(
        status == 200 and json.loads(raw).get("version", "").lstrip("v") == "1.17.7",
        "Control Plane API /health did not report release 1.17.7",
    )

    discovery_path = f"/realms/{REALM}/.well-known/openid-configuration"
    status, _, raw = request_http(keycloak_port, discovery_path)
    require(
        status == 200 and json.loads(raw).get("issuer") == f"http://localhost:{keycloak_port}/realms/{REALM}",
        "Keycloak discovery did not report the canonical public issuer",
    )

    path = f"/v1/tenants/{TENANT}/tool-permissions/artifact"
    status, _, _ = request_http(api_port, path)
    require(status == 401, f"Unauthenticated policy request returned HTTP {status}")
    status, headers, raw = request_http(api_port, path, headers={"Authorization": f"Bearer {token}"})
    require(status == 200, f"Authenticated policy artifact request returned HTTP {status}")
    require(headers.get_content_type() == "application/jose", "Control Plane did not issue a compact JWS")
    protected, payload, signature = raw.decode().split(".")
    require(
        json.loads(decode(protected)) == {"alg": "EdDSA", "typ": "stoa-tool-policy+jws", "kid": signing_kid}
        and len(decode(signature)) == 64,
        "Unexpected policy JWS header or signature size",
    )
    policy = json.loads(decode(payload))
    require(
        policy.get("tenant_id") == TENANT
        and policy.get("iss") == "stoa-control-plane"
        and policy.get("aud") == "stoa-gateway",
        "Unexpected signed policy identity",
    )
    require(
        policy.get("permissions") == [{"mcp_server": server_id, "tool": ALLOWED, "allowed": True}],
        "Signed policy did not contain exactly the seeded allow",
    )


class MCP:
    def __init__(self, port, token):
        self.port = port
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {token}",
        }
        self.request_id = 0

    def request(self, method, params=None, *, notification=False):
        self.request_id += 1
        message = {"jsonrpc": "2.0", "method": method}
        if not notification:
            message["id"] = self.request_id
        if params is not None:
            message["params"] = params
        status, headers, raw = request_http(self.port, "/mcp", data=compact(message), headers=self.headers)
        expected = 204 if notification else 200
        require(status == expected, f"MCP {method} returned HTTP {status}, expected {expected}")
        if notification:
            return None, headers
        if headers.get_content_type() == "text/event-stream":
            raw = b"\n".join(line[5:].lstrip() for line in raw.splitlines() if line.startswith(b"data:"))
        response = json.loads(raw)
        require(response.get("id") == self.request_id, f"MCP {method} response ID did not match")
        return response, headers

    def initialize(self):
        response, headers = self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "cab2997-local-proof", "version": "1"},
            },
        )
        require("result" in response and headers.get("Mcp-Session-Id"), "MCP did not establish a session")
        self.headers["Mcp-Session-Id"] = headers["Mcp-Session-Id"]
        self.headers["MCP-Protocol-Version"] = response["result"]["protocolVersion"]
        self.request("notifications/initialized", notification=True)


def prove_mcp(gateway_port, token_path, variant):
    mcp = MCP(gateway_port, Path(token_path).read_text())
    mcp.initialize()
    response, _ = mcp.request("tools/list")
    actual = [tool["name"] for tool in response["result"]["tools"]]
    require(actual == ([ALLOWED] if variant == "valid" else []), "Unexpected MCP tools/list result")
    if variant == "valid":
        response, _ = mcp.request("tools/call", {"name": ALLOWED, "arguments": {"action": "list"}})
        call = response.get("result", {})
        require(not call.get("isError") and bool(call.get("content")), "Native catalog tool did not succeed")
        catalog = json.loads(call["content"][0]["text"])
        require(
            catalog.get("count") == 1 and [tool["name"] for tool in catalog.get("tools", [])] == [ALLOWED],
            "Native catalog response did not contain exactly the authorized tool",
        )
        denied_tool = DENIED
        args = {}
    else:
        denied_tool, args = ALLOWED, {"action": "list"}
    response, _ = mcp.request("tools/call", {"name": denied_tool, "arguments": args})
    error = response.get("error", {})
    data = error.get("data", {})
    texts = [item.get("text") for item in data.get("result", {}).get("content", [])]
    require(
        error.get("code") == -32001
        and data.get("httpStatus") == 403
        and texts == [f"Tool '{denied_tool}' is not allowed for this tenant"],
        "MCP did not reject the call with the tenant permission denial",
    )


def self_test(directory):
    fixtures(directory)
    root = Path(directory)
    realm = json.loads((root / f"{REALM}-realm.json").read_bytes())
    clients = realm["clients"]
    require(clients[0]["attributes"] != clients[1]["attributes"], "RSA certificates must differ")
    for representation in clients:
        client_id = representation["clientId"]
        key = str(root / f"{client_id}.pem")
        require((os.stat(key).st_mode & 0o777) == 0o600, "RSA keys must be mode 0600")
        cert = base64.b64decode(representation["attributes"]["jwt.credential.certificate"])
        public = openssl("x509", "-inform", "DER", "-pubkey", "-noout", data=cert)
        public_file, signature_file = root / "public.pem", root / "signature.bin"
        public_file.write_bytes(public)
        audience = "http://localhost:49152" + TOKEN_PATH
        head, body, signature = assertion(client_id, key, audience).split(".")
        signature_file.write_bytes(decode(signature))
        require(json.loads(decode(body))["aud"] == audience, "Wrong assertion audience")
        openssl(
            "dgst",
            "-sha256",
            "-verify",
            str(public_file),
            "-signature",
            str(signature_file),
            data=f"{head}.{body}".encode(),
        )
    print("Offline RSA certificate and JWT assertion checks passed")
    try:
        free = allocate_ports(3)
    except PermissionError:
        print("Port allocation check skipped because this process cannot bind loopback sockets")
        return
    require(len(free) == len(set(free)) == 3, "Port allocator returned duplicate ports")
    print("Loopback port allocation check passed")


if __name__ == "__main__":
    commands = {
        "fixtures": fixtures,
        "ports": ports,
        "wait": wait,
        "form": token_form,
        "reader": extract_reader,
        "invoker": invoker,
        "artifact": artifact,
        "mcp": prove_mcp,
        "self-test": self_test,
    }
    os.umask(0o077)
    command = sys.argv[1]
    try:
        result = commands[command](*sys.argv[2:])
        if command == "form":
            sys.stdout.buffer.write(result)
    except ProofFailure as failure:
        sys.exit(f"Proof failed: {failure}")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ):
        # Never dump raw responses, exception payloads, assertions, or tokens.
        sys.exit(f"Proof failed: malformed response or dependency error during {command}")
