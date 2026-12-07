# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
"""Offline checks for the fresh-clone Compose fixtures."""

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compose_fixture
import compose_verify
import probe

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_DIR = ROOT / "deploy/docker-compose"
COMPOSE_BIN = os.environ.get("CAB2997_COMPOSE_BIN")
PROXY = "cab2997-loopback"
PROXY_ROUTES = {
    18080: ("PORT_KEYCLOAK", "keycloak", 8080),
    18081: ("PORT_API", "control-plane-api", 8000),
    18082: ("PORT_GATEWAY", "stoa-gateway", 8080),
    18083: ("PORT_CONSOLE", "control-plane-ui", 8080),
    18084: ("PORT_PORTAL", "portal", 8080),
}
PROXY_CONFIG = COMPOSE_DIR / "config/nginx/cab2997-loopback.conf"


class ComposeFixtureTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))

    def test_nginx_config_has_only_fixed_routes_with_runtime_dns(self):
        config = re.sub(r"(?m)#.*$", "", PROXY_CONFIG.read_text())
        tokens = re.findall(r"[^\s{};]+|[{};]", config)
        expected = """
            events {}
            http {
                resolver 127.0.0.11 valid=1s ipv6=off;
                access_log off;
                error_log /dev/null;
                proxy_http_version 1.1;
                proxy_set_header Connection "";
                proxy_set_header Host $http_host;
                proxy_set_header X-Forwarded-Host $http_host;
                proxy_set_header X-Forwarded-Proto $scheme;
                proxy_set_header X-Forwarded-Port "";
                proxy_set_header X-Forwarded-For $remote_addr;
                proxy_redirect off;
                proxy_buffering off;
        """
        for port, (_, service, upstream_port) in PROXY_ROUTES.items():
            expected += f"""
                server {{
                    listen {port};
                    location / {{
                        set $upstream http://{service}:{upstream_port};
                        proxy_pass $upstream;
                    }}
                }}
            """
        expected += "}"
        self.assertEqual(tokens, re.findall(r"[^\s{};]+|[{};]", expected))

    def test_make_opt_in_requires_an_image_before_stock_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            (checkout / "deploy/docker-compose").mkdir(parents=True)
            for name in (
                "Makefile",
                "scripts/demo/demo-up.sh",
                "scripts/demo/cab2997-proof/run.sh",
            ):
                destination = checkout / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / name, destination)
            docker = checkout / "docker"
            docker.write_text(
                '#!/bin/sh\n[ "$*" = "compose version --short" ] || exit 99\nprintf "2.24.4\\n"\n'
            )
            docker.chmod(0o700)
            result = subprocess.run(
                ["make", "demo-up"],
                cwd=checkout,
                env={
                    "PATH": f"{directory}:{os.environ['PATH']}",
                    "STOA_CAB2997_COMPOSE_PROOF": "1",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "Set STOA_GATEWAY_POLICY_IMAGE to a preloaded full image ID", result.stderr
            )

    def test_original_realm_and_exact_certificate_clients(self):
        source = COMPOSE_DIR / "init/keycloak-realm.json"
        original = source.read_bytes()
        stock = json.loads(original)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compose_fixture.prepare(source, root)
            merged = json.loads((root / "stoa-realm.json").read_bytes())
            existing = merged["clients"][:-2]
            clients = merged["clients"][-2:]
            self.assertEqual({**merged, "clients": existing}, stock)
            self.assertEqual(source.read_bytes(), original)
            certificates = []
            for identity, client in zip((probe.READER, probe.INVOKER), clients, strict=True):
                pem = root / "identities" / f"{identity}.pem"
                self.assertEqual(pem.stat().st_mode & 0o777, 0o600)
                self.assertEqual(client["clientId"], identity)
                self.assertEqual(client["clientAuthenticatorType"], "client-jwt")
                self.assertNotIn("secret", client)
                self.assertFalse(client["fullScopeAllowed"])
                self.assertEqual(client["defaultClientScopes"], [])
                self.assertEqual(
                    client["optionalClientScopes"],
                    [probe.SCOPE] if identity == probe.INVOKER else [],
                )
                cert = base64.b64decode(client["attributes"]["jwt.credential.certificate"])
                public = probe.openssl("x509", "-inform", "DER", "-pubkey", "-noout", data=cert)
                self.assertEqual(public, probe.openssl("pkey", "-in", str(pem), "-pubout"))
                certificates.append(public)
            self.assertNotEqual(*certificates)
            self.assertNotIn(b"PRIVATE KEY", (root / "stoa-realm.json").read_bytes())
            with self.assertRaises((FileExistsError, probe.ProofFailure)):
                compose_fixture.prepare(source, root)

    def test_existing_client_cannot_be_replaced(self):
        stock = {"realm": "stoa", "clients": [{"clientId": probe.READER}], "clientScopes": []}
        fixture = {"clients": [{"clientId": probe.READER}], "clientScopes": []}
        with self.assertRaises(probe.ProofFailure):
            compose_fixture.merge_realm(stock, fixture)
        self.assertEqual(stock["clients"], [{"clientId": probe.READER}])

    def test_artifact_requires_signature_and_seeded_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            signer = root / "signer"
            kid = subprocess.check_output(
                [ROOT / "scripts/demo/generate-policy-signing.sh", "--output-dir", signer],
                text=True,
            ).strip()
            server = "5f0c2997-0000-4000-8000-000000002997"
            protected = {"alg": "EdDSA", "typ": "stoa-tool-policy+jws", "kid": kid}
            payload = {
                "iss": "stoa-control-plane",
                "aud": "stoa-gateway",
                "tenant_id": probe.TENANT,
                "permissions": [{"mcp_server": server, "tool": probe.ALLOWED, "allowed": True}],
            }
            message = b".".join(probe.b64(probe.compact(part)) for part in (protected, payload))
            message_file = root / "unsigned"
            message_file.write_bytes(message)
            signature = subprocess.check_output(
                [
                    os.environ.get("OPENSSL", "openssl"),
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    signer / "policy-signing.pem",
                    "-in",
                    message_file,
                ]
            )
            jwks = signer / "policy-trust.jwks.json"
            artifact = message + b"." + probe.b64(signature)
            compose_verify.verify_artifact(artifact, jwks, kid, server)
            original_signer = (signer / "policy-signing.pem").read_bytes()
            original_jwks = jwks.read_bytes()
            valid = compose_verify.prepare_trust(root, "valid")
            wrong = compose_verify.prepare_trust(root, "wrong")
            self.assertEqual(valid.read_bytes(), original_jwks)
            [real_key] = json.loads(original_jwks)["keys"]
            [wrong_key] = json.loads(wrong.read_bytes())["keys"]
            self.assertEqual({**wrong_key, "x": real_key["x"]}, real_key)
            self.assertNotEqual(probe.decode(wrong_key["x"]), probe.decode(real_key["x"]))
            self.assertEqual(len(probe.decode(wrong_key["x"])), 32)
            self.assertEqual(wrong.stat().st_mode & 0o777, 0o644)
            self.assertEqual(jwks.read_bytes(), original_jwks)
            self.assertEqual((signer / "policy-signing.pem").read_bytes(), original_signer)
            self.assertEqual(set(root.iterdir()), {signer, message_file, valid, wrong})
            with self.assertRaisesRegex(probe.ProofFailure, "signature did not verify"):
                compose_verify.verify_artifact(artifact, wrong, kid, server)
            with self.assertRaisesRegex(probe.ProofFailure, "signature did not verify"):
                altered = bytes([signature[0] ^ 1]) + signature[1:]
                compose_verify.verify_artifact(
                    message + b"." + probe.b64(altered), jwks, kid, server
                )
            with self.assertRaisesRegex(probe.ProofFailure, "seeded server UUID"):
                compose_verify.verify_artifact(artifact, jwks, kid, "another server")

    def test_startup_evidence_requires_the_exact_json_log_fields(self):
        record = {
            "level": "WARN",
            "target": "stoa_gateway::control_plane::tool_permissions",
            "fields": {
                "message": "Signed tool policy refused",
                "tenant_id": probe.TENANT,
                "reason": "artifact signature does not verify",
            },
        }
        unrelated = [
            b"artifact signature does not verify",
            probe.compact({**record, "target": "unrelated"}),
            probe.compact({**record, "fields": {**record["fields"], "tenant_id": "other"}}),
            probe.compact(
                {
                    **record,
                    "fields": {
                        **record["fields"],
                        "reason": "artifact kid is not in the pinned trust set",
                    },
                }
            ),
        ]
        self.assertFalse(compose_verify.signature_refused(unrelated))
        self.assertTrue(compose_verify.signature_refused([*unrelated, probe.compact(record)]))

    def test_wrong_trust_requires_exact_readiness_body_before_mcp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            token = root / "invoker.token"
            token.touch()
            with (
                patch.object(probe, "wait") as wait,
                patch.object(
                    probe,
                    "request_http",
                    return_value=(503, {}, b"NOT READY: tool policy unavailable\n"),
                ),
                patch.object(probe, "prove_mcp") as mcp,
            ):
                with self.assertRaisesRegex(probe.ProofFailure, "exact policy readiness response"):
                    compose_verify.verify_wrong(root, "49082")
                wait.assert_called_once_with("49082", "/health", "200", 30)
                mcp.assert_not_called()
            with (
                patch.object(probe, "wait"),
                patch.object(
                    probe,
                    "request_http",
                    return_value=(503, {}, b"NOT READY: tool policy unavailable"),
                ),
                patch.object(probe, "prove_mcp") as mcp,
                patch("builtins.print"),
            ):
                compose_verify.verify_wrong(root, "49082")
                mcp.assert_called_once_with("49082", token, "wrong")


@unittest.skipUnless(COMPOSE_BIN, "set CAB2997_COMPOSE_BIN to the standalone Compose binary")
class ComposeModelTest(unittest.TestCase):
    def test_targeted_fresh_project_has_stock_imports_and_proof_order(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "compose.env"
            base = (COMPOSE_DIR / "docker-compose.yml").read_text()
            inputs = dict.fromkeys(re.findall(r"\$\{([A-Z_0-9]+):\?", base), "offline-only")
            server = "5f0c2997-0000-4000-8000-000000002997"
            image = "sha256:" + "a" * 64
            inputs.update(
                CAB2997_WORK_DIR=directory,
                CAB2997_SERVER_ID=server,
                CAB2997_SIGNING_KID="cp-policy-202612-1",
                CAB2997_GATEWAY_TRUST=f"{directory}/valid-trust.jwks.json",
                STOA_GATEWAY_POLICY_IMAGE=image,
                PORT_KEYCLOAK="49080",
                PORT_API="49081",
                PORT_GATEWAY="49082",
                PORT_CONSOLE="49083",
                PORT_PORTAL="49084",
            )
            path.write_text(
                "PORT_KEYCLOAK=8080\n"
                + "".join(f"{key}={value}\n" for key, value in inputs.items())
            )
            command = [
                COMPOSE_BIN,
                "--env-file",
                path,
                "-p",
                "cab2997-offline",
                "--profile",
                "demo",
                "-f",
                "docker-compose.yml",
                "-f",
                "docker-compose.demo.yml",
            ]
            config = ["config", "--format", "json"]
            stock_targets = ["control-plane-ui", "portal", "stoa-gateway", "nginx"]
            options = {
                "cwd": COMPOSE_DIR,
                "env": {
                    "PATH": os.environ["PATH"],
                    "DOCKER_HOST": "unix:///nonexistent-cab2997-test.sock",
                },
                "capture_output": True,
            }
            stock = json.loads(
                subprocess.run(command + config + stock_targets, check=True, **options).stdout
            )["services"]
            overlay = command + ["-f", "docker-compose.demo-policy.yml"]
            targets = [PROXY]
            quiet = overlay + ["config", "--quiet", *targets]
            render = overlay + config + targets
            subprocess.run(quiet, check=True, **options)
            model = json.loads(subprocess.run(render, check=True, **options).stdout)
            services = model["services"]
            self.assertEqual(
                set(services),
                {
                    "postgres",
                    "redpanda",
                    "redpanda-init",
                    "keycloak",
                    "db-migrate",
                    "control-plane-api",
                    "control-plane-ui",
                    "portal",
                    "stoa-gateway",
                    "cab2997-policy-keys",
                    "cab2997-policy-seed",
                    PROXY,
                },
            )
            self.assertTrue(model["networks"]["stoa-network"]["internal"])
            self.assertEqual(set(model["networks"]), {"stoa-network", "cab2997-loopback"})
            bridge = model["networks"]["cab2997-loopback"]
            self.assertEqual(bridge["driver"], "bridge")
            self.assertFalse(bridge.get("internal", False))
            self.assertEqual(bridge["name"], "cab2997-offline_cab2997-loopback")
            self.assertTrue(
                all(v["name"].startswith("cab2997-offline_") for v in model["volumes"].values())
            )
            self.assertTrue(all("container_name" not in service for service in services.values()))
            self.assertEqual(
                {name for name, service in services.items() if service.get("ports")},
                {PROXY},
            )
            proxy = services[PROXY]
            self.assertEqual(proxy["image"], stock["nginx"]["image"])
            self.assertRegex(proxy["image"], r"^nginx:.*@sha256:[0-9a-f]{64}$")
            self.assertEqual(proxy["platform"], "linux/amd64")
            self.assertEqual(proxy["pull_policy"], "never")
            self.assertEqual(set(proxy["networks"]), {"stoa-network", "cab2997-loopback"})
            for name in set(services) - {PROXY, "cab2997-policy-keys"}:
                self.assertEqual(set(services[name]["networks"]), {"stoa-network"}, name)
            self.assertCountEqual(
                [
                    (port["host_ip"], port["published"], port["target"], port["protocol"])
                    for port in proxy["ports"]
                ],
                [
                    ("127.0.0.1", inputs[variable], port, "tcp")
                    for port, (variable, _, _) in PROXY_ROUTES.items()
                ],
            )
            self.assertEqual(
                {name: dep["condition"] for name, dep in proxy["depends_on"].items()},
                {
                    name: "service_started" if name == "stoa-gateway" else "service_healthy"
                    for _, name, _ in PROXY_ROUTES.values()
                },
            )
            [proxy_config] = proxy["volumes"]
            self.assertEqual(proxy_config["type"], "bind")
            self.assertEqual(proxy_config["source"], str(PROXY_CONFIG))
            self.assertEqual(proxy_config["target"], "/etc/nginx/nginx.conf")
            self.assertTrue(proxy_config["read_only"])
            self.assertFalse(proxy_config["bind"].get("create_host_path", False))
            self.assertEqual(
                proxy["healthcheck"]["test"],
                [
                    "CMD",
                    "wget",
                    "-q",
                    "-O",
                    "/dev/null",
                    "http://127.0.0.1:18080/realms/stoa/.well-known/openid-configuration",
                ],
            )
            self.assertEqual(stock["keycloak"]["volumes"][1:], services["keycloak"]["volumes"][1:])
            self.assertEqual(
                services["keycloak"]["volumes"][0]["source"], f"{directory}/stoa-realm.json"
            )
            self.assertEqual(stock["postgres"]["volumes"], services["postgres"]["volumes"])
            api = services["control-plane-api"]
            for name in ("control-plane-api", "db-migrate", "control-plane-ui", "portal"):
                self.assertEqual(services[name]["image"], stock[name]["image"])
                self.assertEqual(services[name]["platform"], "linux/amd64")
            for init in ("cab2997-policy-keys", "cab2997-policy-seed"):
                self.assertEqual(
                    api["depends_on"][init]["condition"], "service_completed_successfully"
                )
            seed = services["cab2997-policy-seed"]
            keys = services["cab2997-policy-keys"]
            self.assertEqual(keys["image"], services["postgres"]["image"])
            self.assertEqual(keys["network_mode"], "none")
            self.assertEqual(keys["user"], "0:0")
            self.assertIn("chmod 0600 /signer/signing.pem /reader/client.pem", keys["command"][0])
            self.assertEqual(
                seed["depends_on"]["db-migrate"]["condition"], "service_completed_successfully"
            )
            self.assertIn(f"server_id={server}", seed["command"])
            gateway = services["stoa-gateway"]
            self.assertEqual(gateway["image"], image)
            self.assertEqual(gateway["pull_policy"], "never")
            self.assertEqual(
                gateway["depends_on"]["control-plane-api"]["condition"], "service_healthy"
            )
            self.assertEqual([v["source"] for v in api["volumes"]], ["cab2997-policy-signer"])
            reader, trust = gateway["volumes"]
            self.assertEqual(reader["source"], "cab2997-policy-reader")
            self.assertEqual(trust["type"], "bind")
            self.assertFalse(trust["bind"].get("create_host_path", False))
            self.assertTrue(all(v["read_only"] for v in (*api["volumes"], reader, trust)))
            self.assertEqual(trust["source"], inputs["CAB2997_GATEWAY_TRUST"])
            self.assertEqual(gateway["environment"]["STOA_POLICY_TRUST_JWKS_FILE"], trust["target"])
            signer_users = {
                name
                for name, service in services.items()
                if any(v["source"] == "cab2997-policy-signer" for v in service.get("volumes", []))
            }
            self.assertEqual(signer_users, {"cab2997-policy-keys", "control-plane-api"})
            self.assertNotIn("traffic-seeder", services)
            self.assertNotIn("stoa-seeder", services)
            self.assertEqual(api["environment"]["STOA_DISABLE_AUTH"], "false")
            self.assertEqual(api["environment"]["KEYCLOAK_URL"], "http://localhost:49080")
            self.assertEqual(api["environment"]["KEYCLOAK_INTERNAL_URL"], "http://keycloak:8080")
            self.assertEqual(
                services["keycloak"]["environment"]["KC_HOSTNAME"], "http://localhost:49080"
            )
            env = gateway["environment"]
            self.assertEqual(env["STOA_KEYCLOAK_URL"], "http://localhost:49080")
            self.assertEqual(env["STOA_KEYCLOAK_INTERNAL_URL"], "http://keycloak:8080")
            self.assertEqual(
                env["STOA_KEYCLOAK_CLIENT_ASSERTION_AUDIENCE"],
                "http://localhost:49080/realms/stoa/protocol/openid-connect/token",
            )
            self.assertEqual(
                json.loads(env["STOA_MCP_TOOL_SERVER_IDS"]),
                {probe.ALLOWED: server, probe.DENIED: server},
            )
            self.assertNotIn("STOA_KEYCLOAK_CLIENT_SECRET", env)
            self.assertNotIn("STOA_ADMIN_API_TOKEN", env)
            self.assertNotIn("STOA_CONTROL_PLANE_API_KEY", env)
            wrong = f"{directory}/wrong-trust.jwks.json"
            negative = {**options, "env": {**options["env"], "CAB2997_GATEWAY_TRUST": wrong}}
            subprocess.run(quiet, check=True, **negative)
            negative_model = json.loads(subprocess.run(render, check=True, **negative).stdout)
            # Every field in the merged Compose model must match except the trust source.
            trust["source"] = wrong
            self.assertEqual(negative_model, model)
            path.write_text(path.read_text().replace(f"STOA_GATEWAY_POLICY_IMAGE={image}\n", ""))
            self.assertNotEqual(
                subprocess.run(quiet, **options).returncode,
                0,
            )


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
