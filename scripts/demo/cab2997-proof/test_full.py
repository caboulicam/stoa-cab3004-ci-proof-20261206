# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
"""Daemon-free regression tests for the optional 29-service mode."""

import copy
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import full
from test_compose_fixture import COMPOSE_BIN, COMPOSE_DIR, ROOT

FILES = (
    "docker-compose.yml",
    "docker-compose.demo.yml",
    "docker-compose.demo-policy.yml",
    "docker-compose.demo-policy-full.yml",
)
PROJECT = "cab2997-full-offline"
ID = "sha256:" + "a" * 64
SCRATCH_WORKFLOW = ROOT / ".github/workflows/cab2997-amd64-full-proof.yml"


class FullFixturesTest(unittest.TestCase):
    def test_curl_libraries_keep_links_inside_the_extracted_alpine_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lib = root / "lib"
            lib.mkdir()
            usr_lib = root / "usr/lib"
            usr_lib.mkdir(parents=True)
            loader = lib / "ld-musl-x86_64.so.1"
            loader.touch()
            soname = usr_lib / "libc.musl-x86_64.so.1"
            soname.symlink_to("/lib/ld-musl-x86_64.so.1")
            full.relocate_curl(root)
            self.assertEqual(soname.resolve(), loader.resolve())

    def test_isolated_tls_and_original_seeder_workload(self):
        traffic = ROOT / "scripts/traffic/docker-entrypoint.sh"
        original = traffic.read_text()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            full.prepare(ROOT, work)
            staged = (work / "fixtures/traffic-entrypoint.sh").read_text()
            boundary = 'GATEWAY_URL="${GATEWAY_URL:-http://stoa-gateway:8080}"'
            self.assertEqual(staged.partition(boundary)[1:], original.partition(boundary)[1:])
            self.assertEqual(traffic.read_text(), original)
            self.assertNotIn("apt-get", staged)
            self.assertNotIn("pip install", staged)
            self.assertIn("import requests", staged)
            subprocess.run(["bash", "-n", work / "fixtures/traffic-entrypoint.sh"], check=True)
            prometheus = (work / "fixtures/prometheus.yml").read_text()
            self.assertIn("stoa-gateway-connect:8083", prometheus)
            self.assertNotIn("gostoa.dev", prometheus)
            tempo = (work / "fixtures/tempo.yml").read_text()
            self.assertIn("http://prometheus:9090/api/v1/write", tempo)
            self.assertIn("reporting_enabled: false", tempo)
            self.assertEqual({path.name for path in work.iterdir()}, {"fixtures", "certs"})
            certs = work / "certs"
            self.assertEqual(
                {path.name for path in certs.iterdir()},
                {"root-ca.pem", "esnode.pem", "esnode-key.pem", "kirk.pem", "kirk-key.pem"},
            )
            subprocess.run(
                ["openssl", "verify", "-CAfile", "root-ca.pem", "esnode.pem", "kirk.pem"],
                cwd=certs,
                check=True,
                capture_output=True,
            )

    def test_offline_fixture_refuses_dependency_or_remote_target_drift(self):
        with self.assertRaisesRegex(ValueError, "dependency bootstrap changed"):
            full.offline_entrypoint("# new entrypoint")
        stock = (COMPOSE_DIR / "config/prometheus/prometheus.yml").read_text()
        with self.assertRaisesRegex(ValueError, "topology changed"):
            full.offline_prometheus(stock + "\nremote_write:\n")

    def test_runtime_evidence_requires_the_exact_services_states_and_ids(self):
        expected = [f"{name} {ID}" for name in sorted(full.SERVICES)]
        receipts = []
        for name in sorted(full.SERVICES):
            state = "exited" if name in full.JOBS else "running"
            health = "none" if name in full.JOBS | {"traffic-seeder"} else "healthy"
            mode = network = f"{PROJECT}_stoa-network"
            if name in {"opensearch-security-init", "cab2997-policy-keys"}:
                mode, network = "none", ""
            elif name == full.PROXY:
                network += f" {PROJECT}_{full.PROXY}"
            receipts.append(f"{name} {ID} {state} 0 {health} {mode} {network}")
        full.verify_states(expected, receipts, PROJECT)
        with self.assertRaisesRegex(ValueError, "inventory"):
            full.verify_states(expected, receipts[:-1], PROJECT)
        for old, new, error in (
            (ID, "sha256:" + "b" * 64, "image ID"),
            ("exited 0", "exited 1", "complete successfully"),
            ("running 0 healthy", "running 0 unhealthy", "expected running/healthy"),
            (f"{PROJECT}_stoa-network", "host", "unexpected network"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                full.verify_states(expected, [line.replace(old, new) for line in receipts], PROJECT)


@unittest.skipUnless(COMPOSE_BIN, "set CAB2997_COMPOSE_BIN to the standalone Compose binary")
class FullModelTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        source = "\n".join((COMPOSE_DIR / name).read_text() for name in FILES)
        self.env = dict.fromkeys(re.findall(r"\$\{([A-Z_0-9]+):\?", source), "offline-only")
        self.env.update(
            CAB2997_WORK_DIR=str(self.work),
            STOA_GATEWAY_POLICY_IMAGE=ID,
            CAB2997_GATEWAY_TRUST=str(self.work / "valid-trust.jwks.json"),
            PORT_KEYCLOAK="49080",
            PORT_API="49081",
            PORT_GATEWAY="49082",
            PORT_CONSOLE="49083",
            PORT_PORTAL="49084",
        )

    def model(self, files=FILES, **overrides):
        env_file = self.work / "compose.env"
        env_file.write_text("".join(f"{key}={value}\n" for key, value in self.env.items()))
        command = [COMPOSE_BIN, "--env-file", env_file, "-p", PROJECT, "--profile", "demo"]
        for name in files:
            command.extend(["-f", name])
        result = subprocess.run(
            command + ["config", "--format", "json"],
            cwd=COMPOSE_DIR,
            env={"DOCKER_HOST": "unix:///nonexistent-cab2997-test.sock", **overrides},
            check=True,
            capture_output=True,
        )
        return json.loads(result.stdout)

    def test_stock_service_membership_and_changes_are_explicit(self):
        stock = self.model(FILES[:2])["services"]
        self.assertEqual(set(stock), full.STOCK)
        self.assertEqual(len(stock), 29)
        model = self.model()
        refs = dict(full.checked_images(model, ROOT, self.work, PROJECT))
        self.assertEqual(set(refs), set(stock) | full.PROOF_JOBS | {full.PROXY})
        doc = Path(__file__).with_name("full-native-compose.md").read_text()
        documented = set(re.findall(r"(?m)^[^\s]+@sha256:[0-9a-f]{64}$", doc))
        self.assertEqual(set(refs.values()) - {ID}, documented)
        preloads = re.findall(r"(?m)^ +([^\s]+@sha256:[0-9a-f]{64})$", SCRATCH_WORKFLOW.read_text())
        self.assertEqual(len(preloads), 18)
        self.assertCountEqual(preloads, documented)
        services = model["services"]
        self.assertEqual(refs[full.PROXY], refs["nginx"])
        seeder = services["traffic-seeder"]
        self.assertEqual(refs["traffic-seeder"].split("@")[0], stock["traffic-seeder"]["image"].split("@")[0])
        for key in ("entrypoint", "working_dir", "restart"):
            self.assertEqual(seeder[key], stock["traffic-seeder"][key])
        for key, value in stock["traffic-seeder"]["environment"].items():
            if key != "ADMIN_TOKEN":
                self.assertEqual(seeder["environment"][key], value)
        for mount in stock["traffic-seeder"]["volumes"][1:]:
            self.assertIn(mount, seeder["volumes"])
        for name in ("stoa-gateway", "stoa-gateway-link", "stoa-gateway-connect"):
            self.assertNotEqual(refs[name], stock[name]["image"])
            self.assertEqual(
                services[name]["healthcheck"]["test"], ["CMD", "/app/stoa-gateway", "healthcheck"]
            )
        gateway = services["stoa-gateway"]
        self.assertEqual(
            gateway["environment"]["STOA_ADMIN_API_TOKEN"], seeder["environment"]["ADMIN_TOKEN"]
        )
        self.assertNotIn("STOA_CONTROL_PLANE_API_KEY", gateway["environment"])
        self.assertEqual(services["control-plane-api"]["environment"]["STOA_DISABLE_AUTH"], "false")
        self.assertIn("data-prepper:2.14.0@", refs["data-prepper"])
        self.assertIn("otel-traces-pipeline", services["data-prepper"]["healthcheck"]["test"][1])
        for name in ("opensearch", "opensearch-init"):
            for mount in services[name]["volumes"]:
                if mount["target"].endswith(".pem"):
                    self.assertTrue(Path(mount["source"]).is_relative_to(self.work / "certs"))
                    self.assertTrue(mount["read_only"])
        self.assertEqual(len(services["promtail"]["volumes"]), 2)
        self.assertEqual(
            services["alertmanager"]["healthcheck"], stock["alertmanager"]["healthcheck"]
        )
        wrong = str(self.work / "wrong-trust.jwks.json")
        negative_model = self.model(CAB2997_GATEWAY_TRUST=wrong)
        for mount in gateway["volumes"]:
            if mount["target"] == "/run/stoa-policy-trust.jwks.json":
                mount["source"] = wrong
        self.assertEqual(model, negative_model)

    def test_full_preflight_rejects_missing_stocks_and_unsafe_overrides(self):
        good = self.model()
        model = copy.deepcopy(good)
        model["services"].pop("traffic-seeder")
        with self.assertRaisesRegex(ValueError, r"missing \[traffic-seeder\]"):
            list(full.checked_images(model, ROOT, self.work, PROJECT))
        model = copy.deepcopy(good)
        model["services"]["promtail"]["volumes"].append(
            {"type": "bind", "source": "/var/run/docker.sock", "read_only": True}
        )
        with self.assertRaisesRegex(ValueError, "promtail has an unexpected mount"):
            list(full.checked_images(model, ROOT, self.work, PROJECT))
        model = copy.deepcopy(good)
        model["services"]["opensearch"]["extra_hosts"] = {"localhost": ["host-gateway"]}
        with self.assertRaisesRegex(ValueError, "opensearch has a forbidden host mapping"):
            list(full.checked_images(model, ROOT, self.work, PROJECT))
        model = copy.deepcopy(good)
        model["services"][full.PROXY]["platform"] = "linux/arm64"
        with self.assertRaisesRegex(ValueError, "cab2997-loopback requests a non-AMD64 platform"):
            list(full.checked_images(model, ROOT, self.work, PROJECT))


if __name__ == "__main__":
    unittest.main()
