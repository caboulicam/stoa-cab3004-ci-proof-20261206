# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
"""Prepare offline fixtures and check the full demo's Compose model."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

PROXY = "cab2997-loopback"
PROOF_JOBS = {"cab2997-policy-keys", "cab2997-policy-seed"}
STOCK = set(
    """
    alertmanager connect-proxy control-plane-api control-plane-ui data-prepper
    db-migrate echo-backend grafana keycloak link-backend link-proxy loki
    mock-backend nginx opensearch opensearch-dashboards opensearch-init
    opensearch-security-init portal postgres prometheus promtail redpanda
    redpanda-init stoa-gateway stoa-gateway-connect stoa-gateway-link tempo
    traffic-seeder
""".split()
)
JOBS = PROOF_JOBS | {"db-migrate", "opensearch-init", "opensearch-security-init", "redpanda-init"}
SERVICES = STOCK | PROOF_JOBS | {PROXY}
MARKER = "CAB-2997 project-local Promtail fixture"
PINNED = re.compile(r"[^\s]+@sha256:[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


def offline_prometheus(source):
    sections = re.split(r"(?m)(?=^  - job_name:)", source)
    jobs = [part for part in sections[1:] if part.startswith("  - job_name: 'stoa-gateway-k3s'\n")]
    if len(jobs) != 1 or "staging-mcp.gostoa.dev:443" not in jobs[0]:
        raise ValueError("the stock remote Prometheus job changed")
    result = "".join(part for part in sections if part != jobs[0])
    # Refuse new targets or exporters until they can be reviewed for the offline profile.
    targets = set(re.findall(r"(?m)^\s+- targets: \['([^']+)'\]$", result))
    local_targets = {
        "control-plane-api:8000",
        "stoa-gateway:8080",
        "stoa-gateway-link:8081",
        "stoa-gateway-connect:8083",
        "redpanda:9644",
        "keycloak:8080",
        "localhost:9090",
    }
    if targets != local_targets or re.search(r"https?://|remote_write:|remote_read:", result):
        raise ValueError("the stock Prometheus topology changed")
    return result


def offline_entrypoint(source):
    install = (
        "apt-get update -qq && apt-get install -y -qq curl > /dev/null 2>&1\n"
        "pip install -q requests 2>/dev/null\n"
    )
    if source.count(install) != 1:
        raise ValueError("the stock traffic-seeder dependency bootstrap changed")
    return source.replace(install, "curl --version >/dev/null\npython3 -c 'import requests'\n", 1)


def prepare(repo, work):
    fixtures = work / "fixtures"
    fixtures.mkdir()
    compose = repo / "deploy/docker-compose/config"
    sources = {
        "prometheus.yml": offline_prometheus((compose / "prometheus/prometheus.yml").read_text()),
        "tempo.yml": (compose / "tempo/tempo-config.yml").read_text()
        + "\nusage_report:\n  reporting_enabled: false\n",
        "traffic-entrypoint.sh": offline_entrypoint(
            (repo / "scripts/traffic/docker-entrypoint.sh").read_text()
        ),
        "cab2997.log": MARKER + "\n",
    }
    for name, source in sources.items():
        path = fixtures / name
        path.write_text(source)
        path.chmod(0o644)

    # Reuse the stock helper in a private directory with its expected layout.
    # It derives its output directory from its own path.
    staging = work / "tls-helper"
    helper = staging / "scripts/demo/generate-opensearch-tls.sh"
    helper.parent.mkdir(parents=True)
    config = staging / "deploy/docker-compose/config/opensearch"
    config.mkdir(parents=True)
    shutil.copyfile(repo / "scripts/demo/generate-opensearch-tls.sh", helper)
    subprocess.run(["bash", helper], check=True, stdout=subprocess.DEVNULL)
    (config / "certs").rename(work / "certs")
    shutil.rmtree(staging)


def relocate_curl(root):
    libraries = (Path("/lib"), Path("/usr/lib"))
    for location in libraries:
        for path in (root / location.relative_to("/")).rglob("*"):
            if not path.is_symlink():
                continue
            target = path.readlink()
            if any(target.is_relative_to(library) for library in libraries):
                local_target = root / target.relative_to("/")
                path.unlink()
                path.symlink_to(os.path.relpath(local_target, path.parent))


def checked_images(model, repo, work, project):
    repo, work = repo.resolve(), work.resolve()
    services = model["services"]
    if set(services) != SERVICES:
        missing = " ".join(sorted(SERVICES - services.keys()))
        extra = " ".join(sorted(services.keys() - SERVICES))
        raise ValueError(
            f"expected exactly 29 stock + 3 proof services (missing [{missing}], extra [{extra}])"
        )
    networks = model["networks"]
    if set(networks) != {"stoa-network", PROXY} or not networks["stoa-network"].get("internal"):
        raise ValueError("unexpected Compose networks")
    resources = (*networks.values(), *model["volumes"].values())
    if any(v.get("external") or not v["name"].startswith(f"{project}_") for v in resources):
        raise ValueError("external or non-project Compose resource")

    for name, service in sorted(services.items()):
        image = service.get("image", "")
        expected_pin = IMAGE_ID if name == "stoa-gateway" else PINNED
        if not expected_pin.fullmatch(image):
            raise ValueError(f"{name} must use a pinned image")
        if any(
            service.get(key)
            for key in (
                "build",
                "container_name",
                "privileged",
                "extra_hosts",
                "devices",
                "pid",
                "ipc",
            )
        ):
            raise ValueError(f"{name} has a forbidden host mapping or build")
        if service.get("platform", "linux/amd64") != "linux/amd64":
            raise ValueError(f"{name} requests a non-AMD64 platform")
        attached = {"stoa-network", PROXY} if name == PROXY else {"stoa-network"}
        mode = ""
        if name in {"cab2997-policy-keys", "opensearch-security-init"}:
            attached, mode = set(), "none"
        if set(service.get("networks", {})) != attached or service.get("network_mode", "") != mode:
            raise ValueError(f"{name} is outside its expected network")
        ports = service.get("ports", [])
        if name == PROXY:
            actual = {(port["target"], port["host_ip"], port["protocol"]) for port in ports}
            expected = {(port, "127.0.0.1", "tcp") for port in range(18080, 18085)}
            if len(ports) != 5 or actual != expected:
                raise ValueError("unexpected loopback bindings")
        elif ports:
            raise ValueError(f"{name} has a host port binding")
        for mount in service.get("volumes", []):
            if mount["type"] == "volume" and mount.get("source") in model["volumes"]:
                continue
            if mount["type"] == "bind" and mount.get("read_only"):
                source = Path(mount["source"]).resolve()
                if any(source.is_relative_to(path) and source != path for path in (repo, work)):
                    continue
            raise ValueError(f"{name} has an unexpected mount")
        yield name, image


def verify_states(expected, receipts, project):
    expected_ids = dict(line.split() for line in expected)
    observed = set()
    for line in receipts:
        name, image, state, exitcode, health, mode, *networks = line.split()
        if name in observed or expected_ids.get(name) != image:
            raise ValueError(f"{name} has an unexpected container or image ID")
        observed.add(name)
        attached = {f"{project}_stoa-network"}
        if name == PROXY:
            attached.add(f"{project}_{PROXY}")
        offline = name in {"cab2997-policy-keys", "opensearch-security-init"}
        if offline:
            isolated = mode == "none" and set(networks) <= {"none"}
        else:
            isolated = mode in attached and set(networks) == attached
        if not isolated:
            raise ValueError(f"{name} has unexpected network attachments")
        if name in JOBS:
            if (state, exitcode) != ("exited", "0"):
                raise ValueError(f"{name} did not complete successfully")
        else:
            expected_health = "none" if name == "traffic-seeder" else "healthy"
            if state != "running" or health != expected_health:
                raise ValueError(f"{name} is {state}/{health}, expected running/{expected_health}")
    if observed != SERVICES:
        raise ValueError("runtime service inventory did not match 29 stock + 3 proof services")


def main():
    action, *args = sys.argv[1:]
    if action == "prepare":
        repo, work = map(Path, args)
        prepare(repo, work)
    elif action == "relocate-curl":
        (root,) = map(Path, args)
        relocate_curl(root)
    elif action == "images":
        repo, work, project = args
        for name, image in checked_images(json.load(sys.stdin), Path(repo), Path(work), project):
            print(name, image)
    elif action == "states":
        expected, project = args
        verify_states(Path(expected).read_text().splitlines(), sys.stdin, project)
    else:
        raise ValueError("unsupported full Compose check")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError) as error:
        print(f"CAB-2997 full model or runtime check failed. {error}", file=sys.stderr)
        sys.exit(1)
