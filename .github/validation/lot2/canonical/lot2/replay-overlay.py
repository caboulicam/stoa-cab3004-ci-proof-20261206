#!/usr/bin/env python3
"""Build the isolated, explicitly platform-pinned local replay overlay."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time

DOCKER_CONTEXT = os.environ.get("STOA_LOT2_DOCKER_CONTEXT", "desktop-linux")

STOA_SERVICES = {
    "control-plane-api": "control-plane-api", "db-migrate": "control-plane-api",
    "demo-policy-init": "control-plane-api", "stoa-seeder": "control-plane-api",
    "control-plane-ui": "control-plane-ui", "portal": "portal",
    "stoa-gateway": "stoa-gateway", "stoa-gateway-link": "stoa-gateway",
    "stoa-gateway-connect": "stoa-gateway",
}
def command(*args):
    return subprocess.check_output(args, text=True, timeout=40)


def platform_ref(ref, arch):
    cached = subprocess.run(("docker", "--context", DOCKER_CONTEXT, "image", "inspect", "--platform", f"linux/{arch}",
                             "--format", "{{.Os}}/{{.Architecture}}", ref), capture_output=True, text=True)
    if cached.returncode == 0 and cached.stdout.strip() == f"linux/{arch}":
        return ref
    try:
        document = json.loads(command("docker", "buildx", "imagetools", "inspect", "--raw", ref))
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        document = json.loads(command("crane", "manifest", ref))
    if "manifests" not in document:
        config = json.loads(command("crane", "config", ref))
        if (config["os"], config["architecture"]) != ("linux", arch):
            raise ValueError(f"{ref} has no linux/{arch} image")
        return ref
    matches = [item["digest"] for item in document["manifests"]
               if item.get("platform", {}).get("os") == "linux"
               and item["platform"].get("architecture") == arch]
    if len(matches) != 1:
        raise ValueError(f"{ref} must have one linux/{arch} manifest")
    return f"{ref.split('@')[0]}@{matches[0]}"


def preload(ref, arch, require_cold):
    began = time.monotonic()
    platform = f"linux/{arch}"
    inspect = ("docker", "--context", DOCKER_CONTEXT, "image", "inspect", "--platform", platform,
               "--format", "{{.Os}}/{{.Architecture}} {{.Id}}", ref)
    observed = subprocess.run(inspect, capture_output=True, text=True)
    was_cached = observed.returncode == 0
    if require_cold and was_cached:
        raise ValueError(f"Canonical image already present before cold pull: {ref}")
    if not was_cached:
        subprocess.run(("docker", "--context", DOCKER_CONTEXT, "pull", "--platform", platform, ref),
                       check=True, stdout=subprocess.DEVNULL)
        observed = subprocess.run(inspect, capture_output=True, text=True, check=True)
    if not observed.stdout.startswith(f"{platform} sha256:"):
        raise ValueError(f"The loaded image for {ref} is not {platform}")
    print(f"{ref} {observed.stdout.strip()}", file=sys.stderr)
    return {"reference": ref, "pulled": not was_cached, "identity": observed.stdout.strip(),
            "elapsed_seconds": round(time.monotonic() - began, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("arm64", "amd64"))
    parser.add_argument("cache", type=Path)
    parser.add_argument("--third-party-only", action="store_true")
    args = parser.parse_args()
    model = json.load(sys.stdin)
    if args.cache.exists():
        refs = json.loads(args.cache.read_text())
    else:
        refs = {}
    chain = json.loads(Path(__file__).with_name("image-chain.json").read_bytes())
    canonical = {
        entry["service"]: f"{entry['canonical_repository']}:candidate-{chain['candidate']}@{entry['proposed_local_oci_index']}"
        for entry in chain["components"]
    }
    mirrors = json.loads(Path(__file__).with_name(f"mirrors-{args.arch}.json").read_bytes())
    assert all(original.rsplit("@", 1)[1] == mirror.rsplit("@", 1)[1] for original, mirror in mirrors.items())
    services = {}
    references = set()
    for service, config in sorted(model["services"].items()):
        if service in STOA_SERVICES:
            if args.third_party_only:
                continue
            ref = config["image"]
            if ref != canonical[STOA_SERVICES[service]]:
                raise ValueError(f"{service} does not use the published canonical index: {ref}")
        else:
            pinned = config["image"]
            if pinned not in refs:
                refs[pinned] = platform_ref(pinned, args.arch)
            ref = mirrors.get(refs[pinned], refs[pinned])
        references.add(ref)
        services[service] = {"platform": f"linux/{args.arch}", "pull_policy": "never"}
        if ref != config["image"]:
            services[service]["image"] = ref
    large_images = ("opensearch", "data-prepper", "keycloak", "redpanda")
    ordered = sorted(references, key=lambda ref: (not any(name in ref for name in large_images), ref))
    parallel_downloads = 8
    began = time.monotonic()
    with ThreadPoolExecutor(max_workers=parallel_downloads) as executor:
        results = list(executor.map(lambda ref: preload(ref, args.arch, ref in canonical.values()), ordered))
    Path(os.environ["STOA_LOT2_PULL_RECEIPT"]).write_text(json.dumps({
        "cold_pull_seconds": round(time.monotonic()-began, 3), "parallel_downloads": parallel_downloads, "images": results,
    }, indent=2) + "\n")
    services["promtail"]["volumes"] = ["./replay-promtail.yml:/etc/promtail/config.yml:ro",
                                        "./replay-logs:/demo-logs:ro"]
    # Compose's !override tag is needed to prevent collecting host Docker logs.
    output = dict(services=services, networks={"stoa-network": {"driver_opts": {
        "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"}}})
    rendered = json.dumps(output, indent=2)
    print(rendered.replace('"volumes": [', '"volumes": !override [', 1))


if __name__ == "__main__":
    main()
