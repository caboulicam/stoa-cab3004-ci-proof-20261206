#!/usr/bin/env python3
"""Validate content-addressed GHCR images and promote verified OCI indexes."""

import hashlib
import json
import os
import re
import sys
from pathlib import Path

GHCR_REPOSITORY = re.compile(r"ghcr\.io/[a-z0-9._-]+/[a-z0-9._/-]+")
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
CANDIDATE_PREFIX = "candidate-"
CANDIDATE_TAG = re.compile(r"candidate-[0-9]+-[0-9]+-(amd64|arm64|index)")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
IMAGE_MANIFESTS = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)


def image_ref(image, digest):
    if not GHCR_REPOSITORY.fullmatch(image):
        raise ValueError("Expected an untagged GHCR image repository")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("Expected a published sha256 image digest")
    return f"{image}@{digest}"


def candidate_repository(ref, suffixes):
    image, _, tag = ref.rpartition(":")
    match = CANDIDATE_TAG.fullmatch(tag)
    if not GHCR_REPOSITORY.fullmatch(image) or not match or match[1] not in suffixes:
        raise ValueError("Expected a run-scoped GHCR candidate tag")
    return image


def registry_command(runner, *args):
    result = runner(list(args))
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"{args[0]} {args[1]} failed ({result.returncode}): {detail}")
    return result.stdout


def read_manifest(image, digest, runner):
    raw = registry_command(
        runner, "docker", "buildx", "imagetools", "inspect", "--raw", image_ref(image, digest)
    )
    # Accept a single presentation newline from the CLI, if it added one.
    if all(
        f"sha256:{hashlib.sha256(data.encode()).hexdigest()}" != digest
        for data in (raw, raw.removesuffix("\n"))
    ):
        raise ValueError("Registry manifest bytes do not match the requested digest")
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        raise ValueError("Expected a schema version 2 registry manifest")
    return manifest


def validate_index(manifest, children):
    descriptors = manifest.get("manifests")
    if manifest.get("mediaType") != OCI_INDEX or not isinstance(descriptors, list):
        raise ValueError("Expected an OCI image index")
    if len(descriptors) != len(children):
        raise ValueError("Expected exactly two image platform descriptors")

    variants = {"amd64": ("", "v1"), "arm64": ("", "v8")}
    seen = set()
    for desc in descriptors:
        platform = desc.get("platform") if isinstance(desc, dict) else None
        if not isinstance(platform, dict) or platform.get("os") != "linux":
            raise ValueError("Expected a Linux platform descriptor")
        arch = platform.get("architecture")
        if not isinstance(arch, str) or arch not in children or arch in seen:
            raise ValueError("Unexpected or duplicate architecture in OCI index")
        if (
            platform.get("variant", "") not in variants[arch]
            or desc.get("mediaType") not in IMAGE_MANIFESTS
            or type(desc.get("size")) is not int
            or desc["size"] <= 0
        ):
            raise ValueError(f"Invalid linux/{arch} image descriptor")
        if desc.get("digest") != children[arch]:
            raise ValueError(f"Index digest for linux/{arch} differs from its verified digest")
        seen.add(arch)


def stage_index(candidate, children, runner):
    image = candidate_repository(candidate, {"index"})
    if set(children) != {"amd64", "arm64"}:
        raise ValueError("Expected verified amd64 and arm64 digests")
    sources = [image_ref(image, children[arch]) for arch in ("amd64", "arm64")]
    if sources[0] == sources[1]:
        raise ValueError("Expected distinct amd64 and arm64 image digests")

    # Crane starts from an empty OCI index even if both children use Docker media types.
    registry_command(
        runner,
        "crane",
        "index",
        "append",
        "--flatten=false",
        "--tag",
        candidate,
        "--manifest",
        sources[0],
        "--manifest",
        sources[1],
    )
    digest = registry_command(runner, "crane", "digest", candidate).removesuffix("\n")
    validate_index(read_manifest(image, digest, runner), children)
    return digest


def publish_index(candidate, tags, children, runner):
    image = candidate_repository(candidate, {"index"})
    if not tags:
        raise ValueError("Expected at least one final tag")
    for ref in tags:
        repo, _, tag = ref.rpartition(":")
        if repo != image or not TAG.fullmatch(tag) or tag.lower().startswith(CANDIDATE_PREFIX):
            raise ValueError(
                "Expected a final tag in the target repository outside the candidate namespace"
            )
    digest = stage_index(candidate, children, runner)
    # Retag the pinned index so changes to the candidate tag cannot affect promotion.
    source = image_ref(image, digest)
    for ref in tags:
        registry_command(runner, "crane", "tag", source, ref.rpartition(":")[2])
    for ref in tags:
        if registry_command(runner, "crane", "digest", ref).removesuffix("\n") != digest:
            raise RuntimeError(f"Published digest for {ref} differs from the validated index")
    return digest


def main():
    try:
        ref = image_ref(os.environ.get("IMAGE_NAME", ""), os.environ.get("IMAGE_DIGEST", ""))
    except ValueError as exc:
        sys.exit(f"::error::{exc}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"ref={ref}\n")


if __name__ == "__main__":
    main()
