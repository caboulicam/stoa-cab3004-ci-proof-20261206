#!/usr/bin/env python3
"""Publish verified images or indexes and export their registry digest."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from publish_image_ref import (
    IMAGE_MANIFESTS,
    SHA256,
    TAG,
    candidate_repository,
    publish_index,
    read_manifest,
    stage_index,
)

Runner = Callable[..., subprocess.CompletedProcess[str]]
IMAGE_CONFIGS = (
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
)


def parse_image_tags(image_tags: str) -> list[str]:
    tags = [line.strip() for line in image_tags.splitlines() if line.strip()]
    if not tags:
        raise ValueError("IMAGE_TAGS did not contain an image tag")
    return tags


def tag_name_from_ref(tag: str) -> str:
    """Return the tag name after the last colon of a tagged image reference."""
    ref = tag.strip()
    if "@" in ref:
        raise ValueError(f"Expected a tagged image reference, not a digest: {tag!r}")
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        raise ValueError(f"Image reference is missing a tag name: {tag!r}")
    name = last_segment.rsplit(":", 1)[1]
    if not name:
        raise ValueError(f"Image reference has an empty tag name: {tag!r}")
    return name


def digest_from_push_output(output: str, tag: str) -> str:
    tag_name = tag_name_from_ref(tag)
    pattern = re.compile(
        rf"^{re.escape(tag_name)}: digest: (sha256:[0-9a-f]{{64}}) size: [0-9]+$"
    )
    matches: list[str] = []
    for line in output.splitlines():
        match = pattern.fullmatch(line.strip())
        if match is not None:
            matches.append(match.group(1))
    if not matches:
        raise RuntimeError(f"docker push {tag} did not report a sha256 digest")
    unique = set(matches)
    if len(unique) != 1:
        raise RuntimeError(f"docker push {tag} reported divergent digests: {matches}")
    return matches[-1]


def default_runner(argv: Sequence[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(argv), check=False, text=True, capture_output=True, **kwargs)


def push_loaded_image(image_tags: str, runner: Runner | None = None) -> str:
    runner = runner or default_runner
    tags = parse_image_tags(image_tags)
    if any(tag.startswith("-") or not TAG.fullmatch(tag_name_from_ref(tag)) for tag in tags):
        raise ValueError("Expected tagged image references")
    digests: list[str] = []
    for tag in tags:
        result = runner(["docker", "push", tag])
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(f"docker push {tag} failed ({result.returncode}): {detail}")
        output = f"{result.stdout or ''}\n{result.stderr or ''}"
        digests.append(digest_from_push_output(output, tag))
    unique = set(digests)
    if len(unique) != 1:
        raise RuntimeError(f"Pushed tags reported divergent digests: {digests}")
    return digests[0]


def push_candidate(candidate: str, image_id: str, runner: Runner) -> str:
    image = candidate_repository(candidate, {"amd64", "arm64"})
    if not SHA256.fullmatch(image_id):
        raise ValueError("Expected a verified local image ID")
    result = runner(["docker", "tag", image_id, candidate])
    if result.returncode:
        raise RuntimeError("Could not tag the verified local image ID")
    digest = push_loaded_image(candidate, runner)
    manifest = read_manifest(image, digest, runner)
    config = manifest.get("config")
    if manifest.get("mediaType") not in IMAGE_MANIFESTS or not isinstance(config, dict):
        raise ValueError("Expected a single candidate image manifest with an image config")
    config_digest = config.get("digest")
    if (
        not isinstance(config_digest, str)
        or not SHA256.fullmatch(config_digest)
        or config.get("mediaType") not in IMAGE_CONFIGS
        or type(config.get("size")) is not int
        or config["size"] <= 0
    ):
        raise ValueError("Candidate manifest has an invalid image config descriptor")
    # Docker's classic store identifies images by config digest, and its
    # containerd store can identify them by manifest digest.
    if image_id not in (config_digest, digest):
        raise ValueError("Candidate manifest does not match the verified image ID")
    return digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-tags", default=os.environ.get("IMAGE_TAGS", ""))
    parser.add_argument("--stage-candidate", action="store_true")
    args = parser.parse_args(argv)
    try:
        publish_index_mode = os.environ.get("PUBLISH_INDEX", "false")
        if publish_index_mode not in ("true", "false"):
            raise ValueError("Expected PUBLISH_INDEX to be true or false")
        stage_candidate = os.environ.get("STAGE_CANDIDATE", "false")
        if stage_candidate not in ("true", "false"):
            raise ValueError("Expected STAGE_CANDIDATE to be true or false")
        staging = args.stage_candidate or stage_candidate == "true"
        candidate_only = os.environ.get("CANDIDATE_ONLY", "false")
        if candidate_only not in ("true", "false"):
            raise ValueError("Expected CANDIDATE_ONLY to be true or false")
        if candidate_only == "true" and (publish_index_mode != "true" or staging):
            raise ValueError("CANDIDATE_ONLY requires OCI index publication")
        if staging:
            digest = push_candidate(
                os.environ.get("CANDIDATE_REF", ""),
                os.environ.get("VERIFIED_IMAGE_ID", ""),
                default_runner,
            )
        elif publish_index_mode == "true":
            directory = Path(os.environ["CANDIDATE_DIGEST_DIR"])
            children = {}
            for arch in ("amd64", "arm64"):
                receipt = directory / arch / "verified-digest"
                children[arch] = receipt.read_text(encoding="utf-8").removesuffix("\n")
            candidate = os.environ["CANDIDATE_REF"]
            if candidate_only == "true":
                digest = stage_index(candidate, children, default_runner)
            else:
                digest = publish_index(
                    candidate, parse_image_tags(args.image_tags), children, default_runner
                )
        else:
            digest = push_loaded_image(args.image_tags)
    except (KeyError, ValueError, RuntimeError, OSError) as exc:
        detail = str(exc).replace("\r", r"\r").replace("\n", r"\n")
        print(f"::error::{detail}", file=sys.stderr)
        return 1
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write(f"digest={digest}\n")
    else:
        print(f"digest={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
