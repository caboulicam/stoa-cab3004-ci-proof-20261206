"""Tests for pushing a loaded image and reading its registry digest."""

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import push_loaded_image as pli  # noqa: E402

DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
PUSH_OK = f"The push refers to repository [ghcr.io/example/portal]\n1.4.0: digest: {DIGEST} size: 1234\n"
OCI_CONFIG = {"digest": DIGEST, "size": 123, "mediaType": "application/vnd.oci.image.config.v1+json"}
DOCKER_CONFIG = {**OCI_CONFIG, "mediaType": "application/vnd.docker.container.image.v1+json"}
INDEX = "application/vnd.oci.image.index.v1+json"


def test_parse_image_tags_and_push_digest():
    tags = pli.parse_image_tags(
        "ghcr.io/stoa-platform/portal:1.4.0\n\nghcr.io/stoa-platform/portal:sha-abcd\n"
    )
    assert tags[0] == "ghcr.io/stoa-platform/portal:1.4.0"
    assert pli.digest_from_push_output(PUSH_OK, "ghcr.io/example/portal:1.4.0") == DIGEST
    try:
        pli.digest_from_push_output("pushed\n", "ghcr.io/example/portal:1.4.0")
    except RuntimeError as exc:
        assert "did not report a sha256 digest" in str(exc)
    else:
        raise AssertionError("expected missing digest to fail")
    try:
        pli.parse_image_tags("\n")
    except ValueError:
        pass
    else:
        raise AssertionError("expected empty tags to fail")


def test_push_loaded_image_uses_push_digests_not_inspect():
    tags = "ghcr.io/example/portal:1.4.0\nghcr.io/example/portal:sha-abcd\n"
    calls = []

    def runner(argv, **kwargs):
        calls.append(list(argv))
        if argv[:2] == ["docker", "push"]:
            tag_name = argv[2].rsplit(":", 1)[1]
            stdout = (
                "The push refers to repository [ghcr.io/example/portal]\n"
                f"{tag_name}: digest: {DIGEST} size: 1234\n"
            )
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
        raise AssertionError(f"inspect must not be used: {argv}")

    assert pli.push_loaded_image(tags, runner=runner) == DIGEST
    assert calls[0] == ["docker", "push", "ghcr.io/example/portal:1.4.0"]
    assert calls[1] == ["docker", "push", "ghcr.io/example/portal:sha-abcd"]


def test_push_loaded_image_rejects_flags_before_any_push():
    def runner(argv):
        pytest.fail(f"Unexpected command: {argv}")

    with pytest.raises(ValueError, match="Expected tagged image references"):
        pli.push_loaded_image("ghcr.io/example/portal:1.4.0\n--all-tags", runner)


def test_digest_from_push_output_rejects_malformed_unrelated_and_wrong_tag():
    bad_outputs = [
        f"1.4.0: digest: {DIGEST}f size: 1234\n",
        f"1.4.0: digest: {DIGEST[:-1]} size: 1234\n",
        f"1.4.0: digest: sha256:{'A' * 64} size: 1234\n",
        f"Layer digest: {DIGEST}\n",
        f"digest: {DIGEST} size: 1234\n",
        f"other-tag: digest: {DIGEST} size: 1234\n",
        f"1.4.0-rc.1: digest: {DIGEST} size: 1234\n",
        f"1.4.0: digest: {DIGEST} size: 1234 trailing\n",
    ]
    for output in bad_outputs:
        try:
            pli.digest_from_push_output(output, "ghcr.io/example/portal:1.4.0")
        except RuntimeError as exc:
            assert "did not report a sha256 digest" in str(exc)
        else:
            raise AssertionError(f"expected rejection for output: {output!r}")


def test_push_loaded_image_rejects_reused_first_tag_summary():
    tags = "ghcr.io/example/portal:1.4.0\nghcr.io/example/portal:sha-abcd\n"

    def runner(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout=PUSH_OK, stderr="")

    try:
        pli.push_loaded_image(tags, runner=runner)
    except RuntimeError as exc:
        assert "ghcr.io/example/portal:sha-abcd did not report a sha256 digest" in str(exc)
    else:
        raise AssertionError("expected wrong-tag summary to fail")


def test_push_loaded_image_rejects_divergent_tag_digests():
    tags = "ghcr.io/example/portal:1.4.0\nghcr.io/example/portal:sha-abcd\n"

    def runner(argv, **kwargs):
        if argv[-1].endswith(":1.4.0"):
            return SimpleNamespace(returncode=0, stdout=PUSH_OK, stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=f"sha-abcd: digest: {OTHER} size: 99\n",
            stderr="",
        )

    try:
        pli.push_loaded_image(tags, runner=runner)
    except RuntimeError as exc:
        assert "divergent digests" in str(exc)
    else:
        raise AssertionError("expected divergent digests to fail")


def test_cli_writes_digest(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("IMAGE_TAGS", "ghcr.io/example/portal:1.4.0")

    def runner(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout=PUSH_OK, stderr="")

    monkeypatch.setattr(pli, "default_runner", runner)
    assert pli.main([]) == 0
    assert output.read_text() == f"digest={DIGEST}\n"


def test_cli_rejects_failed_push(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("IMAGE_TAGS", "ghcr.io/example/portal:1.4.0")

    def runner(argv, **kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="denied")

    monkeypatch.setattr(pli, "default_runner", runner)
    assert pli.main([]) == 1
    assert not output.exists()


def test_cli_rejects_missing_push_digest(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("IMAGE_TAGS", "ghcr.io/example/portal:1.4.0")

    def runner(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout="pushed\n", stderr="")

    monkeypatch.setattr(pli, "default_runner", runner)
    assert pli.main([]) == 1
    assert not output.exists()


@pytest.mark.parametrize(
    "id_type, config_fields, media_type, passes",
    [
        ("classic", {"config": DOCKER_CONFIG}, pli.IMAGE_MANIFESTS[1], True),
        ("manifest", {"config": OCI_CONFIG}, pli.IMAGE_MANIFESTS[0], True),
        ("unrelated", {"config": OCI_CONFIG}, pli.IMAGE_MANIFESTS[0], False),
        ("classic", {}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": DIGEST}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": {}}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": {**OCI_CONFIG, "digest": 1}}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": {**OCI_CONFIG, "digest": "sha256:abc"}}, pli.IMAGE_MANIFESTS[0], False),
        ("classic", {"config": {**OCI_CONFIG, "size": False}}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": {**OCI_CONFIG, "mediaType": INDEX}}, pli.IMAGE_MANIFESTS[0], False),
        ("manifest", {"config": {"digest": DIGEST}}, pli.IMAGE_MANIFESTS[0], False),
        ("classic", {"config": OCI_CONFIG}, INDEX, False),
        ("manifest", {"config": OCI_CONFIG}, INDEX, False),
    ],
)
def test_stage_candidate_ties_push_digest_to_verified_local_id(
    tmp_path, monkeypatch, id_type, config_fields, media_type, passes
):
    image = "ghcr.io/example/portal"
    tag = "candidate-123-2-arm64"
    candidate = f"{image}:{tag}"
    raw = json.dumps({
        "schemaVersion": 2,
        "mediaType": media_type,
        **config_fields,
    })
    manifest_digest = f"sha256:{hashlib.sha256(raw.encode()).hexdigest()}"
    image_id = {"classic": DIGEST, "manifest": manifest_digest, "unrelated": OTHER}[id_type]
    expected = iter([
        (["docker", "tag", image_id, candidate], ""),
        (["docker", "push", candidate], f"{tag}: digest: {manifest_digest} size: 1234\n"),
        (["docker", "buildx", "imagetools", "inspect", "--raw", f"{image}@{manifest_digest}"], raw),
    ])

    def runner(argv):
        command, stdout = next(expected)
        assert argv == command
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    output = tmp_path / "output"
    monkeypatch.setattr(pli, "default_runner", runner)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("CANDIDATE_REF", candidate)
    monkeypatch.setenv("VERIFIED_IMAGE_ID", image_id)
    monkeypatch.setenv("STAGE_CANDIDATE", "true")
    if passes:
        assert pli.main([]) == 0
        assert output.read_text() == f"digest={manifest_digest}\n"
    else:
        assert pli.main([]) == 1
        assert not output.exists()
    assert next(expected, None) is None


@pytest.mark.parametrize("flags, index_mode, staging", [
    ([], "false", "false"),
    ([], "true", "true"),
    (["--stage-candidate"], "true", "false"),
])
def test_candidate_only_requires_index_publication(
    tmp_path, monkeypatch, capsys, flags, index_mode, staging
):
    def runner(argv):
        pytest.fail(f"Unexpected command: {argv}")

    output = tmp_path / "output"
    monkeypatch.setattr(pli, "default_runner", runner)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("IMAGE_TAGS", "ghcr.io/example/portal:sha-abcd")
    monkeypatch.setenv("CANDIDATE_REF", "ghcr.io/example/portal:candidate-123-2-arm64")
    monkeypatch.setenv("VERIFIED_IMAGE_ID", DIGEST)
    monkeypatch.setenv("PUBLISH_INDEX", index_mode)
    monkeypatch.setenv("STAGE_CANDIDATE", staging)
    monkeypatch.setenv("CANDIDATE_ONLY", "true")
    assert pli.main(flags) == 1
    assert "CANDIDATE_ONLY requires OCI index publication" in capsys.readouterr().err
    assert not output.exists()
