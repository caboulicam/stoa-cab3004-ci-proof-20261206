"""The publish path must validate and consume content-addressed images."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / '.github/workflows'
sys.path.insert(0, str(ROOT / 'scripts' / 'ci'))
import check_image_pinning as pinning  # noqa: E402
import push_loaded_image as publisher  # noqa: E402


def workflow(name):
    return yaml.safe_load((WORKFLOWS / f'{name}.yml').read_text())


@pytest.mark.parametrize('name,job', [
    ('reusable-docker-ghcr', 'docker'), ('docker-publish', 'build'),
])
def test_regression_publish_validates_digest_before_consumption(name, job):
    document = workflow(name)
    steps = document['jobs'][job]['steps']
    ids = [step.get('id') for step in steps]
    metadata = next(step for step in steps if step.get('id') == 'meta')['with']
    assert metadata['flavor'] == 'latest=false'
    assert 'latest' not in metadata['tags']
    if name == 'reusable-docker-ghcr':
        build = ids.index('build')
        validate = ids.index('image')
        assert validate == build + 1
        step = steps[validate]
        assert step['run'] == 'python3 -B scripts/ci/publish_image_ref.py'
        assert step['env']['IMAGE_DIGEST'] == '${{ steps.build.outputs.digest }}'
        assert 'continue-on-error' not in step
        assert 'if' not in step
        assert document[True]['workflow_call']['outputs']['image-ref']['value'] == (
            '${{ jobs.docker.outputs.image_ref }}'
        )
        assert document['jobs'][job]['outputs']['image_ref'] == '${{ steps.image.outputs.ref }}'
        assert document['jobs'][job]['outputs']['image_tag'] == (
            '${{ env.IMAGE_NAME }}:${{ inputs.environment }}-${{ github.sha }}'
        )
    else:
        # Load the image, check the served version, then push the same image
        # and validate the published digest before Cosign/SBOM consume it.
        for required in ('app-version', 'build', 'verify-version', 'push', 'image'):
            assert required in ids, required
        assert ids.index('app-version') < ids.index('build')
        assert ids.index('build') < ids.index('verify-version')
        assert ids.index('verify-version') < ids.index('push')
        assert ids.index('push') < ids.index('image')
        build_step = next(step for step in steps if step.get('id') == 'build')
        assert build_step['with']['push'] is False
        assert build_step['with']['load'] is True
        assert build_step['with']['build-args'] == '${{ steps.app-version.outputs.build_args }}'
        verify = next(step for step in steps if step.get('id') == 'verify-version')
        assert verify['run'] == 'python3 -B scripts/ci/verify_image_version.py'
        assert 'continue-on-error' not in verify
        push = next(step for step in steps if step.get('id') == 'push')
        assert push['run'] == 'python3 -B scripts/ci/push_loaded_image.py'
        assert 'uses' not in push
        assert 'continue-on-error' not in push
        step = next(step for step in steps if step.get('id') == 'image')
        assert step['run'] == 'python3 -B scripts/ci/publish_image_ref.py'
        assert step['env']['IMAGE_DIGEST'] == '${{ steps.push.outputs.digest }}'
        assert 'continue-on-error' not in step
        assert 'if' not in step
        sign = next(step for step in steps if step['name'] == 'Sign image with Cosign (keyless)')
        assert sign['env'] == {'IMAGE_REF': '${{ steps.image.outputs.ref }}'}
        assert sign['run'].strip() == 'cosign sign --yes "$IMAGE_REF"'
        sbom = next(step for step in steps if step['name'] == 'Generate SBOM')
        assert sbom['with']['image'] == (
            '${{ env.IMAGE_PREFIX }}/${{ matrix.service }}@${{ steps.push.outputs.digest }}'
        )
        provenance = next(step for step in steps if step['name'] == 'Generate SLSA provenance (attestation)')
        assert provenance['with']['subject-digest'] == '${{ steps.push.outputs.digest }}'
        for name in ('Attach SBOM to image', 'Sign SBOM attestation', 'Output image info'):
            consumer = next(step for step in steps if step['name'] == name)
            assert consumer['env']['IMAGE_REF'] == '${{ steps.image.outputs.ref }}'
            assert '"$IMAGE_REF"' in consumer['run']


@pytest.mark.parametrize('service', ['control-plane-api', 'control-plane-ui', 'portal', 'stoa-gateway'])
def test_demo_publish_requires_its_own_successful_native_jobs(service):
    jobs = workflow('docker-publish')['jobs']
    native_name = f'native-{service}'
    native = jobs[native_name]
    assert native_name in jobs['build']['needs']
    assert native['env']['SERVICE'] == service
    assert native['runs-on'] == '${{ matrix.runner }}'
    assert native['strategy']['matrix']['include'] == [
        {'arch': 'amd64', 'runner': 'ubuntu-24.04'},
        {'arch': 'arm64', 'runner': 'ubuntu-24.04-arm'},
    ]
    steps = native['steps']
    build_steps = [step for step in steps if step.get('uses', '').startswith('docker/build-push-action@')]
    assert len(build_steps) == 1
    assert build_steps[0]['with']['load'] is True
    assert build_steps[0]['with']['push'] is False
    verify = next(step for step in steps if step.get('id') == 'verify-version')
    staged = next(step for step in steps if step.get('id') == 'candidate')
    receipt = steps[-1]
    assert 'if' not in verify
    assert 'continue-on-error' not in verify
    assert steps.index(build_steps[0]) < steps.index(verify) < steps.index(staged) < steps.index(receipt)
    assert staged['run'] == 'python3 -B scripts/ci/push_loaded_image.py'
    assert staged['env']['STAGE_CANDIDATE'] == 'true'
    assert staged['env']['VERIFIED_IMAGE_ID'] == '${{ steps.verify-version.outputs.image_id }}'
    provenance = next(step for step in steps if step['name'] == 'Attest the native build')
    sbom = next(step for step in steps if step['name'] == 'Generate the native SBOM')
    sbom_attestation = next(step for step in steps if step['name'] == 'Attest the native SBOM')
    candidate = '${{ env.IMAGE_PREFIX }}/${{ env.SERVICE }}@${{ steps.candidate.outputs.digest }}'
    assert provenance['with']['subject-digest'] == '${{ steps.candidate.outputs.digest }}'
    assert sbom['with']['image'] == sbom_attestation['env']['IMAGE_REF'] == candidate
    assert steps.index(staged) < steps.index(provenance) < steps.index(sbom)
    assert steps.index(sbom) < steps.index(sbom_attestation) < steps.index(receipt)
    assert jobs['build']['concurrency']['queue'] == 'max'
    assert receipt['with']['name'] == 'verified-${{ env.SERVICE }}-${{ matrix.arch }}'
    assert staged['env']['CANDIDATE_REF'].endswith(
        ':candidate-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.arch }}'
    )
    assert 'outputs' not in native

    final = jobs['build']['steps']
    assert final[0]['env']['CANDIDATE_RESULT'] == '${{ needs[format(\'native-{0}\', matrix.service)].result }}'
    for outcome, code in [('success', 0), ('failure', 1), ('skipped', 1)]:
        result = subprocess.run(
            ['bash', '-ec', final[0]['run']],
            env={**os.environ, 'CANDIDATE_RESULT': outcome},
            capture_output=True, check=False,
        )
        assert result.returncode == code
    for arch in ('amd64', 'arm64'):
        read = next(step for step in final if step.get('uses', '').startswith('actions/download-artifact@')
                    and step['with']['name'].endswith(f'-{arch}'))
        assert read['with']['path'] == f'${{{{ runner.temp }}}}/verified/{arch}'
        assert final.index(read) < next(i for i, step in enumerate(final) if step.get('id') == 'push')


def test_docker_publish_sboms_use_trusted_publisher_digests():
    path = WORKFLOWS / 'docker-publish.yml'
    assert not pinning.findings(path.relative_to(ROOT).as_posix(), path.read_text())


@pytest.mark.parametrize('candidate_only, services, tag, event, expected', [
    ('true', 'all', 'main', 'workflow_dispatch', ['control-plane-api', 'control-plane-ui', 'portal', 'stoa-gateway']),
    ('true', 'all', 'portal-v1.4.0', 'workflow_dispatch', ['control-plane-api', 'control-plane-ui', 'portal', 'stoa-gateway']),
    ('true', 'portal,stoa-gateway', 'main', 'workflow_dispatch', ['portal', 'stoa-gateway']),
    ('true', 'keycloak', 'main', 'workflow_dispatch', None),
    ('true', 'keycloak,portal', 'main', 'workflow_dispatch', None),
    ('false', 'all', 'main', 'workflow_dispatch', ['control-plane-api', 'control-plane-ui', 'keycloak', 'portal', 'stoa-gateway']),
    ('false', 'all', 'portal-v1.4.0', 'workflow_dispatch', ['portal']),
    ('false', 'keycloak', 'main', 'workflow_dispatch', ['keycloak']),
    ('false', '', 'portal-v1.4.0', 'release', ['portal']),
    ('false', '', 'v1.4.0', 'release', ['control-plane-api', 'control-plane-ui', 'keycloak', 'portal', 'stoa-gateway']),
])
def test_docker_publish_candidate_routing(tmp_path, candidate_only, services, tag, event, expected):
    document = workflow('docker-publish')
    triggers = document[True]
    dispatch_input = triggers['workflow_dispatch']['inputs']['candidate_only']
    assert dispatch_input['type'] == 'boolean'
    assert dispatch_input['required'] is False
    assert dispatch_input['default'] is False
    assert 'candidate_only' not in triggers['workflow_call']['inputs']

    jobs = document['jobs']
    setup = jobs['setup']['steps'][0]
    mode = "${{ github.event_name == 'workflow_dispatch' && inputs.candidate_only == true }}"
    assert setup['env']['CANDIDATE_ONLY'] == jobs['build']['env']['CANDIDATE_ONLY'] == mode
    assert jobs['build']['strategy']['matrix'] == '${{ fromJson(needs.setup.outputs.matrix) }}'
    push = next(step for step in jobs['build']['steps'] if step.get('id') == 'push')
    assert push['env']['PUBLISH_INDEX'] == "${{ matrix.service != 'keycloak' }}"
    for service in ('control-plane-api', 'control-plane-ui', 'portal', 'stoa-gateway'):
        assert jobs[f'native-{service}']['if'] == (
            f"${{{{ contains(fromJson(needs.setup.outputs.matrix).service, '{service}') }}}}"
        )

    output = tmp_path / 'output'
    result = subprocess.run(
        ['bash', '-ec', setup['run']],
        env={**os.environ, 'CANDIDATE_ONLY': candidate_only, 'SERVICES_INPUT': services,
             'TAG': tag, 'EVENT_NAME': event, 'GITHUB_OUTPUT': str(output)},
        capture_output=True, text=True, check=False,
    )
    if expected is None:
        assert result.returncode == 1
        assert 'candidate_only does not support Keycloak' in result.stdout
        assert not output.exists()
    else:
        assert result.returncode == 0, result.stderr
        outputs = dict(line.split('=', 1) for line in output.read_text().splitlines())
        assert outputs['has_services'] == 'true'
        assert json.loads(outputs['matrix']) == {'service': expected}


@pytest.mark.parametrize('candidate_only', ['true', 'false'])
def test_docker_publish_reports_the_selected_mode(tmp_path, candidate_only):
    jobs = workflow('docker-publish')['jobs']
    push = next(step for step in jobs['build']['steps'] if step.get('id') == 'push')
    image = next(step for step in jobs['build']['steps'] if step['name'] == 'Output image info')
    summary = jobs['summary']['steps'][0]
    assert image['env']['CANDIDATE_REF'] == push['env']['CANDIDATE_REF']
    assert summary['env']['CANDIDATE_ONLY'] == jobs['build']['env']['CANDIDATE_ONLY']
    output = tmp_path / 'summary'
    candidate = 'ghcr.io/stoa-platform/portal:candidate-99-2-index'
    pinned = 'ghcr.io/stoa-platform/portal@sha256:' + 'a' * 64
    final = 'ghcr.io/stoa-platform/portal:sha-abcd'
    for step in (image, summary):
        subprocess.run(
            ['bash', '-ec', step['run']],
            env={**os.environ, 'CANDIDATE_ONLY': candidate_only, 'SERVICE': 'portal',
                 'IMAGE_REF': pinned, 'IMAGE_TAGS': final, 'CANDIDATE_REF': candidate,
                 'BUILD_RESULT': 'success', 'GITHUB_STEP_SUMMARY': str(output)},
            capture_output=True, text=True, check=True,
        )
    report = output.read_text()
    assert pinned in report
    if candidate_only == 'true':
        assert 'Candidate Index Validated' in report
        assert 'Candidate Build Summary' in report
        assert candidate in report
        assert final not in report
        assert 'Quick Start Usage' not in report
    else:
        assert 'Image Published' in report
        assert 'Quick Start Usage' in report
        assert final in report
        assert candidate not in report


@pytest.mark.parametrize('candidate_only', [False, True])
@pytest.mark.parametrize('fault', [
    None, 'missing-arm-receipt', 'missing-arm-descriptor', 'wrong-arm-architecture',
    'wrong-arm-digest', 'wrong-index-bytes', 'reserved-final-tag',
])
def test_only_verified_index_reaches_final_tags(tmp_path, monkeypatch, fault, candidate_only):
    image = 'ghcr.io/stoa-platform/portal'
    candidate = f'{image}:candidate-99-2-index'
    final = [f'{image}:1.4.0', f'{image}:sha-abcd']
    amd64, arm64, wrong = ('sha256:' + char * 64 for char in 'abc')
    output = tmp_path / 'output'
    manifests = []
    for arch, digest in [('amd64', amd64), ('arm64', arm64)]:
        if arch != 'arm64' or fault != 'missing-arm-receipt':
            folder = tmp_path / arch
            folder.mkdir()
            (folder / 'verified-digest').write_text(f'{digest}\n')
        if fault == 'missing-arm-descriptor' and arch == 'arm64':
            continue
        manifests.append({
            'mediaType': 'application/vnd.docker.distribution.manifest.v2+json',
            'size': 123,
            'digest': wrong if arch == 'arm64' and fault == 'wrong-arm-digest' else digest,
            'platform': {
                'os': 'linux',
                'architecture': 'amd64' if fault == 'wrong-arm-architecture' else arch,
            },
        })
    if fault == 'reserved-final-tag':
        final.append(candidate)
    raw = json.dumps({
        'mediaType': 'application/vnd.oci.image.index.v1+json',
        'schemaVersion': 2,
        'manifests': manifests,
    })
    index = f'sha256:{hashlib.sha256(raw.encode()).hexdigest()}'
    tag_writes = []
    inspections = []

    def runner(argv):
        if argv == ['docker', 'buildx', 'imagetools', 'inspect', '--raw', f'{image}@{index}']:
            inspections.append(argv[-1])
            return SimpleNamespace(
                returncode=0, stdout=raw + (' ' if fault == 'wrong-index-bytes' else '\n'), stderr='',
            )
        if argv[:2] == ['crane', 'digest']:
            assert argv[2] in tag_writes
            return SimpleNamespace(returncode=0, stdout=f'{index}\n', stderr='')
        if argv[:3] == ['crane', 'index', 'append']:
            assert argv[3:] == [
                '--flatten=false', '--tag', candidate,
                '--manifest', f'{image}@{amd64}', '--manifest', f'{image}@{arm64}',
            ]
            tag_writes.append(candidate)
        else:
            assert argv[:3] == ['crane', 'tag', f'{image}@{index}']
            tag_writes.append(f'{image}:{argv[3]}')
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(publisher, 'default_runner', runner)
    monkeypatch.setenv('IMAGE_TAGS', '\n'.join(final))
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setenv('PUBLISH_INDEX', 'true')
    monkeypatch.setenv('CANDIDATE_ONLY', str(candidate_only).lower())
    monkeypatch.setenv('CANDIDATE_DIGEST_DIR', str(tmp_path))
    monkeypatch.setenv('CANDIDATE_REF', candidate)
    invalid_final = fault == 'reserved-final-tag' and not candidate_only
    blocked_before_staging = fault == 'missing-arm-receipt' or invalid_final
    if invalid_final or fault not in (None, 'reserved-final-tag'):
        assert publisher.main([]) == 1
        assert not output.exists()
    else:
        assert publisher.main([]) == 0
        assert output.read_text() == f'digest={index}\n'
    if blocked_before_staging:
        assert tag_writes == inspections == []
    else:
        expected_writes = [candidate] if candidate_only or fault else [candidate, *final]
        assert tag_writes == expected_writes
        assert inspections == [f'{image}@{index}']


def test_regression_docker_publish_gates_release_aliases_to_release_event():
    document = workflow('docker-publish')
    steps = document['jobs']['build']['steps']
    meta_tags = next(step for step in steps if step.get('id') == 'meta')['with']['tags']
    rules = [
        dict(part.strip().split('=', 1) for part in line.strip().split(',') if '=' in part)
        for line in meta_tags.splitlines()
        if line.strip()
    ]
    release_gated = [rule for rule in rules if rule.get('type') in {'match', 'semver'}]
    assert len(release_gated) == 3
    assert sum(1 for rule in release_gated if rule.get('type') == 'match') == 1
    assert sum(1 for rule in release_gated if rule.get('type') == 'semver') == 2
    for rule in release_gated:
        assert rule.get('enable') == "${{ github.event_name == 'release' }}"
    sha_rules = [rule for rule in rules if rule.get('type') == 'sha']
    assert sha_rules == [{'type': 'sha', 'prefix': 'sha-'}]


@pytest.mark.parametrize('name', [
    'control-plane-api-ci', 'control-plane-ui-ci', 'stoa-portal-ci', 'stoa-gateway-ci',
])
def test_regression_deploy_retains_full_commit_tag_contract(name):
    assert workflow(name)['jobs']['deploy']['with']['image-tag'] == (
        '${{ needs.docker.outputs.image-tag }}'
    )


@pytest.mark.parametrize('digest', [
    'sha256:' + 'a' * 64, '', 'latest', 'dev-latest', 'sha256:abc',
    'sha256:' + 'A' * 64, 'sha256:' + 'a' * 64 + '\nref=evil',
])
def test_regression_digest_validation_is_fail_closed(tmp_path, digest):
    output = tmp_path / 'output'
    result = subprocess.run(
        [sys.executable, '-B', str(ROOT / 'scripts/ci/publish_image_ref.py')],
        env={**os.environ, 'IMAGE_NAME': 'ghcr.io/stoa-platform/example',
             'IMAGE_DIGEST': digest, 'GITHUB_OUTPUT': str(output)},
        capture_output=True, text=True, check=False,
    )
    if digest == 'sha256:' + 'a' * 64:
        assert result.returncode == 0, result.stderr
        assert output.read_text() == f'ref=ghcr.io/stoa-platform/example@{digest}\n'
    else:
        assert result.returncode == 1
        assert '::error::Expected a published sha256 image digest' in result.stderr
        assert not output.exists()


@pytest.mark.parametrize('image', [
    '', 'ghcr.io/team/app' + ':latest', 'ghcr.io/team/app' + ':dev-latest',
    'ghcr.io/team/app@sha256:' + 'a' * 64, 'ghcr.io/team/app\nref=evil',
])
def test_regression_rejects_tagged_or_injected_repository(tmp_path, image):
    output = tmp_path / 'output'
    result = subprocess.run(
        [sys.executable, '-B', str(ROOT / 'scripts/ci/publish_image_ref.py')],
        env={**os.environ, 'IMAGE_NAME': image, 'IMAGE_DIGEST': 'sha256:' + 'a' * 64,
             'GITHUB_OUTPUT': str(output)},
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert '::error::Expected an untagged GHCR image repository' in result.stderr
    assert not output.exists()
