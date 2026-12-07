#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set +x
set -euo pipefail
umask 077

proof_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$proof_dir/../../../deploy/docker-compose"
stage=preflight

fail() {
    printf 'CAB-2997 failed during %s. %s\n' "$stage" "$*" >&2
    exit 1
}

image_ref=${STOA_GATEWAY_POLICY_IMAGE:-}
[[ $image_ref =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$ && $image_ref == *:* ]] ||
    fail 'Set STOA_GATEWAY_POLICY_IMAGE to a preloaded full image ID or explicit local tag.'

socket=${DOCKER_HOST:-}
if [[ -n ${DOCKER_CONTEXT:-} || -z $socket ]]; then
    socket=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) ||
        fail 'Could not resolve the local Docker context.'
fi
[[ $socket == unix:///* && -S ${socket#unix://} ]] || fail 'Select a local Unix-socket Docker Engine.'
work=
gateway_trust=
started=false
project=

engine() {
    # Use an empty Docker client config and ignore inherited proxy settings.
    local -a docker_command=(docker --config "$work/docker" --host "$socket")
    if [[ $1 == --shield ]]; then
        shift
        # Let the Docker mutation finish before EXIT starts teardown. A terminal
        # signal to the runner's group must not interrupt Compose in mid-mutation.
        (
            trap '' HUP INT TERM
            env -i "PATH=$PATH" "CAB2997_GATEWAY_TRUST=$gateway_trust" python3 -I -c \
                'import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:], start_new_session=True))' \
                "${docker_command[@]}" "$@"
        )
    else
        env -i "PATH=$PATH" "CAB2997_GATEWAY_TRUST=$gateway_trust" "${docker_command[@]}" "$@"
    fi
}

compose() {
    local -a args=(compose --env-file "$work/compose.env" -p "$project" --profile demo
        -f docker-compose.yml -f docker-compose.demo.yml -f docker-compose.demo-policy.yml "$@")
    case $1 in
        up|down) engine --shield "${args[@]}" ;;
        *) engine "${args[@]}" ;;
    esac
}

proof() {
    python3 -B "$proof_dir/compose_verify.py" "$@"
}

cleanup() {
    local status=$?
    trap '' HUP INT TERM
    trap - EXIT ERR
    if [[ $started == true ]] && ! compose down --volumes >/dev/null 2>&1; then
        printf 'Cleanup failed. Check resources labeled com.docker.compose.project=%s on the selected engine.\n' \
            "$project" >&2
        status=1
    fi
    if [[ -n $work ]]; then
        rm -rf -- "$work" || status=1
    fi
    if [[ $status -eq 0 ]]; then
        printf 'CAB-2997 Compose proof passed and the disposable project was removed.\n'
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'fail "A required command failed."' ERR
temp_root=$(cd -- /tmp && pwd -P)
work=$(mktemp -d "$temp_root/cab2997-compose.XXXXXXXXXX")
mkdir -- "$work/docker"
engine_version=$(engine version --format '{{.Server.Version}}' 2>/dev/null)
[[ $engine_version =~ ^([0-9]+)\. && ${BASH_REMATCH[1]} -ge 28 ]] ||
    fail 'Docker Engine 28 or newer is required for loopback port isolation.'
engine_arch=$(engine info --format '{{.Architecture}}' 2>/dev/null)
[[ $engine_arch == x86_64 || $engine_arch == amd64 ]] || fail 'The Docker engine is not native AMD64.'
image_id=$(engine image inspect --format '{{.Id}}' -- "$image_ref" 2>/dev/null) ||
    fail 'The Gateway image must already exist on the selected engine.'
[[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'The Gateway reference did not resolve to one full image ID.'

server_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
project="cab2997-${server_id//-/}"
containers=$(engine ps -aq --filter "label=com.docker.compose.project=$project" 2>/dev/null)
[[ -z $containers ]] || fail 'A container already exists for the disposable project.'
for kind in volume network; do
    names=$(engine "$kind" ls --format '{{.Name}}' 2>/dev/null)
    while IFS= read -r name; do
        [[ $name != "${project}_"* ]] || fail "A $kind already exists for the disposable project."
    done <<< "$names"
done

stage='fixture preparation'
ports=$(python3 -B "$proof_dir/probe.py" ports 5)
read -r kc_port api_port gw_port console_port portal_port <<< "$ports"
python3 -B "$proof_dir/compose_fixture.py" init/keycloak-realm.json "$work"
signer_kid=$("$proof_dir/../generate-policy-signing.sh" --output-dir "$work/signer")
proof prepare-valid "$work"
gateway_trust="$work/valid-trust.jwks.json"
"$proof_dir/../gen-env.sh" --output "$work/compose.env"
cat >> "$work/compose.env" <<EOF
CAB2997_WORK_DIR=$work
CAB2997_SERVER_ID=$server_id
CAB2997_SIGNING_KID=$signer_kid
STOA_GATEWAY_POLICY_IMAGE=$image_ref
PORT_KEYCLOAK=$kc_port
PORT_API=$api_port
PORT_GATEWAY=$gw_port
PORT_CONSOLE=$console_port
PORT_PORTAL=$portal_port
CONSOLE_ORIGIN=http://localhost:$console_port
PORTAL_ORIGIN=http://localhost:$portal_port
EOF

stage='Compose configuration'
# The proxy selects the native proof and browser services via its dependencies.
# Every image must be preloaded. This never builds or pulls.
proxy_service=cab2997-loopback
compose config --quiet "$proxy_service" >/dev/null 2>&1
stage='Compose startup'
# Inspect the actual selected Compose image references on the same socket before startup.
# The later container inspection still requires the exact original Gateway image ID.
refs=$(compose config --images "$proxy_service" 2>/dev/null)
[[ -n $refs ]] || fail 'The selected Compose model did not list images.'
while IFS= read -r ref; do
    [[ $ref =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$ ]] || fail 'Unexpected image reference in the selected Compose model.'
    if ! img_arch=$(engine image inspect --format '{{.Os}}/{{.Architecture}}' -- "$ref" 2>/dev/null); then
        printf 'Missing preloaded reference: %s\n' "$ref" >&2
        fail 'A selected Compose image is not preloaded.'
    fi
    [[ $img_arch == linux/amd64 ]] || fail 'A selected Compose image is not native AMD64.'
done <<< "$refs"
printf 'Starting the disposable Compose subset.\n'
started=true
if ! compose up -d --wait --wait-timeout 300 --pull never --no-build \
    "$proxy_service" >"$work/startup.log" 2>&1; then
    compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}} {{.Health}}' >&2 || true
    if grep -Eiq 'no such image|not found.*image|image.*not found' "$work/startup.log"; then
        diagnostic='image unavailable to Docker Compose'
    elif grep -Eiq 'invalid reference|invalid platform|no matching manifest' "$work/startup.log"; then
        diagnostic='invalid image reference or platform'
    elif grep -Eiq 'failed to bind port|address already in use|failed to set up container networking|failed to create network|iptables' "$work/startup.log"; then
        diagnostic='Docker network or port allocation failed'
    elif grep -Eiq 'invalid mount|invalid volume|mount.*(denied|does not exist)|bind source path' "$work/startup.log"; then
        diagnostic='invalid mount'
    elif grep -Eiq 'permission denied|access denied' "$work/startup.log"; then
        diagnostic='permission denied by Docker'
    elif grep -Eiq 'unhealthy|dependency failed to start' "$work/startup.log"; then
        diagnostic='a dependency was unhealthy or did not complete'
    else
        diagnostic='unclassified Compose error'
    fi
    # Report only daemon/runtime error lines from this generated test project.
    # Drop any secret-related line, and redact generated paths and high-entropy values.
    python3 -I - "$work/startup.log" <<'PYSAFE'
import re,sys
from pathlib import Path
blocked=re.compile(r"password|secret|authorization|bearer|subjectaltname|client.assertion|token",re.I)
allowed=re.compile(r"error response from daemon|failed to start|failed to create|OCI runtime|runc create|unknown flag|cannot start|not a directory",re.I)
path=Path(sys.argv[1])
for line in path.read_text(errors="replace").splitlines():
    if not allowed.search(line) or blocked.search(line):
        continue
    line=re.sub(r"/tmp/cab2997-compose\.[A-Za-z0-9._/-]+", "[proof-tmp]", line)
    line=re.sub(r"[a-zA-Z0-9_-]{24,}", "[id]", line)
    line=re.sub(r"\[[0-9;]*[a-zA-Z]", "", line)
    print("Daemon diagnostic:", line[:600])
PYSAFE
    fail "$diagnostic; unrelated and secret-related lines were suppressed."
fi

container_id() {
    local id
    id=$(compose ps -q "$1" 2>/dev/null) || return 1
    [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$id"
}

stage='native architecture verification'
container_ids=$(compose ps --all -q 2>/dev/null)
container_count=0
while IFS= read -r id; do
    [[ -n $id ]] || continue
    actual_image=$(engine container inspect --format '{{.Image}}' "$id" 2>/dev/null)
    arch=$(engine image inspect --format '{{.Os}}/{{.Architecture}}' "$actual_image" 2>/dev/null)
    [[ $arch == linux/amd64 ]] || fail "An image in the Compose subset is not Linux AMD64."
    container_count=$((container_count + 1))
done <<< "$container_ids"
[[ $container_count -eq 12 ]] || fail 'Unexpected number of services in the native policy subset.'
printf 'Native architecture evidence: AMD64 engine and all %d service images are Linux AMD64.\n' "$container_count"

stage='loopback binding verification'
proxy_id=$(container_id "$proxy_service")
proxy_bindings=$(printf '%s/tcp 127.0.0.1 %s\n' \
    18080 "$kc_port" 18081 "$api_port" 18082 "$gw_port" \
    18083 "$console_port" 18084 "$portal_port")

assert_bindings() {
    local field bindings
    # Docker can record a publish request without actually binding the port.
    for field in .HostConfig.PortBindings .NetworkSettings.Ports; do
        bindings=$(engine container inspect --format \
            "{{range \$port, \$entries := $field}}{{range \$entries}}{{println \$port .HostIp .HostPort}}{{end}}{{end}}" \
            "$1" 2>/dev/null)
        [[ $bindings == "$2" ]] || fail "Unexpected $field on $3."
    done
}

assert_bindings "$proxy_id" "$proxy_bindings" "$proxy_service"
while IFS= read -r id; do
    [[ -n $id && $id != "$proxy_id" ]] || continue
    assert_bindings "$id" "" 'an internal service'
done <<< "$container_ids"
printf 'Network evidence: only the test proxy publishes host ports, all on 127.0.0.1.\n'

container_state() {
    engine container inspect --format '{{.Id}} {{.State.Running}} {{.State.StartedAt}}' "$1" 2>/dev/null
}

assert_gateway() {
    local actual_image volumes trust_mount
    actual_image=$(engine container inspect --format '{{.Image}}' "$1" 2>/dev/null)
    [[ $actual_image == "$image_id" ]] || fail 'The Gateway is not running the resolved image.'
    volumes=$(engine container inspect --format \
        '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name .RW}}{{end}}{{end}}' "$1" 2>/dev/null)
    [[ $volumes == "${project}_cab2997-policy-reader false" ]] ||
        fail 'The Gateway must mount only its read-only reader volume.'
    trust_mount=$(engine container inspect --format \
        '{{range .Mounts}}{{if eq .Destination "/run/stoa-policy-trust.jwks.json"}}{{println .Type .Source .RW}}{{end}}{{end}}' \
        "$1" 2>/dev/null)
    # Docker Desktop can prefix the host path when reporting the actual mount.
    [[ $trust_mount == "bind "*"$gateway_trust false" ]] ||
        fail 'The Gateway must mount the selected read-only JWKS.'
}

stage='signed policy and native MCP verification'
api_id=$(container_id control-plane-api)
original_api=$(container_state "$api_id")
[[ $original_api == "$api_id true "* ]] || fail 'The original API is not running.'
original_proxy=$(container_state "$proxy_id")
[[ $original_proxy == "$proxy_id true "* ]] || fail 'The original test proxy is not running.'
valid_gateway=$(container_id stoa-gateway)
assert_gateway "$valid_gateway"
other_containers=$(printf '%s\n' "$container_ids" | grep -Fxv "$valid_gateway" | sort)
container_probe=$(cat -- "$proof_dir/container.py")
reader_key="$work/identities/cab2997-policy-reader.pem"
proof reader-form "$kc_port" "$reader_key" |
    compose exec -T control-plane-api python -u -c "$container_probe" post-token \
        http://keycloak:8080/realms/stoa/protocol/openid-connect/token 2>/dev/null |
    proof verify "$work" "$kc_port" "$api_port" "$gw_port" "$server_id" "$signer_kid"

stage='isolated Gateway recreation with wrong trust'
proof prepare-wrong "$work"
gateway_trust="$work/wrong-trust.jwks.json"
compose up -d --no-deps --force-recreate --pull never --no-build stoa-gateway >/dev/null 2>&1
wrong_gateway=$(container_id stoa-gateway)
[[ $wrong_gateway != "$valid_gateway" ]] || fail 'Compose did not recreate the Gateway.'
assert_gateway "$wrong_gateway"
assert_bindings "$wrong_gateway" "" 'the replacement Gateway'
assert_bindings "$proxy_id" "$proxy_bindings" "$proxy_service"
current_other_containers=$(compose ps --all -q 2>/dev/null | grep -Fxv "$wrong_gateway" | sort)
[[ $current_other_containers == "$other_containers" ]] || fail 'A service other than the Gateway was replaced.'
[[ $(container_state "$api_id") == "$original_api" ]] || fail 'The original API did not stay running.'
[[ $(container_state "$proxy_id") == "$original_proxy" ]] || fail 'The original test proxy did not stay running.'

stage='startup signature rejection'
found=false
# Read only the replacement container's logs, before any negative-phase HTTP request.
for ((attempt=0; attempt<30; attempt++)); do
    if engine logs "$wrong_gateway" 2>&1 | proof startup-log; then
        found=true
        break
    fi
    sleep 1
done
[[ $found == true ]] || fail 'The replacement Gateway did not log a startup signature rejection.'
printf 'Startup evidence: artifact signature does not verify.\n'

stage='wrong-trust health, readiness and MCP verification'
proof verify-wrong "$work" "$gw_port"
[[ $(container_state "$api_id") == "$original_api" ]] || fail 'The original API did not stay running.'
[[ $(container_state "$proxy_id") == "$original_proxy" ]] || fail 'The original test proxy did not stay running.'
