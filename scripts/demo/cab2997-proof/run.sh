#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set +x
set -Eeuo pipefail
umask 077

proof_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd -- "$proof_dir/../../../deploy/docker-compose"
repo=$(cd -- ../.. && pwd -P)
stage=preflight

fail() {
    printf 'CAB-2997 failed during %s. %s\n' "$stage" "$*" >&2
    exit 1
}

image_ref=${STOA_GATEWAY_POLICY_IMAGE:-}
[[ $image_ref =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$ && $image_ref == *:* ]] ||
    fail 'Set STOA_GATEWAY_POLICY_IMAGE to a preloaded full image ID or explicit local tag.'

full=${STOA_CAB2997_COMPOSE_FULL:-0}
# shellcheck source-path=SCRIPTDIR
case $full in
    0) ;;
    1) source "$proof_dir/full.sh" ;;
    *) fail 'STOA_CAB2997_COMPOSE_FULL must be 0 or 1.' ;;
esac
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
    local -a variables=("PATH=$PATH" "CAB2997_GATEWAY_TRUST=$gateway_trust"
        "DOCKER_DEFAULT_PLATFORM=linux/amd64")
    if [[ $1 == --shield ]]; then
        shift
        # Let the Docker mutation finish before EXIT starts teardown. A terminal
        # signal to the runner's group must not interrupt Compose in mid-mutation.
        (
            trap '' HUP INT TERM
            env -i "${variables[@]}" python3 -I -c \
                'import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:], start_new_session=True))' \
                "${docker_command[@]}" "$@"
        )
    else
        env -i "${variables[@]}" "${docker_command[@]}" "$@"
    fi
}

compose() {
    local -a args=(compose --env-file "$work/compose.env" -p "$project" --profile demo
        -f docker-compose.yml -f docker-compose.demo.yml -f docker-compose.demo-policy.yml)
    if [[ $full == 1 ]]; then
        args+=(-f docker-compose.demo-policy-full.yml)
    fi
    args+=("$@")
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
    if [[ $full == 1 ]] && ! full_cleanup_traffic; then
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
trap 'fail "A required command failed at line $LINENO."' ERR
temp_root=$(cd -- /tmp && pwd -P)
work=$(mktemp -d "$temp_root/cab2997-compose.XXXXXXXXXX")
mkdir -- "$work/docker"
engine_version=$(engine version --format '{{.Server.Version}}' 2>/dev/null)
[[ $engine_version =~ ^([0-9]+)\. && ${BASH_REMATCH[1]} -ge 28 ]] ||
    fail 'Docker Engine 28 or newer is required for loopback port isolation.'
engine_arch=$(engine info --format '{{.Architecture}}' 2>/dev/null)
[[ $engine_arch == x86_64 || $engine_arch == amd64 ]] || fail 'The Docker engine is not native AMD64.'
image=$(engine image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' -- "$image_ref" 2>/dev/null) ||
    fail 'The Gateway image must already exist on the selected engine.'
[[ $image =~ ^(sha256:[0-9a-f]{64})\ linux/amd64$ ]] ||
    fail 'The Gateway reference must resolve to one full Linux AMD64 image ID.'
image_id=${BASH_REMATCH[1]}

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
STOA_GATEWAY_POLICY_IMAGE=$image_id
PORT_KEYCLOAK=$kc_port
PORT_API=$api_port
PORT_GATEWAY=$gw_port
PORT_CONSOLE=$console_port
PORT_PORTAL=$portal_port
CONSOLE_ORIGIN=http://localhost:$console_port
PORTAL_ORIGIN=http://localhost:$portal_port
EOF

stage='Compose configuration'
proxy_service=cab2997-loopback
wait_time=300
startup_target=("$proxy_service")
if [[ $full == 1 ]]; then
    stage='full Compose fixture preparation'
    full_check prepare "$repo" "$work"
    demo_admin_token=$(openssl rand -hex 32)
    [[ $demo_admin_token =~ ^[0-9a-f]{64}$ ]] || fail 'Could not generate the disposable seeder token.'
    printf 'CAB2997_DEMO_ADMIN_TOKEN=%s\n' "$demo_admin_token" >> "$work/compose.env"
    unset demo_admin_token
    stage='full Compose configuration and preloads'
    compose config --format json 2>/dev/null |
        full_check images "$repo" "$work" "$project" > "$work/compose-images"
    full_preload_images
    stage='offline traffic seeder dependency preparation'
    full_prepare_traffic
    wait_time=480
    startup_target=()
    printf 'Starting 29 stock demo services and 3 proof services in a disposable project.\n'
else
    # The proxy selects the native proof and browser services via its dependencies.
    compose config --quiet "$proxy_service" >/dev/null 2>&1
    printf 'Starting the disposable Compose subset.\n'
fi

stage='Compose startup'
started=true
if [[ $full == 1 ]]; then
    # Some Compose releases misclassify successful one-shots in global --wait.
    # Respect per-dependency startup order and gate on all 32 actual states ourselves.
    if ! compose up -d --pull never --no-build >"$work/full-startup.log" 2>&1; then
        full_status_report
        if grep -Fq 'does not match the specified platform' "$work/full-startup.log"; then
            fail 'Docker refused an image platform in the AMD64 model.'
        fi
        if grep -Eiq 'failed to bind port|address already in use|failed to set up container networking' "$work/full-startup.log"; then
            fail 'Docker failed to allocate the isolated test network or loopback ports.'
        fi
        fail 'Compose up failed before actual health verification.'
    fi
    stage='all 32 startup states'
    startup_deadline=$((SECONDS + wait_time))
    while ! full_runtime_evidence "$(compose ps --all -q 2>/dev/null)" >"$work/full-states.log" 2>&1; do
        if (( SECONDS >= startup_deadline )); then
            full_status_report
            fail 'The full startup inventory did not reach expected health and init states.'
        fi
        sleep 3
    done
elif ! compose up -d --wait --wait-timeout "$wait_time" --pull never --no-build \
    "$proxy_service" >/dev/null 2>&1; then
    fail 'Check the preloaded images and the init and health dependencies.'
fi

container_id() {
    local id
    id=$(compose ps -q "$1" 2>/dev/null) || return 1
    [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$id"
}

if [[ $full == 1 ]]; then
    stage='offline traffic seeder dependency verification'
    full_verify_traffic_dependencies
fi

stage='native architecture verification'
container_ids=$(compose ps --all -q 2>/dev/null)
if [[ $full == 1 ]]; then
    full_runtime_evidence "$container_ids"
    printf 'Full inventory verified: 29 stock demo services and 3 proof services.\n'
    printf 'Startup evidence: healthy services and successful init jobs. Traffic seeder process running.\n'
    expected_count=32
else
    expected_count=12
fi
container_count=0
while IFS= read -r id; do
    [[ -n $id ]] || continue
    actual_image=$(engine container inspect --format '{{.Image}}' "$id" 2>/dev/null)
    arch=$(engine image inspect --format '{{.Os}}/{{.Architecture}}' "$actual_image" 2>/dev/null)
    [[ $arch == linux/amd64 ]] || fail 'A service image is not Linux AMD64.'
    container_count=$((container_count + 1))
done <<< "$container_ids"
[[ $container_count -eq $expected_count ]] || fail 'Unexpected number of services.'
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

if [[ $full == 1 ]]; then
    stage='offline Promtail delivery verification'
    full_verify_promtail
fi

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
if [[ $full == 1 ]]; then
    original_states=$(full_other_states "$other_containers")
fi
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
if [[ $full == 1 ]]; then
    [[ $(full_other_states "$other_containers") == "$original_states" ]] ||
        fail 'A service other than the Gateway restarted or changed running state.'
    printf 'Both policy phases used the same other 31 containers.\n'
fi
