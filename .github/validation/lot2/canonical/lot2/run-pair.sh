#!/usr/bin/env bash
# Replay signed-MCP behavior with canonical pins in two disposable clones.
set +x
set -euo pipefail
umask 077

base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
lot="$base/lot2"
evidence="$lot/replay-support"
arch=${1:?use arm64 or amd64}
case $arch in arm64|amd64) ;; *) exit 2 ;; esac
export STOA_LOT2_DOCKER_CONTEXT=${STOA_LOT2_DOCKER_CONTEXT:-desktop-linux}
timeout_bin=$(command -v gtimeout || command -v timeout)
engine=$(docker --context "$STOA_LOT2_DOCKER_CONTEXT" info --format '{{.Architecture}}')
case "$arch/$engine" in arm64/aarch64|arm64/arm64|amd64/x86_64|amd64/amd64) mode=native ;; *) mode=emulated ;; esac
branch=fix/demo-stabilization
candidate=${STOA_LOT2_CANDIDATE:-"$base/candidate"}
run=$(mktemp -d "$lot/replay-$arch.XXXXXXXX")
suffix=${run##*.}
suffix=$(printf '%s' "$suffix" | tr '[:upper:]' '[:lower:]')
dock=(docker --context "$STOA_LOT2_DOCKER_CONTEXT")

compose() {
    local variant=$1 directory="$run/$1/deploy/docker-compose" project="stoa-stab-$suffix-$1"
    shift
    local overlays=()
    if [[ -f $directory/swap.yml ]]; then overlays=(-f "$directory/swap.yml"); fi
    "$timeout_bin" -k 8s 295s "${dock[@]}" compose --project-name "$project" --project-directory "$directory" \
        --env-file "$directory/.env" -f "$directory/docker-compose.yml" \
        -f "$directory/docker-compose.demo.yml" -f "$directory/replay.yml" ${overlays[@]+"${overlays[@]}"} --profile demo "$@"
}

cleanup() {
    local variant
    for variant in a b; do
        if [[ -f $run/$variant/deploy/docker-compose/replay.yml ]]; then
            compose "$variant" down -v --remove-orphans >&2 || true
        fi
    done
}
trap cleanup EXIT

configure_ports() {
    local checkout=$1 port=$2 name
    local compose_dir="$checkout/deploy/docker-compose"
    while IFS= read -r name; do
        port=$((port+1))
        printf '%s=%s\n' "$name" "$port" >> "$compose_dir/.env"
        case "$name" in
            PORT_KEYCLOAK) printf '%s\n' "$port" > "$checkout/keycloak-port" ;;
            PORT_API) printf '%s\n' "$port" > "$checkout/api-port" ;;
            PORT_GATEWAY) printf '%s\n' "$port" > "$checkout/gateway-port" ;;
        esac
    done < <(rg -o --no-filename '\$\{PORT_[A-Z_]+:' "$compose_dir/docker-compose.yml" "$compose_dir/docker-compose.demo.yml" \
        | sort -u | sed -E 's/.*\{(PORT_[A-Z_]+):/\1/')
}

prepare() {
    local variant=$1 checkout="$run/$1" port=$2
    git clone --quiet --shared --no-tags --branch "$branch" "$candidate" "$checkout"
    [[ $(git -C "$checkout" rev-parse HEAD) == "$revision" ]]
    local dir="$checkout/deploy/docker-compose" runtime="$checkout/deploy/docker-compose/.demo-runtime"
    bash "$checkout/scripts/demo/gen-env.sh"
    configure_ports "$checkout" "$port"
    printf 'COMPOSE_PROJECT_NAME=stoa-stab-%s-%s\n' "$suffix" "$variant" >> "$dir/.env"
    mkdir -m 755 "$checkout/bin" "$dir/replay-logs"
    cp "$evidence/full-replay-fixture/docker" "$checkout/bin/"
    cp "$evidence/full-replay-fixture/replay-promtail.yml" "$dir/"
    printf '%s\n' 'Local candidate demo trace' > "$dir/replay-logs/start.log"
    chmod 644 "$dir/replay-promtail.yml" "$dir/replay-logs/start.log"
    # The original wrapper added replay-local.yml; this harness adds replay.yml.
    python3 - "$checkout/bin/docker" <<'ADAPT_WRAPPER'
from pathlib import Path
import sys
p=Path(sys.argv[1])
p.write_text(p.read_text().replace('replay-local.yml','replay.yml').replace('args+=(up --no-build)','args+=(up --no-build --pull never)').replace('--context desktop-linux','--context "${STOA_LOT2_DOCKER_CONTEXT:?}"'))
ADAPT_WRAPPER
    if [[ -f $run/platform.yml ]]; then
        cp "$run/platform.yml" "$dir/replay.yml"
    else
        (cd "$dir"; "${dock[@]}" compose -f docker-compose.yml -f docker-compose.demo.yml --profile demo config --format json) | \
            python3 "$lot/replay-overlay.py" "$arch" "$lot/platform-$arch.json" > "$run/platform.yml"
        cp "$run/platform.yml" "$dir/replay.yml"
    fi
    printf '%s\n' "$runtime/policy-reader.pem" > "$checkout/reader-file"
    printf '%s\n' "$runtime/mcp-invoker.pem" > "$checkout/invoker-file"
    printf '%s\n' "$runtime/policy-trust.jwks.json" > "$checkout/trust-file"
    compose "$variant" config --format json | jq -er \
        '.services["stoa-gateway"].environment.STOA_MCP_SERVER_ID' > "$checkout/server-id"
    compose "$variant" config --format json | jq -er \
        '.services["stoa-gateway"].environment.STOA_POLICY_TRUST_JWKS_FILE' > "$checkout/trust-target"
    printf 'project=%s ports keycloak=%s gateway=%s api=%s\n' "$variant" \
        "$(cat "$checkout/keycloak-port")" "$(cat "$checkout/gateway-port")" "$(cat "$checkout/api-port")"
}

print_state() {
    compose "$1" ps -a --format json | jq -cs '[.[] | if type=="array" then .[] else . end | {service:.Service,image:.Image,state:.State,health:.Health,exit:.ExitCode}]'
}

start() {
    local variant=$1 began=$SECONDS
    local original_docker
    original_docker=$(command -v docker)
    if ! (cd "$run/$variant"; STOA_REPLAY_DOCKER="$original_docker" PATH="$run/$variant/bin:$PATH" \
        "$timeout_bin" -k 5s 295s make demo-up); then
        print_state "$variant"
        return 1
    fi
    printf 'project=%s startup_seconds=%s (preloaded images, no build)\n' "$variant" "$((SECONDS-began))"
    local states
    states=$(print_state "$variant")
    printf '%s\n' "$states"
    jq -e 'length == 31 and ([.[] | select(.service | startswith("stoa-gateway"))] | length == 3 and all(.[]; .health == "healthy")) and all(.[]; (.state == "running" and (.health == "healthy" or .service == "traffic-seeder")) or (.state == "exited" and .exit == 0))' \
        <<< "$states" >/dev/null
    local id actual
    local count=0
    for id in $(compose "$variant" ps -aq); do
        actual=$("${dock[@]}" inspect --format '{{.Image}}' "$id")
        [[ $("${dock[@]}" image inspect --format '{{.Os}}/{{.Architecture}}' "$actual") == "linux/$arch" ]]
        count=$((count+1))
    done
    [[ $count == 31 ]]
    printf 'All %s actual service images are linux/%s (%s execution)\n' "$count" "$arch" "$mode"
}

verify() {
    local variant=$1 foreign=$2 phase=${3:-valid}
    local options=()
    if [[ $phase == wrong ]]; then options+=(--wrong-trust); fi
    python3 "$evidence/mcp-replay.py" \
        --gateway "$(cat "$run/$variant/gateway-port")" \
        --keycloak "$(cat "$run/$variant/keycloak-port")" \
        --api-port "$(cat "$run/$variant/api-port")" \
        --server-id "$(cat "$run/$variant/server-id")" \
        --reader-key "$(cat "$run/$variant/reader-file")" \
        --jwks "$(cat "$run/$variant/trust-file")" \
        --invoker-key "$(cat "$run/$variant/invoker-file")" \
        --foreign-keycloak "$(cat "$run/$foreign/keycloak-port")" \
        --foreign-invoker-key "$(cat "$run/$foreign/invoker-file")" \
        ${options[@]+"${options[@]}"}
}

fingerprint() {
    python3 "$evidence/mcp-replay.py" --jwks "$(cat "$run/$1/trust-file")"
}

signed_images() {
    printf 'repository revision: %s\n' "$revision"
    printf 'engine=%s target=linux/%s execution=%s\n' "$engine" "$arch" "$mode"
    local component expected actual reference
    local build_revision=61012615a75b59eb18884b393077ebea5b357398
    for component in control-plane-api control-plane-ui portal stoa-gateway; do
        expected=$(jq -er --arg arch "$arch" --arg component "$component" '.components[] | select(.service == $component) | .children[$arch].image_id' "$lot/image-chain.json")
        local index child
        index=$(jq -er --arg component "$component" '.components[] | select(.service == $component) | .proposed_local_oci_index' "$lot/image-chain.json")
        child=$(jq -er --arg arch "$arch" --arg component "$component" '.components[] | select(.service == $component) | .children[$arch].manifest' "$lot/image-chain.json")
        reference="ghcr.io/stoa-platform/$component:candidate-$build_revision@$index"
        actual=$("${dock[@]}" image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$reference")
        [[ $actual == "$expected linux/$arch" ]]
        printf '%s child=%s image=%s\n' "$reference" "$child" "$actual"
    done
}

load_mounts() {
    local variant=$1
    compose "$variant" config --format json | jq -e '
      .services as $services
      | def mounts($service): [$services[$service].volumes[]? | {destination:.target,readonly:.read_only}];
      {signer:mounts("control-plane-api"),gateway:mounts("stoa-gateway")}
      | walk(if type == "object" then del(.source) else . end)'
}

swap_jwks() {
    local variant=$1 foreign=$2
    local source target
    source="$run/$variant/deploy/docker-compose/foreign-public.jwks.json"
    cp "$(cat "$run/$foreign/trust-file")" "$source"
    chmod 0644 "$source"
    target=$(cat "$run/$variant/trust-target")
    python3 - "$source" "$target" > "$run/$variant/deploy/docker-compose/swap.yml" <<'PY'
import json
import sys
source, target = sys.argv[1:]
print(json.dumps({"services": {"stoa-gateway": {"volumes": [
    {"type": "bind", "source": source, "target": target, "read_only": True,
     "bind": {"create_host_path": False}},
]}}}))
PY
    compose "$variant" up --no-build -d --force-recreate --no-deps --wait stoa-gateway
}

wait_for_signature_rejection() {
    local variant=$1 port
    port=$(cat "$run/$variant/gateway-port")
    local expires=$((SECONDS+40))
    while ((SECONDS < expires)); do
        curl --silent --max-time 3 --output /dev/null "http://127.0.0.1:$port/ready" || true
        if compose "$variant" logs --no-color stoa-gateway 2>&1 | rg -i \
                    'artifact signature does not verify|signature verification failed|untrusted.*kid' >/dev/null; then
            printf 'Gateway reports signature/key rejection on the swapped public JWKS\n'
            return 0
        fi
        sleep 1
    done
    curl --silent --max-time 3 --output /dev/null --write-out 'Negative health HTTP %{http_code}\n' "http://127.0.0.1:$port/health" >&2 || true
    curl --silent --max-time 3 --output /dev/null --write-out 'Negative readiness HTTP %{http_code}\n' "http://127.0.0.1:$port/ready" >&2 || true
    printf 'The Gateway did not supply an independently classified signature rejection\n' >&2
    return 1
}

require_distinct_projects() {
    local a b
    a=$("${dock[@]}" volume ls --filter "label=com.docker.compose.project=stoa-stab-$suffix-a" --format '{{.Name}}' | sort)
    b=$("${dock[@]}" volume ls --filter "label=com.docker.compose.project=stoa-stab-$suffix-b" --format '{{.Name}}' | sort)
    [[ -n $a && -n $b && -z $(comm -12 <(printf '%s\n' "$a") <(printf '%s\n' "$b")) ]]
    printf 'Isolated Compose projects stoa-stab-%s-a/b share no volumes\n' "$suffix"
}

main() {
    revision=$(git -C "$candidate" rev-parse HEAD)
    [[ -z $(git -C "$candidate" status --porcelain) ]]
    [[ $mode == native ]]
    local cold_start=$SECONDS cold_elapsed
    export STOA_LOT2_PULL_RECEIPT="$run/pull.json"
    local port=${STOA_LOT2_PORT_BASE:-52000}
    prepare a "$port"
    prepare b "$((port+80))"
    signed_images
    cp "$STOA_LOT2_PULL_RECEIPT" "$lot/cold-pull-$arch.json"
    start a > "$run/a-start.txt" 2>&1 &
    local a_pid=$!
    start b > "$run/b-start.txt" 2>&1 &
    local b_pid=$!
    local startup_failed=0
    wait "$a_pid" || startup_failed=1
    wait "$b_pid" || startup_failed=1
    cat "$run/a-start.txt" "$run/b-start.txt"
    cold_elapsed=$((SECONDS-cold_start))
    printf 'cold_pull_seconds=%s cold_total_seconds=%s\n' "$(jq -er .cold_pull_seconds "$STOA_LOT2_PULL_RECEIPT")" "$cold_elapsed"
    ((startup_failed == 0))
    require_distinct_projects
    local a_before b_before
    a_before=$(fingerprint a)
    b_before=$(fingerprint b)
    printf 'A before: %s\nB before: %s\n' "$a_before" "$b_before"
    [[ $a_before != "$b_before" ]]
    load_mounts a
    printf 'Matched installation A\n'
    verify a b
    printf 'Matched installation B\n'
    verify b a

    printf 'Recreate all containers while preserving each installation\n'
    local variant
    for variant in a b; do
        compose "$variant" down --remove-orphans >&2
        start "$variant"
    done
    [[ $(fingerprint a) == "$a_before" && $(fingerprint b) == "$b_before" ]]
    printf 'Both public fingerprints were retained\n'
    verify a b
    verify b a

    printf 'Swap only the public JWKS in installation A\n'
    swap_jwks a b
    wait_for_signature_rejection a
    verify a b wrong
    printf 'Unchanged installation B\n'
    verify b a
    ((cold_elapsed <= 300))
}

main "$@"
