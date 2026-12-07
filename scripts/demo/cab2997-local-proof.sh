#!/usr/bin/env bash
# CAB-2997 isolated macOS proof. See cab2997-proof/README.md.
set +x
set -Eeuo pipefail
umask 077

fixtures="$(cd "$(dirname "${BASH_SOURCE[0]}")/cab2997-proof" && pwd -P)"
api_image=ghcr.io/stoa-platform/control-plane-api:1.17.7@sha256:6b0d5c881836775464cc2dda701b133f6352a64cee9a7fb4e9b982963c6dd2d1
keycloak_image=quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3
postgres_image=postgres:15-alpine@sha256:aae6554de426ae1990f1a939ff183a0299146cf7142a6f4c379c3357af9cc2d8
tenant=cab2997-proof
reader=cab2997-policy-reader
kid=cp-policy-202612-1
token_path=/realms/$tenant/protocol/openid-connect/token
gateway_pid=
project=
stage=preflight

usage() {
    cat <<'HELP'
Usage: cab2997-local-proof.sh --gateway /path/to/patched/stoa-gateway
                              [--signing-key-helper /path/to/helper]
       cab2997-local-proof.sh --self-test
The optional helper takes no arguments and writes a freshly generated PKCS#8
Ed25519 PEM to stdout. By default the pinned API image generates that key.
All three pinned public images must already be present in the local Docker engine.
HELP
}

die() {
    printf 'CAB-2997 failed during %s. %s\n' "$stage" "$*" >&2
    exit 1
}

absolute_executable() {
    [[ -f "$1" && -x "$1" ]] || return 1
    printf '%s/%s\n' "$(cd "$(dirname "$1")" && pwd -P)" "$(basename "$1")"
}

stop_gateway() {
    local attempt
    if [[ -n "$gateway_pid" ]]; then
        kill "$gateway_pid" 2>/dev/null || true
        for ((attempt=0; attempt<25; attempt++)); do
            kill -0 "$gateway_pid" 2>/dev/null || break
            sleep 0.2
        done
        kill -KILL "$gateway_pid" 2>/dev/null || true
        wait "$gateway_pid" 2>/dev/null || true
        gateway_pid=
    fi
}

cleanup() {
    local status=$? failed=0 resources resource
    trap - EXIT ERR
    set +e
    stop_gateway
    if [[ -n "$project" ]]; then
        resources="$(dc ps -aq --filter "label=stoa.cab2997.proof=$project" 2>>"$work/engine.log")" || failed=1
        for resource in $resources; do
            dc rm -f -v "$resource" >>"$work/engine.log" 2>&1 || failed=1
        done
        resources="$(dc volume ls -q --filter "label=stoa.cab2997.proof=$project" 2>>"$work/engine.log")" || failed=1
        for resource in $resources; do
            dc volume rm "$resource" >>"$work/engine.log" 2>&1 || failed=1
        done
        resources="$(dc network ls -q --filter "label=stoa.cab2997.proof=$project" 2>>"$work/engine.log")" || failed=1
        for resource in $resources; do
            dc network rm "$resource" >>"$work/engine.log" 2>&1 || failed=1
        done
    fi
    rm -rf -- "$work" || failed=1
    if [[ $failed -ne 0 ]]; then
        printf 'Cleanup failed. Check resources labeled stoa.cab2997.proof=%s on the selected local engine.\n' "$project" >&2
        exit 1
    fi
    if [[ $status -eq 0 && -n "$project" ]]; then
        printf 'CAB-2997 proof passed and disposable resources were removed\n'
    fi
    exit "$status"
}

probe() {
    python3 "$fixtures/probe.py" "$@"
}

dc() {
    # Ignore Docker client config from the caller, including injected proxy settings
    # and credential helpers. The exact local Unix socket was checked in preflight.
    env -u DOCKER_CONTEXT -u DOCKER_HOST -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH \
        docker --config "$work/docker" --host "$docker_socket" "$@"
}

lab_run() {
    dc run --pull=never --label "stoa.cab2997.proof=$project" "$@"
}

wait_database() {
    local attempt
    for ((attempt=0; attempt<120; attempt++)); do
        # The temporary server in docker-entrypoint.sh only listens on Unix sockets.
        if dc exec "$project-postgres" pg_isready -h 127.0.0.1 -U postgres -d postgres \
                >>"$work/engine.log" 2>&1; then
            return
        fi
        sleep 1
    done
    die "PostgreSQL did not become ready."
}

post_backchannel() {
    local key=$1 audience=$2
    probe form "$reader" "$key" "$audience" |
        lab_run --rm -i --log-driver none --network "$network" "$api_image" \
            python -u -c "$container_code" post-token "http://keycloak:8080$token_path"
}

start_gateway() {
    local variant=$1 directory="$work/gateway-$1"
    mkdir -p "$directory/audit"
    # Provide an explicit empty config to skip any machine-wide config fallback.
    printf '{}\n' > "$directory/config.yaml"
    (
        cd "$directory"
        exec env -i PATH="$PATH" HOME="$directory" TMPDIR="$directory" RUST_LOG=info \
            STOA_HOST=127.0.0.1 STOA_PORT="$gateway_port" STOA_ENVIRONMENT=dev \
            "STOA_GATEWAY_MODE=edge-mcp" STOA_AUTO_REGISTER=false STOA_NATIVE_TOOLS_ENABLED=true \
            STOA_GATEWAY_EXTERNAL_URL="http://127.0.0.1:$gateway_port" \
            STOA_CONTROL_PLANE_URL="http://127.0.0.1:$api_port" \
            STOA_KEYCLOAK_URL="http://localhost:$keycloak_port" \
            STOA_KEYCLOAK_INTERNAL_URL="http://127.0.0.1:$keycloak_port" \
            STOA_KEYCLOAK_REALM="$tenant" STOA_KEYCLOAK_CLIENT_ID="$reader" \
            STOA_KEYCLOAK_CLIENT_KEY_PATH="$work/identities/$reader.pem" \
            STOA_KEYCLOAK_CLIENT_ASSERTION_AUDIENCE="$public_audience" \
            STOA_MCP_AUDIENCE=cab2997-mcp \
            STOA_POLICY_ENABLED=true STOA_POLICY_BOOT_TENANTS="$tenant" \
            STOA_POLICY_TRUST_JWKS_FILE="$work/public/$variant.jwks.json" \
            STOA_MCP_TOOL_SERVER_IDS="$tool_server_ids" \
            STOA_AUDIT_SPOOL_DIR="$directory/audit" \
            "$gateway"
    ) > "$directory/gateway.log" 2>&1 &
    gateway_pid=$!
}

wait_gateway_listener() {
    local attempt
    for ((attempt=0; attempt<120; attempt++)); do
        kill -0 "$gateway_pid" 2>/dev/null || die "The native Gateway exited before listening."
        if lsof -nP -a -p "$gateway_pid" -iTCP@"127.0.0.1:$gateway_port" -sTCP:LISTEN \
                > /dev/null 2>&1; then
            return
        fi
        sleep 1
    done
    die "The native Gateway did not open its loopback listener."
}

gateway=
signing_helper=
self_test=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --gateway)
            [[ $# -ge 2 ]] || die "Missing Gateway binary path."
            gateway="$(absolute_executable "$2")" || die "Gateway binary is unavailable or not executable."
            shift 2
            ;;
        --signing-key-helper)
            [[ $# -ge 2 ]] || die "Missing signing helper path."
            signing_helper="$(absolute_executable "$2")" || die "Signing helper is unavailable or not executable."
            shift 2
            ;;
        --self-test)
            self_test=true
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "Unsupported argument."
            ;;
    esac
done

command -v python3 >/dev/null || die "Python 3 is required."
command -v openssl >/dev/null || die "OpenSSL is required."
work="$(mktemp -d /tmp/cab2997-proof.XXXXXXXX)" || die "Unable to create the private runtime directory."
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'die "A required command failed."' ERR

if [[ "$self_test" == true ]]; then
    probe self-test "$work"
    exit 0
fi

[[ "$(uname -s)" == Darwin ]] || die "The live harness requires macOS."
[[ -n "$gateway" ]] || die "Pass the native patched Gateway binary with --gateway."
command -v docker >/dev/null || die "Docker is required."
command -v lsof >/dev/null || die "The macOS lsof command is required."
if [[ -n "${DOCKER_HOST:-}" && -z "${DOCKER_CONTEXT:-}" ]]; then
    docker_socket="$DOCKER_HOST"
else
    docker_socket="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>"$work/engine.log")"
fi
[[ "$docker_socket" == unix:///* && -S "${docker_socket#unix://}" ]] ||
    die "Select a local Unix-socket Docker context."
mkdir -p "$work/docker" "$work/identities" "$work/input" "$work/public"
docker_version="$(dc version --format '{{.Server.Version}}' 2>>"$work/engine.log")"
docker_major="${docker_version%%.*}"
[[ "$docker_major" =~ ^[0-9]+$ && "$docker_major" -ge 28 ]] ||
    die "Docker Engine 28 or newer is required for loopback port isolation."
for image in "$postgres_image" "$keycloak_image" "$api_image"; do
    dc image inspect "$image" >>"$work/engine.log" 2>&1 ||
        die "Pinned image missing from the selected local engine. Preload $image."
done

stage="fixture setup"
allocated_ports="$(probe ports 3)"
read -r keycloak_port api_port gateway_port <<< "$allocated_ports"
server_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
run_id="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
project="cab2997-$run_id"
public_audience="http://localhost:$keycloak_port$token_path"
tool_server_ids="{\"stoa_catalog\":\"$server_id\",\"stoa_tools\":\"$server_id\"}"
container_code="$(cat "$fixtures/container.py")"
probe fixtures "$work/identities"

network="$project"
database_volume="$project-db"
signing_volume="$project-signing"
{
    dc network create --driver bridge --label "stoa.cab2997.proof=$project" "$network"
    dc volume create --driver local --label "stoa.cab2997.proof=$project" "$database_volume"
    dc volume create --driver local --label "stoa.cab2997.proof=$project" "$signing_volume"
} >>"$work/engine.log" 2>&1
printf 'Started isolated project %s\n' "$project"

stage="PostgreSQL initialization"
pg_password="$(openssl rand -hex 24)"
api_db_password="$(openssl rand -hex 24)"
kc_db_password="$(openssl rand -hex 24)"
printf 'POSTGRES_PASSWORD=%s\n' "$pg_password" > "$work/input/postgres.env"
unset pg_password
lab_run -d --name "$project-postgres" --network "$network" --network-alias postgres \
    --env-file "$work/input/postgres.env" \
    --mount "type=volume,source=$database_volume,target=/var/lib/postgresql/data" \
    "$postgres_image" >>"$work/engine.log" 2>&1
wait_database
{
    printf "CREATE ROLE cab_api LOGIN PASSWORD '%s';\n" "$api_db_password"
    printf "CREATE ROLE cab_keycloak LOGIN PASSWORD '%s';\n" "$kc_db_password"
    printf 'CREATE DATABASE cab_api OWNER cab_api;\nCREATE DATABASE cab_keycloak OWNER cab_keycloak;\n'
} | dc exec -i "$project-postgres" psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 \
    >>"$work/engine.log" 2>&1

stage="signing key provisioning"
if [[ -n "$signing_helper" ]]; then
    (
        cd "$work/input"
        env -i PATH="$PATH" HOME="$work/input" TMPDIR="$work/input" "$signing_helper"
    ) > "$work/input/signing.pem" 2>>"$work/engine.log"
else
    lab_run --rm --network none --log-driver none --user 1000:1000 "$api_image" \
        python -c "$container_code" generate-key > "$work/input/signing.pem" 2>>"$work/engine.log"
fi
key_mount="type=volume,source=$signing_volume,target=/policy-key,volume-nocopy"
lab_run --rm -i --network none --log-driver none --user 0:0 --mount "$key_mount" "$api_image" \
    python -c "$container_code" provision-key "$kid" < "$work/input/signing.pem" \
    > "$work/public/jwks.jsonl" 2>>"$work/engine.log"
rm -f -- "$work/input/signing.pem"
{
    IFS= read -r valid_jwks
    IFS= read -r wrong_jwks
} < "$work/public/jwks.jsonl"
[[ -n "$valid_jwks" && -n "$wrong_jwks" && "$valid_jwks" != "$wrong_jwks" ]] ||
    die "Expected distinct public policy keys."
printf '%s\n' "$valid_jwks" > "$work/public/valid.jwks.json"
printf '%s\n' "$wrong_jwks" > "$work/public/wrong.jwks.json"
lab_run --rm --network none --user 1000:1000 --mount "$key_mount,readonly" "$api_image" \
    python -c "$container_code" check-key >>"$work/engine.log" 2>&1

stage="Keycloak startup"
cat > "$work/input/keycloak.env" <<EOF
KC_HOSTNAME=http://localhost:$keycloak_port
KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true
KC_DB=postgres
KC_DB_URL=jdbc:postgresql://postgres:5432/cab_keycloak
KC_DB_USERNAME=cab_keycloak
KC_DB_PASSWORD=$kc_db_password
EOF
unset kc_db_password
lab_run -d --name "$project-keycloak" --network "$network" --network-alias keycloak \
    -p "127.0.0.1:$keycloak_port:8080" --env-file "$work/input/keycloak.env" \
    --mount "type=bind,source=$work/identities/$tenant-realm.json,target=/opt/keycloak/data/import/$tenant-realm.json,readonly" \
    "$keycloak_image" start-dev --import-realm >>"$work/engine.log" 2>&1

stage="Control Plane API migrations and seed"
cat > "$work/input/api.env" <<EOF
ENVIRONMENT=development
BASE_DOMAIN=localhost
DATABASE_URL=postgresql+asyncpg://cab_api:$api_db_password@postgres:5432/cab_api
KEYCLOAK_URL=http://localhost:$keycloak_port
KEYCLOAK_INTERNAL_URL=http://keycloak:8080
KEYCLOAK_REALM=$tenant
KEYCLOAK_CLIENT_ID=control-plane-api
KEYCLOAK_VERIFY_SSL=true
STOA_DISABLE_AUTH=false
STOA_AUDIT_DEMO_FALLBACK=false
STOA_POLICY_SIGNING_KEY_FILE=/policy-key/signing.pem
STOA_POLICY_SIGNING_KID=$kid
GIT_PROVIDER=gitlab
GITLAB_URL=http://127.0.0.1:1
GITLAB_TOKEN=
GITHUB_TOKEN=
KAFKA_ENABLED=false
STOA_ENABLE_KAFKA_CONSUMERS=false
ENABLE_GATEWAY_HEALTH_WORKER=false
ENABLE_GATEWAY_RECONCILER=false
ENABLE_TELEMETRY_WORKER=false
ENABLE_CATALOG_RECONCILER=false
ENABLE_DEPLOYMENT_WORKER=false
GITOPS_CREATE_API_ENABLED=false
GATEWAY_URL=http://127.0.0.1:1
GATEWAY_ADMIN_PROXY_URL=http://127.0.0.1:1
ARGOCD_URL=http://127.0.0.1:1
MCP_GATEWAY_URL=http://127.0.0.1:1
OPENSEARCH_HOST=http://127.0.0.1:1
OPENSEARCH_URL=http://127.0.0.1:1
OPENSEARCH_TIMEOUT=2
VAULT_ENABLED=false
CHAT_ENABLED=false
LOG_LEVEL=INFO
EOF
unset api_db_password
lab_run --rm --network "$network" --env-file "$work/input/api.env" "$api_image" \
    alembic upgrade head >>"$work/engine.log" 2>&1
dc exec -i "$project-postgres" psql -X -U postgres -d cab_api \
    -v ON_ERROR_STOP=1 -v "server_id=$server_id" < "$fixtures/seed.psql" >>"$work/engine.log" 2>&1

stage="Control Plane API startup"
lab_run -d --name "$project-api" --network "$network" -p "127.0.0.1:$api_port:8000" \
    --user 1000:1000 --env-file "$work/input/api.env" --mount "$key_mount,readonly" \
    "$api_image" >>"$work/engine.log" 2>&1
[[ "$(dc port "$project-keycloak" 8080/tcp 2>>"$work/engine.log")" == "127.0.0.1:$keycloak_port" ]] ||
    die "Unexpected Keycloak port binding."
[[ "$(dc port "$project-api" 8000/tcp 2>>"$work/engine.log")" == "127.0.0.1:$api_port" ]] ||
    die "Unexpected Control Plane API port binding."
probe wait "$keycloak_port" "/realms/$tenant/.well-known/openid-configuration" 200 150
probe wait "$api_port" /health 200 120

stage="Keycloak assertion and token controls"
reader_key="$work/identities/$reader.pem"
invoker_key="$work/identities/cab2997-mcp-invoker.pem"
post_backchannel "$reader_key" "http://keycloak:8080$token_path" \
    > "$work/input/internal-aud.response" 2>>"$work/engine.log"
[[ "$(head -n 1 "$work/input/internal-aud.response")" == 400 ]] ||
    die "Internal token URL audience did not return HTTP 400."
post_backchannel "$invoker_key" "$public_audience" \
    > "$work/input/wrong-rsa.response" 2>>"$work/engine.log"
wrong_status="$(head -n 1 "$work/input/wrong-rsa.response")"
[[ "$wrong_status" == 400 || "$wrong_status" == 401 ]] || die "Wrong RSA key was not rejected."
post_backchannel "$reader_key" "$public_audience" \
    > "$work/input/reader.response" 2>>"$work/engine.log"
probe reader "$work/input/reader.response" "$keycloak_port" "$work/input/reader.token"
probe invoker "$keycloak_port" "$invoker_key" "$work/input/invoker.token"
printf 'Keycloak backchannel assertion audiences and separate RSA identities verified\n'

stage="authenticated Control Plane artifact"
probe artifact "$api_port" "$keycloak_port" "$work/input/reader.token" "$server_id" "$kid"
printf 'Pinned Control Plane API issued the authenticated single-permission Ed25519 artifact\n'

stage="valid Gateway trust"
start_gateway valid
wait_gateway_listener
probe wait "$gateway_port" /health 200 10
probe wait "$gateway_port" /ready 200 90
kill -0 "$gateway_pid" 2>/dev/null || die "The native Gateway is no longer running."
probe mcp "$gateway_port" "$work/input/invoker.token" valid
printf 'Valid JWKS: /health 200, /ready 200, MCP list and native catalog call succeeded, other tool denied\n'
stop_gateway

stage="wrong Gateway trust"
start_gateway wrong
wait_gateway_listener
probe wait "$gateway_port" /health 200 10
probe wait "$gateway_port" /ready 503 90
kill -0 "$gateway_pid" 2>/dev/null || die "The native Gateway is no longer running."
probe mcp "$gateway_port" "$work/input/invoker.token" wrong
grep -Fq 'artifact signature does not verify' "$work/gateway-wrong/gateway.log" ||
    die "Gateway did not record an Ed25519 signature rejection."
probe wait "$gateway_port" /health 200 5
probe wait "$gateway_port" /ready 503 5
printf 'Wrong JWKS: /health 200, /ready 503, signature rejected, MCP list empty and call denied\n'
