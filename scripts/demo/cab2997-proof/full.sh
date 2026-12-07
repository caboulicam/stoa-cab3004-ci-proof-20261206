# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
# Functions sourced by run.sh in the optional full Compose mode.
# shellcheck shell=bash disable=SC2154

traffic_sources_pending=false

full_check() {
    python3 -B "$proof_dir/full.py" "$@"
}

full_preload_images() {
    local service ref resolved
    : > "$work/preloaded-images"
    while read -r service ref; do
        resolved=$(engine image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' -- "$ref" 2>/dev/null) ||
            fail "Preload the immutable Linux AMD64 image for $service ($ref)."
        [[ $resolved =~ ^(sha256:[0-9a-f]{64})\ linux/amd64$ ]] ||
            fail "The preloaded image for $service is not Linux AMD64."
        printf '%s %s\n' "$service" "${BASH_REMATCH[1]}" >> "$work/preloaded-images"
    done < "$work/compose-images"
}

full_prepare_traffic() {
    local deps="$work/traffic-deps" api_image nginx_image package
    local curl_source="$project-curl-source" python_source="$project-python-source"
    api_image=$(awk '$1 == "control-plane-api" {print $2}' "$work/preloaded-images")
    nginx_image=$(awk '$1 == "nginx" {print $2}' "$work/preloaded-images")
    mkdir -p -- "$deps/bin" "$deps/alpine/usr" "$deps/python"

    # Extract the real curl from stock AMD64 nginx and requests from the already
    # preloaded API image. These two source containers are never started.
    traffic_sources_pending=true
    engine --shield container create --network none --pull never --platform linux/amd64 \
        --name "$curl_source" --label "com.stoa.cab2997.source=$project" \
        --entrypoint /bin/false "$nginx_image" >/dev/null 2>&1
    engine --shield container create --network none --pull never --platform linux/amd64 \
        --name "$python_source" --label "com.stoa.cab2997.source=$project" \
        --entrypoint /bin/false "$api_image" >/dev/null 2>&1
    # Fixed allowlist from the ARM64 closure with the AMD64 musl loader.
    # The seeder probe below fails if the AMD64 child needs other libraries.
    # -L resolves library symlinks inside the source container, not the host.
    local library
    mkdir -p "$deps/alpine/lib" "$deps/alpine/usr/lib"
    for library in \
        /lib/ld-musl-x86_64.so.1 /lib/libz.so.1 /lib/libssl.so.3 /lib/libcrypto.so.3 \
        /usr/lib/libcurl.so.4 /usr/lib/libcares.so.2 /usr/lib/libnghttp2.so.14 \
        /usr/lib/libidn2.so.0 /usr/lib/libbrotlidec.so.1 /usr/lib/libunistring.so.5 \
        /usr/lib/libbrotlicommon.so.1; do
        engine container cp -L "$curl_source:$library" "$deps/alpine$library" >/dev/null 2>&1 ||
            fail "Unable to stage the pinned curl library $(basename "$library")."
    done
    engine container cp "$curl_source:/usr/bin/curl" "$deps/alpine/curl" >/dev/null 2>&1 ||
        fail 'Unable to stage curl from the pinned nginx image.'
    [[ -x $deps/alpine/lib/ld-musl-x86_64.so.1 && -x $deps/alpine/curl ]] ||
        fail 'The pinned nginx image did not yield its AMD64 curl and loader.'
    for package in requests certifi charset_normalizer idna urllib3; do
        engine container cp "$python_source:/usr/local/lib/python3.11/site-packages/$package" \
            "$deps/python/" >/dev/null 2>&1 ||
            fail "Unable to stage the pinned API image's Python package $package."
    done
    # Use the pure Python implementations with the stock Debian Python runtime.
    find "$deps/python" -type f -name '*.so' -delete
    cat > "$deps/bin/curl" <<'EOF'
#!/bin/sh
exec /proof/alpine/lib/ld-musl-x86_64.so.1 \
    --library-path /proof/alpine/lib:/proof/alpine/usr/lib /proof/alpine/curl "$@"
EOF
    chmod 0755 "$deps/bin/curl"
    chmod 0755 "$deps" "$deps/bin" "$deps/alpine" "$deps/alpine/usr" "$deps/python"
    engine --shield container rm --volumes "$curl_source" "$python_source" >/dev/null 2>&1
    traffic_sources_pending=false
}

full_verify_traffic_dependencies() {
    compose exec -T traffic-seeder /proof/bin/curl --version >/dev/null 2>&1 ||
        fail 'The traffic seeder could not run stock nginx curl with the allowlisted AMD64 musl libraries.'
    compose exec -T traffic-seeder python3 -c 'import requests' >/dev/null 2>&1 ||
        fail 'The traffic seeder could not import requests from the staged API packages.'
}

full_cleanup_traffic() {
    local ids id label="com.stoa.cab2997.source=$project"
    [[ $traffic_sources_pending == true ]] || return 0
    if ids=$(engine ps -aq --filter "label=$label" 2>/dev/null); then
        while IFS= read -r id; do
            [[ -n $id ]] || continue
            engine --shield container rm --volumes "$id" >/dev/null 2>&1 || break
        done <<< "$ids"
        [[ -z $id ]] && return 0
    fi
    printf 'Cleanup failed. Check temporary dependency sources labeled %s on the selected engine.\n' \
        "$label" >&2
    return 1
}

full_receipts() {
    local id
    while IFS= read -r id; do
        [[ -n $id ]] || continue
        # shellcheck disable=SC2016
        engine container inspect --format \
            '{{index .Config.Labels "com.docker.compose.service"}} {{.Image}} {{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.HostConfig.NetworkMode}}{{range $name, $network := .NetworkSettings.Networks}} {{$name}}{{end}}' \
            "$id" 2>/dev/null || return 1
    done <<< "$1"
}

full_status_report() {
    local ids
    ids=$(compose ps --all -q 2>/dev/null) || return 0
    # Print only service, process state, exit code and health.
    full_receipts "$ids" |
        awk 'NF >= 5 {print $1, $3, $4, $5; count++}
             END {printf "%d of 32 expected service containers inspected.\n", count}' >&2 || true
}

full_runtime_evidence() {
    local internal
    internal=$(engine network inspect --format '{{.Internal}}' "${project}_stoa-network" 2>/dev/null)
    [[ $internal == true ]] || fail 'The application bridge is not internal.'
    full_receipts "$1" | full_check states "$work/preloaded-images" "$project"
}

full_verify_promtail() {
    local attempt
    for ((attempt=0; attempt<15; attempt++)); do
        if compose exec -T control-plane-api python -c '
import json
import urllib.parse
import urllib.request
query = urllib.parse.urlencode({"query": "{job=\"cab2997-fixture\"}"})
url = "http://loki:3100/loki/api/v1/query_range?" + query
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(url, timeout=3) as response:
    streams = json.load(response)["data"]["result"]
raise SystemExit(not any(
    line == "CAB-2997 project-local Promtail fixture"
    for stream in streams for _, line in stream["values"]
))
' >/dev/null 2>&1; then
            printf 'Promtail delivered its project-local test record to Loki.\n'
            return
        fi
        sleep 2
    done
    fail 'The project-local Promtail record did not reach Loki.'
}

full_other_states() {
    local id
    while IFS= read -r id; do
        container_state "$id" || return 1
    done <<< "$1"
}
