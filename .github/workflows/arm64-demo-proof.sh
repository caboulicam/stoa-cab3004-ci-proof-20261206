#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$PWD
out=$(mktemp -d)
export COMPOSE_PROJECT_NAME=stoa-arm64-demo-${GITHUB_RUN_ID:?}
export DOCKER_DEFAULT_PLATFORM=linux/arm64
unset COMPOSE_FILE COMPOSE_PROFILES
cd "$root/deploy/docker-compose"
c=(docker compose -f docker-compose.yml -f docker-compose.demo.yml --profile demo)
cleanup() {
  "${c[@]}" down -v --timeout 15 >"$out/cleanup.log" 2>&1 || true
  rm -rf "$out"
}
trap cleanup EXIT
test "$(uname -m)" = aarch64
test "$(docker info --format '{{.OSType}}/{{.Architecture}}')" = linux/aarch64
echo "Native runner: $(uname -m), Compose $(docker compose version --short), vm.max_map_count=$(sysctl -n vm.max_map_count)"
test -f init/01-init-db.sql && test ! -e .env && test ! -e config/opensearch/certs
cd "$root"
bash scripts/demo/tests/test_gen_env.sh
bash scripts/demo/tests/test_demo_up.sh
bash scripts/demo/tests/test_generate_opensearch_tls.sh
# Render the documented profile to validate test containment, then start with no env file again.
bash scripts/demo/gen-env.sh
cd "$root/deploy/docker-compose"
"${c[@]}" config --format json >"$out/compose.json"
jq -e '.services | (length == 29) and has("promtail") and has("data-prepper") and has("alertmanager") and has("nginx") and all(.[]; (.build == null and .container_name == null and .privileged != true and .network_mode != "host"))' "$out/compose.json" >/dev/null
jq -e '[.networks[],.volumes[]] | all(.[]; .external != true)' "$out/compose.json" >/dev/null
jq -e '[.services[] | .ports[]? | [.published,.protocol]] | group_by(.) | all(length == 1)' "$out/compose.json" >/dev/null
rm "$out/compose.json" .env
cd "$root"
start=$(date +%s)
set +e
make demo-up >"$out/startup.log" 2>&1
rc=$?
set -e
echo "make demo-up exit=$rc elapsed=$(( $(date +%s)-start ))s (includes image pulls)"
cd "$root/deploy/docker-compose"
if ! test -f .env; then echo 'The documented startup did not produce .env'; exit 1; fi
"${c[@]}" ps -a --format json | jq -cs '[.[]|if type=="array" then .[] else . end|{Service,State,Health,ExitCode}]'
for svc in stoa-gateway stoa-gateway-link stoa-gateway-connect; do
 cid=$("${c[@]}" ps -aq "$svc")
 if [[ -n "$cid" ]]; then docker inspect --format "$svc {{.Config.Image}} {{if .State.Health}}{{.State.Health.Status}}{{end}}" "$cid"; fi
done
get_status() {
  local port="$1" endpoint="$2"
  if [[ -z "$port" ]]; then echo unreachable; return; fi
  curl -sS --max-time 8 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/$endpoint" 2>/dev/null || true
}
binding=$("${c[@]}" port stoa-gateway 8080 2>/dev/null | head -1 || true)
port=${binding##*:}
live=$(get_status "$port" health)
ready=$(get_status "$port" ready)
echo "Gateway liveness: ${live:-unreachable}; readiness: ${ready:-unreachable}"
"${c[@]}" logs --no-color --tail 800 stoa-gateway >"$out/gateway" 2>&1 || true
"${c[@]}" logs --no-color --tail 180 data-prepper >"$out/prepper" 2>&1 || true
"${c[@]}" logs --no-color --tail 180 nginx >"$out/nginx" 2>&1 || true
"${c[@]}" logs --no-color --tail 180 promtail >"$out/promtail" 2>&1 || true
python3 - "$out" <<'PYDIAG'
from pathlib import Path
import re,sys
d=Path(sys.argv[1])
g=(d/'gateway').read_text(errors='replace')
reasons={m.group(1) for line in g.splitlines() if 'Tool policy unavailable; not ready' in line for m in re.finditer(r'reason[^a-zA-Z0-9_]{0,15}([a-z][a-z0-9_]{2,64})',line)}
print('Gateway structured policy reasons:', ', '.join(sorted(reasons)) or 'not captured')
known={
 'prepper': {'sink_auth_failure':r'401 Unauthorized|security_exception','invalid_configuration':r'InvalidPluginConfiguration|Failed to load pipeline','sink_tls_failure':r'SSLHandshakeException|PKIX path'},
 'nginx': {'upstream_dns_error':r'host not found in upstream'},
 'promtail': {'source_unavailable':r'Unable to get docker data|permission denied|Failed to reload'},
 'startup.log': {'pull_manifest_failure':r'no matching manifest|manifest unknown','health_gate_failure':r'is unhealthy|dependency failed to start','host_port_conflict':r'address already in use|port is already allocated','unexpected_one_shot_exit':r'container .* exited [(]0[)]','port_display_failed':r'Could not determine the published port','application_not_healthy':r'application not healthy after'},
}
for file, rules in known.items():
 s=(d/file).read_text(errors='replace')
 print(file, {k:bool(re.search(v,s,re.I)) for k,v in rules.items()})
PYDIAG
test "$rc" = 0 && test "$live" = 200 && test "$ready" = 200
