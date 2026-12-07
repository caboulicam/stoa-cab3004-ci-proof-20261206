#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$PWD
cd deploy/docker-compose
test "$(uname -m)" = x86_64
echo "Runner $(uname -m), Docker $(docker info --format '{{.OSType}}/{{.Architecture}}'), Compose $(docker compose version --short)"
test "$(docker info --format '{{.OSType}}/{{.Architecture}}')" = linux/x86_64
export DOCKER_DEFAULT_PLATFORM=linux/amd64
echo "vm.max_map_count=$(sysctl -n vm.max_map_count)"
if (( $(sysctl -n vm.max_map_count) < 262144 )); then sudo sysctl -w vm.max_map_count=262144; fi
export COMPOSE_PROJECT_NAME=stoa-amd64-proof-${GITHUB_RUN_ID}
out=$(mktemp -d)
"$root/scripts/demo/gen-env.sh"
# Preserve real services and pins, with host publishing removed except localhost Gateway.
docker compose -f docker-compose.yml -f docker-compose.demo.yml --profile demo config --format json > "$out/render.json"
python3 - "$out" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1]); s=json.loads((d/'render.json').read_text())
assert len(s['services']) >= 25
assert all(not x.get('build') and not x.get('container_name') and not x.get('privileged') and x.get('network_mode')!='host' for x in s['services'].values())
assert all(not x.get('external') for x in list(s.get('volumes',{}).values())+list(s.get('networks',{}).values()))
lines=['services:']
for k,v in s['services'].items():
 lines.extend([f'  {k}:','    platform: linux/amd64'])
 if v.get('ports'):
  lines.append('    ports: !override ["127.0.0.1:18080:8080"]' if k=='stoa-gateway' else '    ports: !reset []')
lines.extend(['  mock-backend:', '    healthcheck:', '      test: ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:9090/ping"]'])
# Use existing service sections instead of duplicate mappings.
extra=lines[-3:]; del lines[-3:]
i=lines.index('  mock-backend:')+1
lines[i:i]=extra[1:]
i=lines.index('  promtail:')+1
lines[i:i]=['    profiles: [host-collector-excluded]', '    volumes: !reset []']
i=lines.index('  alertmanager:')+1
lines[i:i]=['    volumes: !override', f'      - {d}/alertmanager.local.yml:/etc/alertmanager/alertmanager.yml:ro', '      - alertmanager-data:/alertmanager', '    healthcheck:', '      test: ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:9093/alertmanager/-/healthy"]']
(d/'alertmanager.local.yml').write_text('route:\n  receiver: discard\nreceivers:\n  - name: discard\n')
(d/'alertmanager.local.yml').chmod(0o644)
(d/'runner.yml').write_text('\n'.join(lines)+'\n')
(d/'render.json').unlink()
print(f"Preflight: {len(s['services'])} services, no builds, isolated namespace, no public host ports")
PY
c=(docker compose -f docker-compose.yml -f docker-compose.demo.yml -f "$out/runner.yml" --profile demo)
certs=config/opensearch/certs
cleanup() { "${c[@]}" down -v --timeout 15 >"$out/cleanup.log" 2>&1 || true; }
trap cleanup EXIT
cert_files=(root-ca.pem esnode.pem esnode-key.pem kirk.pem kirk-key.pem)
for f in "${cert_files[@]}"; do test ! -e "$certs/$f"; done
echo "Fresh checkout: five required OpenSearch TLS bind sources absent"
# Isolate the original failure, then recover with per-run TLS in this disposable runner.
"${c[@]}" up -d --no-build opensearch >"$out/pristine.log" 2>&1 || true
for i in {1..20}; do
 "${c[@]}" logs --no-color opensearch >"$out/pristine-search.log" 2>&1 || true
 if grep -Eiq 'read.*(esnode|root-ca)|is a directory|failed to load.*(SSL|SSLConfig)|Unable to.*(pem|SSL)' "$out/pristine-search.log"; then
  echo 'Pristine OpenSearch logged a TLS file/config loading error'
  break
 fi
 sleep 2
done
bad=0
for f in "${cert_files[@]}"; do if [[ -d "$certs/$f" ]]; then bad=$((bad+1)); fi; done
echo "Pristine bind sources created as directories: $bad/5"
cleanup
for f in "${cert_files[@]}"; do if [[ -d "$certs/$f" ]]; then sudo rmdir "$certs/$f"; fi; done
if [[ -d "$certs" ]]; then sudo rmdir "$certs"; fi
mkdir -p "$certs"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=STOA ephemeral demo CA' -addext 'basicConstraints=critical,CA:TRUE' -keyout "$out/ca.key" -out "$certs/root-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj '/C=DE/L=Test/O=Test/OU=SSL/CN=node.example.com' -keyout "$certs/esnode-key.pem" -out "$out/node.csr" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj '/C=de/L=test/O=client/OU=client/CN=kirk' -keyout "$certs/kirk-key.pem" -out "$out/admin.csr" 2>/dev/null
printf '%s\n' 'extendedKeyUsage=serverAuth,clientAuth' 'subjectAltName=DNS:opensearch,DNS:localhost,DNS:node.example.com,IP:127.0.0.1' > "$out/node.ext"
printf '%s\n' 'extendedKeyUsage=clientAuth' > "$out/admin.ext"
openssl x509 -req -in "$out/node.csr" -CA "$certs/root-ca.pem" -CAkey "$out/ca.key" -set_serial 100 -days 2 -extfile "$out/node.ext" -out "$certs/esnode.pem" 2>/dev/null
openssl x509 -req -in "$out/admin.csr" -CA "$certs/root-ca.pem" -CAkey "$out/ca.key" -set_serial 101 -days 2 -extfile "$out/admin.ext" -out "$certs/kirk.pem" 2>/dev/null
chmod 0644 "$certs/"*.pem
for f in "${cert_files[@]}"; do test -f "$certs/$f"; done
openssl verify -CAfile "$certs/root-ca.pem" "$certs/esnode.pem" "$certs/kirk.pem"
rm "$out/ca.key"
echo 'Diagnostic overrides: Promtail excluded, localhost IPv4 mock probe, Alertmanager discard receiver and prefixed probe'
"${c[@]}" up -d --no-build --wait --wait-timeout 60 postgres > "$out/postgres-start.log" 2>&1 || true
"${c[@]}" logs --no-color --tail 200 postgres > "$out/postgres.log" 2>&1
python3 - "$out/postgres.log" <<'PYPG'
import sys,re
from pathlib import Path
s=Path(sys.argv[1]).read_text(errors='replace')
for k,p in {'init_script_ran':r'running .*01-init-db.sql','init_script_permission_error':r'permission denied','init_script_missing':r'No such file or directory|is a directory','main_database_grant_failure':r'database "stoa_platform" does not exist','role_missing':r'role "stoa" does not exist','postgres_reported_error':r'\bERROR:','postgres_reported_fatal':r'\bFATAL:'}.items(): print(f'postgres {k}={bool(re.search(p,s,re.I))}')
PYPG
db=$("${c[@]}" exec -T postgres psql -U stoa -d postgres -Atc "select 1 from pg_database where datname='keycloak'")
if [[ "$db" != 1 ]]; then
 echo 'Keycloak database missing after pristine Postgres init; no manual creation'
 exit 1
fi
echo 'Keycloak database present after pristine Postgres init, no manual creation'
echo "Starting full demo on native AMD64 with diagnostic prerequisites" 
start=$(date +%s)
set +e
"${c[@]}" up -d --no-build --wait --wait-timeout 300 >"$out/full.log" 2>&1
rc=$?
set -e
echo "Compose status: $rc, elapsed: $(($(date +%s)-start))s"
"${c[@]}" ps -a --format json | jq -cs '[.[]|if type=="array" then .[] else . end|{Service,State,Health,ExitCode}]'
for svc in stoa-gateway stoa-gateway-link stoa-gateway-connect; do
 cid=$("${c[@]}" ps -aq "$svc")
 if [[ -n "$cid" ]]; then docker inspect --format "$svc {{.Config.Image}} {{if .State.Health}}{{.State.Health.Status}}{{end}}" "$cid"; fi
done
ready=$(curl -sS --max-time 7 -o "$out/ready" -w '%{http_code}' http://127.0.0.1:18080/ready 2>/dev/null || true)
echo "Gateway readiness HTTP ${ready:-unreachable}"
"${c[@]}" logs --no-color --tail 800 stoa-gateway > "$out/gateway-redacted-input" 2>&1 || true
python3 - "$out/gateway-redacted-input" <<'PYREASON'
import re,sys
from pathlib import Path
lines=[l for l in Path(sys.argv[1]).read_text(errors='replace').splitlines() if 'Tool policy unavailable; not ready' in l]
reasons=set()
for l in lines:
 for m in re.finditer(r'reason["\]*\s*[:=]\s*["\]*([a-z][a-z0-9_]{2,64})',l):
  reasons.add(m.group(1))
print('Gateway structured policy reasons:', ', '.join(sorted(reasons)) or 'not captured')
PYREASON
"${c[@]}" logs --no-color --tail 200 traffic-seeder > "$out/seeder-input" 2>&1 || true
python3 - "$out/seeder-input" <<'PYSEED'
from pathlib import Path
import sys
s=Path(sys.argv[1]).read_text(errors='replace')
print('Seeder OAuth2 client-grant failure (control-plane-ui):', 'OAuth2 CC token fetch failed for control-plane-ui' in s)
PYSEED
if [[ $ready == 503 ]] && grep -iq 'tool policy unavailable' "$out/ready"; then echo 'Gateway readiness reason: tool policy unavailable'; fi
if (( rc != 0 )); then
  grep -Ei 'unhealthy|failed to start|manifest unknown|no matching manifest|not enough' "$out/full.log" | tail -10 | cut -c1-250 || true
  for svc in keycloak mock-backend promtail alertmanager; do
    "${c[@]}" logs --no-color --tail 200 "$svc" > "$out/$svc.log" 2>&1 || true
    cid=$("${c[@]}" ps -aq "$svc")
    if [[ -n "$cid" ]]; then docker inspect --format '{{json .State.Health}}' "$cid" > "$out/$svc.health" || true; fi
  done
  python3 - "$out" <<'PYDIAG'
import json,re,sys
from pathlib import Path
d=Path(sys.argv[1])
values=[]
for line in Path('.env').read_text().splitlines():
 if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=',line): continue
 k,v=line.split('=',1)
 if re.search(r'PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|CREDENTIAL',k) and v:
  values.append(v.strip('\"\''))
def safe(line):
 for v in sorted(set(values),key=len,reverse=True):
  if v: line=line.replace(v,'[redacted]')
 line=re.sub(r'(?i)(Authorization|password|token|secret|credential)\s*[:=]\s*[^ ,;]+',r'\1=[redacted]',line)
 line=re.sub(r'(?i)https?://[^/\s:@]+:[^/\s@]+@','https://[redacted]@',line)
 line=re.sub(r'[-_A-Za-z0-9=]{40,}','[redacted]',line)
 return line[:300]
for service in ['keycloak','mock-backend','promtail','alertmanager']:
 lines=(d/f'{service}.log').read_text(errors='replace').splitlines()
 print(f'--- {service} classified startup diagnostics')
 matched=[safe(line) for line in lines if re.search(r'(?i)error|exception|denied|invalid|unrecognized|failed|not found|fatal|unsupported',line)]
 for line in list(dict.fromkeys(matched))[-8:]: print(line)
 p=d/f'{service}.health'
 if p.is_file():
  h=json.loads(p.read_text()) or {}
  for row in h.get('Log',[])[-2:]: print('health',row.get('ExitCode'),safe(row.get('Output','').strip().replace('\n',' ')))
PYDIAG
fi
echo "CAB-3005 receipt: native amd64 compose=$rc readiness=${ready:-unreachable} ephemeral_tls=yes"
exit "$rc"
