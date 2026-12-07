swap_jwks() {
    local variant=$1 foreign=$2 volume project service_image public_jwks trust_file gateway_id
    project="stoa-stab-$suffix-$variant"
    gateway_id=$(compose "$variant" ps -q stoa-gateway)
    [[ -n "$gateway_id" ]]
    volume=$("${dock[@]}" inspect --format '{{range .Mounts}}{{if eq .Destination "/run/stoa-policy"}}{{.Name}}{{end}}{{end}}' "$gateway_id")
    [[ $volume == "${project}_demo-policy-gateway" ]]
    [[ $("${dock[@]}" volume inspect --format '{{index .Labels "com.docker.compose.project"}}' "$volume") == "$project" ]]
    service_image=$("${dock[@]}" inspect --format '{{.Image}}' "$(compose "$variant" ps -q control-plane-api)")
    public_jwks=$(cat "$run/$foreign/trust-file")
    trust_file=$(cat "$run/$variant/trust-target")
    [[ $trust_file == /run/stoa-policy/policy-trust.jwks.json ]]
    compose "$variant" stop stoa-gateway >&2
    "${dock[@]}" run --rm -i --pull never --network none --platform "linux/$arch" --user 0:0 \
        --mount "type=volume,source=$volume,target=/run/stoa-policy" \
        --mount "type=bind,source=$public_jwks,target=/incoming.jwks.json,readonly" \
        --entrypoint python "$service_image" - <<'PY_SWAP'
import hashlib
import json
import os
from pathlib import Path
import tempfile

public_jwks = Path('/run/stoa-policy/policy-trust.jwks.json')
prior = public_jwks.read_bytes()
replacement = Path('/incoming.jwks.json').read_bytes()
for payload in (prior, replacement):
    record = json.loads(payload)
    key, = record['keys']
    assert set(key) == {'kty', 'crv', 'alg', 'kid', 'x'} and key['crv'] == 'Ed25519'
assert json.loads(prior)['keys'][0]['x'] != json.loads(replacement)['keys'][0]['x']
info = public_jwks.stat()
with tempfile.NamedTemporaryFile(dir=public_jwks.parent, delete=False) as staged:
    staged.write(replacement)
    staged.flush()
    os.fchown(staged.fileno(), info.st_uid, info.st_gid)
    os.fchmod(staged.fileno(), info.st_mode & 0o777)
os.replace(staged.name, public_jwks)
assert public_jwks.read_bytes() == replacement
print(f'Foreign public JWKS in the disposable gateway volume: sha256:{hashlib.sha256(replacement).hexdigest()}')
PY_SWAP
    compose "$variant" up --no-build -d --force-recreate --no-deps --wait stoa-gateway
}
