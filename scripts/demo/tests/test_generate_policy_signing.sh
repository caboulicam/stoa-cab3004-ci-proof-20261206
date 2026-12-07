#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set +x
set -euo pipefail
umask 077

generator="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)/generate-policy-signing.sh"
temporary=$(mktemp -d "$(cd /tmp && pwd -P)/stoa-policy-test.XXXXXXXX")
trap 'rm -rf -- "$temporary"' EXIT
first="$temporary/first/signer"
second="$temporary/second/signer"
ssl=${OPENSSL:-openssl}
pem=policy-signing.pem
jwks=policy-trust.jwks.json
log="$temporary/diagnostics"
mkdir -- "${first%/*}" "${second%/*}"

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

reject() {
    local stdout
    if stdout=$("$generator" --output-dir "$1" 2>>"$log"); then
        fail "$2"
    fi
    [[ -z $stdout ]] || fail 'Refused bootstrap produced stdout'
}

assert_mode() {
    local mode
    mode=$(stat -c '%a' "$1" 2>/dev/null) || mode=$(stat -f '%Lp' "$1")
    [[ $mode == "$2" ]] || fail "Expected mode $2"
}

# Verify signatures against keys reconstructed from the JWKS, independently
# of the generator's check that the PEM and JWKS match.
public_der() {
    python3 -I - "$1/$jwks" "$2" "$3" <<'PY'
import base64
import json
import re
import sys
from pathlib import Path

jwks_path, output_path, kid = sys.argv[1:]
assert re.fullmatch(r"cp-policy-[0-9]{4}(0[1-9]|1[0-2])-1", kid)
(key,) = json.loads(Path(jwks_path).read_text())["keys"]
assert key == dict(kid=kid, kty="OKP", crv="Ed25519", alg="EdDSA", x=key["x"])
raw = base64.urlsafe_b64decode(key["x"] + "=")
assert len(raw) == 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == key["x"]
Path(output_path).write_bytes(bytes.fromhex("302a300506032b6570032100") + raw)
PY
}

kid=$("$generator" --output-dir "$first" 2>>"$log") || fail 'First bootstrap failed'
other_kid=$("$generator" --output-dir "$second" 2>>"$log") || fail 'Second bootstrap failed'
for directory in "$first" "$second"; do
    assert_mode "$directory" 700
    assert_mode "$directory/$pem" 600
    assert_mode "$directory/$jwks" 600
    grep -qx -- '-----BEGIN PRIVATE KEY-----' "$directory/$pem" || fail 'Expected PKCS#8 PEM'
done
public_der "$first" "$temporary/first.der" "$kid"
public_der "$second" "$temporary/second.der" "$other_kid"
first_fingerprint=$("$ssl" dgst -sha256 -r <"$temporary/first.der")
second_fingerprint=$("$ssl" dgst -sha256 -r <"$temporary/second.der")
[[ $first_fingerprint != "$second_fingerprint" ]] || fail 'Installations must have distinct fingerprints'

printf 'CAB-2997 demo signature check\n' >"$temporary/message"
"$ssl" pkeyutl -sign -rawin -inkey "$first/$pem" -in "$temporary/message" \
    -out "$temporary/signature" >>"$log" 2>&1 || fail 'Signing failed'
verify() {
    "$ssl" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$1" \
        -in "$temporary/message" -sigfile "$temporary/signature" >>"$log" 2>&1
}
verify "$temporary/first.der" || fail 'Matching JWKS did not verify signature'
if verify "$temporary/second.der"; then
    fail 'Unrelated JWKS verified signature'
fi

cp -- "$first/$pem" "$temporary/original.pem"
cp -- "$first/$jwks" "$temporary/original.json"
[[ $("$generator" --output-dir "$first" 2>>"$log") == "$kid" ]] || fail 'Restart changed the kid'
cmp -s "$first/$pem" "$temporary/original.pem" || fail 'Restart changed the signer'
cmp -s "$first/$jwks" "$temporary/original.json" || fail 'Restart changed the trust set'

# Keep the first installation's kid while swapping only the public key.
python3 -I - "$first/$jwks" "$second/$jwks" <<'PY'
import json
import sys
from pathlib import Path

first, second = map(Path, sys.argv[1:])
jwks = json.loads(first.read_text())
jwks["keys"][0]["x"] = json.loads(second.read_text())["keys"][0]["x"]
first.write_text(json.dumps(jwks))
PY
cp -- "$first/$jwks" "$temporary/mismatched.json"
reject "$first" 'Mismatched pair was accepted'
cmp -s "$first/$pem" "$temporary/original.pem" || fail 'Rejection changed the signer'
cmp -s "$first/$jwks" "$temporary/mismatched.json" || fail 'Rejection changed the mismatched JWKS'
rm -- "$first/$jwks"
reject "$first" 'Partial pair was accepted'
[[ ! -e $first/$jwks ]] || fail 'Partial pair was overwritten'
ln -s -- "$temporary/original.json" "$first/$jwks"
reject "$first" 'Symlinked JWKS was accepted'
[[ -L $first/$jwks ]] || fail 'Symlinked JWKS was overwritten'
ln -s -- "$second" "$temporary/linked-output"
reject "$temporary/linked-output" 'Symlinked output directory was accepted'
ln -s -- "${second%/*}" "$temporary/linked-parent"
reject "$temporary/linked-parent/signer" 'Symlinked parent was accepted'
reject 'relative/output' 'Relative output path was accepted'
mkdir "$temporary/empty"
reject "$temporary/empty" 'Empty output directory was accepted'
[[ -z $(ls -A "$temporary/empty") ]] || fail 'Empty output directory was overwritten'

if OPENSSL=false "$generator" --output-dir "$temporary/failed" >>"$log" 2>&1; then
    fail 'Bootstrap succeeded with a failed OpenSSL command'
fi
[[ ! -e $temporary/failed ]] || fail 'Failed generation installed an output directory'

race="$temporary/concurrent signer"
"$generator" --output-dir "$race" >"$temporary/one.kid" 2>>"$log" &
one=$!
"$generator" --output-dir "$race" >"$temporary/two.kid" 2>>"$log" &
two=$!
wait "$one" || fail 'First concurrent bootstrap failed'
wait "$two" || fail 'Second concurrent bootstrap failed'
cmp -s "$temporary/one.kid" "$temporary/two.kid" || fail 'Concurrent bootstraps returned different kids'
[[ $("$generator" --output-dir "$race" 2>>"$log") == "$(<"$temporary/one.kid")" ]] ||
    fail 'Concurrent bootstrap left an invalid installation'

[[ -z $(find "$temporary" -name '.policy-signing.*' -print) ]] || fail 'Staging directory leaked'
printf 'PASS: demo policy signing regression checks\n'
