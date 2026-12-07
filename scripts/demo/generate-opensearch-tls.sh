#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set +x
set -euo pipefail
umask 077

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
config_dir="$repo_root/deploy/docker-compose/config"
opensearch_dir="$config_dir/opensearch"
cert_dir="$opensearch_dir/certs"

fail() {
    printf 'OpenSearch demo TLS: %s\n' "$1" >&2
    exit 1
}

validate_certs() {
    local file
    [[ -d $cert_dir && ! -L $cert_dir ]] || fail "Expected a real directory at $cert_dir."
    for file in root-ca.pem esnode.pem esnode-key.pem kirk.pem kirk-key.pem; do
        [[ ! -L $cert_dir/$file && -f $cert_dir/$file && -s $cert_dir/$file && -r $cert_dir/$file ]] ||
            fail "Expected a non-empty, readable regular file at $cert_dir/$file (no symlinks). Check the existing TLS set."
        case $file in
            *-key.pem) openssl pkey -in "$cert_dir/$file" -passin pass: -noout ;;
            *) openssl x509 -in "$cert_dir/$file" -noout ;;
        esac >/dev/null 2>&1 || fail "Could not read TLS material at $cert_dir/$file. Check the existing TLS set."
    done
}

for dir in "$config_dir" "$opensearch_dir"; do
    [[ -d $dir && ! -L $dir ]] || fail "Expected a real directory at $dir."
done
command -v openssl >/dev/null 2>&1 || fail 'OpenSSL is required to prepare the demo certificates.'

if [[ -e $cert_dir || -L $cert_dir ]]; then
    validate_certs
    exit 0
fi

staging=$(mktemp -d "$opensearch_dir/.stoa-demo-tls.XXXXXXXX") || fail 'Could not create a private staging directory.'
trap 'rm -rf -- "$staging"' EXIT
trap 'exit 1' HUP INT TERM
staged_certs="$staging/certs"
mkdir -- "$staged_certs"

# Use a config file for extensions on both OpenSSL and LibreSSL.
cat > "$staging/extensions.pem" <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[node]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:opensearch,DNS:localhost,DNS:node.example.com,IP:127.0.0.1
[admin]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF

generate_leaf() {
    local name=$1 subject=$2 profile=$3 serial=$4
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$staged_certs/$name-key.pem" &&
        openssl req -new -sha256 -config "$staging/extensions.pem" -subj "$subject" \
            -key "$staged_certs/$name-key.pem" -out "$staging/$name-request.pem" &&
        openssl x509 -req -sha256 -days 365 -set_serial "$serial" \
            -in "$staging/$name-request.pem" -CA "$staged_certs/root-ca.pem" -CAkey "$staging/ca-key.pem" \
            -extfile "$staging/extensions.pem" -extensions "$profile" -out "$staged_certs/$name.pem"
}

if ! {
    openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 366 \
        -config "$staging/extensions.pem" -extensions ca -subj '/CN=STOA Demo OpenSearch CA' \
        -keyout "$staging/ca-key.pem" -out "$staged_certs/root-ca.pem" &&
        generate_leaf esnode '/C=DE/L=Test/O=Test/OU=SSL/CN=node.example.com' node 1 &&
        generate_leaf kirk '/C=de/L=test/O=client/OU=client/CN=kirk' admin 2
} >/dev/null 2>&1; then
    fail 'OpenSSL could not generate the demo certificates.'
fi
rm -- "$staging/ca-key.pem"

# The host directory is private. Individual read-only file mounts must be readable by the container UID.
chmod 0644 "$staged_certs/"*.pem
# Publishing into the parent keeps the existing certs directory intact if another run creates it first.
mv -n -- "$staged_certs" "$opensearch_dir" || fail "Could not install demo TLS material at $cert_dir."
validate_certs
