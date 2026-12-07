#!/usr/bin/env bash
# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

demo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
trap 'printf "OpenSearch demo TLS regression failed at line %s\n" "$LINENO" >&2' ERR
helper="$fixture/scripts/demo/generate-opensearch-tls.sh"
opensearch_dir="$fixture/deploy/docker-compose/config/opensearch"
cert_dir="$opensearch_dir/certs"
mkdir -p "${helper%/*}" "$opensearch_dir" "$fixture/bin"
cp "$demo_dir/generate-opensearch-tls.sh" "$helper"

expect_failure() {
    if "$helper" > "$fixture/output" 2>&1; then
        printf 'OpenSearch demo TLS unexpectedly accepted %s\n' "$1" >&2
        return 1
    fi
    grep -Fq "$1" "$fixture/output"
}

export REAL_OPENSSL
REAL_OPENSSL=$(command -v openssl)
cat > "$fixture/bin/openssl" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == genpkey ]]; then
    exit 1
fi
exec "$REAL_OPENSSL" "$@"
EOF
chmod +x "$fixture/bin/openssl"
PATH="$fixture/bin:$PATH" expect_failure 'OpenSSL could not generate'
[[ -z $(find "$opensearch_dir" -mindepth 1) ]]

"$helper" > "$fixture/output" 2>&1
[[ ! -s $fixture/output ]]
[[ $(find "$opensearch_dir" -mindepth 1 -maxdepth 1) == "$cert_dir" ]]
expected_files=$(printf '%s\n' "$cert_dir/"{esnode-key,esnode,kirk-key,kirk,root-ca}.pem | LC_ALL=C sort)
[[ $(find "$cert_dir" -mindepth 1 -maxdepth 1 | LC_ALL=C sort) == "$expected_files" ]]
[[ $(find "$cert_dir" -prune -type d -perm 0700) == "$cert_dir" ]]
[[ $(find "$cert_dir" -type f ! -perm 0644) == '' ]]

node_cert="$cert_dir/esnode.pem"
admin_cert="$cert_dir/kirk.pem"
openssl verify -purpose sslserver -CAfile "$cert_dir/root-ca.pem" "$node_cert" >/dev/null
openssl verify -purpose sslclient -CAfile "$cert_dir/root-ca.pem" "$node_cert" "$admin_cert" >/dev/null
node_subject=$(openssl x509 -in "$node_cert" -noout -subject -nameopt RFC2253)
admin_subject=$(openssl x509 -in "$admin_cert" -noout -subject -nameopt RFC2253)
[[ $node_subject == *'CN=node.example.com,OU=SSL,O=Test,L=Test,C=DE' ]]
[[ $admin_subject == *'CN=kirk,OU=client,O=client,L=test,C=de' ]]
openssl x509 -in "$node_cert" -noout -text > "$fixture/node-info"
for san in DNS:opensearch DNS:localhost DNS:node.example.com 'IP Address:127.0.0.1'; do
    grep -Fq "$san" "$fixture/node-info"
done
for name in esnode kirk; do
    grep -Fxq -- '-----BEGIN PRIVATE KEY-----' "$cert_dir/$name-key.pem"
    openssl pkey -in "$cert_dir/$name-key.pem" -pubout > "$fixture/public-key"
    openssl x509 -in "$cert_dir/$name.pem" -noout -pubkey | cmp -s - "$fixture/public-key"
done

mv "$cert_dir" "$fixture/saved-certs"
ln -s "$fixture/saved-certs" "$cert_dir"
expect_failure 'Expected a real directory'
[[ -L $cert_dir ]]
unlink "$cert_dir"
ln -s "$fixture/missing" "$cert_dir"
expect_failure 'Expected a real directory'
[[ -L $cert_dir ]]
unlink "$cert_dir"
cp -R "$fixture/saved-certs" "$cert_dir"

file="$cert_dir/esnode-key.pem"
unlink "$file"
ln -s "$fixture/saved-certs/esnode-key.pem" "$file"
expect_failure 'no symlinks'
[[ -L $file ]]
unlink "$file"
mkdir "$file"
expect_failure 'regular file'
[[ -d $file ]]
rmdir "$file"
mkfifo "$file"
expect_failure 'regular file'
[[ -p $file ]]
unlink "$file"
touch "$file"
expect_failure 'non-empty'
[[ ! -s $file ]]
printf 'incomplete PEM\n' > "$file"
expect_failure 'Could not read TLS material'
grep -Fxq 'incomplete PEM' "$file"
cp "$fixture/saved-certs/esnode-key.pem" "$file"
"$helper"
diff -qr "$fixture/saved-certs" "$cert_dir"
printf 'OpenSearch demo TLS regression passed\n'
