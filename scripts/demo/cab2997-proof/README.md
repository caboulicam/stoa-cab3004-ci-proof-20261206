# CAB-2997 local signed-policy proof

For the `make demo-up` path, see the [12-service Compose proof](fresh-clone-compose.md)
and the [optional 29-service native validation](full-native-compose.md).

Run from a Mac with Python 3, OpenSSL, and a local Unix-socket Docker Engine
28 or newer. Load the digest-pinned images listed in the script into the
selected engine before running. The harness uses the PostgreSQL and Keycloak
images from the base Compose file and the API image from the demo overlay.

```bash
scripts/demo/cab2997-local-proof.sh --gateway /absolute/path/to/patched/stoa-gateway
```

The native Gateway binary must support `STOA_KEYCLOAK_CLIENT_ASSERTION_AUDIENCE`.
The pinned API image generates the disposable Ed25519 key by default. To use
a local key helper, pass `--signing-key-helper /absolute/path/to/helper`.
The helper takes no arguments and emits a fresh, unencrypted PKCS#8 Ed25519
PEM on stdout. If the helper has a different interface, pass a wrapper that
adapts it. The API always signs the artifact itself.

Each run allocates three IPv4 loopback ports and uses a unique, labeled Docker
bridge and named volumes. Only Keycloak and the Control Plane API publish
Docker ports. The native Gateway binds IPv4 loopback. PostgreSQL uses
separate databases and login roles for Keycloak and the API. After the
pinned API applies Alembic migrations, the disposable PostgreSQL administrator
inserts the tenant, catalog server, and single allow. Both Gateway runs pick
up that policy through the authenticated API.

The Keycloak test uses the same backchannel token endpoint for the internal
audience rejection, wrong RSA rejection and public audience success.
The two service identities have different RSA keys and exact resource
audiences. The MCP client requests only `stoa:read`. The two Gateway runs
have separate working directories and the same MCP identity and server
mapping. The only allowed tool is the native, read-only `stoa_tools` catalog.
A separate non-admin tool, `stoa_catalog`, must be denied by policy. Their public trust sets use the same key ID with different
Ed25519 public keys. A successful negative control must report a signature
failure, stay healthy, remain unready, and reject the previously allowed
native tool.

The script reports stage and status, keeps service and command logs in the
private temporary directory, and removes that directory and the labeled
Docker resources on normal exit, failure, and handled signals. If cleanup
fails, the script returns an error and reports the run label.

For offline checks that never invoke Docker or start the Gateway, run

```bash
bash -n scripts/demo/cab2997-local-proof.sh
scripts/demo/cab2997-local-proof.sh --self-test
```
