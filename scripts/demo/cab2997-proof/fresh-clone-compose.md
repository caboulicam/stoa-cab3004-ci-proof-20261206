# CAB-2997 fresh-clone Compose proof

The opt-in targets `cab2997-loopback` through Compose. Its dependencies bring
up Keycloak, the Control Plane API, the native Gateway, Console, Portal, and
their supporting services. The disposable subset has 12 services and uses
the real signed policy path. For a fresh project it supersedes the steps in
[compose-integration.md](compose-integration.md).

```bash
STOA_CAB2997_COMPOSE_PROOF=1 \
STOA_GATEWAY_POLICY_IMAGE=stoa-gateway:cab2997-qa \
make demo-up
```

The image name here is an example of a local runner tag. Supply a preloaded
full `sha256:<image-id>` or explicit local tag. The runner resolves the
reference on the selected engine and passes the full immutable image ID to
Compose. The image must run on that engine, start the real Gateway as
UID/GID 1000, and contain the checkout's
`STOA_KEYCLOAK_CLIENT_ASSERTION_AUDIENCE` change. There is no inferred
release or digest for this candidate.

Use a native ARM64 Docker Engine 28+ on a local Unix socket and Compose
2.24.4+ available to the Docker CLI with an empty client configuration.
Preload the Linux ARM64 images referenced by the three Compose files,
including the pinned Control Plane API 1.19.0, Console and Portal child
manifests and the stock nginx image pinned by the test overlay. The runner
uses `--pull never --no-build` and inspects the actual image of each of the
12 containers, including the completed setup jobs, for `linux/arm64`.
Use Python 3 and an Ed25519-capable OpenSSL
(`OPENSSL=/absolute/path/to/openssl` can select it for signing and verification).

Each invocation uses a newly generated Compose project and a private
temporary directory outside the checkout. The stock PostgreSQL initialization
runs with its expected user and database names. The seed waits for Alembic,
and the API waits for both the seed and the key copy. The Gateway starts
after the API health check. Keycloak imports a temporary copy of the stock
`stoa` realm with two additional RSA certificate-backed service clients. All
stock realm entries, substitutions, browser clients and other import mounts
stay in place. The proof clients have no role assignments. The invoker
requests only the stock `stoa:read` scope. Runtime material is generated
locally and the stock demo's checkout-local `.env` and TLS setup are untouched.

The API reads its private Ed25519 signer from its own read-only volume. The
Gateway mounts a separate read-only volume for its private RSA reader key and
a read-only bind mount for the public JWKS. The private container key files
are owned by UID/GID 1000 and have mode 0600. The invoker key and the token
used across both phases stay in the private temporary directory.

The application and data services attach only to the project’s internal
Docker bridge. The key copy job has networking disabled. Only the test
proxy also joins a dedicated ordinary bridge, which lets Docker Desktop
publish its five ephemeral host ports on `127.0.0.1`. Its listeners map to
`keycloak:8080`, `control-plane-api:8000`, `stoa-gateway:8080`,
`control-plane-ui:8080`, and `portal:8080`. nginx forwards the public Host
header and resolves those fixed service names through Docker DNS
(`127.0.0.11`) on demand. Proxy access logs are disabled and HTTP error
logs are discarded.

Compose waits for Keycloak, the API, Console and Portal to be healthy, for
the Gateway to start, and for nginx to reach Keycloak through its listener.
Before the policy requests, the runner inspects both Docker's configured
and effective port bindings. It requires exactly the five expected IPv4
loopback bindings on the proxy and no host bindings on the other containers.

A passing run verifies the public Keycloak issuer and role-free JWTs, checks
that an unauthenticated artifact request returns 401, and verifies the real
API's compact JWS against the generated public trust key and seeded server
UUID. The Gateway obtains the policy with an assertion addressed to the
public token endpoint and sent to the internal token endpoint. The MCP probe
requires Gateway health and readiness, a successful native `stoa_tools`
list, and a tenant-policy 403 for `stoa_catalog` mapped to the same server.

After that call succeeds, the runner generates a distinct Ed25519 public key
under the original `kid`. It recreates only `stoa-gateway` with
`--no-deps --force-recreate --pull never --no-build`, using the same immutable
image and changing only the JWKS bind source. It checks that all other
container IDs match, that the API and proxy remain running with their
original start times, and that both Gateway containers use the expected image,
read-only reader volume, and phase-specific read-only JWKS. The same proxy
listener reaches the replacement Gateway through Docker DNS.

The runner requires the replacement Gateway's structured startup warning
with the reason `artifact signature does not verify` for `cab2997-proof`
before sending any HTTP request to the replacement. It then requires
`/health` 200 and `/ready` 503 with the exact body
`NOT READY: tool policy unavailable`. With the same role-free token, MCP
must list zero tools and reject the identical `stoa_tools` call with the
tenant-policy 403. The runner prints fixed evidence markers. It processes
the replacement container's logs without printing or exporting the records.

The proof removes its project, volumes, and temporary directory on success,
failure, or a handled HUP, INT, or TERM. Compose startup and recreation are
allowed to finish before cleanup begins. Cleanup is protected from repeated
signals. If cleanup fails, use the printed
`com.docker.compose.project` label to identify the disposable resources on
the selected engine. Run the entire opt-in again for a fresh attempt.

Offline checks run `config --quiet` and compare the full positive and negative
subset models using a standalone Compose binary pointed at a nonexistent
Unix socket. The fixture tests also check the nginx directive syntax and
the five fixed routes with static assertions. Live startup, host forwarding
and Gateway replacement are checked by the runner on the ARM64 engine.

```bash
CAB2997_COMPOSE_BIN=/absolute/path/to/docker-compose \
python3 -B scripts/demo/cab2997-proof/test_compose_fixture.py
bash scripts/demo/tests/test_demo_up.sh
```

Wider demo coverage can use a separate opt-in with an explicit service
allowlist, disposable TLS and volumes, and an internal bridge. Reset host
ports for internal-only services and allocate unique IPv4 loopback ports for
every remaining publish. Exclude both the traffic seeder and the stock
`seed` profile, and keep the Gateway swap scoped to `stoa-gateway --no-deps`.
Before adding Promtail, give it project-scoped log input in place of its
host-wide Docker mounts. Before adding OpenSearch, validate its OIDC path
over the isolated network and remove the host-gateway mapping. Review
the allowlist and its dependency graph before startup, keeping the existing
authentication and authorization checks.
