# Optional 29-service native AMD64 Compose validation

**Prepared and checked offline. The native AMD64 run is pending.**
The full opt-in requires the exact 29-service stock `demo` model, the two
policy jobs and the loopback proxy. It fails on missing or extra services,
a missing preload, a non-AMD64 image, an unsuccessful init job or an
unhealthy long-running service. The traffic seeder has no Compose health
endpoint and is reported as a running process. The optional `seed`,
`monitoring-oidc`, `vault` and `federation` profiles are outside the 29-service
baseline. Use the existing [12-service proof](fresh-clone-compose.md) for
the smaller run.

## Coordinator run

Use this public test clone, a native Linux AMD64 Docker Engine 28+ on a
local Unix socket, Compose 2.24.4+ available to the empty Docker client
configuration, Python 3.10+ and an Ed25519-capable OpenSSL. The engine
needs enough resources for the stock OpenSearch stack and
`vm.max_map_count >= 262144`. The proof script leaves host settings alone.
The scratch workflow checks that limit on its GitHub-hosted Ubuntu runner
and raises it only if needed. The checkout needs the same
CAB-2997-compatible inputs as the subset, including the demo PostgreSQL init
and the loopback nginx config.

Preload the references below and the same local CAB-2997 Gateway image
used by the subset. The Gateway image needs the public assertion audience
support and the native `/app/stoa-gateway healthcheck` command. Check preloads
with `docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' REF`
on the selected engine. Each exact reference must resolve to one full image
ID and report `linux/amd64`. Preload acquisition is separate from the test.
No registry credentials are required by the runner.

Set `DOCKER_HOST` to the authorized local Unix socket, or select the existing
local Docker context. Run once from the clone root with the preloaded
Gateway image ID or local tag:

```bash
STOA_CAB2997_COMPOSE_PROOF=1 \
STOA_CAB2997_COMPOSE_FULL=1 \
STOA_GATEWAY_POLICY_IMAGE="$gateway_image" \
make demo-up
```

The runner uses one fresh Compose project and one full `up --wait` with
`--pull never --no-build`. It checks actual image IDs and architecture for
all 32 services, including the exited jobs. It also checks the effective
internal bridge and confirms that the only host bindings are the existing
proof proxy's five ephemeral IPv4 loopback ports. If startup fails, it
prints service names, process states, exit codes and health only, and tears
down the project. The run always removes its named volumes and private
temporary fixtures. If cleanup reports failure, use its emitted project or
dependency-source label on the same local engine.

The positive phase uses the existing role-free identities, unsigned-request
401, signed artifact verification, and allowed and denied native MCP tools.
The negative phase recreates only `stoa-gateway` with the original image and
a different trust file, checks the exact startup signature rejection and
readiness failure, and repeats MCP with the same role-free invoker token.
All other 31 containers must retain their identities and start times. Both
phases use the test proxy, which resolves the replaced Gateway through
Docker DNS. The stock nginx proxy's routes are outside the policy checks.

## Images and differences from the launch baseline

The prior `ci3005.oodoRQ` overlay and its ARM proof script define the
29-service inventory. The API (1.19.0), Console and Portal reuse the CAB-3004
public AMD64 child manifests from the verified subset in place of the launch
API 1.17.7, Console 1.13.8 and Portal 1.6.4. The link and connect Gateways use
the published CAB-3004 multiarch index and its native health command. The
scratch workflow builds the primary Gateway from the checked-out corrected
source and passes its local image ID to the proof. Data Prepper keeps the
2.14.0 index from the ARM64 PASS. OpenSearch and Dashboards use their
official 2.11.0 indexes.

The scratch workflow preloads all 18 references below for Linux AMD64.
Preflight and runtime verify the resulting image IDs and architecture.

```text
docker.redpanda.com/redpandadata/redpanda:v24.1.1@sha256:3387a7ac6b2307129032562bf957653de13373a2748f82de7ab588a39d50b88d
ghcr.io/caboulicam/stoa-cab3004-ci-proof-20261206/control-plane-api@sha256:318bf9611525d066cdff92b40277a88c3e0e653f153a7e9f9e4e4374a932dfa2
ghcr.io/caboulicam/stoa-cab3004-ci-proof-20261206/control-plane-ui@sha256:57f70a9f990afeefaf214bf92ec46c3a2f83a713cbceadfd9fe0f6ed633f110d
ghcr.io/caboulicam/stoa-cab3004-ci-proof-20261206/portal@sha256:a543846ec16539bdbe90611182c919e8610e999fa316161f20e74aaacd5eb46e
ghcr.io/caboulicam/stoa-cab3004-ci-proof-20261206/stoa-gateway@sha256:9586de18ff67c23864b1fc79f12be35d36d3e1931e058fc13837392fdd4a744f
grafana/grafana:10.2.2@sha256:e3e9c2b5776fe3657f4954dfa91579224f98a0316f51d431989b15425e95530f
grafana/loki:2.9.3@sha256:eb92f1a439171542fd718f929fad38c917b3cad15ec830ba4742e2ba5ab03313
grafana/promtail:2.9.3@sha256:b338a29de45ef8ffa96f882f3a36306b1e61262b2a560ff523e0e2633cccbbc4
grafana/tempo:2.3.1@sha256:1c6fb7c74831474f82c9bde218c84b61e5269b676e6505e7dc3c1862dae9b5cc
nginx:1.25-alpine@sha256:516475cc129da42866742567714ddc681e5eed7b9ee0b9e9c015e464b4221a00
opensearchproject/data-prepper:2.14.0@sha256:d9f44eec35ae19d967eaa0baf7dd21b7e29afa573ea302aaf818fcb2b9a0424e
opensearchproject/opensearch-dashboards:2.11.0@sha256:71355fc2e4dd0b37107971ea632cd280a62364f5f81e6772986380b4acd3ccc6
opensearchproject/opensearch:2.11.0@sha256:2f49c399988df5c9a3b25a05ec78ea75ac4b39ae76e1d2609f94a653224bb24b
postgres:15-alpine@sha256:aae6554de426ae1990f1a939ff183a0299146cf7142a6f4c379c3357af9cc2d8
prom/alertmanager:v0.27.0@sha256:e13b6ed5cb929eeaee733479dce55e10eb3bc2e9c4586c705a4e8da41e5eacf5
prom/prometheus:v2.48.0@sha256:b440bc0e8aa5bab44a782952c09516b6a50f9d7b2325c1ffafac7bc833298e2e
python:3.11-slim@sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79
quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3
```

## Isolation and evidence boundaries

- All stock services use the internal bridge. OpenSearch security
  initialization runs without networking. OpenSearch and Dashboards have
  no host-gateway entries. The existing TLS helper runs from a private
  temporary layout and its certificates are mounted read-only. Checkout
  `.env` and TLS files are outside this run.
- Prometheus keeps the stock local targets and drops the staging scrape.
  Alertmanager uses the local discard receiver with clustering disabled.
  Grafana and Tempo reporting are disabled and Loki already disables it.
  The API retains the subset's disabled chat and remote integrations.
- Promtail replaces host Docker access with one project-owned fixture record
  and pushes it to the real Loki. The runner requires the record to be
  queryable. Data Prepper must report the actual OTLP pipeline in `/list`.
  This run does not separately prove OTLP indexing or browser OIDC flows.
- The traffic seeder keeps its stock image, original routes, workload,
  OAuth and PKCE code. Only its online dependency installation is replaced.
  Before Compose starts, two never-started source containers supply real
  curl and its allowlisted AMD64 musl libraries from the stock nginx image,
  plus requests and its pure Python dependencies from the pinned API image.
  The runner removes the source containers before startup and verifies that
  curl runs and requests imports in the seeder. The seeder uses the same
  run-local admin token as the primary and connect Gateway route bootstrap.
  The policy probes use only the role-free clients. Seeder process status
  does not establish successful route registration, token minting, PKCE or
  traffic success rates.

## Offline validation

These tests use Compose as a standalone parser with a nonexistent Unix
socket. They check exact service inventory, image pins, network containment,
stock seeder inputs, generated TLS and both rendered trust phases.

```bash
CAB2997_COMPOSE_BIN=/absolute/path/to/docker-compose \
python3 -B -m unittest discover -s scripts/demo/cab2997-proof -p 'test_*.py' -v
bash scripts/demo/tests/test_demo_up.sh
```
