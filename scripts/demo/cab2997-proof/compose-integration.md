# CAB-2997 Compose integration: status, gap and staged steps

Status: **staged, not default.** `make demo-up` and `demo-up.sh` are unchanged.
The opt-in candidate is `deploy/docker-compose/docker-compose.demo-policy.yml`
plus `compose-seed.psql`. Nothing here has been executed; the coordinator runs
the evidence.

## Gaps that block wiring it into the default entrypoint

1. **Single realm in the Gateway.** `state.rs` uses `keycloak_realm` for the
   service token URL (l.239), JWT validation issuer (l.272) and OAuth
   discovery. The disposable proof used a dedicated `cab2997-proof` realm and
   pointed the whole Gateway at it. In the demo, the Gateway must stay on
   realm `stoa`, so the policy reader client must exist **inside `stoa`**.
2. **Existing Keycloak data cannot be changed by import.** The `stoa` realm is
   mounted from `init/keycloak-realm.json` (base file, out of scope) and
   Keycloak's `--import-realm` skips realms that already exist. A new client
   therefore cannot reach an existing install through a file mount. The safe
   route is an explicit, idempotent `kcadm.sh` step (create client if absent:
   `client-jwt`, service account, `fullScopeAllowed=false`, no roles, exact
   `tenant_id` mapper, `control-plane-api` audience mapper, public RSA
   certificate attribute only). Not written: it cannot be proven from sources
   alone and must be run against a real Keycloak first.
3. **Gateway image.** The pinned `stoa-gateway:0.9.50@sha256:32ad56e4...` lacks
   `STOA_KEYCLOAK_CLIENT_ASSERTION_AUDIENCE` (added in this checkout's
   `config.rs`/`state.rs`). No published digest is known to carry it, and none
   is guessed. The overlay requires `STOA_GATEWAY_POLICY_IMAGE` as an explicit
   `tag@sha256` and fails otherwise. The release must contain this change and
   stay compatible with the base: same STOA_* env names as the overlay,
   `edge-mcp` mode, Redpanda dependency. Check release notes and
   `docker buildx imagetools inspect` before pinning.
4. **Key readability.** Both images run as uid 1000. On Docker Desktop (macOS)
   a 0600 host file is readable. On Linux a 0600 file owned by another uid is
   not. Linux needs a one-shot root init step copying the keys into a named
   volume with `chown 1000:1000` and mode 0600 (as `container.py provision-key`
   does). Not added; treat Linux as unsupported until it is.
5. **Changing `STOA_KEYCLOAK_CLIENT_ID`.** The Gateway also derives its default
   JWT audience from the client ID; `STOA_MCP_AUDIENCE` is set so the explicit
   audience is used. Confirm existing demo MCP tokens carry that audience or
   accept that they will be rejected (today, with no audience set, MCP rejects
   authenticated requests anyway).

## Staged implementation steps

1. Obtain a Gateway release digest containing the opt-in and pin it in
   `STOA_GATEWAY_POLICY_IMAGE`.
2. Generate per-install material in a directory outside the checkout, mode
   0700 with 0600 files:
   - Ed25519 signer and public JWKS with
     `scripts/demo/generate-policy-signing.sh --output-dir <new dir>` (already
     tested). Its output dir holds `policy-signing.pem` and
     `policy-trust.jwks.json`; arrange them as `private/policy-signing.pem`
     and `public/policy-trust.jwks.json`. Only the JWKS is mounted into the
     Gateway.
   - RSA key for `private_key_jwt`: `openssl genpkey -algorithm RSA
     -pkeyopt rsa_keygen_bits:2048` under `umask 077` into `private/reader.pem`;
     derive a DER certificate (`openssl req -new -x509 ... -outform DER`) for
     Keycloak. A small `generate-policy-reader-key.sh` with exclusive create and
     a test mirroring `test_generate_policy_signing.sh` is the next helper to
     add. Never print key material or pass it via env.
3. Create the reader client in realm `stoa` (gap 2) with the certificate only.
4. Seed: pipe `compose-seed.psql` to `docker compose exec -T postgres psql -X
   -v ON_ERROR_STOP=1 -v tenant=... -v server_id=...`. Insert-only, one allow
   for `stoa_tools`, no admin grant, re-runnable.
5. Start with the three `-f` files. Expected: Gateway `/health` 200 and
   `/ready` 200 only when the artifact verifies; with a wrong JWKS `/ready` 503
   and the native tool denied (the proof's negative control).
6. Only after steps 1 to 5 pass on a fresh and an existing install, add the
   overlay to `demo-up.sh` behind an explicit opt-in variable (never silent).

## Invariants held by the candidate

- No auth disabled, no weakened signature, JWT or certificate checks.
- Only public JWKS reaches the Gateway; private keys are Compose secrets, not
  env vars, not logs, not git.
- Every required input uses `${VAR:?}`: no silent fallback or fake readiness.
- Seed only inserts; one permission; nothing for other tools or admin.
- No new published ports; no Postgres or Keycloak volume modified.

## Rollback

Drop the third `-f` file and recreate `stoa-gateway` and `control-plane-api`;
the default image and env return. Delete the `STOA_POLICY_DIR` material.
Seeded rows and the Keycloak client are inert; remove them by id
(`DELETE ... WHERE id/server_id = <uuid>`, client via `kcadm.sh delete`) only
if desired.

## Verification still needed (coordinator)

- `docker compose ... config` with and without the third file: missing vars
  must fail, and the default config must be unchanged.
- A release containing the opt-in exists; digest verified, not guessed.
- kcadm client creation is idempotent and yields tokens matching `probe.py`
  expectations (`aud`, `tenant_id`, no roles, no admin).
- Seed twice against an initialized DB: the second run inserts 0 rows. Column
  names come from `seed.psql`; confirm against the real schema.
- Linux uid behavior for secret files (gap 4).
- Full positive and negative run on a real `make demo-up` stack.
