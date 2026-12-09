# Deployment

**Audience:** operators running this in production. **Covers:** what exists today.

The container images are environment-agnostic and are the same artifacts you run
locally. Configuration comes entirely from the environment — see
[Configuration](configuration.md).

## Typical flow

1. Build and push the `backend` and `frontend` images to your registry (e.g. ACR).
   Your local `docker compose up` builds these same images; production does not use
   the compose file itself.
2. Deploy the images with your platform (e.g. Kubernetes), injecting configuration:
   - non-secret values (`APP_ENV=production`, `AUTH_MODE`, URLs, flags) via a ConfigMap
   - secret values (`RESOURCE_SECRET_KEY`, `DATABASE_URL` or DB password,
     `ENTRA_CLIENT_SECRET`, bootstrap admin password) via a Secret
3. Point `DATABASE_URL` at your managed/external Postgres with `sslmode=require`.
   Do not run the demo Postgres container in production.
4. Set `AUTO_MIGRATE=true` so schema migrations run on startup, and leave
   `SEED_ON_START` / `RESET_DB_ON_START` at `false`. The app refuses to start
   with either of them unless `APP_ENV=development`.
5. Provide `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` so the first admin
   is created automatically on the initial deploy — no manual database access needed.

## Hardening (optional but recommended on Azure)

- **KEK in Key Vault.** Set `KEK_PROVIDER=azure_key_vault` with `KEK_VAULT_URL` /
  `KEK_KEY_NAME` so the key-encryption key lives in Key Vault instead of being
  derived from `RESOURCE_SECRET_KEY`. Create the key as RSA 3072 or 4096 and
  grant the backend's identity `wrapKey` / `unwrapKey` ("Key Vault Crypto
  User") on it. A dump plus the app's env then decrypts nothing without live,
  auditable Key Vault access.
- **Replacing the KEK with a new version.** To rotate the key, or to move from
  RSA 2048 to a larger size, create a new version of the same key in Key Vault
  (same name; nothing in the workspace is reconfigured). New secrets use it at
  once. Secrets stored earlier are moved to it at the next backend start: each
  data key is unwrapped with the version that wrapped it and wrapped again with
  the current one, and the secret values themselves are not touched. The log
  says `key vault KEK: wrapping with key version …` and how many stored secrets
  and settings were moved. Keep the old version enabled until one start has
  completed after the new version was created; after that nothing depends on
  it and it can be disabled. Personal secrets are not involved, their keys are
  sealed to the owner's vault.
- **Workload identity for reads.** On AKS, give the backend a workload identity
  (federated credential) that holds the Graph and Key Vault read permissions,
  and enable the "reader uses ambient identity" toggle in Administration. The
  Entra client secret then serves only Microsoft sign-in, and no vault-capable
  secret is stored in the database. The KEK unwrap uses the same identity.
- **Key Vault writes (optional).** Creating secrets, setting new values and
  enabling/disabling them from the workspace needs the backend identity to hold
  a write role on that vault — with RBAC, **Key Vault Secrets Officer** (secret
  `set`) instead of Secrets User — and the vault source's **Allow writes from
  the workspace** switch in Administration. Grant it only on vaults the
  workspace should manage; leave read-only vaults on Secrets User.
  Secrets Officer also allows delete. The workspace never deletes, so a custom
  role with only the data actions it uses is tighter:
  `Microsoft.KeyVault/vaults/secrets/getSecret/action`,
  `…/secrets/readMetadata/action`, `…/secrets/setSecret/action` and
  `…/secrets/update/action`.
- Both changes are re-wrap-safe and reversible: switching the KEK provider
  re-wraps stored data keys at startup, and the reader toggle can be turned off
  to fall back to the stored client secret.

## Serving launcher and extension downloads

The workspace offers the desktop launcher and browser extension as downloads.
`ARTIFACTS_SOURCE` decides where that file list comes from: a mounted directory
(`local`), an Azure Blob container (`blob`), or this repository's GitHub releases
(`github`, which keeps a deployment current without any per-deployment upload
step). Whatever the source, users are offered only the newest build per platform;
older launchers are refused at connection time anyway. With `github`, the
download dialog links to the repository's releases page for the archive, and the
launcher release workflow keeps only the newest three launcher releases. See
[Browser Extension Distribution](browser-extension-distribution.md) for how
releases are produced.

## Behind a reverse proxy or ingress

Anything handed to an **external agent** must be an absolute URL: the browser
extension's workspace address and the launcher's ticket-resolve URL are derived
from the request origin rather than a relative API base. Same-origin page fetches
stay relative and need nothing.

Two settings must be the real public `https://` origin in production, or
sign-in and emailed links break in ways that never appear locally:

- `FRONTEND_URL` — post-login redirect target, CORS, and the base for invite and
  password-reset links
- the Entra redirect URI (Administration, or `ENTRA_REDIRECT_URI`) — sent
  verbatim, with no scheme rewriting

The proxy should also pass the host name the browser asked for, as `Host` or
`X-Forwarded-Host` (most ingress controllers do). The Windows launcher download
is named after it — `…-v0.7.5@workspace.example.com.exe` — and the installer
records that workspace as one it works for, so users are not asked about the
workspace they installed the launcher from. If the proxy hides the public name,
nothing breaks: the launcher then adopts the first workspace it handles a
connection for.

What the proxy in front of the workspace has to do:

- **Terminate TLS.** The session cookie is marked `Secure`, so sign-in works
  only over `https://` (plain `http://` only on localhost).
- **Add the client address to `X-Forwarded-For`**, and tell the backend how
  many proxies do so with `TRUSTED_PROXY_HOPS` (see
  [Configuration](configuration.md)). Sign-in throttling, lockout, session
  records and audit entries all use that address; while it is unset, a client
  can supply its own.
- **Let request bodies up to 1 MB through.** The backend refuses larger ones
  itself. Do not cap response size or duration so tightly that a launcher
  download is cut off; with `ARTIFACTS_SOURCE=github` it streams through the
  backend.

## Containers

The backend image runs as an unprivileged user (uid 65532). It only reads
`ARTIFACTS_DIR`, so a mounted volume needs no ownership change, and it runs
with a read-only root filesystem and all capabilities dropped (in Kubernetes:
`runAsNonRoot: true`, `readOnlyRootFilesystem: true`,
`capabilities.drop: ["ALL"]`). The frontend image is the stock nginx image
listening on port 80, which starts as root.

## Runtime shape

- one API service
- one frontend artifact
- one PostgreSQL dependency
- the backend runs its Key Vault and app registration sync loops in-process
- no separate worker deployment
