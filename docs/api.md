# API

**Audience:** contributors and integrators. **Covers:** the HTTP surface that exists today.

All endpoints are under `/api`. Browser clients authenticate with an httpOnly
session cookie and are subject to a CSRF origin check on state-changing requests;
the browser extension uses its own bearer-token session issued through a one-time
exchange token.

## Auth

- `GET /api/auth/bootstrap`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/auth/microsoft/start`
- `GET /api/auth/microsoft/callback`
- `POST /api/auth/password` — self-service password change; also ends every
  other session of the user (the response reports how many)
- `POST /api/auth/invite/accept` — set password from an invite link

## Sessions

Every request looks its session up in the database, so ending a session takes
effect on the next request. A revoked session also loses its copy of the
unlocked personal-vault key.

- `GET /api/auth/sessions` — the caller's live web and browser-extension
  sessions: id, kind, created, last used, expiry, IP, a short client label
  derived from the user agent, whether it is the current one, and whether the
  vault is unlocked in it
- `DELETE /api/auth/sessions/{id}` — end one session; ending the current one
  behaves like logout
- `POST /api/auth/sessions/revoke-others` — end every session except the
  current one, plus any pending extension connect tokens

## Tools

- `POST /api/tools/certificate` — generates a self-signed X.509 certificate for
  the Generator page: subject (common name, organisation, department, country,
  e-mail), validity, key (RSA 2048/3072/4096 or EC P-256), profile (document
  signing — requires the e-mail —, code signing, TLS server with SANs, client
  authentication), PFX password and PFX format (modern AES-256 or legacy
  3DES/RC2). Returns the certificate and PKCS#8 key as PEM, the PFX as base64,
  thumbprints and the readable intended purposes the profile wrote into the
  certificate. Nothing is stored; the audit event records subject and profile only.
  Requires the `generator.certificates` right (admins have every generator
  right). Passwords, passphrases, random keys, tokens, UUIDs and RSA/EC/SSH
  keypairs on that page are generated in the browser and never touch the API.
- `GET /api/me/generator-preferences` — the caller's remembered generator
  settings, one JSON object per part (`password`, `passphrase`, `passwords`
  for the choice between the two such as `{"kind": "passphrase"}`, `key`,
  `token`, `rsa`, `ec`, `ssh`, `certificate`, and `extension` for
  browser-extension behaviour such as `{"suggestPasswords": true}`)
- `PUT /api/me/generator-preferences/{part}` — replace one part's settings
  (JSON object, at most 4 KB). The web app saves whenever a part is used;
  the browser extension can read the same settings later.

The sign-in and `/api/auth/me` responses carry `capabilities.generator`
(`passwords`, `keysAndTokens`, `keypairs`, `certificates`) and
`capabilities.canViewGenerator`, derived from the rights
`generator.passwords`, `generator.keysandtokens`, `generator.keypairs` and
`generator.certificates`.

## Personal vault

- `GET /api/auth/vault` — status: has-vault, unlocked, methods, passkeys
- `POST /api/auth/vault/setup` / `POST /api/auth/vault/unlock` — passphrase
- `POST /api/auth/vault/passphrase` — add a passphrase to an unlocked vault
- `POST /api/auth/vault/passkey/setup` / `.../unlock` / `.../add` — WebAuthn PRF
- `POST /api/auth/vault/lock`

Reveal, fill, and launch of a personal secret return `423 Locked` when the vault
is not unlocked in the current session, so the UI can prompt.

## Resources

- `GET /api/resources`
- `POST /api/resources`
- `GET /api/resources/{id}`
- `PUT /api/resources/{id}`
- `PUT /api/resources/{id}/app-registration-notifications`
- `POST /api/resources/{id}/archive`
- `POST /api/resources/{id}/reveal`
- `POST /api/resources/{id}/launch`
- `PUT /api/resources/{id}/keyvault-value`
- `GET /api/resources/{id}/keyvault-versions`
- `POST /api/resources/{id}/keyvault-versions/{version}/reveal`
- `PUT /api/resources/{id}/keyvault-versions/{version}/state`

## Key Vault

- `GET /api/keyvault/discover`
- `POST /api/keyvault/import`
- `POST /api/keyvault/sync`
- `GET /api/keyvault/writable-sources`
- `POST /api/keyvault/secrets`

Writes go to Azure first; the catalog row is then refreshed from Azure's answer.
They work only on vault sources an administrator marked **Allow writes from the
workspace**; any other vault answers 403.

- `GET /api/keyvault/writable-sources` — name and URL of each write-enabled
  vault. Needs `keyvault.write` or `keyvault.edit` (or admin).
- `POST /api/keyvault/secrets` — create a secret and its catalog row
  (`keyvault.write`). Body: `vaultUrl`, `secretName` (1–127 letters, digits,
  dashes), the value fields below, and catalog metadata (`name`, `description`,
  `ownerTeam`, `environment`, `notes`, `allowedGroups`). A name that already
  exists — disabled or soft-deleted included — answers 409; setting a new value
  is a separate call. Non-admins become the owner.
- `PUT /api/resources/{id}/keyvault-value` — a new version of the secret behind a
  catalog object (`keyvault.write` plus access to the object). Tags of the
  current version carry over. Refused for an object pinned to one version.
- `GET /api/resources/{id}/keyvault-versions` — every version of the secret,
  newest first (`items`: `version`, `current`, `pinned`, `enabled`,
  `contentType`, `notBefore`, `expiresAt`, `createdAt`, `updatedAt`, and
  `createdBy` for versions written from the workspace). Read live from Azure,
  never stored; anyone who can view the object may list them, and it works on
  read-only vaults too.
- `POST /api/resources/{id}/keyvault-versions/{version}/reveal` — the value of
  one version, under the same rule as the object's reveal. The audit event names
  the version. Azure refuses a disabled version.
- `PUT /api/resources/{id}/keyvault-versions/{version}/state` — `enabled`,
  `notBefore`, `expiresAt` of one version (`keyvault.edit` plus access to the
  object). An omitted date clears it. The audit event records the version and
  its previous state.

The workspace has no call that deletes a secret or a version in Azure.

Value fields: `value` (at most 25 KB), `contentType`, `enabled`, `notBefore`,
`expiresAt` (RFC 3339), `inputMode` (`typed` | `generated` | `file`, audit only),
and for uploads `fileName` (audit only) and `fileEncoding` (`utf-8` | `base64`),
which is also written as the `file-encoding` tag the az CLI uses, so
`az keyvault secret download` restores the original file. The value is never
stored, logged or put into an audit event; request bodies are capped at 256 KB.

## App registrations

- `GET /api/appregistrations/discover`
- `POST /api/appregistrations/import`
- `POST /api/appregistrations/sync`

## Admin

- `GET /api/admin/config`
- `PUT /api/admin/config`
- `GET /api/admin/local-groups`
- `POST /api/admin/local-groups`
- `PUT /api/admin/local-groups/{name}`
- `GET /api/admin/users`
- `POST /api/admin/users` — create; optionally issues an invite link
- `GET /api/admin/users/{id}` / `PUT /api/admin/users/{id}` / `DELETE /api/admin/users/{id}`
- `POST /api/admin/users/{id}/invite` — reissue invite link
- `POST /api/admin/users/{id}/reset-password` — destroys the vault; issues a reset link
- `GET /api/admin/users/{id}/sessions` — a user's live sessions (same shape as
  the self view, without `current`)
- `DELETE /api/admin/users/{id}/sessions` — sign the user out everywhere
  without blocking them
- `DELETE /api/admin/users/{id}/sessions/{sessionId}` — end one session
- `GET /api/admin/notification-deliveries`
- `GET /api/admin/archived-resources`
- `POST /api/admin/archived-resources/{id}/restore`

## Activity and audit

- `GET /api/audit`
- `GET /api/me/activity`
- `GET /api/me/notifications`
- `POST /api/me/notifications/{id}/read`

## Launcher

The launcher is not a general API client. The web app requests a one-time launch
ticket, and the launcher redeems it against the deployment that issued it — so
secrets never appear in a browser URI. The launcher's own loopback bridge
(`127.0.0.1:47654`) exposes `/status` (version, platform, per-feature
capabilities) and `/launch`.

Safari blocks a page's requests to that bridge, so there the web app opens
`access-workspace://launch?payload=<base64url JSON>` instead. The payload holds
the resource id, type and target plus `launcherTicket` and `launcherResolveUrl`
— the ticket, never the credential. Ticket redemption answers `412` with
`requiredVersion` to a launcher older than the newest published build, which is
the only version check on that path.
