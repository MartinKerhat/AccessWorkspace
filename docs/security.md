# Security

**Audience:** operators and reviewers evaluating how secrets are protected.
**Covers:** what exists today. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

All deployment secrets are supplied through the environment; nothing sensitive
is committed to the repository or baked into the container image.

## Encryption at rest

- **Envelope encryption.** Every stored secret has its own random data key (DEK)
  that encrypts the value with AES-256-GCM; the DEK is then wrapped by a
  key-encryption key (KEK). Rotating the KEK re-wraps data keys rather than
  re-encrypting every secret.
- **Pluggable KEK provider.** With `KEK_PROVIDER=local` the KEK is derived from
  `RESOURCE_SECRET_KEY`. With `azure_key_vault` the KEK is an RSA key that lives
  inside Key Vault and never leaves it — wrap and unwrap happen in the vault,
  authenticated by the deployment's ambient Azure identity. In that mode a
  database dump plus every copy of `RESOURCE_SECRET_KEY` still decrypts nothing
  without live, auditable Key Vault access. Existing rows re-wrap automatically
  at startup when the provider changes, and back again if reverted. The same
  happens when the Key Vault key gets a new version: stored data keys move to
  the current version at the next start, so a rotated or enlarged key protects
  everything and the old version can be disabled.
- **Secret classes.** Shared/team secrets and app-scope operational credentials
  wrap under the org KEK. Personal secrets are sealed to the owner's per-user
  vault public key. Nothing that is stored opens them — not the database, a
  backup, `RESOURCE_SECRET_KEY` or the Key Vault KEK — and no administrator
  can; only the owner's unlocked session decrypts them. What the running
  server handles while doing so is described under
  [Personal vaults](#personal-vaults).
- **What else is protected.** Sensitive Administration settings (Entra client
  secret, SMTP password, RDP signing material) are encrypted at rest with the
  same scheme. Session and browser-extension tokens are stored only as SHA-256
  hashes, so a database dump exposes no usable bearer tokens.
- Use a unique `RESOURCE_SECRET_KEY` per deployment — the backend refuses to
  start without one, or with the legacy shared development key.

## Personal vaults

Any user can save **personal** secrets that are private to them — not even an
administrator or a database operator can read them. Each user gets a vault
keypair; personal secrets are sealed to the vault's public key, and only the
owner can unlock the private key.

- **Unlocking.** Local-account users' vaults unlock automatically from their
  login password. Microsoft (SSO) users are prompted once per session, right
  after sign-in, to unlock with a **passkey** — Windows Hello, Touch ID, or a
  security key (WebAuthn PRF) — or a **passphrase** fallback for devices without
  a platform authenticator.
- **What the server handles.** Unlocking happens on the server: the password,
  passphrase or passkey secret arrives over TLS and opens the private key in
  memory. For the rest of the session the key is kept wrapped under the
  session token, which the database holds only as a hash. The protection
  therefore covers everything at rest and everyone using the app, admins
  included. It does not cover someone who controls the running backend
  process: they could read the personal secrets of users who are signed in
  and unlocked at that time.
- **Unlock methods are peers.** Any one of them opens the vault; none of them
  *is* the key. Users add, rename, and remove their own methods from vault
  settings; the last remaining method and the login-password wrap are protected
  from removal.
- **Saving never prompts.** Sealing to a public key needs no secret, so saving a
  personal password works from any session — including the extension's silent
  save on a machine with no enrolled passkey. Reading is what requires an
  unlocked session.
- **Account lifecycle.** Admins create users with an **invite link** (the user
  sets their own password, so no admin ever knows it) or with a temporary
  password. Users change their own password without losing personal secrets. An
  admin-forced **reset destroys** the user's vault and personal secrets by
  design — a reset cannot recover secrets only the user's credential could open.
  **Deleting a user** removes the account with its sessions, its vault and its
  personal objects, which nobody else could open anyway. Shared objects the user
  owned are kept and pass to the administrator who deleted the account. The
  user is taken off every sharing list; an object that was shared with that one
  person only stays closed to everyone but its owner.
- **Recovery.** A personal vault is intentionally unrecoverable without the
  owner's credential: losing the sole passkey with no passphrase means the
  personal secrets are gone. Operationally this is treated as a security event,
  not something the app recovers. The mitigation is having more than one unlock
  method, not recovery codes.
- **Personal ↔ shared.** A saved password can be switched between personal and
  shared. Making a shared password personal is owner-only; making a personal
  password shared requires the owner's unlocked session. Both are a re-wrap of
  the data key, never a plaintext round-trip.

## Sessions and perimeter

- Web sessions ride an httpOnly cookie — no token in localStorage or in redirect
  URLs — with a CSRF origin check on state-changing requests. The browser
  extension holds a separate bearer-token session.
- Sessions are listable and revocable. A user sees their own web and extension
  sessions (client label, IP, last activity) and can end any one or all others;
  an admin can do the same for any user without blocking them. Revocation is
  immediate — every request is checked against the database — and a revoked
  session loses its copy of the unlocked vault key, so a leaked token cannot
  read personal secrets afterwards. Changing your password ends all your other
  sessions. The client IP and user agent are recorded once when a session is
  opened and deleted with it; expired rows are purged after seven days. Web
  sessions last 24 hours and extension sessions 30 days by default; both are
  configurable (see [configuration](configuration.md)).
- Guessing is limited in layers. Sign-in, invite acceptance and vault unlock
  are throttled per client address. Eight wrong passwords in a row lock one
  account **for the address they came from**, for 15 minutes at first and
  longer with each repeat (up to a day); the owner signing in from elsewhere
  is not affected, so a stranger cannot lock someone out by guessing. A much
  higher number of failures across all addresses locks the account for
  everyone for 15 minutes. Ten wrong vault passphrases, or ten wrong current
  passwords on a password change, lock that action for the user for 15
  minutes. A success clears the count. A sign-in attempt for a name that has
  no account takes as long as one with a wrong password.
- Microsoft sign-in uses the authorization-code flow with PKCE, a state value
  and a nonce, each bound to the browser that started the sign-in.
- Changes in Administration are audited: workspace settings (which settings,
  never their values), users, local groups, invite and reset links.
- The frontend ships CSP, HSTS, and related security headers; the API sets
  equivalent headers on its responses.
- Authentication, vault, unlock-method changes, and session revocations are
  audited alongside resource events.
- The Generator page produces passwords, keys and keypairs in the browser with
  the Web Crypto API; nothing generated is transmitted or stored. Self-signed
  certificates are produced on the server because the browser cannot package
  PKCS#12, returned once, and never persisted or logged. Access is per part
  through the rights `generator.passwords`, `generator.keysandtokens`,
  `generator.keypairs` and `generator.certificates`, assigned directly or
  through local groups like every other right; a user with none of them does
  not see the page. Only generation *settings* (length, character classes,
  key size, certificate defaults) are remembered per user — never generated
  values, names or passwords.

## Storage and secret modes

- Resource metadata and secret material are stored separately, in `resources`
  and `resource_secrets`.
- Secret modes: `inline` (app-managed, always envelope-encrypted),
  `external_reference` (pointer to a value owned elsewhere), `azure_key_vault`
  (fetched live, never persisted locally), `prompt_on_launch` (asked for at
  launch time), and `none` (passwordless portal logins).
- Key Vault-backed resources keep metadata locally but fetch the live secret
  value from Azure on demand.
- Writing to Key Vault (create a secret, set a new value, enabled / active
  window) is off per vault until an administrator allows it, and the
  deployment identity also needs a write role there. A new value passes through
  the backend in memory straight to Azure: it is never stored, logged, or put in
  an audit event (the event records vault, secret, version and how the value
  was entered). `keyvault.write` covers new secrets and new values;
  `keyvault.edit` covers enabled and the active window of each version, which
  Azure treats as information — only a disabled version is actually unreadable.
  A state change is audited with the version and its previous state; a reveal of
  an older version names that version.
- The workspace has no code path that deletes a secret or a version in Azure.
  The identity's role still decides what a compromised backend could do, so a
  role without delete (see [deployment](deployment.md)) is the stronger guard.
- The generic edit form cannot change the status or dates of a Key Vault-backed
  object; those mirror Azure and move only through the write path or sync.
- App registration sync stores credential expiry metadata and owner snapshots,
  but never stores client secret values.
- Empty `allowed_groups` and `allowed_users` means the resource is visible to
  everyone who can access that category.
- An external reference decides which Key Vault secret is read, so who may set
  one is limited: an administrator may reference any secret in a configured
  vault; everyone else only a Key Vault object in the catalog that they may
  reveal. A reference already on an object is left alone by later edits. An
  object cannot be edited into a Key Vault or app registration object.
- A secret value that arrives in the storage format (`enc:v1:`, `enc:v2:`) is
  refused. Only the server puts a stored value back into an update, so a
  ciphertext copied from the database cannot be decrypted through an object
  of one's own.
- Connection fields that reach a command line or an `.rdp` profile (host,
  gateway, port, user, domain) are checked when saved and again by the
  launcher; portal addresses must be `http` or `https`.
- The launcher's own SSH client, used for sessions with a stored password,
  remembers a server's key at the first connection and requires it
  afterwards. A changed key stops the connection before the password is sent
  and asks the user. Sessions without a stored password run the system `ssh`
  client with its own `known_hosts`.
- RDP servers are identified less strictly. On Linux and macOS the bundled or
  system FreeRDP client pins the server certificate on first use. On Windows
  the profile does not ask `mstsc` to verify the server (`authentication
  level` 0), because most internal hosts present a self-signed certificate.
- On Windows the RDP password reaches `mstsc` through Credential Manager. The
  launcher writes the entries with the credential API, so the password is on
  no command line, and removes them when the session window closes, or after
  ten minutes when the session lasts longer.
- Windows warns about an unknown publisher when it opens an unsigned `.rdp`
  file. With RDP signing on (Administration → Connections) the workspace
  signs each profile's connection settings (address, gateway, how the session
  authenticates) with a certificate it makes for itself, and the launcher asks
  each Windows machine once to trust that publisher. The signing key stays on
  the server, encrypted like the other sensitive settings; the launcher
  receives the signature. It uses a signature only when it covers exactly the
  connection settings the launcher writes itself, so signing gives a
  workspace no way to add a setting to a profile.
- A signing certificate made before launcher 0.7.7 was sent to the launchers,
  which signed the profiles themselves. It keeps working and Administration
  marks it. **New signing certificate** replaces it with one whose key was
  never handed out; each Windows machine then asks once for administrator
  approval to trust the new publisher, at its next RDP connection. The
  launcher removes the old key from the user's certificate store the first
  time a profile arrives signed by the server. A signing certificate is valid
  for three years; Administration shows the date.
- Launch actions return structured payloads rather than executing anything
  server-side; the launcher redeems a one-time ticket so secrets never travel in
  a browser URI.
- Audit events are stored in PostgreSQL and exposed through admin and per-user
  views.

## Permission model

Viewing, revealing, copying, launching, and filling are distinct capabilities,
evaluated per category from the user's resolved rights and then per object from
its sharing lists. Reveal and copy are unified into one "may the people this is
shared with use the secret" decision — anyone who can put a secret on the
clipboard can read it, so splitting them bought nothing.

Connections can opt into a readable secret because some targets refuse handed-over
credentials outright (`fPromptForPassword`), and a connection the user cannot
enter is worse than one whose password they can read.

Launching and filling hand the secret to the user's own computer: the launcher
receives a connection's password to start the session, and the extension
receives a login to fill it. Withholding reveal keeps the secret off the screen
in the web app; it does not stop someone determined from reading it on their
machine. Treat "may launch" and "may fill" as "can obtain".

## Releases and images

- Launcher and extension releases carry a `SHA256SUMS` file and a signed build
  provenance attestation, which ties each file to the workflow run and commit
  that built it. Check a download with
  `gh attestation verify <file> --repo MartinKerhat/AccessWorkspace`. The
  Windows launcher downloaded through a workspace is the same file under a
  name that includes the workspace address, so it verifies the same way.
- The release workflows reference third-party actions by commit, not by a tag
  that can be moved, and the frontend image installs exactly the dependency
  versions in the lock file.
- The backend image runs as an unprivileged user (uid 65532). The frontend
  image is stock nginx: its master process starts as root to bind port 80 and
  requests are served by unprivileged workers.
