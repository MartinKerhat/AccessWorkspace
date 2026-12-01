# Access Workspace

**One place for the shared access your team actually uses every day — connections, secrets, app registrations, and portal logins — with real permissions, real encryption, and an audit trail.**

Self-hosted. Open source. Built for internal operations teams.

---

## The problem

Shared operational access ends up scattered: RDP and SSH details in a connection manager on one person's laptop, secrets in Azure Portal five clicks deep, portal logins pasted into chat, app registration credentials quietly expiring until something breaks at 2am. Nobody can answer *who has access to what, and why* without reconstructing it by hand.

Access Workspace pulls that into one workspace where access is discoverable, permissions are explicit, secrets stay encrypted, and every sensitive action is logged.

![The Connections category: folder tree, shared connections, and the detail panel with Connect](docs/images/catalog.png)

## What it does

### Connections — a launcher-first RDP and SSH catalog

Shared connections live in the workspace with folder organization, per-connection credentials, and permissions. Connecting hands off to a small local launcher that opens the native client on your machine — **mstsc on Windows, FreeRDP on Linux, and on macOS a FreeRDP client bundled inside the launcher so there is nothing else to install** — with the credential injected straight from the vault. SSH sessions open in the platform's terminal, Terminal.app on a Mac. Remote Desktop Gateway hosts, admin sessions, and Wake-on-LAN travel with the connection record, so nobody sets them up per machine. Secrets never travel in a browser URL: the web app requests a one-time launch ticket that only the launcher can redeem. Connecting works from Chrome, Edge, Firefox and Safari; Safari does not let a web page talk to a local app directly, so there it asks for permission on every connect and the web app cannot check the launcher beforehand ([details](docs/architecture.md#launching)).

Users can attach **their own saved credentials** to a shared connection, so a jump host shared with the whole team can still be entered with each person's individual account.

### Key Vault — a usable operational surface for Azure

Discover secrets in your vaults, import them in batches, and browse them with the metadata that matters: owner, environment, content type, active window, expiry, enabled state. Values are **never copied into the database** — a reveal fetches the live value from Azure on demand, under policy, and is audited. Sync runs on a schedule, auto-import can apply default ownership, and a secret that genuinely disappears from Azure is archived only after a direct lookup confirms it is gone — and restored with its metadata if it comes back. An object you archive stays archived: auto-import does not bring it back as a copy, and there is only ever one active object per secret.

Where an administrator allows it per vault, the workspace also **writes** to Key Vault: create a secret, set a new value on an existing one (typed, made with the Generator, or uploaded from a file the way `az keyvault secret set --file` stores it), and see every version of a secret, newest first, to reveal it or to enable, disable or date it. The value goes straight to Azure and is never stored in the workspace; every write is audited, including which version changed and how. The workspace never deletes anything in Azure.

![A Key Vault secret in the workspace: local metadata and ownership, with the value still held in Azure](docs/images/keyvault.png)

### App registrations — credential risk you can see coming

Import Entra app registrations with their owners and their full secret/certificate inventory. Credential expiry is tracked as first-class data and drives reminders in the in-app notification center and by email, on a schedule you configure — globally, per application, or per individual credential. The expiring badge always reflects the nearest live credential, so an old secret keeps the record flagged until it is actually gone. Rotate a credential, remove the retired one in Entra, and on the next sync the badge clears and stale reminders retire themselves.

![An app registration with its synced credentials, each carrying its own expiry state](docs/images/app-registration-expiry.png)

Key Vault secrets that carry an expiry date go through the same pipeline, with their own reminder schedule. Reminders reach the owner, the owner's team, and admins. Email reminders arrive batched: whatever a sync run finds becomes one digest per recipient, grouped by how soon each credential expires and linking straight back to each object, so a day with fifty expiries is one email rather than fifty.

![Expiry reminder policies for app registrations and Key Vault, side by side in Administration](docs/images/expiry-reminders.png)

### Passwords and portal logins

Reusable saved credentials for websites, tools, and legacy systems, shared with groups or individual users under explicit reveal/copy policy. When you share something with a colleague by name, they get a notification and an email; sharing with a group puts a notification in each member's notification center. Web portal logins can launch straight into the browser, including passwordless portals where only the URL and username are stored.

**Personal passwords are genuinely private.** They are sealed to a per-user vault that administrators and database operators cannot read — not "shouldn't", cannot.

### Browser extension — fill on approved portals

A companion extension for Chrome, Edge, Firefox, and Safari connects to your workspace, offers the credentials your workspace has approved for the site you are on, fills them on request, and can save new portal logins back into your personal vault. If you switch it on in the Browser extensions dialog, it also offers a strong password on sign-up and change-password forms, generated with your own Generator settings, fills both password boxes, and saves the new login for you. Fills are audited like any other sensitive action. In Safari the extension comes as a small Mac app: install it, switch the extension on in Safari's settings, and allow it on the sites where it should fill.

### Administration you can actually answer questions with

An admin can open a user and see their **effective access** — which categories, which actions, which local groups, which mapped Entra groups, and how it all resolved — instead of reverse-engineering it from group definitions. Add and remove group membership from there, block a user, create local accounts, or send an invite link so the new user sets their own password and no admin ever knows it.

### Security that holds up to a database dump

- **Envelope encryption** for every stored secret: a fresh per-secret data key encrypts the value, and that key is wrapped by a key-encryption key which can live inside Azure Key Vault and never leave it.
- **Personal vaults**: per-user keypairs, unlocked by your login password, a passphrase, or a passkey (Windows Hello / Touch ID). Saving never prompts; reading requires an unlocked session.
- **Hardened sessions**: httpOnly cookies, CSRF origin checks, no tokens in localStorage or redirect URLs, account lockout and per-IP throttling on auth endpoints, CSP and HSTS. Every session is listed and can be ended from the account menu or by an admin; a revoked session also loses its vault key.
- **Audit trail** across reveal, copy, launch, fill, create/update/archive, sign-in, and vault operations.
- **Generator**: passwords, passphrases, random keys in hex/base64, API tokens, UUIDs, RSA/EC/SSH keypairs and self-signed certificates with PFX export — the things a guide tells you to make with `openssl` or `ssh-keygen`, without a command line. Generated in the browser (certificates on the server), shown once, never stored. Each part is a separate right, so sales sees passwords and engineers see keypairs, and everyone's preferred settings are remembered. Those settings, including whether you last chose a password or a passphrase, also drive a Generate button on the password field when you create a saved password, web login or SSH/RDP connection.

A database dump alone yields no secret material and no session takeover. See [Security](docs/security.md) for how each layer works.

## How it fits together

One Go backend, one React frontend, one PostgreSQL database — a modular monolith, not a microservice estate. Two optional companion clients talk to the same backend: the desktop **launcher** for RDP/SSH, and the **browser extension** for portal fill. Azure/Entra provides identity and group membership; Azure Key Vault can provide both the secret values it owns and the key-encryption key.

More detail in [Architecture](docs/architecture.md).

## Quick start

Requires Docker.

```powershell
Copy-Item .env.example .env
# set RESOURCE_SECRET_KEY and POSTGRES_PASSWORD
docker compose up --build
```

Open <http://localhost:4173>. The database migrates itself, and demo users and sample data are seeded for local exploration (`alice` is an admin; the seeded password is `123456`).

For a real deployment, set `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` instead of seeding, and read [Deployment](docs/deployment.md).

## Documentation

| Document | Answers |
| --- | --- |
| [Architecture](docs/architecture.md) | How the system is built and how the pieces talk |
| [Domain Model](docs/domain-model.md) | What the objects are and how access to them is decided |
| [Object Model](docs/object-model.md) | How each category is stored, retrieved, and kept in sync |
| [Security](docs/security.md) | Encryption at rest, personal vaults, sessions, secret modes |
| [Configuration](docs/configuration.md) | Every environment variable, auth modes, first admin |
| [Deployment](docs/deployment.md) | Running it in production, and Azure hardening |
| [Development](docs/development.md) | Running and testing locally, with and without Docker |
| [API](docs/api.md) | The HTTP surface |
| [Browser Extension Distribution](docs/browser-extension-distribution.md) | How extension builds are released and picked up |
| [Browser Extension Privacy](docs/browser-extension-privacy.md) | What the extension handles, for store review |

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test, and submit changes, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for the ground rules. Security issues have their own path: [SECURITY.md](SECURITY.md).

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Martin Kerhat.

The browser extension contains a copy of the [Public Suffix List](https://publicsuffix.org/), which is data under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/); the notice is at the list, at the end of `background.js`.
