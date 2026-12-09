# Architecture

**Audience:** contributors and reviewers. **Covers:** what exists today — planned
work is not described here.

## Shape

One backend service, one frontend application, one PostgreSQL database. A
modular monolith, not microservices.

Two companion clients talk to the same backend rather than being separate
platforms:

- a local desktop **launcher** for SSH and RDP (Windows, Linux and macOS; on macOS with the RDP client bundled inside)
- a **browser extension** for portal credential fill (Chrome, Edge, Firefox, Safari)

## Components

### Backend (Go)

- authentication and identity mapping
- resource catalog API
- secret access policy and provider integration
- launch payload generation and one-time launch tickets
- audit logging
- expiry tracking and reminder delivery
- integration adapters for Azure/Entra and Azure Key Vault
- in-process background sync jobs

### Frontend (React + TypeScript)

- category-based workspace navigation, derived from rights: users see only
  categories they may use, `Generator` appears when the user holds at least
  one `generator.*` right (and shows only those parts), `Activity` is visible
  to every signed-in user, and `Administration` appears only for admin-capable
  users
- category-specific list, search, and detail views
- reveal and copy actions, launcher handoff
- admin management workflows
- Key Vault browsing, app registration views, notification center

Categories: `Connections`, `Key Vault`, `App registrations`, `Passwords`, plus
the `Activity` and `Administration` workspace areas.

The web UI is the main operational console; the launcher and extension extend it
rather than replacing parts of it.

### PostgreSQL

Stores catalog metadata, access policy mapping, audit trail, imported external
metadata, expiry state and reminders, and ownership/lifecycle fields.

It deliberately does **not** become the permanent storage layer for every real
secret: values owned by an external system stay there and are fetched on demand.
Per-category storage and retrieval rules are in [object-model.md](object-model.md).

### Local launcher

- exposes a localhost bridge (`/status`, `/launch`) the web app checks before
  connect, reporting version, platform, and per-feature capabilities so the UI
  can warn about a missing prerequisite before a launch is attempted
- redeems one-time backend launch tickets, so secrets never travel inside
  browser URIs
- executes RDP with credential handoff and Remote Desktop Gateway support — on
  Windows through signed per-connection `.rdp` profiles and `mstsc`, on Linux
  through the system FreeRDP client with the password passed over stdin (no
  profiles or signing needed)
- executes SSH in a visible terminal, including launcher-managed password
  sessions (Windows console; auto-detected terminal emulator on Linux)
- self-installs per user, registers the `access-workspace://` handler, and
  arranges bridge autostart (registry on Windows, XDG desktop entries on Linux,
  a LaunchAgent on macOS)
- takes launches through that handler from browsers that cannot reach the
  bridge — Safari; see [Launching](#launching) for what is lost on that path

The launch payload stays **semantic** — host, port, user, domain, gateway,
options. Platform mechanics (`.rdp` files, `cmdkey`, FreeRDP arguments) are
derived by the platform adapter, never sent by the backend. One thing is added
for Windows: the signature of the `.rdp` profile. The backend signs the
connection lines the Windows adapter writes and sends them along with the
signature, and the adapter uses the signature only when those lines are
exactly its own, so the signing key stays on the server and the profile stays
the adapter's.

### Browser extension

- connects through a one-time exchange token and holds its own session; once
  connected it accepts a new connect only from the same workspace page and for
  the same workspace address (another workspace needs Disconnect in the popup
  first), and the backend accepts a connect only from its own page
- shows its cards on a page inside a closed shadow root, so the page's scripts
  can neither read nor operate them; fill and save act only on a press the
  user made
- requests approved portal credentials from backend flows
- stays silent on the workspace's own pages — the app marks its HTML with a
  `<meta name="access-workspace-app">` tag and the extension also remembers
  the origin it was connected from — so the workspace's forms never get fill
  suggestions, generated passwords or save prompts
- tells login forms from sign-up / change-password forms (autocomplete
  tokens, two password boxes, field hints): login forms get fill
  suggestions, new-password forms get a generated password (for users with
  `generator.passwords` who switched the offer on in the Browser extensions
  dialog, using their remembered settings and last-chosen kind, password or
  passphrase) that is registered for saving the moment it is used
- fills credentials on allowed websites and can save new personal logins back
  into the workspace. A login waiting to be saved follows a redirect within
  the same site (`login.example.com` to `app.example.com`) and no further;
  what one site is comes from the public suffix list built into the
  extension, so two tenants of a shared domain (`a.github.io`,
  `b.github.io`) are different sites
- logs sensitive fill actions to the audit trail

## Security architecture

Summarized here; the full picture is in [security.md](security.md).

- **Secrets at rest:** envelope encryption per secret, with the key-encryption
  key either derived locally or held inside Azure Key Vault via workload
  identity. Sensitive admin settings are encrypted; session tokens are stored
  only as hashes.
- **Personal vault:** a per-user keypair whose public half encrypts (so saving
  never prompts) and whose private half exists only wrapped by the user's unlock
  methods — login password, passphrase, or per-device passkey. Administrators
  and database access cannot read personal secrets, and losing every unlock
  method loses the vault by design.
- **Sessions and perimeter:** httpOnly cookie sessions with CSRF origin checks,
  account lockout and per-IP throttling on auth endpoints, CSP/HSTS, and audit
  coverage of authentication and vault events.

## Principles

- Keep one deployable backend until complexity truly demands otherwise.
- Use adapters for external systems; let the system of record stay the system of
  record.
- Separate metadata from secret retrieval.
- Treat reveal, copy, launch, and fill as distinct action types.
- Keep the launch payload semantic and platform mechanics in the adapter.
- Use small in-process background jobs where they fit.

## Data flow

### Authentication and authorization

Microsoft Entra sign-in with local-account fallback, invites, and self-service
password change; a development auth mode for local work. Sessions are httpOnly
cookies with CSRF origin checks, protected by account lockout and IP throttling.
Authorization resolves category capabilities and roles from local groups and
mapped external groups; admins can inspect any user's effective access.

### Secret access

App-managed values are stored under envelope encryption in three classes:
shared (readable by authorized users under policy), personal (sealed to the
owner's vault), and app-scope (integration credentials the backend needs without
a session). Personal/shared switching re-wraps keys server-side without exposing
plaintext and is owner-only. Key Vault-backed values are fetched on demand and
never persisted locally. Reveal, copy, fill, and launch are distinct audited
actions.

### Launching

The backend returns a structured launch payload and a one-time ticket. The web
app verifies launcher presence, version, and capabilities through the localhost
bridge, then hands off. The launcher executes RDP and SSH natively per platform.
Web portal launches open in the browser, with extension-assisted fill where
allowed.

**Safari is the exception.** Chrome, Edge and Firefox let an HTTPS page call
`http://127.0.0.1`; WebKit treats that as mixed content and blocks it
([WebKit bug 171934](https://bugs.webkit.org/show_bug.cgi?id=171934)), so from
Safari — and other WebKit browsers — the bridge is unreachable. There the web
app opens an `access-workspace://launch` link instead, carrying only the
one-time ticket. What that costs:

- Safari asks "allow this page to open Access Workspace Launcher?" on every
  connect.
- The web app cannot tell whether a launcher is installed, which version it
  is, or what it supports. A missing launcher shows up as Safari's own "address
  is invalid" message; an outdated one is refused when it redeems the ticket
  and says so in its own dialog.
- The web app never learns the outcome. It reports the connection as sent, and
  failures (unreachable host, missing RDP client) appear in the launcher's
  dialog rather than in the page.

The link is used only when the bridge does not answer, so nothing changes for
other browsers, and Safari would move to the full flow by itself if WebKit ever
allows loopback requests.

### External integrations

- Key Vault adapter: discovery, batch import, manual and automatic sync,
  archived/restore views; on vaults an admin opened for writes, create a
  secret, set a new value (typed, generated or uploaded file) and change
  enabled / active window of any version — written to Azure, then the catalog
  row is refreshed from Azure's answer. A secret's versions are listed live from
  Azure on the object page (metadata only, never stored); there is no delete
  path for secrets or versions
- App registration adapter: discovery, import, sync, owner snapshots, credential
  expiry metadata
- Expiry reminders for app registration credentials and Key Vault secrets, in
  the notification center and as one batched digest email per recipient per sync
  run, with a delivery log
- Share notifications: when a save gives someone access to an object, users
  picked by name get a notification and an email, members of a picked group a
  notification only, and "shared with everyone" stays silent (admin switch,
  on by default)
- Admin-managed Entra and Key Vault runtime configuration; Azure access can run
  through a dedicated reader identity (workload identity) separate from the
  OIDC login app

## Deployment notes

Local Docker Compose is the primary developer workflow; backend and frontend
stay easy to containerize. AKS readiness means clear configuration, health
endpoints, and clean service boundaries — not premature service splitting. See
[deployment.md](deployment.md).
