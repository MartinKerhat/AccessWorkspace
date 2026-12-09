# Access Workspace Launcher

This folder contains the local desktop launcher for the Connections module
(Windows, Linux and macOS).

Shared behavior on every platform:

- exposes a local launcher bridge on `http://127.0.0.1:47654`
- reports launcher version, platform, and per-feature capabilities to the web app through `/status`
- accepts local web-app launch calls through `/launch`
- redeems one-time backend launch tickets so secrets do not travel inside the browser URI
- acts only on what a workspace hands out for a ticket: a request without a ticket is refused, whether it arrives through `/launch` or through an `access-workspace://` link, because both can be reached by any web page
- redeems tickets only at a workspace it knows, over https (plain http only for a workspace on the same computer). The first workspace it resolves a launch from is remembered in `workspace.json` in its data folder; a different workspace is used only after the user answers Yes to a one-time question (on Linux the question needs `zenity` or `kdialog`). On Windows the workspace names the download after itself (`…@workspace.example.com.exe`), and the installer records that workspace as known when a workspace answers at that address, so the workspace the launcher was installed from is never asked about
- checks host, port, user, domain and gateway before using them: no line breaks or control characters, and nothing a command line would read as an option or a command
- answers on the bridge only under its loopback name, so a web page cannot reach it through a domain pointed at `127.0.0.1`
- remembers the key of each SSH server the first time its own SSH client connects there (the sessions with a stored password) and requires the same key afterwards. A changed key stops the connection before the password is sent and asks in the session window whether to trust the new key; typing `yes` replaces the remembered one. The keys are kept in `ssh_known_hosts` in the launcher's data folder, in the OpenSSH format. Sessions without a stored password run the system `ssh` client, which keeps its own `~/.ssh/known_hosts`
- opens web targets through the platform browser, http and https addresses only
- self-installs when the executable is run without launch arguments, registers the `access-workspace://` handler, and arranges autostart of the bridge
- takes launches through the `access-workspace://` handler as well as the bridge. Safari (any WebKit browser) blocks a page's requests to `http://127.0.0.1`, so the web app uses the handler there: the browser asks for permission on every connect, the web app cannot check the launcher's presence, version or capabilities first, and failures are reported only by the launcher's own dialog. An outdated launcher is refused when it redeems the ticket and says which version is required.

Windows specifics:

- starts native RDP through `mstsc.exe`, with a temporary credential handoff through Windows Credential Manager: the entries are written with the credential API (the password never appears on a command line) and removed when the remote desktop window closes, or after ten minutes if the session lasts longer. A launcher started by an `access-workspace://` link stays in the background until then
- maintains stable per-connection `.rdp` profiles under `%LOCALAPPDATA%\AccessWorkspaceLauncher\profiles\rdp`. When the workspace has RDP signing on, it signs the profile's connection settings and sends the signature with the launch; the launcher takes it only for exactly the settings it writes itself, and the signing key never reaches the machine. The machine trusts the workspace's publisher once: an administrator prompt at the first RDP connection, and again after the workspace replaces its certificate
- a workspace older than this way of signing sends its signing key instead, and the profile is then signed here with `rdpsign.exe`. The first launch signed by a workspace itself removes such a key from the user's certificate store
- starts launcher-managed SSH password sessions in a visible console; falls back to the native SSH client when no stored password is present

Linux specifics:

- starts RDP through the system FreeRDP client (`xfreerdp`/`xfreerdp3`), mapping connection fields — target, credentials, domain, Remote Desktop Gateway, admin session — to arguments; the password is handed over on stdin (`/from-stdin`), never on the command line. No profile files and no profile signing are involved. The client's output is kept in `logs/rdp-client.log` under the state directory.
- FreeRDP is a preflight-checked system package (`sudo apt install freerdp3-x11` / `sudo dnf install freerdp`); when missing, the web app shows an install hint via the capability report
- starts launcher-managed SSH sessions inside the user's terminal emulator (auto-detected: `xdg-terminal-exec`, gnome-terminal, konsole, and friends); key-driven setups fall through to the native `ssh` client in the same terminal
- installs per-user with XDG conventions: binary in `~/.local/bin`, URI-handler `.desktop` entry, autostart entry, state under `~/.local/share/access-workspace-launcher`
- install from the tarball: `tar -xzf access-workspace-launcher-linux-amd64-v*.tar.gz && ./access-workspace-launcher`

macOS specifics:

- ships as one signed, notarized `.dmg` with everything inside: the universal (Apple silicon + Intel) launcher app and, under `Contents/Helpers`, FreeRDP's native Cocoa client (`MacFreeRDP`, built from source with OpenSSL linked statically by `scripts/build_freerdp_macos.sh`). Mac users are not asked to find and install an RDP client — the opposite of the Linux model.
- starts RDP through that bundled client with the same argument mapping as Linux (target, credentials, domain, gateway, admin session, window title), in a window sized to the display with smart sizing; the green button goes fullscreen. The password goes over stdin via `/from-stdin:force` — the Cocoa client only reads stdin in that form — and the gateway is passed as `/gateway:g:<host>`, since the bundled build does not include the short `/g:` alias
- the bundled client's own output is kept in `logs/rdp-client.log` (overwritten per launch) under the state directory; its dialogs are generic ("Error connecting to server"), the log has the reason
- when the server rejects the user name or password, the launcher starts the client again so its password dialog asks once more (up to 3 attempts per launch, never reusing a rejected stored password) — the Cocoa client alone only says "Authentication failure" and quits. Cancel, locked accounts and network errors are not retried. The launcher stays running in the background for this until the session ends.
- connects to older Windows hosts that sign the TLS handshake with SHA-1 (their default self-signed RDP certificate) by passing `/tls:seclevel:0`, as mstsc does; the bundled OpenSSL has its legacy provider (MD4, RC4) built in, which NTLM — the NLA login with a password — needs
- starts launcher-managed SSH sessions in Terminal.app (part of macOS, next to the system OpenSSH client), through a self-deleting `.command` script so no Automation permission prompt appears
- installs the platform way: drag the app from the `.dmg` to Applications and open it once. That first open registers a per-user LaunchAgent (`~/Library/LaunchAgents/io.github.martinkerhat.accessworkspace.launcher.plist`) that keeps the localhost bridge running and restarts it at login; the `access-workspace://` scheme comes from the bundle's `Info.plist`, registered by LaunchServices. Upgrading is the same gesture: replace the app, open it once.
- state lives under `~/Library/Application Support/access-workspace-launcher` (logs, payloads)
- no Dock icon or menu bar (`LSUIElement`): the launcher is a background bridge; the RDP session window is a normal app window

Current limits:

- SSH still assumes password-based auth for the managed flow and falls back to the native client for key-driven setups
- RDP signing (Windows) uses a certificate the workspace makes for itself; signing with a certificate from an organization's own PKI is not supported

## Build

From this folder, `.\build.ps1` builds and packages the Windows and Linux
artifacts into `../artifacts/launcher/`; on a Mac, `scripts/build_macos.sh`
builds the macOS `.dmg` (first run also compiles the bundled FreeRDP client,
see `scripts/build_freerdp_macos.sh`; `MACOS_SKIP_FREERDP=1` for a quick
SSH-only build). For a quick local Windows build:

```powershell
go build -o dist\access-workspace-launcher.exe .\cmd\access-workspace-launcher
```

### Install from source

With a Go toolchain installed, the launcher can be built and installed straight
from the repository without cloning it:

```sh
go install github.com/MartinKerhat/AccessWorkspace/launcher/cmd/access-workspace-launcher@latest
```

The binary lands in `$(go env GOPATH)/bin` (`%USERPROFILE%\go\bin` on Windows).
Run it once to register the protocol handler, exactly as with a downloaded
release. Release tags (`launcher-v<version>`) are not Go module version tags, so
`@latest` resolves to the newest commit on `main`; pin a specific release
with `@launcher-v<version>` when reproducibility matters. Prebuilt, versioned
artifacts remain available from the GitHub Releases page and the in-app
download dialog.

## Test a payload

```powershell
.\dist\access-workspace-launcher.exe --uri "access-workspace://launch?payload=..."
```

or

```powershell
.\dist\access-workspace-launcher.exe --payload "..."
```

## Windows install

The frontend download folder includes the current versioned launcher artifact:

- `access-workspace-launcher-windows-amd64-v<version>.exe`

Run the `.exe` once. On Windows, that first run now:

- copies the launcher into `%LOCALAPPDATA%\AccessWorkspaceLauncher\access-workspace-launcher.exe`
- registers the `access-workspace://` protocol to that installed copy
- registers `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AccessWorkspaceLauncher`
- starts the background bridge immediately with `--background`
- shows a confirmation dialog

After that, `Connect` from the web app first checks the local launcher version through the background bridge and only then hands the connection into the installed helper.

## macOS install

- `access-workspace-launcher-macos-universal-v<version>.dmg`

Open the disk image, drag **Access Workspace Launcher** to Applications and open it once (Gatekeeper accepts it: the build is signed with a Developer ID and notarized). That first open:

- registers the per-user LaunchAgent that runs the background bridge (`--background`) now and at every login
- shows a confirmation dialog

The `access-workspace://` handler needs no registration step — LaunchServices picks it up from the app bundle. Opening the app while it sits in the `.dmg` or outside Applications is refused with a hint, because a LaunchAgent pointing there would break as soon as the image is ejected.
