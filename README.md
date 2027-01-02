<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/aster_bridge_logo_dark@3x.png" />
  <img width="213" alt="Aster Bridge" src="public/aster_bridge_logo_light@3x.png" />
</picture>

# Aster Bridge

Aster Bridge is a free, open-source local mail relay for Aster Mail. It lets any standard desktop email client connect to your Aster account over IMAP, SMTP, POP3, and JMAP. It also lets contacts and calendar apps sync your address book over CardDAV and your calendars over CalDAV.

Your mail, contacts, and calendars are stored encrypted on Aster's servers. The bridge decrypts them locally on your machine so your client can read them, and it encrypts mail that you send to other Aster users before it leaves your device. Mail to an outside address is handed to the Aster mail server over TLS for delivery. When Require encryption is on in your Aster settings, the bridge sends mail to an outside address only if your mail app already encrypted it with inline OpenPGP.

You can sign up at [astermail.org](https://astermail.org). Aster Bridge requires a Star plan or higher.

## How it works

The bridge runs silently in the background and exposes IMAP, SMTP, JMAP, POP3, CardDAV, and CalDAV servers. By default they listen on 127.0.0.1, so only apps on the same computer can connect. Your mail, contacts, and calendar apps connect to these ports using an app password you generate inside the bridge. If you run the bridge in Docker on a home server, or start the command-line tool with `--listen`, it also serves other devices on your private network. In that mode it requires TLS for every connection and accepts connections only from private addresses, unless you set other ranges with `--allow-from`. All encryption and decryption happens locally, and the connection to Aster always uses TLS.

| Protocol | Default port |
|---|---|
| IMAP (STARTTLS) | 1143 |
| IMAP (implicit TLS) | 1993 |
| SMTP (STARTTLS) | 1025 |
| JMAP | 1080 |
| CardDAV and CalDAV | 1081 |
| POP3 | 1110 |
| POP3 (implicit TLS) | 1995 |

Ports shift automatically if something else is using them. The bridge UI always shows the actual ports in use.

## Getting started

1. Download the latest installer from [Releases](https://github.com/Aster-Privacy/Aster-Bridge/releases)
2. Open Aster Bridge. On first launch it shows a pairing code
3. Enter the code at [app.astermail.org/link-device](https://app.astermail.org/link-device) to link your account
4. Go to the **App Passwords** tab and generate a password for your mail client
5. Add an IMAP/SMTP account in your client pointing at `127.0.0.1` with the ports and app password shown in the bridge
6. To sync contacts, add a CardDAV account in your contacts app using the account URL shown on the **CardDAV Server** card, with the same username and app password
7. To sync calendars, add a CalDAV account in your calendar app using the calendar URL shown on the same card, with the same username and app password

CardDAV works with any client that speaks RFC 6352, including Contacts on macOS and iOS, DAVx5 on Android, and Thunderbird. CalDAV works with clients that speak RFC 4791. Your contacts and events are decrypted on your device only. By default the bridge serves them over the loopback interface, so they don't travel over the network in readable form.

Over CalDAV you can read, create, change, and delete events in your existing calendars, and rename a calendar or change its color. To create or delete a calendar, or to send and answer invitations, use Aster Calendar. CalDAV serves events only, so tasks and journal entries aren't synced. Aster's servers can see some details that the calendar needs to work, such as when an event was changed, its encrypted size, and how many events each calendar holds. The bridge sends each event only as an encrypted blob, so its title, description, location, time, and attendees stay encrypted. If you turn on free/busy sharing or a booking page in Aster Calendar, the busy times and bookings you share are stored so that other people can see them. Aster's servers also fetch any outside calendar that you subscribe to.

TLS is on by default using a self-signed certificate generated on your machine. Your mail client or contacts app warns the first time you connect; accept the certificate to continue. The bridge shows the certificate path and SHA-256 fingerprint on the TLS screen so you can verify it.

## Install on Linux

Each release carries a `.deb`, an `.rpm`, a pacman package for Arch Linux, and an AppImage. Install the package that matches your distribution, or make the AppImage executable with `chmod +x` and run it.

On Arch Linux, download `Aster-Bridge-x86_64.pkg.tar.zst` from the release and install it with pacman:

```
sudo pacman -U Aster-Bridge-x86_64.pkg.tar.zst
```

The package installs `aster-bridge` in `/usr/bin` and adds Aster Bridge to your app launcher. To build the same package yourself, run `makepkg` in `packaging/arch`.

Aster Bridge draws its window with WebKitGTK, which every package expects to find on the system. If the app starts but the window stays empty, install the WebKitGTK 4.1 runtime for your distribution:

| Distribution | Package |
|---|---|
| Debian, Ubuntu | `libwebkit2gtk-4.1-0` |
| Arch Linux | `webkit2gtk-4.1` |
| Fedora | `webkit2gtk4.1` |
| openSUSE | `libwebkit2gtk-4_1-0` |

## Use AI apps with your mail

Connect Claude, ChatGPT, Cursor, or another AI app, and ask it to find an email, draft a reply, or tidy your inbox. AI apps connect through Aster Bridge on your computer with the Model Context Protocol (MCP). Aster doesn't limit how much you use them.

### Connect an AI app

1. Open Aster Bridge and sign in.
2. Click **AI apps**, and then click **Connect** next to your app.
3. Choose how much it can do on its own.
4. Restart the AI app, and then ask it something, such as "What needs a reply today?"

From the command line, start Aster Bridge, and then run this in another terminal:

```
aster-bridge mcp connect
```

Aster Bridge sets up Claude Desktop, Claude Code, ChatGPT and Codex, Cursor, VS Code, Grok Build, and Gemini CLI for you. For any other app that runs MCP servers on your computer, run `aster-bridge mcp connect "App name"` and paste the text that it shows into the app's MCP settings. AI apps that run only in a browser or on a phone can't connect.

### Choose what it can do

| Mode | What it means |
|---|---|
| Read only | The app can search and read. It can't change anything. |
| Ask first | The app also drafts and organizes on its own. It asks before it sends mail, moves an event or task to the trash, or makes a change that's hard to undo. This is the default. |
| Automatic | The app also emails people you know on its own. It still asks before it writes to someone new, sends your files, forwards mail outside your account, deletes or erases anything forever, or turns off an alias. |

When an app needs a yes, you see exactly what it wants to do. The question appears in the AI app if the app can show it, and otherwise in Aster Bridge. In a terminal, run `aster-bridge mcp approve`. You can answer in either place, and the first answer counts.

If you set an AI app to answer questions for you, it can also answer these. Leave that off for Aster Mail to keep the decision yours.

### Stay in control

| To do this | Run this |
|---|---|
| See your AI apps | `aster-bridge mcp` |
| Check that everything is ready | `aster-bridge mcp check` |
| Keep Aster Bridge running in the background | `aster-bridge service install` |
| Change what an app can do | `aster-bridge mcp access claude --mode read-only` |
| Hide mail from AI apps | `aster-bridge mcp block bank@example.com` |
| Watch what they do | `aster-bridge mcp watch` |
| Turn them all off | `aster-bridge mcp stop` |

### Know what you share

The mail that an AI app reads goes to the company behind that app, under its privacy policy. Aster doesn't receive it. An email can also contain text written to trick an AI app, so check each request before you approve it. In Automatic mode, the app can reply to people you know without asking, and a reply can include text from your mail. If that matters to you, use Ask first. To keep something private, hide its sender, folder, or label.

## Run Aster Bridge from the command line

The `aster-bridge` command-line tool runs the same IMAP, SMTP, POP3, JMAP, CardDAV, and CalDAV servers as the desktop app, without a window. Use it on servers, headless machines, and terminals over SSH. It needs the same Star plan or higher, and it checks your plan the same way the desktop app does.

### Install the command-line tool

To get the tool, open **Settings** > **Bridge** in Aster Mail and choose your platform under **Command line**, or download it from the [latest release](https://github.com/Aster-Privacy/Aster-Bridge/releases/latest). Each release carries an archive for your platform, with a matching `.sha256` checksum file:

| Platform | Archive |
|---|---|
| Linux (x86-64) | `aster-bridge-cli-x86_64-unknown-linux-gnu.tar.gz` |
| Linux (ARM64) | `aster-bridge-cli-aarch64-unknown-linux-gnu.tar.gz` |
| macOS (Apple silicon and Intel) | `aster-bridge-cli-universal-apple-darwin.tar.gz` |
| Windows (x64) | `aster-bridge-cli-x86_64-pc-windows-msvc.zip` |

To install on Linux, download the archive and its checksum, verify it, and put the binary on your `PATH`:

```
sha256sum -c aster-bridge-cli-x86_64-unknown-linux-gnu.tar.gz.sha256
tar -xzf aster-bridge-cli-x86_64-unknown-linux-gnu.tar.gz
install -m 755 aster-bridge-cli-x86_64-unknown-linux-gnu/aster-bridge ~/.local/bin/
```

The Linux binary doesn't need WebKitGTK, GTK, or D-Bus libraries. On macOS, use `shasum -a 256 -c` to verify the archive. If you download it with `curl` instead of a browser, macOS doesn't ask you to confirm the first launch. On Windows, extract the zip file and run `aster-bridge.exe` from PowerShell or Command Prompt.

### Sign in

To link the tool to your account, run:

```
aster-bridge login
```

The tool shows a code. Enter it at [app.astermail.org/link-device](https://app.astermail.org/link-device) in a browser where you're signed in to Aster Mail, and the tool finishes signing in. If you can't keep the terminal open, run `aster-bridge login --no-wait`, enter the code, and then run `aster-bridge login` again within 10 minutes.

### Start the servers

To run the servers in the foreground, run `aster-bridge serve`. Press Control-C to stop them. In another terminal, `aster-bridge status` shows your account, plan, ports, and sync state.

If your plan no longer includes Aster Bridge, `serve` stops with exit code 4 and tells you how to upgrade. The tool also stops when you sign this device out from another app or when the session expires.

To create a password for your email app, run `aster-bridge app-password create --label "Laptop"`. The password appears once, so copy it before you close the terminal. Use `aster-bridge app-password list` and `aster-bridge app-password revoke ID` to manage passwords, and `aster-bridge tls fingerprint` to verify the certificate that your email app shows. On macOS, run `aster-bridge tls trust` to trust the certificate for mail apps on your Mac. macOS asks for your password first.

The command-line tool keeps its own account, cache, and settings, so it can run alongside the desktop app. If both run on the same computer, give the command-line tool different ports:

```
aster-bridge config set imap_port 2143
aster-bridge config set smtp_port 2025
```

Aster Bridge syncs every message in every folder. It first syncs the newest 2,000 messages in each folder, then indexes older mail in the background. Attachments of older mail are downloaded the first time a mail app opens them. To keep only the newest 2,000 messages per folder and save disk space, run `aster-bridge config set full_mail_history false`. Older mail that was already indexed is removed from this computer the next time the bridge starts. It stays in your Aster account.

### Run in the background

To start Aster Bridge automatically, sign in and then run `aster-bridge service install`. The tool registers itself with your platform's service manager:

| Platform | Service manager |
|---|---|
| Linux | A systemd user service |
| macOS | A launchd agent |
| Windows | A startup entry that runs when you sign in |

Use `aster-bridge service status` to check the service and `aster-bridge service uninstall` to remove it. On Linux, a user service stops when you sign out. To keep it running without an active session, run `sudo loginctl enable-linger $USER`.

### Store keys without a system keychain

The tool stores its keys in the system keychain: the macOS Keychain, Windows Credential Manager, or the Secret Service on Linux. Servers often don't run a Secret Service. To store keys in an encrypted file instead, point the tool at a key file and create the key:

```
export ASTER_BRIDGE_SECRET_KEY_FILE=~/.config/aster-bridge.key
aster-bridge secret-key create
aster-bridge --secret-backend file login
```

Set `ASTER_BRIDGE_SECRET_BACKEND=file` so every command uses the file. Under systemd, you can supply the key as a credential named `secret-key` instead. Keep the key somewhere safe, because the tool can't read your account without it.

### Check your custom domains

To see the custom domains on your account and which DNS records are missing, run `aster-bridge domains list`. To see the exact records a domain needs, or to check them again after you change your DNS, name the domain:

```
aster-bridge domains records example.com
aster-bridge domains check example.com
```

Each record shows the host to enter at your DNS provider and a note when it could affect mail you already have. With `--json`, `ready` is `true` once every required record is found. To add or remove a domain, use Aster Mail.

### Colors

Aster Bridge colors its output when your terminal supports color, and it matches those colors to your terminal background. To choose the background yourself, use `--theme`:

```
aster-bridge --theme dark status
aster-bridge --theme light status
```

To turn color off, or to keep it on when you redirect output to a file, use `--color`:

```
aster-bridge --color never status
aster-bridge --color always status > status.txt
```

To set either one for every command, use the `ASTER_BRIDGE_THEME` and `ASTER_BRIDGE_COLOR` environment variables. Aster Bridge also honors `NO_COLOR`, and it never colors `--json` output.

### Data folders and scripting

The tool keeps its data in the following folder. To use another folder, pass `--data-dir` or set `ASTER_BRIDGE_DATA_DIR`.

| Platform | Folder |
|---|---|
| Linux | `~/.local/share/com.astermail.bridge.cli` |
| macOS | `~/Library/Application Support/com.astermail.bridge.cli` |
| Windows | `%LOCALAPPDATA%\com.astermail.bridge.cli` |

Add `--json` to any command for machine-readable output. Every command exits with one of these codes:

| Code | Meaning |
|---|---|
| 0 | The command succeeded. |
| 1 | An error occurred. |
| 2 | The command or its options aren't valid. |
| 3 | You aren't signed in, or the servers aren't running. |
| 4 | Your plan doesn't include Aster Bridge, or the plan check failed. |
| 5 | The session expired, this device was signed out, or someone declined the sign-in on another Aster device. |
| 6 | The keychain or key file isn't available. |
| 7 | Another Aster Bridge process is using the data folder. |
| 8 | This device is waiting for activation after a new sign-in. Mail apps can connect after the time that the tool shows. |

While the device waits for activation, `aster-bridge status --json` reports `account_state` as `guard_pending`, and `aster-bridge healthcheck --json` reports `healthy` as `true` and `ready` as `false`. When Aster asks this device to sign in again, `account_state` is `sign_in_again`.

## Run Aster Bridge in Docker

To run Aster Bridge on a home server or NAS, use the `ghcr.io/aster-privacy/aster-bridge` image. The container serves every device on your private network, keeps TLS on, and accepts connections only from private addresses. The image runs on 64-bit Intel and ARM hardware. For setup steps and a Compose file, see the [Docker setup guide](packaging/docker/README.md).

## Build from source

Building the desktop app takes two steps, because the Rust binary embeds the web interface at compile time. Build the interface first, then the binary:

```
git clone https://github.com/Aster-Privacy/Aster-Bridge.git
cd Aster-Bridge
npm install
npm run tauri:build
```

`npm run tauri:build` runs both steps and writes installers to `src-tauri/target/release/bundle/`. To produce only the binary, run `npm run build` first, then `cargo build --release` in `src-tauri/`. A bare `cargo build` or `cargo install` without a preceding `npm run build` stops with an error telling you which step is missing, so you never get a binary with nothing to display.

To work on the app, run `npm run tauri:dev`. This build loads the interface from the Vite dev server on `http://localhost:5174` instead of from the binary, and it is the only build that expects a dev server to be running.

Building on Linux also needs the WebKitGTK, GTK, and app indicator development packages. On Debian and Ubuntu:

```
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev libxdo-dev build-essential
```

On Arch Linux:

```
sudo pacman -S webkit2gtk-4.1 gtk3 libayatana-appindicator librsvg xdotool base-devel
```

## Documentation

Full setup guides, including per-client instructions, app passwords, ports and TLS, and troubleshooting, are at [astermail.org/bridge/docs](https://astermail.org/bridge/docs).

## Community

Join our [Discord](https://discord.gg/R4XqRUfgWZ) to share feedback, ask questions, and contribute to the privacy community. You can also find us on [X](https://x.com/AsterPrivacy) and [Reddit](https://www.reddit.com/r/AsterPrivacy).

If you have any questions or security disclosures, email us at [hello@astermail.org](mailto:hello@astermail.org) or [security@astermail.org](mailto:security@astermail.org). **Do not open a public issue for security vulnerabilities.** Read [SECURITY.md](SECURITY.md) for the full security vulnerability disclosure process.

## Contributing

We welcome contributions of all kinds. Read [CONTRIBUTING.md](https://github.com/Aster-Privacy/.github/blob/main/CONTRIBUTING.md) before opening a pull request.

By contributing to any Aster repository, you agree that your contributions will be licensed under [AGPL v3](https://www.gnu.org/licenses/agpl-3.0.en.html).
