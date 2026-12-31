# Changelog

All notable changes to Aster Bridge are recorded here. Earlier history lives in the git log.

## 1.0.26 - 2026-12-31

### What's new
- You can connect AI apps that support the Model Context Protocol (MCP) from the new **AI apps** page. For each app, choose **Read only**, **Ask first**, or **Automatic**.
- To check your custom domain's DNS records from a terminal, use `aster-bridge domains`.
- If a recipient's key stops a message from being sent, your mail app shows what to do next.

### Fixed
- Text that follows an attachment or inline image is kept.
- Older sent replies join their conversation.
- If you lose your connection, changes such as read and starred marks are kept and sent when you reconnect.
- When you edit a contact in another app, Aster Bridge keeps the details that the app doesn't show.

## 1.0.25 - 2026-12-25

### What's new
- When **Require encryption** is on in your Aster Mail settings, Aster Bridge applies it to every message you send. A message to someone outside Aster is sent only if it's already encrypted.

### Fixed
- When a message carries a notice, the text below it is readable in your mail app, and links show their full address.
- Previews and search results keep the spaces between words where a line break or tab was.
- Messages to Aster recipients are also end-to-end encrypted when the address includes a display name.

## 1.0.24 - 2026-12-24

### What's new
- The post-quantum setting now applies to attachments as well as message text.

### Fixed
- Local data stays tied to the account it belongs to when you use more than one account.
- Aster Bridge no longer picks a reserved port when it chooses a free one.
- When you delete an app password, mail apps that were using it disconnect right away.
- A new link to your account is kept only after the server records it.
- Messages with many inline images or attachments load faster.

## 1.0.23 - 2026-12-23

### What's new
- Mail apps that connect through JMAP find, sort, and send messages more reliably.
- Pronouns that you add to a contact stay with the contact in your mail and contacts apps.
- When sending is limited on your account, your mail app shows the reason.

### Fixed
- Mail that you copy or import into a folder stays in the list after a sync.
- Files that you imported with an earlier version open again.
- Photos that a message doesn't display inline stay in its attachments.
- Replies stay in the same conversation as the messages you sent.
- When you sign out and sign in again, the earlier sign-out finishes first.

## 1.0.22 - 2026-12-17

### What's new
- Aster Bridge shows your display address.
- On macOS, you can have Aster Bridge set its local certificate as trusted, so your mail apps connect without a warning.
- JMAP apps can import messages, show text previews of HTML mail, and group received mail into conversations.

### Fixed
- Aster Bridge stays linked after you restart your computer. If the network or your system keyring isn't ready yet, it waits and tries again instead of asking you to link it again.
- Messages that you move, delete, or read in your mail apps stay that way after a sync.
- When you choose a different From address in your mail app, the message goes out from that address.
- Attachments inside encrypted messages appear in your mail apps.
- Older mail stays readable after you reset or renew your keys.
- Drafts leave the Drafts folder after you send them from a JMAP app.

## 1.0.21 - 2026-12-04

### Fixed
- Pictures placed in the body of a message appear in the body in your mail apps instead of as separate attachments.
- System messages stay in place when your mail apps move messages to Junk.

## 1.0.20 - 2026-12-02

### What's new
- Aster Bridge runs a CalDAV server, so your calendar apps can sync with your Aster calendar.
- App, tray, and header icons are sharper on every display.

### Fixed
- Themes and accent colors apply across every surface of the app.
- Sign-in steps run in the right order, and time zone rules and period dates show correctly.
- Messages you send to other Aster accounts keep their subject inside the sealed copy.

## 1.0.19 - 2026-11-26

### What's new
- When Aster Guard is on, a new Aster Bridge sign-in waits one hour before your mail apps can connect, and you can approve it sooner from a device you already use.
- You can choose whether Aster Bridge keeps running or quits when you close its window.
- Aster Bridge shows which addresses have sending turned off and explains why a send from one of them can't go out.
- When a package manager installs Aster Bridge, the package manager handles updates and the in-app updater stays hidden.

### Fixed
- Labels you add or remove in your mail app now move the message in Aster, so deleted and moved messages no longer come back.
- Drafts you save while Aster Bridge is syncing stay in your Drafts folder.
- Drafts you delete on the web disappear from your mail app on the next sync.
- Encrypted messages are checked more strictly before Aster Bridge opens them.

## 1.0.18 - 2026-11-19

### What's new
- Contacts keep their relations and custom social profile labels when they sync to your contacts app.
- The Docker image reads secrets from mounted files, reports its health, and accepts PUID and PGID settings.
- Your first run of Aster Bridge in Docker shows the sign-in steps in the container logs.

### Fixed
- Attachments in encrypted multipart messages now appear in your mail app.
- Sent mail that you archive stays in your Sent folder.
- Account keys, drafts, and prekeys stay consistent across your devices.
- Messages that can't sync on the first attempt sync on the next pass instead of being skipped.
- Attachment notes, message previews, and line endings display correctly.

## 1.0.17 - 2026-11-12

### What's new
- You can run Aster Bridge in Docker.
- Aster Bridge opens mail sent to an OpenPGP key that you imported.
- Aster Bridge shows the sender details of sealed messages in your mail app.
- Mail that you send from an alias is signed with a key that belongs to that address.

## 1.0.16 - 2026-11-05

### Fixed
- On Linux, Aster Bridge opens normally when the desktop session still points accessibility tools to another account, instead of closing with a segmentation fault.

## 1.0.15 - 2026-11-01

### Fixed
- When you delete a message in your mail app, Aster Bridge moves it to Trash in Aster over both IMAP and POP3, and it tells your mail app if the move fails.
- Stars, flags, and message dates stay in sync with Aster. If a change can't reach Aster right away, Aster Bridge keeps it and tries again.
- If a send fails after your mail app hands it off, Aster Bridge tells you in your inbox and in the error log, and a retried send never goes out twice.
- When a link opened outside Aster Bridge asks to set up a mail app, Aster Bridge explains that it can't confirm where the request came from, so you can cancel a setup you didn't start.
- The calendar, contacts, and JMAP servers in Aster Bridge accept connections only from apps on your computer, and Aster Bridge keeps less detail about your searches in its logs.

## 1.0.14 - 2026-10-29

### Fixed
- Aster Bridge includes the latest security updates for the components it uses to download updates, connect securely, and display its window.

## 1.0.13 - 2026-10-29

### What's new
- When an update is available, Aster Bridge shows what's new in it. While the update installs, you can see the download progress and about how much time is left.

### Fixed
- When you rename a built-in tag in your mail app, it now applies the Aster label in the same place in your label list. Previously a renamed tag never reached Aster. To use a different label for a tag, go to **Settings** and choose it under **Built-in tags**.

## 1.0.12 - 2026-10-25

### Fixed
- The built-in tags in your mail app now apply matching Aster labels. Each tag matches a label with the same name, and you can choose a different label for any tag in **Settings** under **Built-in tags**. Previously only tags you created yourself reached Aster.
- Messages you download over POP3 now arrive complete when a line in the message starts with a period.
- When you send a message with only Bcc recipients, Aster users at a custom domain now receive it sealed end to end.
- PGP and plain-text messages that claim to come from an Aster address but can't prove it are now marked as unverified.

## 1.0.11 - 2026-10-23

### Fixed
- When your mail app sends from one of your aliases, the message now goes out from that alias. Previously some mail apps sent it from your main address instead.
- Aliases you created in the Aster Mail apps for Android and iOS now work as sending addresses in Aster Bridge. Previously sending from them failed with a "Sender address rejected" error.
- Tags you add to a message in your mail app now apply the matching Aster label. Previously some mail apps named their tags in a way that Aster Bridge didn't recognize, so the tag never reached Aster.
- Large mailboxes open, search, and sync faster, and Aster Bridge uses less memory while your mail app downloads messages.

## 1.0.10 - 2026-10-18

### Fixed
- On macOS, you can now add Aster Bridge to the built-in mail app. Previously the app reported the Aster Bridge certificate as invalid and didn't offer to trust it.
- Messages to Aster users at a custom domain are now sealed end to end.
- Accepting a contact's new key never lowers the post-quantum protection you had with that contact.
- Signing out now waits for imports, moves, and background syncs to finish, and then removes all local mail data, including old copies of the mail database.
- Connections to the JMAP and CalDAV/CardDAV servers that stall before signing in now close on their own.
- Aster Bridge updates are now signed with a key used only for Aster Bridge.

## 1.0.9 - 2026-10-18

### What's new
- When a mail app signs in to Aster Bridge without TLS, Aster Bridge warns you and explains how to turn on TLS in that app.
- If another app already uses one of the Aster Bridge ports, Aster Bridge tells you which port is taken and how to choose a different one.

### Fixed
- Messages that claim to come from an Aster address but arrive from outside Aster Mail, and attachments the sender didn't sign, are now marked as unverified so you can tell them apart from genuine mail.
- Post-quantum sends now require a signed key from every recipient. If you turn on **Require post-quantum protection for Aster recipients** and a message includes an outside recipient, Aster Bridge stops the send and tells you why.
- When you accept a contact's new key, Aster Bridge keeps the exact key you confirmed, and send errors now tell you whether a key was tampered with or not yet trusted.
- Messages sent only to Bcc recipients from a custom domain stay end-to-end encrypted.
- Signing out now removes all local mail data, including messages that a background import or move was still saving.
- Connections that stall before signing in now close on their own, so they can't hold Aster Bridge open.
- Sign-in errors in your mail app now explain what went wrong when TLS or the app password is the cause.

## 1.0.8 - 2026-10-17

### Fixed
- When your mail app saves a message, such as a draft or a sent copy, the message keeps the same ID after Aster Bridge syncs, so it no longer shows up twice or moves out of its folder.
- Labels that your mail app sets when it saves a message are now applied in Aster Mail.
- PGP-encrypted messages and plain-text messages such as code patches now arrive with their full body intact.

## 1.0.7 - 2026-10-11

### Fixed
- When you turn off **Aster Mail watermark** in Aster Mail settings, messages that you send through Aster Bridge no longer end with "Secured by Aster Mail".
- You can sign in to your mail app with any of your sending addresses as the username, including an address on your own domain.
- The command-line app shows your default sending address instead of always showing your Aster address.

## 1.0.6 - 2026-10-10

### Fixed
- **Check for updates** works. In version 1.0.5 and earlier, Aster Bridge reported that it was up to date even when a newer version was available. To get this fix, download and install version 1.0.6 yourself. Later versions install from **Updates** in the app.
- When a check for updates fails, Aster Bridge tells you instead of reporting that it is up to date.
- Aster recipients can open the attachments on a message that you send through Aster Bridge, including a message that also goes to recipients outside Aster.
- Each hidden Bcc recipient gets a separately protected copy of a message that you send through Aster Bridge.
- When the server refuses a request for one older message, Aster Bridge continues to index the rest of your mailbox.
- When a message moves while its attachments download, your mail app receives it as a new message instead of the wrong content.

## 1.0.5 - 2026-10-07

### What's new
- Aster Bridge syncs every message in every folder, not only the newest 2,000. Older mail is indexed in the background, and its attachments download the first time you open them. To keep only recent mail and save disk space, turn off **Sync all mail** in **General**.
- When a recipient's encryption key changes, Aster Bridge refuses to send and tells you. After you confirm the change with the recipient, you can accept the new key in the app or the command-line app.
- A new setting, **Require post-quantum protection for Aster recipients**, stops a send to an Aster recipient whose keys don't support post-quantum protection.
- The pairing screen and the command-line app show a device fingerprint, so you can confirm that you're approving the right device.

### Fixed
- When one message's attachments can't be downloaded, your mail app still receives the other messages it asked for.
- When you turn off **Sync all mail**, Aster Bridge returns the freed space to your disk.
- Aster Bridge checks attachments and recipient keys against the signed message and refuses anything that was changed.
- Background indexing sends fewer requests, so your sync is less likely to pause.

## 1.0.4 - 2026-10-06

### Fixed
- When the server limits how often your account can sync, Aster Bridge pauses for a minute and then continues. Previously, it logged a warning for Drafts, Trash, and other folders on every sync.
- The command-line app keeps running after a single rejected sign-in. It stops and asks you to sign in again only after it confirms that the device was removed from your account.
- After a device is removed from your account, Aster Bridge stops sending sync requests until you sign in again.

## 1.0.3 - 2026-10-05

### Fixed
- After your encryption keys change, Aster Bridge opens the messages and custom domain addresses that are protected with your earlier keys.

## 1.0.2 - 2026-10-05

### What's new
- Labels that you add in Aster Mail appear as keywords on your messages in your mail app.

### Fixed
- When you sign out, Aster Bridge closes every open connection from your mail apps and confirms that it removed your local data.
- Encrypted messages that Aster Bridge couldn't open before now sync to your mail app, and a message whose sender can't be verified is marked as unverified.
- A search with deeply nested conditions returns an error instead of slowing down Aster Bridge.
- On Linux, Aster Bridge keeps its window sandbox turned on whenever your system supports it.

## 1.0.1 - 2026-10-04

### What's new
- Folders open faster and searches return sooner in your mail app, especially in large mailboxes.
- Attachments for older messages download several at a time, so a new mailbox finishes syncing sooner.
- Contacts and calendar apps connect faster after the first sign-in with an app password.

### Fixed
- Attachments with accented or non-Latin file names keep their names when you download them.
- Sender and recipient names that contain commas or other punctuation display correctly.
- If two Aster Bridge services are set to the same port, Aster Bridge repairs the setting and starts normally.
- Aster Bridge renews its local certificate before the certificate expires, and it reports an error if the certificate can't be loaded.
- Your mail app no longer downloads a folder again after a temporary read error.

## 1.0.0 - 2026-10-03

### What's new
- Aster Bridge reaches version 1.0 and is no longer in beta.

### Fixed
- Aster Bridge stays signed in after your computer wakes from sleep, and it no longer sends a message twice when a send is retried.
- Messages that you send go only to the recipients that your mail app specifies, and a send that fails permanently stops retrying.
- If Aster Bridge can't save a message with all of its attachments, your mail app shows an error instead of saving the message without them.
- Opening a folder in read-only mode no longer marks its messages as read.
- Messages that you delete on another device now disappear from large folders too, and attachment downloads no longer stall the rest of the sync.
- Aster Bridge answers requests from mail and contacts apps more accurately, so folders, searches, and message counts match what is on the server.
- Connections to Aster stay protected if the certificate authority for Aster's servers changes.

## 0.4.38 - 2026-10-02

### Fixed
- Every message that your mail app saves to the Sent folder now appears there. Previously, a sent message could go missing when another recent message had the same subject, which happened most often with templated or repeated mail.
- When you copy a message to another folder, the original now stays where it was, and the copy keeps its flags, tags, and date.
- Moving or searching for the last message in a folder now acts on that message only, instead of on every message in the folder.
- Searches that your mail app runs over a range of messages, such as all unread messages, now return results.
- If you hide the Aster Bridge icon in the system tray, it now stays hidden after Aster Bridge restarts.

## 0.4.37 - 2026-09-30

### What's new
- Tags and keywords that you add to a message in your mail app now stay on the message, and you can search for messages by tag.
- Searches that your mail app runs on the server now return results when the app specifies a character set or when you search for accented or non-Latin words.

### Fixed
- When your mail app changes labels on a message, the message keeps its read and starred status instead of becoming unread.
- Aster Bridge checks search requests more strictly and no longer writes the text that you search for to its log.

## 0.4.36 - 2026-09-28

### What's new
- Aster Bridge has a refreshed design with filled panels and fields, clearer banners and progress bars, and a new button for installing updates.
- When another app is already using a port that Aster Bridge needs, Bridge tells you which port is taken and suggests free ports that you can use instead.

### Fixed
- Aster Bridge refreshes your session in the background instead of signing in again every 50 minutes, and it waits before it retries a refresh that fails.
- You can send messages up to 70 MB, and when the server refuses an attachment, your mail app shows the reason instead of a general error.
- On Windows, Aster Bridge runs the tool that protects its data folder from the Windows system folder only, so a program with the same name in another folder cannot run in its place.
- Copy buttons keep their icon after you copy, buttons keep their size while they load, labels and elapsed times are translated, and layouts display correctly in right-to-left languages.

## 0.4.35 - 2026-09-28

### What's new
- Your custom folders and subfolders appear in your mail app over IMAP and JMAP, nested under their parent folders.
- You can create, rename, move, and delete folders from your mail app, and each change also appears in the Aster apps.
- You can copy and move messages into and out of your custom folders.

### Fixed
- Messages show their Cc and Reply-To addresses in your mail app, so Reply All includes everyone who was copied.
- Messages that you import from an MBOX file, or add from your mail app, keep their Cc and Reply-To addresses.
- When your mail app saves a message to Sent, Aster Bridge no longer mistakes it for an earlier message with the same subject and drops it.

## 0.4.34 - 2026-09-20

### Fixed
- Aster Bridge now signs in with your default sending address instead of always using your primary Aster address.
- You can send from a custom domain address in the mail app you connect to Bridge.
- Bridge refreshes your list of sending addresses when your mail app offers one it does not recognize, so an address you add after signing in works without signing in again.
- Bridge records which sending addresses it skipped at sign-in, which makes a missing address easier to diagnose.

## 0.4.33 - 2026-09-15

### What's new
- Aster Bridge now has a command-line tool. Run the same IMAP, SMTP, POP3, JMAP, and CardDAV servers on a server, a headless machine, or over SSH, with no window and no desktop libraries. Sign in with `aster-bridge login`, start the servers with `aster-bridge serve`, and run `aster-bridge service install` to start them at login. It keeps its own account, cache, and settings, so it runs alongside the desktop app. The README explains how to install it, store keys without a system keychain, and read its exit codes.
- The command-line tool colors its output to match your terminal background. Use `--theme` and `--color` to choose, and it honors `NO_COLOR`.

### Fixed
- Your contacts now reach your mail app over CardDAV. Earlier versions asked the server for the wrong address and returned no cards at all.
- App passwords now show their creation time in your own time zone, so it no longer looks later than the time they were last used.
- Aster Bridge writes far fewer log messages while it syncs. Replies that keep their conversation and contacts it can't read no longer each write a warning.

## 0.4.32 - 2026-09-14

### Fixed
- Aster Bridge now starts when its local database contains tables it didn't create, for example after another tool wrote to the same folder. It repairs the database, or moves it aside and starts with a fresh one, instead of quitting before the window opens.

## 0.4.31 - 2026-09-14

### Fixed
- When you reply to a message from your mail app through Aster Bridge, the reply now stays in the same conversation for you and for the recipient. Earlier versions sent every reply as a new conversation, including replies between Aster addresses.
- Messages that you send through Aster Bridge now appear in your Sent folder on the web, in the Aster apps, and in your mail app.
- Aster Bridge now refreshes your session in the background, so it no longer signs in again every 50 minutes.

## 0.4.30 - 2026-09-03

### Fixed
- Messages that you send from your mail app through Aster Bridge now include their attachments. Earlier versions delivered the message without the files, and no error told you.
- Inline images in HTML messages that you send arrive in place.
- Messages that wait in the outbox and go out later keep their attachments.
- Drafts that you saved on the web with attachments now show those attachments in your mail app, and sending a draft through JMAP includes the attachments, the Cc and Bcc recipients, and the HTML formatting.

## 0.4.29 - 2026-09-03

### Fixed
- Aster Bridge now downloads the attachments of your messages, so they open in your mail app the same way they do on the web. Messages that arrived earlier with the "Aster Bridge cannot download yet" note get their attachments during the next few syncs, and your mail app fetches the completed message on its own.
- Inline images in HTML messages show in place.
- If the attachments of a message are still downloading, or Aster Bridge could not decrypt them, a short note at the end of the message says so.
- Attachment names that contain quotes, non-Latin characters, or line breaks are encoded safely in the message headers.

## 0.4.28 - 2026-08-25

### Added
- On Mac, Aster Bridge now has a full menu bar: **About Aster Bridge**, **Check for Updates**, **Settings** (Command-Comma), an **Edit** menu, a **View** menu with **Sync Now** (Command-R), a **Window** menu, and a **Help** menu.
- The menu bar icon now shows the bridge status, and lets you start or stop the bridge, sync now, open settings, and check for updates without opening the window.
- The app remembers the size and position of its window between launches.
- You get a system notification when an update is available and when a message can't be sent.

### Changed
- On Mac, the menu bar icon is now a monochrome template image, so it matches the other status items in light and dark menu bars.
- On Mac, closing the window removes Aster Bridge from the Dock and the app switcher while it keeps running in the menu bar. Click the menu bar icon to bring it back.
- On Mac, background mode no longer leaves a Dock icon with no window behind it.
- Quitting waits up to a few seconds for queued messages to finish sending before the app closes.
- The About panel and Finder now show the copyright and app category.

## 0.4.27 - 2026-08-25

### Changed
- The app icon on Mac now sits on a white rounded tile, so it matches the other apps in the Dock.

## 0.4.26 - 2026-08-24

### Fixed
- The AppImage now opens on Arch Linux, Fedora, and other distributions that ship a recent version of Mesa. It stopped at a blank window and an `EGL_BAD_PARAMETER` error before, because it carried its own copy of a system graphics library that the graphics driver could no longer use.
- The AppImage now starts on systems that do not have the ALSA sound library installed, instead of stopping with a missing library error.
- Building Aster Bridge from source with `cargo build` or `cargo install` now produces an app that shows its own interface. It previously tried to load the interface from a development server and showed "Could not connect to localhost: Connection refused".
- Building the app before you build the web interface now stops with a message telling you which step to run, instead of finishing and leaving you with an app that has nothing to display.

## 0.4.20 - 2026-08-19

### Fixed
- Copying mail into your Aster account no longer times out in mail clients that limit how long they wait for a reply. Bridge now confirms that it's still working while it stores each message, so large migrations finish instead of retrying the same message forever.

## 0.4.17 - 2026-08-11

### Fixed
- Copying mail from another provider into your Aster account now works. Any mailbox accepts copied messages, not only Sent and Drafts, and each message keeps its original date, sender, and read state.
- Copied mail now appears in the web app and on your phone, not only in the mail client that copied it.
- Copying the same mail twice no longer creates duplicates, so an interrupted migration is safe to run again.
- Large migrations no longer stall partway through. Bridge waits out the account rate limit instead of dropping messages, and moving or copying more than 100 messages at once now succeeds.
- Searching by header, cc, bcc, or keyword now returns only matching messages. Mail clients that search before copying no longer skip your mail.
- Creating a mailbox that already exists now succeeds, so clients that set up a folder tree before copying no longer stop with an error.
- A message larger than the 40 MB limit now fails on its own instead of disrupting the rest of the session.

### Security
- Bridge no longer shares its local IMAP, POP, and SMTP ports on Windows, so another app on your computer can't take them over.

## 0.4.15 - 2026-08-01

### Fixed
- Message dates now render correctly in connected mail clients (a 0.4.14 regression could show malformed Date headers).
- Opening a message in a mail client now marks it read in your Aster account, not just locally.
- Queued sends interrupted by a crash or shutdown are picked up again on restart instead of being silently dropped.
- Send retries no longer deliver duplicates when the first attempt actually went through.
- Existing caches migrate their stored message dates so search and sorting work on mail synced by older versions.
- Read and flag changes made elsewhere now appear immediately in clients that keep an open connection.

### Security
- Updated bundled dependencies (quinn-proto).

## 0.4.14 - 2026-08-01

### Fixed
- Apple Mail no longer errors with "APPEND not supported" when saving sent messages, and send retries no longer deliver duplicates; saves to Sent are matched against the copy already stored in your account.
- Deleting messages over IMAP, POP3, or JMAP now deletes them in your Aster account as well, so deleted mail no longer comes back.
- Messages deleted, moved, read, or starred in the web and mobile apps now sync down to connected mail clients.
- Marking mail read or unread in Apple Mail now reliably syncs to your account.
- Moving, flagging, and deleting messages from JMAP clients now works and syncs everywhere.
- Read-only mailbox sessions can no longer modify or expunge messages, and UID EXPUNGE only removes the messages it names.
- Quoted-phrase searches and date-based searches now return correct results, and message dates display correctly in every client.
- Mailbox updates while a client is idling now report the exact removed message, keeping message lists consistent.

## 0.4.1 - 2026-06-16

### Changed
- Refreshed the Configuration and Settings screens: a clearer connection status with a colored status icon, a larger Connect/Disconnect button, and tidier cards.
- Toast notifications now match the web app, copying a value shows a toast instead of changing color, and hover feedback is instant with a pointer cursor on controls.
- Setup guide popups no longer flicker when closing.

## 0.4.0 - 2026-06-15

### Added
- Internal Aster-to-Aster mail that is end-to-end encrypted now decrypts locally inside the Bridge, so your connected mail client can read it. Decryption happens entirely on your device; the server never sees your messages.

### Changed
- Redesigned the Configuration and Settings screens into clean, grouped cards that match the web app.
- Copying a value now shows a brief confirmation toast, and hover feedback across the app is instant.

## 0.3.1 - 2026-06-15

### Fixed
- Messages keep stable identifiers after you delete mail, so connected clients no longer mismatch or re-download messages.
- POP3 list and message sizes are now exact, and a rare crash on unusually formatted messages is gone.
- Sending now fails fast with a clear error when a server rejects your credentials, instead of silently retrying.
- Archiving, trashing, and marking spam fully clean up the old folder state behind the scenes.
- Live updates recover on their own after a busy burst of mail instead of going quiet, and only the update types a client asks for are sent.

### Changed
- Greatly expanded the automated test suite for steadier releases.

## 0.3.0 - 2026-06-14

### Added
- Aster Bridge now follows your operating system's light and dark color scheme automatically.
- Honors your system text size and reduced-motion preferences.

### Changed
- Redesigned the mail-client setup guides to be cleaner and easier to follow, with subtle row animations.
- Sharper app, taskbar, and window icons across every size.
- Brand-blue sync progress bar and a larger connected-status indicator.
- Modal shadow now matches the web app, and horizontal scrolling is gone.

### Fixed
- Much faster POP3 on large mailboxes, with accurate list and message sizes and correct deletion.
- Steadier connections: responses flush promptly, password hashing runs off the main thread, and API connections are hardened.
- More reliable IMAP CHECK handling.

## 0.2.6

- Baseline for this changelog. See the git history for earlier releases.
