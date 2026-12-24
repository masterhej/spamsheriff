# Local tools and provider sign-in

The optional Python companion can back up your mail, remove old archived originals, install signed reporting rules, inspect QR codes and set up short-lived OAuth access. The desktop app and ordinary SMTP and IMAP profiles work without Python.

The examples use a source checkout and Python 3.11 or later. In a packaged installation, substitute the path to the installed **spamsheriff_tools.py**. Replace **STATE** with your actual [state directory](../README.md#configuration-and-upgrades). Close SpamSheriff and stop any CLI watcher before changing or copying that directory. Test a restore before discarding originals.

If you use a virtual environment, install only the dependencies for the operations you want.

| Operation | Python packages |
| --- | --- |
| Backup, restore, directory verification | `cryptography` |
| Offline QR recognition | `Pillow`, `zxing-cpp>=3` |
| Google browser sign-in | `google-auth-oauthlib` |
| Microsoft browser sign-in | `msal` |
| Archive retention | Standard library |

## Backup and restore

```sh
python3 scripts/spamsheriff_tools.py backup STATE mail.ssb
python3 scripts/spamsheriff_tools.py restore mail.ssb RESTORED
```

Choose a new backup file outside the state directory. Keep the passphrase in a secure place. The backup contains your SQLite snapshot, case history, preferences, profiles, vault key, message originals, UI theme and installed routing data. The cache is disposable. A holder of both the file and the passphrase can recover the saved credentials. The helper uses scrypt and AES-256-GCM with a fresh salt and nonce. It needs enough free space for a temporary local copy of the data during backup and restore.

Restoration requires a new directory. The helper checks the authentication tag, restricts archive paths and checks the restored database. Set **SPAMSHERIFF_STATE_DIR** to the restored directory and review the account, pending reports and sync schedule before resuming work. A restored copy can have an older delivery history than the live database. Keep only one copy active.

## Archive retention

```sh
python3 scripts/spamsheriff_tools.py retain STATE --days 90
python3 scripts/spamsheriff_tools.py retain STATE --days 90 --apply
```

The first command counts eligible archived originals. **--apply permanently removes them.** Age starts at archiving, or at the first upgrade for archives that have no timestamp. This is a manual cleanup. The helper skips queued, in-flight and uncertain reports and pending imports.

Summary-only records stay archived with their hashes, subjects, extracted evidence, provider notes, reply excerpts and delivery history. They can no longer be restored to the sending queue. Statistics that need the raw email exclude missing originals. Backups can still contain these messages. Run the same cleanup again if file deletion was interrupted.

## Signed routing updates

```sh
python3 scripts/spamsheriff_tools.py install-directory STATE rules.json rules.sig --publisher publisher.pub
python3 scripts/spamsheriff_tools.py install-directory STATE newer.json newer.sig
python3 scripts/spamsheriff_tools.py rollback-directory STATE
```

Before the first install, obtain the publisher's raw 32-byte Ed25519 public key through a trusted channel and verify its fingerprint independently. Never accept a replacement public key solely because it came with the download. The application ships with a bundled directory. No external publisher key or update feed is configured by default.

The publisher signs the exact UTF-8 bytes of a complete directory, using the existing schema version 1 and an increasing positive integer **revision**. The signature file is a raw 64-byte Ed25519 signature. **last_verified** on a provider uses the date of a documented check in YYYY-MM-DD format. The companion pins the public key and holds the previous revision for rollback. On startup the app verifies the active file and falls back to the bundled directory if verification fails. The same directory supplies the provider rules and the allowed form URLs. Review existing drafts separately.

## QR codes

```sh
python3 scripts/spamsheriff_tools.py qr suspicious.eml
python3 scripts/spamsheriff_tools.py qr image.png
```

This command prints a JSON list of HTTP and HTTPS links. It reads images locally and never opens the links, contacts a provider or adds a recipient. Treat the output as untrusted. The limits are 25 MiB per input, 40 images, 12 megapixels per image and 48 megapixels total. It handles common PNG, JPEG, GIF, WebP and BMP inputs. It does not render HTML or retrieve remote images.

## Browser authorization

Register a desktop OAuth application with the provider, allow loopback redirects, and use a trusted installed SpamSheriff CLI. The helper launches your browser and passes the short-lived access token directly to the CLI through standard input. Your profile vault holds the token. The helper does not persist refresh tokens. Run it again when access expires. This also means scheduled IMAP sync requires a fresh sign-in after expiry.

```sh
python3 scripts/spamsheriff_tools.py sign-in STATE google reader@example.org \
  --cli /path/to/spamsheriff-cli --google-config desktop-client.json
python3 scripts/spamsheriff_tools.py sign-in STATE microsoft reader@example.org \
  --cli /path/to/spamsheriff-cli --client-id YOUR_PUBLIC_CLIENT_ID
```

Google requires its [native application flow](https://developers.google.com/identity/protocols/oauth2/native-app) and [mail scope for IMAP and SMTP](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol). Microsoft uses [delegated IMAP and SMTP permissions](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) with a public client. Choose the account matching the address you supplied. Tenant restrictions can disable either protocol.

The helper creates or renews the matching **OAuth /** profiles for the provider's standard TLS hosts. A different host, port, account or TLS setting invalidates use of the token. Reopen Settings and test both connections. Password profiles remain separate. Keep client configuration files out of source control.

## Release maintainers

The update dialog checks the [latest GitHub release](https://docs.github.com/en/rest/releases/releases#get-the-latest-release) on demand. It offers an exact platform filename only when a SHA-256 digest is available. The digest checks downloaded bytes against the same release service. The application never launches the installer. Publisher signing is a separate step.

- Windows packaging uses [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) when **SPAMSHERIFF_WINDOWS_THUMBPRINT** selects an installed signing certificate and **SPAMSHERIFF_TIMESTAMP_URL** provides its HTTPS timestamp service. It signs and verifies the app executables and the installer.
- macOS packaging uses a Developer ID identity in **SPAMSHERIFF_MAC_IDENTITY** and a keychain profile in **SPAMSHERIFF_NOTARY_PROFILE**. It signs nested executables and the app, submits the DMG with [notarytool](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), and staples and validates the ticket. Development builds use the original ad hoc signature when no identity is supplied.
- Use the appropriate signing infrastructure. Keep private keys and account credentials on the signing host. A local build with no signing configuration provides no evidence of publisher signing.
