<div align="center">

# <img src="docs/assets/spamsheriff-icon.png" alt="" width="40" height="40" align="absmiddle" />&nbsp;SpamSheriff

**Trace spam to its source.** Review the evidence and report it to the right abuse desk.<br>
<sub>Desktop + CLI · Windows, Linux, macOS · [C++20&nbsp;+&nbsp;Nuski](#build-and-test)</sub>

[![Latest release](https://img.shields.io/github/v/release/masterhej/spamsheriff?style=flat&logo=github&label=&labelColor=17253b&color=a45b08)](https://github.com/masterhej/spamsheriff/releases/latest)
[![Total downloads](https://img.shields.io/github/downloads/masterhej/spamsheriff/total?style=flat&label=total%20downloads&labelColor=17253b&color=087990)](https://github.com/masterhej/spamsheriff/releases "All release files across all versions")
[![203 verified operators](https://img.shields.io/badge/203_operators-08775f?style=flat)](data/abuse_routing.json "Abuse directory")
[![Whodis RDAP and WHOIS lookups](https://img.shields.io/badge/RDAP%2FWHOIS-087990?style=flat)](#what-spamsheriff-does "Whodis lookups")
[![ARF reports under RFC 5965](https://img.shields.io/badge/ARF-RFC_5965-a45b08?style=flat&labelColor=17253b)](#what-spamsheriff-does)
[![AGPL-3.0-only license](https://img.shields.io/badge/AGPL--3.0--only-17253b?style=flat)](LICENSE)<br>
<sub><a href="https://cyberfracture.com/software/spamsheriff/" title="SpamSheriff website · cyberfracture.com" aria-label="SpamSheriff website">🌐</a> ·
**[Download](#prebuilt-releases)** ·
[Quickstart](#getting-started) ·
[Demo](#demo-video) ·
[Workflow](#how-it-works) ·
[Screenshots](#desktop-screenshots) ·
[Features](#what-spamsheriff-does) ·
[Build](#build-and-test "Build and test") ·
[Config](#configuration-and-upgrades "Configuration and upgrades") ·
[DeepWiki&nbsp;↗](https://deepwiki.com/masterhej/spamsheriff)</sub>

</div>

## Why SpamSheriff?

A sender can forge the `From` address. SpamSheriff checks which server handed the message to your mail provider, then uses [Whodis](https://github.com/masterhej/whodis) to find the network operator.

SpamSheriff stores your mail locally and runs [10 safety checks](#what-spamsheriff-does) before sending. Review the recipients and redactions, then send a report through your SMTP account or [copy the evidence into a web form](#preparing-an-abuse-form).

**New in [v0.5.0](https://github.com/masterhej/spamsheriff/releases/tag/v0.5.0)** · [Review a batch](#review-a-batch) · [Track cases and replies](#track-cases-and-replies) · [Reporting outcomes](#reporting-outcomes) · [Responder-verified routing & dedup](#what-spamsheriff-does) · [Backup and maintenance](docs/maintenance.md)

## Demo Video

<table>
  <tr>
    <td width="30%"><a href="https://github.com/masterhej/spamsheriff/releases/download/v0.1.1/SpamSheriff-v0.1.1-Showcase-1080p60.mp4"><img src="docs/assets/spamsheriff-banner.png" alt="Watch the widescreen SpamSheriff demo" width="100%" /></a></td>
    <td>
      Watch SpamSheriff trace a pasted email and send an RFC 5965 report over STARTTLS.<br><br>
      <a href="https://github.com/masterhej/spamsheriff/releases/download/v0.1.1/SpamSheriff-v0.1.1-Showcase-1080p60.mp4">▶︎ Widescreen</a> <sub>1920 × 1080 · 65s</sub><br>
      <a href="https://github.com/masterhej/spamsheriff/releases/download/v0.1.1/SpamSheriff-v0.1.1-Showcase-9x16-1080x1920-60fps.mp4">▶︎ Vertical</a> <sub>1080 × 1920 · 38s</sub><br>
      <sub>MP4 · 60 fps · v0.1.1</sub>
    </td>
  </tr>
</table>

## How It Works

![Import an original email, trace its source and report it to the operator](docs/assets/spamsheriff-explainer.png)

1. **Import the original message.** Copy the full email source and choose **Paste Clipboard**, drop `.eml` or `.mbox` files, watch a directory, or pull messages from a spam folder over IMAP.
2. **Review the evidence.** SpamSheriff follows the trusted `Received` headers, checks the connecting IP with DNS and [Whodis](https://github.com/masterhej/whodis), and suggests abuse contacts. Check each recipient and the redacted report preview.
3. **Notify the operator.** Choose **Send Reports** for the checked recipients or **Open form** beside a provider to open its reporting site with copy-ready evidence in SpamSheriff. The operator decides what action to take.

---

## Desktop Screenshots

The [Nuski](https://github.com/cyberfracture/nuski) desktop app runs on Windows, Linux and macOS. These v0.5.0 screenshots use synthetic messages and simulated delivery results. Select an image for a full-size view.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-01-cockpit-report.png"><img src="docs/assets/screenshots/screenshot-01-cockpit-report.png" alt="Message queue, selected recipient and draft in Midnight" width="100%" /></a><br/>
      <b>Review a report.</b> Choose the recipients and check exactly what each one will receive.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-15-delivery.png"><img src="docs/assets/screenshots/screenshot-15-delivery.png" alt="Live SMTP stages and progress bars for twelve reports" width="100%" /></a><br/>
      <b>Follow delivery.</b> Collapse the bars and reopen them with <b>Progress</b>.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-17-report-forms.png"><img src="docs/assets/screenshots/screenshot-17-report-forms.png" alt="Report forms queue with Open form beside two providers" width="100%" /></a><br/>
      <b>Handle a rejection.</b> Use <b>Open form</b> beside the provider to continue online.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-16-archive.png"><img src="docs/assets/screenshots/screenshot-16-archive.png" alt="Archive dialog with three partly sent messages selected" width="100%" /></a><br/>
      <b>Clear finished work.</b> Select <b>Partly sent</b> to put away messages that still have unsent reports.
    </td>
  </tr>
</table>

<details>
<summary><b>New in v0.5.0</b> · Batch review, the case timeline and provider outcomes</summary>

| Review delivery | Cases and search | Reporting outcomes |
| --- | --- | --- |
| [![Select a reporting batch and inspect a draft](docs/assets/screenshots/screenshot-review.png)](docs/assets/screenshots/screenshot-review.png) | [![A provider ticket with three recorded updates](docs/assets/screenshots/screenshot-cases.png)](docs/assets/screenshots/screenshot-cases.png) | [![Provider response rates and recorded resolutions](docs/assets/screenshots/screenshot-outcomes.png)](docs/assets/screenshots/screenshot-outcomes.png) |

</details>

<details>
<summary><b>More screenshots</b> · Import, message inspection, settings and themes</summary>

Choose **Midnight**, **Daylight**, **Graphite**, **Nord**, **Solarized Dark**, **Paper**, **Sage** or **Amber** from **View**. Use **Ctrl+T** (**Cmd+T** on macOS) to cycle through them. SpamSheriff remembers your choice in the current state directory.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-18-welcome.png"><img src="docs/assets/screenshots/screenshot-18-welcome.png" alt="Welcome screen with Paste Clipboard and Open Email Files" width="100%" /></a><br/>
      <b>Start with an email.</b> Paste the original source or open saved messages.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-06-paste-drawer.png"><img src="docs/assets/screenshots/screenshot-06-paste-drawer.png" alt="Source editor with a synthetic email and its full headers" width="100%" /></a><br/>
      <b>Edit source.</b> Review or correct pasted text before analysis.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-02-hops-auth.png"><img src="docs/assets/screenshots/screenshot-02-hops-auth.png" alt="Received chain and authentication results" width="100%" /></a><br/>
      <b>Hops and authentication.</b> Check the mail server boundary and addresses extracted from the message.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-03-campaign.png"><img src="docs/assets/screenshots/screenshot-03-campaign.png" alt="Campaign membership and related message count" width="100%" /></a><br/>
      <b>Campaigns.</b> See which messages belong to the same campaign.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-04-raw-source.png"><img src="docs/assets/screenshots/screenshot-04-raw-source.png" alt="Stored message headers and plain text" width="100%" /></a><br/>
      <b>Raw source.</b> Inspect the original headers without rendering HTML.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-05-transcript.png"><img src="docs/assets/screenshots/screenshot-05-transcript.png" alt="Example SMTP conversation with authentication data removed" width="100%" /></a><br/>
      <b>Transcript.</b> Check the server’s response to a delivery attempt.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-07-settings-profiles.png"><img src="docs/assets/screenshots/screenshot-07-settings-profiles.png" alt="Settings for an example SMTP profile" width="100%" /></a><br/>
      <b>SMTP and IMAP.</b> Configure an account and test the connection.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-08-settings-automation.png"><img src="docs/assets/screenshots/screenshot-08-settings-automation.png" alt="Canary verification, watch folder and lookup settings" width="100%" /></a><br/>
      <b>Automation.</b> Choose how to import mail and verify a sending account.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-09-settings-whitelist.png"><img src="docs/assets/screenshots/screenshot-09-settings-whitelist.png" alt="Example trusted sender and domain entries" width="100%" /></a><br/>
      <b>Whitelist.</b> Exclude trusted senders and domains from reporting.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/screenshot-10-cockpit-daylight.png"><img src="docs/assets/screenshots/screenshot-10-cockpit-daylight.png" alt="Message queue and report preview in Daylight" width="100%" /></a><br/>
      <b>Daylight theme.</b> Change the theme from <b>View</b>.
    </td>
  </tr>
</table>

</details>

See also [copy-ready form fields](#preparing-an-abuse-form), [the reporting guide and report chain](#choosing-a-reporting-channel), and [spam statistics](#spam-statistics-and-pdf-reports).

---

## What SpamSheriff Does

| Area | Capabilities |
| --- | --- |
| **Flexible Intake** | One-click **Paste Clipboard**, an editable email source window, `.eml` and `.mbox` drag-and-drop / file open, directory watcher, and IMAP spam-folder pulling. |
| **Header & Auth Forensics** | Walks your calibrated trusted `Received` ingress boundary, flags forged lower hops and timestamp inversions, and verifies **SPF**, **DKIM**, **DMARC**, **ARC**, and reverse DNS. |
| **Abuse Routing & Whodis** | Runs local DNS and [Whodis](https://github.com/masterhej/whodis) RDAP / ASN / WHOIS lookups matched against the [202-operator abuse directory](data/abuse_routing.json) — covering origin networks, ESPs, hosting providers, registrars, and compromised hosts while filtering parking CIDRs, CDNs, and privacy proxies. |
| **10 Safety Policy Checks** | Flags spoofed victims (anti-Joe-Job), stale evidence, unverified relays, whitelisted addresses, and suppressed desks before sending. |
| **Privacy Redaction** | Choose **DKIM-Safe** (preserves cryptographically signed headers so operators can verify proof) or **Strict Privacy** (redacts your configured identities more aggressively even where signatures cover them). |
| **RFC 5965 ARF & Portals** | Dispatches `multipart/report` (`feedback-report`) messages over TLS 1.2/1.3 SMTP with connection pooling, rate limits, and one-click resume after quota pauses — or prepares individual **Form Fields** and a redacted email for manual submission. |
| **Spam Statistics** | Chart incoming messages by day and hour, rank addresses and sites, and export the results to a private or anonymized PDF. |
| **Campaign Grouping** | Groups related messages for review. Use **Archive** to remove completed work from the queue and **Restore** to bring it back. |
| **Local storage** | Stored messages, history and the encrypted credential vault stay on your computer. DNS, registration lookups, email delivery and provider websites use the network. |

---

## Prebuilt Releases

Download **[SpamSheriff v0.5.0](https://github.com/masterhej/spamsheriff/releases/tag/v0.5.0)** or check the [latest release](https://github.com/masterhej/spamsheriff/releases/latest).

| Platform | Downloads | Installation |
| --- | --- | --- |
| Windows x64 | [Installer](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-windows-amd64-setup.exe) · [Portable ZIP](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-windows-amd64-portable.zip) | Install for your account or extract the whole ZIP before launching `spamsheriff.exe`. |
| macOS 14+ on Apple Silicon | [DMG](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-macos-arm64.dmg) | Open the disk image and drag SpamSheriff to Applications. |
| Linux x86-64 | [AppImage](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-x86_64.AppImage) · [Update metadata](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-x86_64.AppImage.zsync) · [Tarball](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-linux-x86_64.tar.gz) | Make the AppImage executable or extract the tarball. Built on Ubuntu 24.04 with glibc 2.39. The tarball needs system libraries including OpenSSL 3. |
| Arch / Artix x86-64 | [Pacman package](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/spamsheriff-0.5.0-1-x86_64.pkg.tar.zst) | `sudo pacman -U spamsheriff-0.5.0-1-x86_64.pkg.tar.zst` |

**Verify your download** against [SHA256SUMS.txt](https://github.com/masterhej/spamsheriff/releases/download/v0.5.0/SHA256SUMS.txt) before opening it. On Linux, save both files in the same directory and run `sha256sum --check --ignore-missing SHA256SUMS.txt`. On macOS use `shasum -a 256` with the DMG filename. On Windows use `Get-FileHash` with the downloaded file in PowerShell.

Windows packages are unsigned. The macOS app has an ad-hoc signature and has not been notarized. Your operating system may warn you when you open it.

---

## Getting Started

### Desktop App

Launch the [downloaded app](#prebuilt-releases) or run `./build/release/bin/spamsheriff` from a source build.

**First time here?** Choose **Get started** to practice with synthetic evidence. The walkthrough saves no email and sends no reports. You can reopen it under **Help**.

1. Open **Settings** and add your email addresses and inbound mail servers under **Mailhosts & IDs** for accurate boundary detection and redaction.
2. To send by email, add and test your SMTP profile under **SMTP / IMAP**. You can review evidence and open provider forms without a sending account.
3. Copy the original message with its headers and click **Paste Clipboard**. Recognized email starts analysis immediately. Other text opens in the editor for review. Choose **File → Edit Source** or press **Ctrl+Shift+V** to open the editor directly. **Ctrl+O** opens `.eml` or `.mbox` files.
4. The bar below the toolbar shows what SpamSheriff is doing and suggests the next step. In **Report**, select a recipient to preview its draft. Use the checkboxes to approve who receives a report.
5. **Send Reports** sends the checked reports for the selected message. **Report All** covers the entire active queue, including messages hidden by a filter, and opens a review before sending. Archived messages are excluded. Web forms always require manual submission.

Open **Tools → Preferences** to change layout spacing, enable desktop notifications or a tray icon, or configure shortcuts for search and cases. Menu labels are available in English and Spanish. Restart to apply menu or shortcut changes. **Help → Check for updates** makes an on-demand GitHub request and can save a verified download. It never runs an installer.

### Review a batch

Choose **Report All** or **Resume Failed**. Each row is one recipient for one message. **Same address** counts appearances in the eligible list. The number of SMTP messages can be smaller when the dispatcher combines reports into a digest.

- Choose **In this view** to limit the batch to the current filter, or **Clear** and then **Toggle recipient** to build a smaller set. **View exclusions** explains why other recipients are absent.
- Select a row to read its draft and check for earlier cases. **Tools → Privacy inspector** highlights configured names, addresses, message IDs and possible tracking links in the selected draft. Inspect attachments, links and encoded content yourself before sharing them.
- Choose **Send selected** to confirm the recipients. A message approved later stays out of that batch. The dispatcher rechecks eligibility before it queues reports.

### Track cases and replies

Open **Tools → Cases and replies** with **Ctrl+J**. Each destination has its own history. Record a provider ticket, an optional note and the outcome, then choose **Save update**. An SMTP acceptance, a submitted form and a provider resolution are independent facts.

1. Use **Replies** to paste a raw provider reply or import an original email file. Paste Clipboard also recognizes references to known reports and some ticket replies. Keep the original headers.
2. Confirm the sender and review the suggested case. When multiple reports share one digest or ticket, choose a case yourself. A match is a suggestion and does not authenticate the reply.
3. Choose an outcome and **Attach reply**. Use **Acknowledged** for an automatic receipt. Use **Resolved** only after verifying what happened. A reply never triggers an outgoing report.

**Ctrl+F** searches active and archived mail by sender, subject, domain, IP, provider, ticket or message number. **Save search** stores a query locally. **Recall** cycles through the five most recent saved searches.

To check a mailbox, add and test an IMAP account in **Settings**, then choose **Tools → Sync mailbox**. Type the exact folder name or choose a preset. Use **Provider replies only** for a dedicated replies folder and **Spam for review** for incoming spam. Use separate folders, since each account and folder share a single sync position. Choose **Sync now** for a manual check. Scheduled checks are opt-in and run while the app is open. Sync leaves messages on the server.

### Reporting outcomes

Open **Tools → Reporting outcomes** to compare provider responses, SMTP rejections and confirmed resolutions across all dates or the last 30 or 90 days. **Provider PDF** exports a summary for the period with provider names. Review the output before sharing it.

- **Replied** counts submitted cases with a recorded acknowledgement, investigation, evidence request or resolution. Average wait measures time to the first such update recorded in the app. It can include the delay before you logged the reply.
- **Rejected** uses accepted and rejected SMTP recipients as its denominator. A web form can subsequently be submitted for a rejected address without changing the SMTP result.
- **Campaigns** and **Networks** show later messages after the first known report in the selected period. Select a row for observed IPs and domains. Recurrence alone cannot establish the effect of a complaint.

See [local tools and provider sign-in](docs/maintenance.md) for encrypted backup and restore, archive retention, signed directory updates, browser authorization and offline QR reading.

### Track report delivery

**Report delivery** opens when you send. Each bar shows the current SMTP step for one recipient. Several reports can share one digest email. Choose **Collapse** to keep working, then **Progress** beside **Report All** to reopen the current or most recent batch.

| Result | What to do |
| --- | --- |
| **Accepted** | The SMTP server took the message for delivery. Wait for a response from the provider before assuming it acted on the report. |
| **Rejected** | Read **Transcript** for the server’s reason. Select the rejected row and choose [**Open form**](#preparing-an-abuse-form) when a verified alternative is available. |
| **Deferred** | Check the reason and retry later. A temporary failure alone does not trigger a form suggestion. |
| **Unconfirmed** | Check the sending server’s records before trying again to avoid a duplicate report. |

**Retry Failed** applies to the selected message. **Resume Failed** applies across the active queue. Both also send approved reports within their scope.

### Archive finished work

Choose **Archive** above the queue. Check individual messages, choose **All in view** for the current filter, or use **Partly sent** to select messages where the SMTP server accepted some reports and others remain unsent. For example, you can put away a message after reporting it to the host even if the registrar report failed.

Confirm the count to remove those messages from active queues, **Report All** and retries. The original messages, decisions and delivery history stay on this computer unless you run a separate cleanup. Use **Undo** immediately or open **Archived** and choose **Restore** later. Restoring makes approved reports eligible for sending again. An archive whose original has been removed by the optional retention tool stays summary-only.

### Spam statistics and PDF reports

Open **Tools → Spam Statistics** for a local snapshot of your saved mail. Select **All time**, **7 days**, **30 days** or **90 days**. Hover over a bar for the exact count. **Refresh** includes recent imports and reporting decisions.

![Spam statistics with daily and hourly charts and a ranking of synthetic recipient addresses](docs/assets/screenshots/screenshot-14-statistics.png)

- **Recipients** ranks original or envelope addresses. If neither is present, SpamSheriff uses Delivered-To, then a single unambiguous To address. **Mailboxes** groups by the final Delivered-To address so aliases can be compared with the inbox receiving them.
- **Senders** and **From domains** use the claimed From header, which can be forged. **Sending IPs** uses the recorded mail server at the receiving boundary. Each **Linked sites** entry counts a stored host once per message, regardless of repeated links.
- **Filter by selected** or double-click a row to narrow the charts and all rankings. Selecting a recipient this way opens the sender list for that address. **Clear filter** restores the full period. Search only filters the visible list.
- **Export PDF** saves the charts and all ranking pages for the selected period and filter. **Anonymize PDF** replaces email addresses, domains, IPs and sites with numbered labels by default. Turn it off to include the full identifiers. The export retains dates and counts. Save under a new filename.

Each saved message counts once. Ignored mail, delivery failures and unreadable originals are excluded. **Reported** counts messages with at least one report accepted by a mail server. It does not indicate that an abuse team took action. Calendar periods include today in UTC. Undated mail appears in the all-time totals only.

### Choosing a reporting channel

Open **Tools → Reporting Guide** and search by provider, domain or abuse address. Check the published procedure before sharing evidence. **Other channels** lists 15 manual options, including SpamCop, APWG and regional agencies. These services stay out of the send queue.

![SpamSheriff reporting guide showing manual channels and SpamCop's review step](docs/assets/screenshots/screenshot-12-reporting-guide.png)

In **Report**, turn on **Include report chain** to add context for each recipient. The checkbox starts off and applies to one message during the current session. A mail provider can see the trusted SMTP peer and queue ID. A website host sees the relevant site and hosting IP. Each copy marks the recipient's role. Review the preview or copy the **Report chain** field separately.

![Optional report chain showing the sending network’s role, mail server and queue ID](docs/assets/screenshots/screenshot-13-report-chain.png)

See the [reporting guide and sources](docs/reporting-practices.md) for evidence requirements, privacy considerations and follow-ups.

### Preparing an abuse form

![Cloudflare report with a copy button beside each field and an editable description](docs/assets/screenshots/screenshot-11-abuse-form.png)

Choose **Open form** beside a provider in **Report** or above the delivery results. SpamSheriff opens the verified site in your browser and prepares the redacted fields for that exact message and recipient. **Previous** and **Next** switch between available forms. The **Report forms** queue groups messages with form-only providers or rejected mailboxes that have a verified alternative. If the same mailbox previously returned a permanent address failure, SpamSheriff can suggest the form on later messages too.

1. Read the provider's instructions. For ordinary spam, start with the sending provider. Check for evidence of DNS abuse before contacting a registrar. To review fields without opening a site, select a recipient and choose **Form Fields**.
2. Edit **Description** for the form's narrative field. Edits last until you close the dialog and leave your email draft unchanged. Choose **Copy** beside a field for just its value. Website reports separate the hosting IP and relevant links from the mail server. Sender reports include delivery details when available.
3. Check the plain-text URLs and redactions before sharing. Form fields, **Copy Dossier** and **Save Redacted .eml** use Strict Privacy. A provider may still request the original message, the recipient address, or a dated screenshot. Decide separately whether to disclose those.
4. Paste the fields, attach any evidence you choose and submit on the provider's site. **Copy Dossier** provides a single combined text field. If your browser fails to launch, use **Copy link**. Opening a form leaves your clipboard and delivery history unchanged. Choose **Mark submitted** after completing the form to record only the selected provider and stop its email retries. Use **Cases → Reopen form** to undo a mistaken entry. **Archive** removes the entire message from the active queue and retries.

For follow-ups, reply to the provider's existing case. For Vercel, SpamSheriff holds repeat individual email reports with the same URL set while delivery is pending or uncertain and for 72 hours after SMTP acceptance.

### Headless Command Line (`spamsheriff-cli`)

Analyze a message and export eligible RFC 5965 ARF drafts without sending email. The example keeps imported mail separate from your existing history.

```bash
workdir=$(mktemp -d)
./build/release/bin/spamsheriff-cli --data-dir "$workdir/state" \
  --analyze ./message.eml --dry-run --json --arf-out "$workdir/drafts"
```

Add `--include-chain` to include the recipient's role and related evidence in each draft. You can pass a single `.eml`, an `.mbox`, or a directory to `--analyze`. A dry run still performs lookups and saves results. Run `spamsheriff-cli --help` for the full option set, including `--calibrate-mailhosts`, `--watch`, `--imap-pull`, `--send`, and `--resume`.

---

## Build and Test

SpamSheriff is a standard CMake + C++20 project using the cross-platform [Nuski](https://github.com/cyberfracture/nuski) UI framework, with native presets and packaging scripts for **Windows, Linux, and macOS**.

### Prerequisites

- **C++20 compiler:** GCC 13+ / Clang 17+ (Linux), Apple Clang / Xcode 15+ (macOS 14+), or MSVC 2022 17.10+ (Windows)
- **CMake 3.24+** and **Ninja**
- **Libraries:** `sqlite3`, `c-ares` (>= 1.34, or automatic `SPAMSHERIFF_FETCH_CARES=ON` static fallback), `libcurl`, `openssl` 3+, `libidn2`, `zlib`, and `iconv` (auto-managed via `vcpkg.json` on Windows, Homebrew on macOS, or system packages on Linux)
- **Python 3.9+** (test mocks and NSIS manifest generation)
- **[Nuski](https://github.com/cyberfracture/nuski)** 0.2.2 or newer. CMake can use a local checkout via `NUSKI_DIR`, a sibling checkout or an installed package. Otherwise it fetches the pinned 0.2.2 revision.
- **Optional:** **[Whodis](https://github.com/masterhej/whodis)** checkout (`WHODIS_DIR`, containing `v2/go.mod`) + Go toolchain (or `-DSPAMSHERIFF_PREBUILT_WHODIS_ENGINE=...`) to bundle `whodis-gui-engine`

The `v0.5.0` packages are built against [Nuski `v0.2.2` (`464c14f`)](https://github.com/cyberfracture/nuski/tree/464c14f364ba2ee731b2aba1abafa8856de6d8ae) and [Whodis `v2.7.0` (`41ac4a2`)](https://github.com/masterhej/whodis/tree/41ac4a27ce92e942e77542b1644ea315a92b9861).

### Compile & Run Tests

```bash
# Linux / macOS
cmake --preset release
cmake --build --preset release --parallel
ctest --preset release --output-on-failure
```

On Windows, run the packaging script from an x64 MSVC developer shell with `VCPKG_ROOT` set.

```powershell
.\scripts\package-windows.ps1 -Version 0.5.0 -Arch amd64 -OutputDir dist -CacheDir "$env:LOCALAPPDATA\spamsheriff-cache" -TestInstaller
```

This builds `spamsheriff` (desktop + CLI) and `spamsheriff-cli` (headless CLI without GUI dependencies). Packaging scripts are provided under `scripts/`: `package-linux.sh` (AppImage + `.zsync` + portable `.tar.gz`), `package-arch.sh` (`.pkg.tar.zst`), `package-macos.sh` (`.app` + `.dmg`), and `package-windows.ps1` (`-setup.exe` + `-portable.zip`).

---

## Configuration and Upgrades

SpamSheriff stores its SQLite databases, compressed message blobs and vault files in your per-user state directory.

- **Linux:** `$XDG_DATA_HOME/spamsheriff` (defaults to `~/.local/share/spamsheriff`)
- **macOS:** `~/Library/Application Support/SpamSheriff`
- **Windows:** `%LOCALAPPDATA%\SpamSheriff`

Passing `--data-dir` overrides both `SPAMSHERIFF_STATE_DIR` and the platform default.

| Environment Variable | Purpose |
| --- | --- |
| `SPAMSHERIFF_STATE_DIR` | Override the directory used for persistent state, blobs, and cache files. |
| `SPAMSHERIFF_DATA_DIR` | Search here first for static tables in [data/](data/), including the public suffix list and [abuse_routing.json](data/abuse_routing.json). |
| `SPAMSHERIFF_WHODIS_ENGINE` | Point to a specific `whodis-gui-engine` executable (detected beside the binary by default). |
| `SPAMSHERIFF_DNS_SERVERS` | Override the system resolver with a comma-separated list of DNS servers. |

**Upgrading to v0.5.0**

Close SpamSheriff and back up the entire state directory. Keep the same directory to retain your mail, profiles and delivery history. Unsent legacy `abuse@microsoft.com` and `abuse@messaging.microsoft.com` targets migrate automatically on startup to `junk@office365.microsoft.com` (Exchange Online), `abuse@outlook.com` (Outlook Consumer), or `cert@microsoft.com` (Azure / Microsoft). Older versions do not recognize the new case history, reply inbox or summary-only archive metadata, so avoid using them on an upgraded directory.

**Moving from v0.1.0**

To carry over profiles and history, point `SPAMSHERIFF_STATE_DIR` at that directory or move it intact to `~/.local/share/spamsheriff` before first launch. Keep `vault.key` alongside `state.db` — SpamSheriff reads v1 credentials automatically and writes newly saved secrets in vault v2. Update any scripts or launchers to use `spamsheriff`, `spamsheriff-cli`, and `SPAMSHERIFF_*` environment variables.

---

## License

Copyright © 2026 Aleksandr Oreshkin

SpamSheriff is free software licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).

SpamSheriff is provided as is, without any express or implied warranty. You assume all risk from its use. Review the recipients and the information in each report before sending. See sections 15 and 16 of the [license](LICENSE) for warranty and liability terms.
