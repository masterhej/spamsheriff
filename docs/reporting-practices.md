# Reporting spam responsibly

Start with **Report** and review the proposed recipients. Use **Tools → Reporting Guide** to check a provider's instructions or find a manual reporting service. A listing tells you where a provider accepts complaints. It does not establish that the provider was involved in this message.

## Which operator can act?

| Evidence you have | Who can investigate | What to send |
| --- | --- | --- |
| An unwanted message received directly | Your mailbox provider or the operator of the connecting mail server | The UTC time, headers and sending IP recorded by the receiving server. Include a relevant queue or account reference if known. |
| A link to customer content | The service hosting that content or the site's hosting provider | The precise page URL, time observed and a description of what happened. A link alone does not establish the site sent mail. |
| A shortened URL or CDN address | The shortening service or CDN | The link as it appeared. Ask the service to check the account or forward the evidence. A proxy address may hide the origin. |
| A domain linked to phishing, malware, botnets or pharming | The registrar or responsible DNS operator | Evidence tying that particular domain to the abuse. Ordinary marketing email alone is insufficient under [ICANN's gTLD guidance](https://www.icann.org/en/system/files/files/submitting-dns-abuse-complaints-icann-guide-17nov25-en.pdf). |
| A delivery failure with an embedded message | Review the embedded evidence separately | A server returning a failed message may be an innocent intermediary. Keep its address out of the complaint about the original sender. |

Check the receiving boundary in **Hops**. A sender can supply misleading headers. Successful authentication of an unrelated domain does not establish the identity of an email service. [ESMTPSA](https://www.rfc-editor.org/rfc/rfc3848.html) describes transport with encryption and authentication. It cannot establish account compromise.

**Include report chain** adds an optional section to the human-readable report and form description. It marks the selected operator's role. Other stages are context only. The section does not list other desks, expose their account IDs or claim that anyone visited the links. You can copy the summary separately in **Form Fields**. The checkbox applies to one message during this session. Use `--include-chain` for a CLI run.

![Form Fields shows the domain registrar's role, the domain and the message time](assets/screenshots/screenshot-13-report-chain.png)

## Choose a single route for each complaint

- Use your mailbox's [spam control](https://support.google.com/mail/answer/1366858?hl=en) or [phishing control](https://support.google.com/mail/answer/8253?hl=en) when appropriate. A report may already go to your organization and the provider. Check [Outlook's reporting behavior](https://learn.microsoft.com/en-us/defender-office-365/submissions-outlook-report-messages).
- For directly received bulk spam, [SpamCop](https://members.spamcop.net/fom-serve/cache/166.html) has a private submission address and a separate review step. Check its [age limit](https://www.spamcop.net/fom-serve/cache/188.html), review the proposed recipients and confirm. [Community reports](https://forum.spamcop.net/topic/73773-required-steps-for-reporting/) illustrate how easily the confirmation can be missed. Avoid duplicating a complaint sent directly to the network.
- For suspected phishing, [APWG](https://apwg.org/reportphishing/) accepts original email attachments and may retain the entire message. Its [web form](https://apwg.org/submissions/report-phishing) also accepts URLs. Regional agencies and other manual options are in **Other channels**. None of these entries is automatically added to an email.
- Keep the case number and follow up on the same thread. SMTP acceptance confirms the server received the report. It tells you nothing about the provider's investigation. Check an uncertain handoff before retrying.

## Evidence and privacy

SpamSheriff keeps the original locally. Strict Privacy masks recipient fields and removes opaque binary content. A redacted copy can invalidate signatures. DKIM-Safe retains signed content and can disclose the recipient. Review identifiers, links and the actual sending address before sharing. If a provider requires an unmodified message, decide whether to share the original through its official channel. See [RFC 6590](https://www.rfc-editor.org/rfc/rfc6590.html#section-5.3).

The abuse report uses the enclosed subject with a forwarding prefix when safe. The machine-readable section reserves `Source-IP` for the sending mail server. Website IPs, account references and requested actions belong in the human-readable part. See [RFC 5965](https://www.rfc-editor.org/rfc/rfc5965.html#section-2) and the [registered feedback fields](https://www.iana.org/assignments/marf-parameters).

Use a monitored sending address and honor requests to stop reports with **Suppress**. The operator must handle replies. SpamSheriff's send limits and review rules are local safeguards. They do not constitute a provider feedback-loop agreement. See [RFC 6650](https://www.rfc-editor.org/rfc/rfc6650.html#section-5) and [M3AAWG's feedback recommendations](https://www.m3aawg.org/sites/default/files/doc_files/M3AAWG_Feedback_Reporting_Recommendation_BP-2014-02.pdf).

Provider procedures change. New entries in the [directory](../data/abuse_routing.json) include a source link. Treat an empty email field as an instruction to check the listed procedure. Only providers with an explicit form requirement override an existing verified email route.
