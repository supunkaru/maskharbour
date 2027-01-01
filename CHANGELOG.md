# Changelog

## 1.2.2, 1 January 2027

- Chat: phone numbers from almost any country are hidden as people type them, with no country code or leading zero, when a word such as "number", "call" or "WhatsApp" is near. It knows these words in more than 20 languages. Order numbers, dates and amounts are left alone.
- Logs and chat: numbers with a country code are hidden in more layouts, such as +44 (0)20 7946 0958 and +687 20.12.34.
- Logs: a date after a word such as "called" is no longer taken for a phone number.
- Logs and chat: UPI payment IDs, such as a mobile number followed by @ybl, are hidden.
- Thanks to the reader who reported both gaps.

## 1.2.1, 1 January 2027

- Large files: if you hide or show more text after masking, the earlier copy is deleted, so an old copy cannot be downloaded by mistake.
- A short network problem no longer stops the progress bar.

## 1.2.0, 1 January 2027

- New analysis: **Download masked file** saves what the AI would see, to use with any AI.
- Large log files: upload up to 250 MB (`max_file_mb`). The whole file is masked in the background with a progress bar, and a name found late in the file is hidden at the top too.
- The real log is deleted from the server as soon as it is masked. The masked file is deleted after a day.
- Names are found faster, because lines that cannot hold one are skipped.
- Checked with a real Wazuh 4.14.5 server. The guide for it is in `docs/integrations.md`.

## 1.1.0, 31 December 2026

- Security logs: choose any connected AI for each analysis, on New analysis, Events and Ask again.
- Online models can read longer logs in one go, and their errors say what to do.
- New menu with icons and clear sections, a bar at the top, and the version at the bottom.
- The dashboard now counts log analyses as AI requests.

## 1.0.3, 31 December 2026

- Phone numbers without a country code are now hidden: UK landlines everywhere, and local numbers that start with 0 in chat.
- Chat: misspelled "password" is understood, and names of three words get one token.

## 1.0.2, 31 December 2026

- Tidier Users and Audit log pages.

## 1.0.1, 31 December 2026

- Chat: an error from the AI platform now stays on the screen. It used to be cleared a moment later.
- Gemini: models that Google refuses for new accounts are no longer offered, and the newest Flash models come first.
- Clearer messages when a model is not available, or not on Gemini's free tier.

## 1.0.0, 31 December 2026

First release. It joins two earlier tools, LogShield (security logs) and IncoGate (private chat and AI gateway), and adds:

- A dashboard with charts and statistics for 7, 30 and 90 days.
- Alerts and tickets: email, Slack, Teams, Discord, Mattermost, PagerDuty, Jira, ServiceNow, TheHive, syslog, Splunk HEC and signed webhooks.
- Daily or weekly summaries by email.
- Encrypted backups with a schedule, a check and a restore command.
- Single sign-on with OpenID Connect.
- Prometheus metrics, audit export and audit forwarding.
- Tokens that open one thing only, a member role, and signing out other devices.
- `import-logshield`, which copies accounts, cases and settings from LogShield.
- `service.sh`, which starts MaskHarbour with the computer.
