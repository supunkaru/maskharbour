# Threat model

## What is protected

Personal data, internal names and addresses, and secrets in security logs, chat messages and gateway requests.

## Flow

```mermaid
flowchart LR
  A[Logs] --> B[Detect] --> C[Mask] --> D{Re-scan clean?}
  D -- no --> X[Stop, send nothing]
  D -- yes --> E[LLM] --> F[Check tokens and links] --> G[Analyst]
  C <--> V[(Encrypted vault)]
  V --> F
```

Trusted: the machine MaskHarbour runs on, its admin, and the analyst.
Not trusted: log content, the LLM and its answers, other users of the API, and other websites open in the analyst's browser.

## Attacks and defences

| Attack | Defence | What is left |
|---|---|---|
| The LLM provider reads personal data | Values are masked first and the result is scanned again. Remote services are off by default. The analyst can review the text | Anything detection misses |
| An attacker plants `[USER_1]` in a log to pull out a real name | Text shaped like a token becomes its own `[LITERAL_n]` token | None known |
| A planted prompt makes the LLM build a link that carries real data | Tokens in links to outside hosts are never restored, and the analyst is warned. The page shows plain text and its security policy blocks outside requests | An analyst could copy a value by hand |
| A planted prompt changes the verdict | Logs are JSON encoded and labelled as untrusted | LLMs can still be fooled |
| The LLM asks for tokens from other work | Only tokens sent in that request are restored in the answer | None known |
| Someone guesses or steals a password | Two-factor codes that work once, lockout after five failures, throttling, scrypt hashes | A phishing page can relay a code in real time. Hardware keys stop that, through single sign-on |
| One user reads another user's case | Cases are private until shared. Roles are checked on the server | Admins can see every case |
| A stolen session | HttpOnly, SameSite cookies, 15 minute idle limit, new session ID at each step | Malware on the analyst's computer |
| Someone edits the audit log | Each line is chained to the last with a secret key, and the end is sealed | Restoring an old copy of the whole database is not detected |
| A fake event source | HTTP needs a token. Syslog accepts listed senders only | UDP sender addresses can be forged |
| A source or webhook setting is pointed at an internal service | Admins only, reserved addresses blocked, saved secrets are not sent to a changed address | Admins can still reach servers on your network |
| The database files are stolen | AES-256-GCM, with a key per case for hidden values. Lookups use HMAC, so numbers cannot be guessed offline | Theft of the file and `master.key` together. Keep the key elsewhere with `MASKHARBOUR_MASTER_KEY` |
| Someone reads an uploaded log on the server | A file that fits on the page is deleted once it is read. A larger one is deleted once it is masked, after an hour if nobody masks it, and when MaskHarbour starts or stops. Only its owner can open the masked copy, which is deleted after a day | The real log is on the disk, readable only by the service account, while it is being masked |
| Vault rows are swapped or edited | Each value is bound to its case and token | Rows can still be deleted |
| Sensitive data leaks into our own logs | Audit lines hold counts only. Errors never repeat the input | None known |
| Another website calls the local API | Host check, SameSite cookie and a required header | Other programs on the same machine |
| Crafted text freezes the scanner | Size limits, bounded patterns, timing tests | Slow input within the limit still uses CPU |
| Someone sends a picture or file through the gateway | Anything that is not plain text is refused, and so are options that cannot be checked | None known |
| An admin reads other people's chats | The app has no way to show them, and each chat is sealed for its owner | An admin of the server itself holds the master key |
| A stolen backup file | AES-256-GCM with a key from the passphrase. A changed or shortened file is refused | A weak passphrase can be guessed offline |
| A forged single sign-on answer | PKCE, state and nonce, and only RS256 or ES256 signatures from the provider's own keys. Issuer, audience and time are checked | A takeover of the provider or of someone's account there |
| Someone claims a colleague's email at the provider | People are matched by permanent ID, unverified addresses are refused, and an address that already has a password account is refused | None known |
| Alerts leak data to chat or ticket tools | Alerts are built from fixed titles and counts, not from log text | The name you give a source is included |
| A stolen token | Each token opens one thing: the log API, the gateway or metrics. Only a hash is stored | It works until someone deletes it |

## Out of scope

- A compromised machine or admin.
- Working out identity from context, writing style or timing.
- Images, PDFs and compressed files. Send text.
- Nested encoding, such as Base64 inside Base64.
- Recovering disk space securely. Deleted rows are overwritten in SQLite, but SSDs and backups may keep copies.
