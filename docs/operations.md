# Backups, sign-on and monitoring

## Backups

Set a passphrase on the **Backups** page, then choose daily or weekly. One `.mhb` file holds both databases and the master key, so it is enough to rebuild the server.

- The file is encrypted with AES-256-GCM. The key is made from your passphrase with scrypt.
- Each backup is opened and checked before it counts as done. If a scheduled one fails, your alert destinations are told.
- Keep the passphrase in a password manager. Nobody can open a backup without it.
- Choose a folder on another disk or a network share, or download copies. A backup on the same disk does not help when the disk fails.

```bash
.venv/bin/maskharbour --config config.toml backup                 # make one now
.venv/bin/maskharbour --config config.toml check-backup FILE      # can it be opened?
.venv/bin/maskharbour --config config.toml restore-backup FILE    # stop MaskHarbour first
```

Restoring moves the current data into a folder beside it and does not delete it. For scripts, set `MASKHARBOUR_BACKUP_PASSPHRASE`. If you keep the master key in `MASKHARBOUR_MASTER_KEY`, remove that variable or set it to the same key as the backup when you restore.

## Single sign-on

Works with OpenID Connect: Microsoft Entra ID, Google Workspace, Okta, Keycloak and others. You need HTTPS and an address that people can open.

1. At the provider, register a web application with the redirect address `https://YOUR-ADDRESS/sso/callback`.
2. Under **Settings, Single sign-on**, enter the issuer, client ID, client secret and your address. For Entra, use the address with your own tenant ID.
3. Add the email domains that may sign in, and choose a role for new people. The role cannot be admin.
4. Save, then choose **Check saved settings**.

People are matched by the provider's permanent ID, so a changed email address does not make a second account. Turn on multi-factor sign-in at the provider, because MaskHarbour does not ask these people for its own code. If you require single sign-on, admins can still use a password and code when the provider is down.

Someone removed at the provider cannot sign in again. A session that is already open ends after the idle time in **Settings, Security and data**. To end it now, turn the user off on the **Users** page.

## Monitoring

`/health` answers `200` while the server is up and needs no token. `/metrics` is in the Prometheus format. Make a token of type **Metrics** on the **Account** page.

```yaml
scrape_configs:
  - job_name: maskharbour
    scheme: https
    authorization: { credentials: YOUR-TOKEN }
    static_configs: [{ targets: ["maskharbour.example:8100"] }]
```

Useful alerts: `maskharbour_audit_intact == 0`, `maskharbour_sources_failing > 0`, and `time() - maskharbour_last_backup_timestamp_seconds > 172800`.

## Audit log

Export it as CSV or JSON on the **Audit log** page. To forward each line to your SIEM as it is written, add a syslog or Splunk HEC destination and choose **Also send the audit log**.

## Encryption and quantum computers

Stored data and backups use AES-256, which is considered safe against known quantum attacks. The connection to the browser is different: it depends on the OpenSSL version that Python uses. With OpenSSL 3.5 or newer and a current browser, the key exchange is normally hybrid post-quantum (X25519MLKEM768). Check yours with `python -c "import ssl; print(ssl.OPENSSL_VERSION)"`.
