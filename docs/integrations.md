# Integrations

Events are masked in memory when they arrive. The original text is never written to disk. Each source gets one case per day, so a token means the same value all day.

The Splunk, Elastic and Sentinel connectors follow each vendor's API and are tested against simulated servers. Wazuh was also checked with a real server. Use the **Test** button to check yours. They run every minute. Splunk and Sentinel look back 10 and 30 minutes each time for events that were indexed late, and skip those already read. That window holds up to 5000 events, so use a narrow query, such as alerts only. Elastic, OpenSearch and Wazuh read up to 2500 new events each minute. After a long stop, reading resumes from one day back.

Events are checked together with the last ten minutes from the same source, so an attack that arrives one line at a time is still seen.

## HTTP collector

Accepts Splunk HEC events, JSON lines, a JSON array or plain lines, up to 5000 events in one request. Gzip and deflate are accepted.

| Path | For |
|---|---|
| `/services/collector/event` and `/raw` | Tools with a Splunk HEC output |
| `/ingest` | Anything else, with `Authorization: Bearer TOKEN` |

Fluent Bit:

```ini
[OUTPUT]
    Name          splunk
    Match         *
    Host          maskharbour.example
    Port          8100
    Splunk_Token  YOUR-TOKEN
    TLS           On
```

## Syslog

Listens on UDP and TCP on the port you choose. Syslog has no passwords or encryption, so you must list the senders, and it listens on this computer only unless you start with `--syslog-host 0.0.0.0`. Use a private network.

rsyslog, on the sending machine: `*.* @@192.0.2.10:5514`

## Splunk

Create an authentication token for a user with a read-only role. Use the management port, usually 8089. Free trial Splunk Cloud accounts cannot use the REST API, so use the HTTP collector instead.

## Elastic, OpenSearch and Wazuh

- Elastic: create an API key with `read` on the index.
- OpenSearch or Wazuh: use a read-only user. For Wazuh, connect to the Wazuh indexer on port 9200.
- Index: `wazuh-findings-v5-*` for Wazuh 5, or `wazuh-alerts-*` for Wazuh 4.

### Wazuh on another machine

The Wazuh indexer normally listens on `127.0.0.1` only, and its certificate is made for that address. An SSH tunnel reaches it without opening the port to your network. Checked with Wazuh 4.14.5, installed with the all-in-one assistant.

1. On the Wazuh server, show the CA certificate: `sudo openssl x509 -in /etc/wazuh-indexer/certs/root-ca.pem`
2. On the MaskHarbour server, open the tunnel and leave it open: `ssh -N -L 9200:127.0.0.1:9200 YOUR-USER@WAZUH-SERVER`
3. Add the source with the address `https://127.0.0.1:9200`, the index `wazuh-alerts-*`, a Wazuh indexer user and password, and the certificate from step 1. Then press **Test**.

To leave out a noisy rule, put `NOT rule.id:52002` in **Query string**, with the rule's own number.

Each read also looks back ten minutes, so events that are indexed late are not missed.

## Microsoft Sentinel

1. Register an app in Entra ID and create a client secret.
2. Give it the **Log Analytics Reader** role on the workspace.
3. Enter the tenant ID, client ID, secret, workspace ID and a KQL query.

To check the link without collecting any logs, use this query. It returns made-up rows from the workspace:

```kusto
datatable(UserPrincipalName:string, IPAddress:string, ResultType:string, AppDisplayName:string) [
  "sarah.nguyen@corp.example", "185.220.101.4", "50126", "Azure Portal",
  "liam.obrien@corp.example",  "185.220.101.4", "50126", "Azure Portal",
  "priya.sharma@corp.example", "185.220.101.4", "50126", "Azure Portal",
  "priya.sharma@corp.example", "185.220.101.4", "0",     "Azure Portal"
]
```

## Private certificates

Certificates are always checked, and there is no switch to turn that off. If your server uses a private CA, paste its certificate in PEM format into the source. The address you enter must also match a name in the server's certificate. The certificate Splunk creates at install usually does not, so give Splunk one with the right name.

## Alerts and tickets out

Add destinations on the **Alerts and tickets** page, choose the lowest severity to send, and press **Test**. An alert holds the kind of problem, its severity, the name of the source, a count and a case link ID. It never includes log text, names or addresses. The same problem from the same address alerts once every 15 minutes. A failed message is tried three times.

| Destination | What you need |
|---|---|
| Email | An SMTP server. Gmail and Microsoft 365 may need an app password, or may have password sign-in turned off by your admin. Unencrypted email is allowed only on your own network |
| Slack, Teams, Discord, Mattermost | An incoming webhook address. For Teams, use a Workflows webhook |
| PagerDuty | An Events API v2 integration key |
| Jira Cloud | Your site address, account email, an API token, the project key and issue type |
| ServiceNow | A user that may create incidents |
| TheHive 5 | An API key that may create alerts |
| Syslog or SIEM | A server and port, over UDP, TCP or TLS. Events are in CEF |
| Splunk HEC | The collector address and token |
| Signed webhook | Any address. See below |

### Check a signed webhook

`X-MaskHarbour-Signature` is `sha256=` and the HMAC-SHA256 of the timestamp, a dot and the body.

```python
want = hmac.new(SECRET, headers["X-MaskHarbour-Timestamp"].encode() + b"." + body, "sha256").hexdigest()
ok = hmac.compare_digest("sha256=" + want, headers["X-MaskHarbour-Signature"])
```

Refuse timestamps older than a few minutes, so that a copied message cannot be sent again.

## AI platforms

Connect them on the **AI platforms** page. Keys are stored encrypted and never shown again. The same platforms can read security logs: choose one under **Settings, AI for logs**, and allow a service outside your network.

Masked text still goes to that company under its own terms. DeepSeek shows a warning first, because some governments and employers do not allow it.
