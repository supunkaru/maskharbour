# MaskHarbour

[![CI](https://github.com/supunkaru/maskharbour/actions/workflows/ci.yml/badge.svg)](https://github.com/supunkaru/maskharbour/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

MaskHarbour sits between you and an AI model. It swaps names, usernames, internal addresses, ID numbers and passwords for tokens, sends only the masked text, and puts the real values back in the answer. You run it on your own machine.

It was made for a common problem in security work: an AI model is good at explaining a log, but the log is full of things you are not allowed to paste into one.

![A made-up log on the left, and the masked copy on the right](docs/masking.png)

```text
You have       Failed login for sarah.nguyen on FIN-DC01 from 10.20.4.15, then 185.220.101.4
The AI gets    Failed login for [USER_1] on [HOST_1] from [INT_IP_1_NET_A], then 185.220.101.4
You read       sarah.nguyen was targeted on FIN-DC01 ...
```

The attacker's address stays visible on purpose. Hiding it would also hide the attack. You can change that, and every other type, in Settings.

The picture above uses a made-up log. The others are from a home lab, with test data.

**Contents:** [Features](#features) · [What gets hidden](#what-gets-hidden) · [Install](#install) · [First steps](#first-steps) · [Everyday use](#everyday-use) · [Running it for a team](#running-it-for-a-team) · [Security](#security) · [How well it works](#how-well-it-works) · [Limits](#limits) · [Contributing](#contributing)

## Features

### Log analysis

![The New analysis page, ready for a log](docs/analysis.png)

- Paste log lines, or upload a text, CSV, JSON, Windows EVTX or gzip file of up to 250 MB.
- See your text beside the masked version before anything is sent.
- Select text it missed to hide it, or click a token to let the AI see the real value.
- Analyse with a local or online model. The answer gives a verdict, severity, summary, evidence, suggested actions and MITRE ATT&CK techniques, with the real names put back.
- Press **Download masked file** to take the masked text to any other AI. Large files are masked in the background with a progress bar.
- Each analysis becomes a case. Ask it again with another question or model, or export a masked or unmasked report as Markdown or a printable page.

### Checks that need no AI

These run on every log, even with no model connected:

| Area | What is flagged |
|---|---|
| Sign-ins | Password sprays, password guessing, and a sign-in that works after repeated failures |
| Windows | Hidden or encoded PowerShell, scheduled tasks, cleared event logs, security tools turned off |
| Serious attacks | Password theft tools, deleted backups or shadow copies, additions to an admin group |
| Movement and data | One machine reaching many others, command-line downloads, files sent to outside services |
| Web and email | Attacks on web apps, messages that ask for identity or payment details |
| AI attacks | Text in a log that tries to instruct an AI |

Most findings carry a MITRE ATT&CK ID.

### Log sources

![Connected log sources](docs/sources.png)

| Source | How it connects |
|---|---|
| Wazuh, Elastic, OpenSearch | Reads new documents from an index |
| Splunk | Runs a search through the REST API |
| Microsoft Sentinel | Runs a KQL query on a Log Analytics workspace |
| HTTP collector | Accepts the Splunk HEC format, so Fluent Bit, Vector, Logstash or a script can send to it |
| Syslog | UDP and TCP, from the senders you list |

Events are masked in memory before they are saved. Each one is checked together with the last ten minutes from the same source, so an attack that arrives one line at a time is still seen.

![Masked events with a password spray flagged](docs/events.png)

Public addresses are normally left visible. This lab has stricter settings, so the attacker's address is a token here.

### Private chat

![A test message with invented patient, card and tax details, and its masked copy](docs/chat.png)

- One page for ChatGPT, Claude, Gemini, DeepSeek, Ollama, and other services with an OpenAI-style API.
- The masked copy appears as you type, so you can check it before sending.
- Chats are encrypted for the person who wrote them. The app gives admins no way to read them.
- Online services need your own API key. A ChatGPT or Claude subscription does not include one.

### Gateway for your own apps

Point an existing app at MaskHarbour and its requests are masked on the way out. It speaks the OpenAI and Anthropic formats, and does not store the messages.

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8100/v1", api_key="YOUR_TOKEN")
```

### Dashboard

![The dashboard after one day of Wazuh events](docs/dashboard.png)

Shows values hidden, events checked, events flagged and AI requests over 7, 30 or 90 days, with the most common findings and the types of data that were hidden.

### Alerts and tickets

Sends findings to email, Slack, Teams, Discord, Mattermost, PagerDuty, Jira, ServiceNow, TheHive, Splunk, any syslog server, or a signed webhook. Alerts hold the type of problem and a count, never log text or names. A summary can also be emailed on a schedule.

### Management

- **Users:** admin, analyst, member and auditor roles.
- **Sign-in:** two-factor codes, recovery codes, and single sign-on with Entra ID, Google, Okta, Keycloak and other OpenID Connect providers.
- **Backups:** encrypted, checked after they are made, by hand or on a schedule.
- **Audit log:** each line is chained to the last, so an edit can be detected. Export it or forward it to a SIEM.
- **Compliance:** checklists for HIPAA, PCI DSS, SOC 2, ISO 27001, GDPR, CCPA, the Australian Privacy Act and NIST CSF, showing which controls your settings support. Turning one on also makes masking stricter.
- **Monitoring:** a health check and Prometheus metrics.
- **Look:** dark and light themes, and a layout that fits a phone.

## What gets hidden

| Group | Examples |
|---|---|
| People | Names, usernames, email addresses, phone numbers, street addresses, dates of birth |
| Systems | Hostnames, internal domains, internal IP addresses, MAC addresses |
| Payment | Card numbers, security codes, bank accounts, IBANs, UPI payment IDs |
| ID numbers | TFN, Medicare, ABN, SSN, SIN, Aadhaar, NHS and other national, tax and health numbers |
| Mobile networks | IMSI, IMEI |
| Secrets | Passwords, API keys, access tokens, private keys |

There are rules for Australia, the US, the UK, Canada, New Zealand, the EU, India, Sri Lanka, Singapore, Japan, South Korea, the UAE, Brazil and South Africa. Coverage is deeper for some than others. Phone numbers work for almost every country: with a country code anywhere, and in chat also as people type them locally, when a word such as "number" or "call" is near.

Most values become a numbered token, so the AI can still tell two people apart. Passwords, keys and card security codes are removed for good and never put back. You can add your own domains, words, and a list of staff and host names.

Turning on a framework makes this stricter. PCI DSS also removes card numbers for good, the Australian Privacy Act does the same with tax file numbers, and GDPR and HIPAA hide public IP addresses too.

## Install

You need Linux or macOS and Python 3.10 to 3.13. For a local model, install [Ollama](https://ollama.com) as well.

```bash
git clone https://github.com/supunkaru/maskharbour.git
cd maskharbour
./setup.sh
.venv/bin/maskharbour --config config.toml serve
```

On Ubuntu or Kali, run `sudo apt install python3-venv` first if the setup asks for it.

With Docker, and Ollama already running on the same Linux machine:

```bash
docker compose up -d --build
docker compose logs maskharbour     # shows the setup code
```

`compose.full.yaml` runs Ollama in a container too.

## First steps

1. Open <http://127.0.0.1:8100> and enter the setup code from the terminal.
2. Create the admin account and scan the QR code with an authenticator app. Keep the recovery codes somewhere safe.
3. In **Settings**, add your company's domains, and a list of staff and host names if you have one. This makes the biggest difference to what it catches.
4. In **AI platforms**, connect Ollama or an online service. Logs stay on your network until an admin allows online AI for them.
5. In **Backups**, set a passphrase and a schedule.

To see it work without using real data, open **New analysis**, choose **Load an example**, and press **Check masking**.

## Everyday use

**Mask a large log file.** Open **New analysis**, press **Upload a file**, then **Download masked file**. Only the newest lines fit on the page, but the download covers the whole file. The real log is deleted from the server as soon as it has been masked.

**Connect Wazuh.** Open **Log sources** and add *Elastic, OpenSearch or Wazuh*. The Wazuh indexer usually listens on its own machine only, so [the guide](docs/integrations.md#wazuh-on-another-machine) uses an SSH tunnel.

**Send a test event.** Add an *HTTP collector* in **Log sources**, copy its token, and run:

```bash
curl http://127.0.0.1:8100/services/collector/event \
  -H "Authorization: Splunk YOUR_TOKEN" \
  -d '{"event":"Failed password for sarah.nguyen from 203.0.113.9 port 22 ssh2"}'
```

"Splunk" here is only the name of the format. The token comes from MaskHarbour.

**Call it from a tool.** `/v1/mask`, `/v1/analyze` and `/v1/restore` take a log API token from the **Account** page. [examples/client.py](examples/client.py) is a short working example.

## Running it for a team

By default only your own computer can open it. To share it, use HTTPS and add the server's name to `allowed_hosts` in `config.toml`:

```bash
.venv/bin/maskharbour --config config.toml serve --host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem
```

| To do this | Run |
|---|---|
| Start it with the computer | `sudo ./service.sh`, with the same options as `serve` |
| Check the installation | `.venv/bin/maskharbour --config config.toml doctor` |
| Help someone who lost their phone or password | `.venv/bin/maskharbour --config config.toml reset-user NAME` |

`config.toml`, certificates, databases and backups are in `.gitignore`. Keep them out of any fork you publish.

More detail: [integrations](docs/integrations.md), [backups, sign-on and monitoring](docs/operations.md), [threat model](docs/threat-model.md).

## Security

- Masked text is scanned again before it is sent. If something private is still there, nothing goes out.
- Logs stay on your network until an admin allows online AI for them.
- Stored values and backups are encrypted with AES-256-GCM. Passwords are hashed with scrypt.
- Text in a log that looks like one of the tool's own tokens is neutralised, so a planted `[USER_1]` cannot pull out a real name.
- Real values are never put into links to outside sites.
- Certificates are always checked when it connects to another system.
- Uploaded logs are deleted from the server once they are masked.

The [threat model](docs/threat-model.md) lists each attack considered, and what is still possible.

## How well it works

These results come from made-up text. The first and last rows use formats the rules had never seen. The middle two use formats they were tuned on.

| Test | Hidden |
|---|---|
| New log formats, four batches | 75.6%, 83.8%, 77.5% and 83.9% |
| The same formats after the gaps were fixed | 96.6% |
| With a staff and host list added | 100% |
| New chat messages | 42 of 46 values, and 23 of 27 names |

The first and last rows are the honest guide to what happens with text it has never met. Values with a fixed shape, such as card, tax and phone numbers, were all caught in the log tests. Names and hostnames with no clue around them are the weak spot. [docs/benchmark.md](docs/benchmark.md) explains the method, and you can run the tests yourself.

## Limits

- It will miss things. Read the masked text before you send anything that matters.
- Context can identify a person even without a name, as in "the CEO's laptop".
- It cannot read pictures, PDFs or audio, so the chat and gateway refuse them.
- Masked text can be reversed by whoever runs the server, so the law may still treat it as personal data. Using this tool does not make anyone compliant.
- AI answers can be wrong, and a hostile log can try to mislead a model. Treat a verdict as a suggestion.
- It runs on one server with SQLite. That suits a lab or a small team, not a large SOC.
- 60 MB of test logs took about five minutes on one processor core.
- Wazuh was checked against a real 4.14.5 server. The other connectors and the alert services have only been tested against simulated ones, so use their **Test** buttons and please report what you find.

## Contributing

Bug reports and improvements are welcome. Use made-up data only, in tests and in issues.

- **Something was not hidden?** Open an issue with the "Missed or wrongly hidden value" form.
- **Found a security problem?** Report it privately. [SECURITY.md](SECURITY.md) explains how.
- **Want to change the code?** Run the tests first. [CONTRIBUTING.md](CONTRIBUTING.md) has the steps.

```bash
.venv/bin/pytest
.venv/bin/ruff check .
```

## Licence

[MIT](LICENSE)
