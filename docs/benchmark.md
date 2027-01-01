# Benchmark

All data is synthetic. Reproduce with `python benchmarks/run.py --write`.

## 1. Log formats it had never seen

This is the number to plan around. Four batches of new formats were each scored once, before any rule
was changed for them, without a directory file.

| Batch | Formats | Values fully hidden |
|---|---|---|
| 1 | 18 | 75.6% |
| 2 | 18 | 83.8% |
| 3 | 16 | 77.5% |
| 4, worldwide | 12 | 83.9% |

In every batch, all national, tax and health IDs, IMSIs, phone numbers, card numbers, internal IPs and secrets in it were hidden.
Most misses were usernames, names and hostnames with no label next to them.

## 2. The same formats after fixes

2280 lines, 76 formats, seed 2026, name model on. The rules were tuned on these formats, so treat this as a regression test.

| Tool | Recall, all types | Recall, shared types | Precision | Evidence kept | Lines with a leak | Median ms |
|---|---|---|---|---|---|---|
| MaskHarbour | 96.6% | 97.8% | 99.0% | 100.0% | 8.6% | 3.7 |
| MaskHarbour + directory | 100.0% | 100.0% | 99.0% | 100.0% | 0.0% | 3.5 |
| Presidio | 51.5% | 95.2% | 65.5% | 41.5% | 80.2% | 6.4 |

| Type | MaskHarbour | MaskHarbour + directory | Presidio |
|---|---|---|---|
| AADHAAR | 100.0% | 100.0% | 46.7% |
| ABN | 100.0% | 100.0% | 100.0% |
| ACN | 100.0% | 100.0% | 100.0% |
| ADDRESS | 100.0% | 100.0% | 6.7% |
| BANK | 100.0% | 100.0% | 51.9% |
| CARD | 100.0% | 100.0% | 100.0% |
| DOB | 100.0% | 100.0% | 100.0% |
| DOMAIN | 100.0% | 100.0% | 13.6% |
| GEO | 100.0% | 100.0% | 0.0% |
| HEALTH_ID | 100.0% | 100.0% | 55.0% |
| HOST | 88.5% | 100.0% | 11.4% |
| IBAN | 100.0% | 100.0% | 100.0% |
| IMEI | 100.0% | 100.0% | 83.3% |
| IMSI | 100.0% | 100.0% | 61.4% |
| INT_IP | 100.0% | 100.0% | 100.0% |
| MAC | 100.0% | 100.0% | 100.0% |
| MEDICARE | 100.0% | 100.0% | 100.0% |
| NATIONAL_ID | 100.0% | 100.0% | 100.0% |
| PERSON | 90.4% | 100.0% | 81.2% |
| PHONE | 100.0% | 100.0% | 97.5% |
| SAD | 100.0% | 100.0% | 10.0% |
| SECRET | 100.0% | 100.0% | 13.3% |
| SIN | 100.0% | 100.0% | 23.3% |
| SSN | 100.0% | 100.0% | 100.0% |
| TAX_ID | 100.0% | 100.0% | 20.0% |
| TFN | 100.0% | 100.0% | 100.0% |
| USER | 95.3% | 100.0% | 14.1% |

## 3. Round trip

2160 of 2280 lines came back exactly as they went in, and 2220 of 2280 once phone spelling is ignored.
One phone number written two ways shares a token, so it comes back in the first spelling. Secrets are destroyed by design.

## How to read this

- **Recall** counts a value only if every letter and digit of it was hidden.
- **+ directory** adds a staff and host list that contains every name in the test, which is the best case.
- **Shared types** are the ones both tools claim to support, so that column is the fair comparison. Presidio is not built for hostnames, usernames or IMSIs.
- **Evidence kept** is the share of attacker IPs, domains, hashes and similar left visible. Presidio hides all IPs and URLs by default. That suits its purpose, but not triage.
- Presidio ran with its default rules plus its Australian ones, the small spaCy model and a 0.3 score limit. Turning on more of its country rules or a larger model would raise its scores.
- One author wrote both the rules and the test lines. Measure on your own logs before you rely on this.

## Chat and gateway

`python benchmarks/chat.py` scores 95 private values in made-up everyday messages. The first run on 46 values that the rules had never seen hid 42 of them (91.3%), and 23 of 27 names. After the gaps were fixed, all 95 are hidden, but only the first number says anything about new text. Of 16 harmless messages, 15 were left alone.
