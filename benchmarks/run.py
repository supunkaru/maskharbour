"""Score MaskHarbour, and Presidio if installed, on the synthetic corpus.

    python benchmarks/run.py --write
"""

import argparse
import statistics
import tempfile
import time
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

from corpus import TEMPLATES, build, directory

from maskharbour.config import Settings
from maskharbour.detect import Detector
from maskharbour.engine import Shield

# Recorded results: each batch of new formats, scored once, before any rule was changed for it.
FIRST_CONTACT = [("1", 18, "75.6%"), ("2", 18, "83.8%"), ("3", 16, "77.5%"), ("4, worldwide", 12, "83.9%")]
SHARED = {"PERSON", "PHONE", "TFN", "MEDICARE", "ABN", "ACN", "CARD", "INT_IP", "MAC"}


def score(samples, find):
    kinds, leaked, kept, evidence, extra, flagged = defaultdict(lambda: [0, 0]), 0, 0, 0, 0, 0
    times = []
    for s in samples:
        start = time.perf_counter()
        spans = find(s.text)
        times.append((time.perf_counter() - start) * 1000)
        covered = {i for a, b in spans for i in range(a, b)}
        dirty = False
        for a, b, kind in s.spans:
            hit = [i in covered for i in range(a, b) if s.text[i].isalnum()]
            if kind == "KEEP":
                evidence += 1
                kept += not any(hit)
            else:
                kinds[kind][1] += 1
                kinds[kind][0] += all(hit)
                dirty |= not all(hit)
        leaked += dirty
        truth = [(a, b) for a, b, k in s.spans if k != "KEEP"]
        flagged += len(spans)
        extra += sum(not any(a < y and x < b for x, y in truth) for a, b in spans)
    total = [sum(v[i] for v in kinds.values()) for i in (0, 1)]
    shared = [sum(v[i] for k, v in kinds.items() if k in SHARED) for i in (0, 1)]
    return {
        "recall": total[0] / total[1], "shared": shared[0] / shared[1], "precision": 1 - extra / flagged,
        "kept": kept / evidence, "leaky": leaked / len(samples), "ms": statistics.median(times),
        "kinds": {k: v[0] / v[1] for k, v in sorted(kinds.items())},
    }  # fmt: skip


def presidio():
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_analyzer.predefined_recognizers import (
        AuAbnRecognizer,
        AuAcnRecognizer,
        AuMedicareRecognizer,
        AuTfnRecognizer,
        PhoneRecognizer,
    )

    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }).create_engine()  # fmt: skip
    engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    # Give it every Australian rule it ships with, so the comparison is fair.
    for rule in (AuAbnRecognizer(), AuAcnRecognizer(), AuMedicareRecognizer(), AuTfnRecognizer(),
                 PhoneRecognizer(supported_regions=("AU",))):  # fmt: skip
        engine.registry.add_recognizer(rule)
    return lambda text: [(r.start, r.end) for r in engine.analyze(text, language="en") if r.score >= 0.3]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--count", type=int, default=2280)
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--write", action="store_true", help="save docs/benchmark.md")
    p.add_argument("--min-recall", type=float, default=0.0, help="fail below this recall")
    args = p.parse_args()
    folder = Path(tempfile.mkdtemp())
    directory(folder / "directory.csv")
    s = Settings(internal_domains=["acmebank.example"], data_dir=str(folder))
    full = replace(s, directory_file=str(folder / "directory.csv"))
    det, det_full = Detector(s), Detector(full)
    tools = {
        "MaskHarbour": lambda t: [(f.start, f.end) for f in det.detect(t)],
        "MaskHarbour + directory": lambda t: [(f.start, f.end) for f in det_full.detect(t)],
    }
    try:
        tools["Presidio"] = presidio()
    except ImportError:
        print("Presidio is not installed, skipping it")
    data = build(args.count, args.seed)
    results = {name: score(data, find) for name, find in tools.items()}
    lines = [
        "# Benchmark", "",
        "All data is synthetic. Reproduce with `python benchmarks/run.py --write`.", "",
        "## 1. Log formats it had never seen", "",
        "This is the number to plan around. Four batches of new formats were each scored once, before any rule",
        "was changed for them, without a directory file.", "",
        "| Batch | Formats | Values fully hidden |", "|---|---|---|",
        *(f"| {b} | {n} | {r} |" for b, n, r in FIRST_CONTACT), "",
        "In every batch, all national, tax and health IDs, IMSIs, phone numbers, card numbers, internal IPs and secrets in it were hidden.",
        "Most misses were usernames, names and hostnames with no label next to them.", "",
        "## 2. The same formats after fixes", "",
        f"{args.count} lines, {len(TEMPLATES)} formats, seed {args.seed}, name model {'on' if det.ner_active else 'off'}. "
        "The rules were tuned on these formats, so treat this as a regression test.", "",
        "| Tool | Recall, all types | Recall, shared types | Precision | Evidence kept | Lines with a leak | Median ms |",
        "|---|---|---|---|---|---|---|",
    ]  # fmt: skip
    for name, r in results.items():
        lines.append(f"| {name} | {r['recall']:.1%} | {r['shared']:.1%} | {r['precision']:.1%} "
                     f"| {r['kept']:.1%} | {r['leaky']:.1%} | {r['ms']:.1f} |")  # fmt: skip
    lines += ["", "| Type | " + " | ".join(tools) + " |", "|---" * (len(tools) + 1) + "|"]
    for kind in results["MaskHarbour"]["kinds"]:
        lines.append(f"| {kind} | " + " | ".join(f"{r['kinds'][kind]:.1%}" for r in results.values()) + " |")
    shield, exact, same = Shield(full), 0, 0
    for d in data:
        m = shield.mask(d.text)
        back = shield.restore(m.text, m.case_id, trusted=True).text
        want = d.text  # secrets are destroyed on purpose, so compare without them
        for a, b, k in reversed(d.spans):
            if k == "SECRET":
                want = want[:a] + "[SECRET_REDACTED]" + want[b:]
        exact += back == want
        same += back.replace("+61", "61") == want.replace("+61", "61")
    lines += [
        "", "## 3. Round trip", "",
        f"{exact} of {len(data)} lines came back exactly as they went in, and {same} of {len(data)} once phone spelling is ignored.",
        "One phone number written two ways shares a token, so it comes back in the first spelling. Secrets are destroyed by design.",
        "", "## How to read this", "",
        "- **Recall** counts a value only if every letter and digit of it was hidden.",
        "- **+ directory** adds a staff and host list that contains every name in the test, which is the best case.",
        "- **Shared types** are the ones both tools claim to support, so that column is the fair comparison. Presidio is not built for hostnames, usernames or IMSIs.",
        "- **Evidence kept** is the share of attacker IPs, domains, hashes and similar left visible. Presidio hides all IPs and URLs by default. That suits its purpose, but not triage.",
        "- Presidio ran with its default rules plus its Australian ones, the small spaCy model and a 0.3 score limit. Turning on more of its country rules or a larger model would raise its scores.",
        "- One author wrote both the rules and the test lines. Measure on your own logs before you rely on this.",
    ]  # fmt: skip
    print("\n".join(lines))
    if args.write:
        Path(__file__).parents[1].joinpath("docs/benchmark.md").write_text("\n".join(lines) + "\n")
    if results["MaskHarbour"]["recall"] < args.min_recall:
        raise SystemExit("Recall fell below the limit")


if __name__ == "__main__":
    main()
