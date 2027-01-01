"""Measure how much MaskHarbour hides in everyday writing. Usage: python benchmarks/chat.py [A|B|all] [-v]"""

import re
import sys
import tempfile

from writing_samples import CLEAN, A, B

from maskharbour.config import Settings
from maskharbour.masker import Masker, plain
from maskharbour.tokens import STRICT, restore
from maskharbour.vault import MemoryCase

MARK = re.compile(r"\{\{([A-Z_]+):(.*?)\}\}", re.S)


def score(rows, verbose=False):
    m = Masker(Settings(data_dir=tempfile.mkdtemp(), internal_domains=[]))
    seen, missed, kinds = 0, [], {}
    for row in rows:
        want = [(k, v) for k, v in MARK.findall(row)]
        text = MARK.sub(lambda x: x[2], row)
        case = MemoryCase()
        out, _ = m.mask(case, text)
        left = STRICT.sub(" ", out).lower()
        for kind, value in want:
            seen += 1
            hit = kinds.setdefault(kind, [0, 0])
            hit[1] += 1
            parts = [w for w in re.findall(r"\w+", value.lower()) if w not in ("mr", "mrs", "miss", "dr", "uncle", "constable", "and")]
            # Hidden only if no word of it is left anywhere in the message.
            if any(re.search(rf"(?<!\w){re.escape(p)}(?!\w)", left) for p in parts):
                missed.append((kind, value))
            else:
                hit[0] += 1
        if verbose and any(v in [x[1] for x in missed] for _, v in want):
            print("  >", out.replace("\n", " / "))
        assert "REDACTED" in out or restore(out, plain(case), trusted=True).text == text, text
    return seen, missed, kinds


def main():
    which = next((a for a in sys.argv[1:] if a in "AB"), "all")
    v = "-v" in sys.argv
    for name, rows in (("A", A), ("B", B)):
        if which in (name, "all"):
            n, missed, kinds = score(rows, v)
            print(f"Batch {name}: {n - len(missed)} of {n} hidden ({(n - len(missed)) / n:.1%})  names {kinds['PERSON'][0]}/{kinds['PERSON'][1]}")
            print("  missed:", missed)
    m = Masker(Settings(data_dir=tempfile.mkdtemp()))
    wrong = [(t[:50], out) for t in CLEAN if (out := m.mask(MemoryCase(), t)[0]) != t]
    print(f"Harmless messages left alone: {len(CLEAN) - len(wrong)} of {len(CLEAN)}")
    for _, out in wrong:
        print("  changed:", out[:170].replace("\n", " / "))


if __name__ == "__main__":
    main()
