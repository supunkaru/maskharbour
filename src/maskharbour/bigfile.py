"""Mask a whole log file that is too large for the page, in the background.

Worker processes mask one part each. Every part comes back with its own token numbers, which are
then swapped for numbers that fit the whole file. A last pass hides values that were recognised in
one part and only mentioned in another.
"""

import multiprocessing
import os
import re
import secrets
import shutil
import threading
import time
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import files
from .config import ConfigError, Settings
from .detect import DetectionError, Detector, Finding, index_of
from .engine import LeakGuardError, Shield, _key
from .tokens import STRICT
from .vault import MemoryCase

PART = 100_000  # characters
LONGEST = 1_000_000  # a part grows to this when its lines belong together
WAIT, KEEP = 3600, 86_400  # seconds: an upload nobody masked, and a masked file
PREVIEW = 20_000
_KEY_START, _KEY_END = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "-----END "


class Stopped(Exception):
    pass


@dataclass
class Job:
    id: str
    owner: int
    name: str
    raw: Path
    size: int
    made: float = field(default_factory=time.time)
    state: str = "uploaded"  # uploaded | waiting | working | done | failed
    percent: int = 0
    lines: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    error: str = ""
    preview: str = ""
    stop: threading.Event = field(default_factory=threading.Event)

    @property
    def out(self) -> Path:
        return self.raw.with_suffix(".masked")

    def view(self) -> dict:
        size = self.out.stat().st_size if self.state == "done" else 0
        return {"id": self.id, "state": self.state, "percent": self.percent, "lines": self.lines, "counts": self.counts,
                "error": self.error, "preview": self.preview, "size": size}  # fmt: skip


def parts(lines: Iterable[str]) -> Iterator[tuple[str, int]]:
    """Cut between lines, but never inside a private key or between a label and its value."""
    part: list[str] = []
    size, in_key = 0, False
    for line in lines:
        joined = in_key or line[:1] in " \t" or (part and part[-1].rstrip()[-1:] in (":", "=", "\\", "{", "["))
        if part and (size + len(line) > LONGEST or (size >= PART and not joined)):
            yield "\n".join(part), len(part)
            part, size = [], 0
        if start := _KEY_START.search(line):
            in_key = _KEY_END not in line[start.end() :]
        elif _KEY_END in line:
            in_key = False
        part.append(line)
        size += len(line) + 1
    if part:
        yield "\n".join(part), len(part)


class _Worker(Shield):
    def __init__(self, settings: Settings):  # no vault: nothing is written by a worker
        self.settings = replace(settings, max_chars=LONGEST + settings.max_chars)
        self.detector = Detector(self.settings)
        self.detector.clean_lines = set()


_worker: _Worker | None = None


def _start(settings: Settings) -> None:
    global _worker
    _worker = _Worker(settings)


def _mask_part(text: str, hide: tuple, show: tuple) -> tuple[str, dict, dict]:
    case = MemoryCase()
    masked, counts = _worker._mask(case, text, hide=hide, show=show, rules_first=True)
    return masked, dict(counts), case.values()


def _private(path: Path, flags: int = os.O_WRONLY | os.O_CREAT | os.O_TRUNC) -> int:
    return os.open(path, flags, 0o600)


class BigFiles:
    def __init__(self, folder: Path):
        self.folder = folder
        self.jobs: dict[str, Job] = {}
        self._lock, self._turn = threading.Lock(), threading.Lock()

    def clear(self) -> None:
        """Uploads never outlive the program."""
        for job in list(self.jobs.values()):
            job.stop.set()
        self.jobs.clear()
        shutil.rmtree(self.folder, ignore_errors=True)

    def new(self, owner: int, name: str, size: int) -> Job:
        """One file for each person, so the disk cannot fill up."""
        for old in [j for j in self.jobs.values() if j.owner == owner]:
            self.remove(old)
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        if shutil.disk_usage(self.folder).free < size * 4 + 200_000_000:
            raise files.FileError("There is not enough free disk space for that file")
        job_id = secrets.token_hex(16)
        job = Job(job_id, owner, name, self.folder / f"{job_id}.raw", size)
        os.close(_private(job.raw))
        with self._lock:
            self.jobs[job.id] = job
        return job

    def get(self, owner: int, job_id: str) -> Job:
        job = self.jobs.get(job_id)
        if not job or job.owner != owner:
            raise files.FileError("That file is no longer here. Upload it again.")
        return job

    def remove(self, job: Job) -> None:
        job.stop.set()
        with self._lock:
            self.jobs.pop(job.id, None)
        for path in (job.raw, job.out, job.raw.with_suffix(".part")):
            path.unlink(missing_ok=True)

    def purge(self) -> None:
        now = time.time()
        for job in list(self.jobs.values()):
            if job.state not in ("waiting", "working") and now - job.made > (KEEP if job.state == "done" else WAIT):
                self.remove(job)

    def start(self, job: Job, settings: Settings, case: MemoryCase, hide: tuple, show: tuple) -> None:
        with self._lock:
            if job.state != "uploaded":
                raise files.FileError("That file was already masked. Upload it again.")
            job.state = "waiting"
        threading.Thread(target=self._run, args=(job, settings, case, hide, show), daemon=True, name="mask-file").start()

    def _run(self, job: Job, settings: Settings, case: MemoryCase, hide: tuple, show: tuple) -> None:
        part = job.raw.with_suffix(".part")
        try:
            with self._turn:
                if job.stop.is_set():
                    raise Stopped
                job.state = "working"
                worker = _Worker(replace(settings, ner="off"))
                counts = self._first(job, settings, worker, case, hide, show, part)
                counts += self._last(job, worker, case, hide, show, part)
            job.counts, job.percent, job.made = dict(counts), 100, time.time()
            job.state = "done"
        except Stopped:
            job.state = "failed"
        except (files.FileError, LeakGuardError, DetectionError, ConfigError) as exc:
            job.error, job.state = str(exc), "failed"
        except Exception as exc:  # never put log content in the message
            job.error, job.state = f"The file could not be masked ({type(exc).__name__})", "failed"
        finally:
            job.raw.unlink(missing_ok=True)  # the real log is not kept
            part.unlink(missing_ok=True)
            if job.state != "done" or job.stop.is_set():
                job.out.unlink(missing_ok=True)

    def _first(self, job: Job, settings: Settings, worker: _Worker, case: MemoryCase, hide: tuple, show: tuple, part: Path) -> Counter:
        counts: Counter = Counter()
        busy: deque = deque()
        cores = max(1, min(4, (os.cpu_count() or 2) - 1))
        pool = ProcessPoolExecutor(cores, multiprocessing.get_context("spawn"), _start, (settings,))

        def finish() -> None:
            future, lines, at = busy.popleft()
            text, found, values = future.result()
            names = {t: worker._token(case, Finding(0, 0, kind, value, 0)) for t, (kind, value) in values.items()}
            out.write(STRICT.sub(lambda m: names.get(m.group(), m.group()), text) + "\n")
            counts.update(found)
            job.lines += lines
            job.percent = min(90, 90 * at // max(job.size, 1))

        try:
            with open(job.raw, "rb") as fh, open(_private(part), "w", encoding="utf-8", newline="\n") as out:
                for text, n in parts(files.lines(job.name, fh, settings.max_file_mb * 1_000_000)):
                    if job.stop.is_set():
                        raise Stopped
                    if len(text) > LONGEST and n == 1:
                        raise files.FileError(f"One line is longer than the limit of {LONGEST:,} characters")
                    busy.append((pool.submit(_mask_part, text, hide, show), n, fh.tell()))
                    while len(busy) > cores * 2:
                        finish()
                while busy:
                    if job.stop.is_set():
                        raise Stopped
                    finish()
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        return counts

    def _last(self, job: Job, worker: _Worker, case: MemoryCase, hide: tuple, show: tuple, part: Path) -> Counter:
        """Hide a name everywhere, also above the line that gave it away."""
        counts: Counter = Counter()
        index, size, done = index_of(case.values().values()), max(part.stat().st_size, 1), 0
        with open(part, encoding="utf-8", newline="\n") as fh, open(_private(job.out), "w", encoding="utf-8", newline="\n") as out:
            while lines := fh.readlines(PART):
                if job.stop.is_set():
                    raise Stopped
                text, pos, new = "".join(lines), 0, []
                issued = [m.span() for m in STRICT.finditer(text)]
                for f in worker.detector.detect(text, (), issued, (), show, index=index):
                    new += [text[pos : f.start], worker._token(case, f)]
                    pos = f.end
                    counts[f.kind] += 1
                text_out = "".join(new) + text[pos:]
                out.write(text_out)
                if len(job.preview) < PREVIEW:
                    job.preview = (job.preview + text_out)[:PREVIEW].rpartition("\n")[0] + "\n"
                done += len(text)
                job.percent = min(99, 90 + 10 * done // size)
        return counts


def seed(vault_case) -> MemoryCase:
    """Start from the tokens the page already shows, so [USER_1] is the same person in both."""
    case = MemoryCase()
    for letter, network in vault_case.networks().items():
        case.adopt(letter, "NET", network, network)
    for token, (kind, value) in vault_case.values().items():
        case.adopt(token, kind, _key(Finding(0, 0, kind, value, 0)), value)
    return case
