#!/usr/bin/env python3
"""A small, curated mutation harness.

Each case names a source file, an exact text that must occur in it EXACTLY once,
the mutant text that replaces it, and the test selectors expected to FAIL on the
mutant. One mutant is applied at a time in the working tree, only the selected
tests run, and the original bytes are ALWAYS restored (try/finally, plus an
atexit/signal guard). The harness refuses to start if any target file has
uncommitted changes, so it can never clobber real work.

    python3 tests/mutation/run_mutations.py        # PYTHONPATH is set from cases.py
    python3 tests/mutation/run_mutations.py --list
    python3 tests/mutation/run_mutations.py M03 M07     # selected cases only
    python3 tests/mutation/run_mutations.py --against tests/test_a.py,tests/test_b.py
        # judge every mutant against a fixed test set instead (e.g. the suite as
        # it was before hardening, to see which mutants it let survive)

Exit status: 0 if every mutant was killed, 1 if any survived, 2 on a setup error
(dirty file, a find text not occurring exactly once, or a baseline that fails).
"""
from __future__ import annotations

import atexit
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=Path(__file__).parent,
                          capture_output=True, text=True, check=True).stdout.strip())
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases import CASES, PYTHONPATH  # noqa: E402

_PENDING: dict[Path, bytes] = {}


def _restore_all(*_a) -> None:
    for path, data in list(_PENDING.items()):
        path.write_bytes(data)
        _PENDING.pop(path, None)


atexit.register(_restore_all)
for _sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(_sig, lambda s, f: (_restore_all(), sys.exit(130)))


def _env() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / p) for p in PYTHONPATH] +
                                        [env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    # A mutant must never leave a .pyc behind that a later run could load for the
    # restored source (same size, same mtime second).
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPYCACHEPREFIX"] = tempfile.mkdtemp(prefix="mutpyc-")
    env.setdefault("FUZZ_ITERATIONS", "60")
    return env


def _pytest(selectors: list[str]) -> subprocess.CompletedProcess:
    cmd = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
           "-p", "no:randomly", *selectors]
    return subprocess.run(cmd, cwd=ROOT, env=_env(), capture_output=True, text=True,
                          timeout=600)


def _dirty(path: Path) -> bool:
    out = subprocess.run(["git", "status", "--porcelain", "--", str(path)], cwd=ROOT,
                         capture_output=True, text=True, check=True)
    return bool(out.stdout.strip())


def main(argv: list[str]) -> int:
    if "--list" in argv:
        for c in CASES:
            print(f"{c['id']}  {c['file']}  -> {', '.join(c['tests'])}")
        return 0
    against = None
    if "--against" in argv:
        k = argv.index("--against")
        against = [t for t in argv[k + 1].split(",") if t]
        argv = argv[:k] + argv[k + 2:]
    wanted = [a for a in argv if not a.startswith("-")]
    cases = [dict(c) for c in CASES if not wanted or c["id"] in wanted]
    if against:
        for c in cases:
            c["tests"] = against

    # Preflight: every target clean and every find text unique.
    for c in cases:
        path = ROOT / c["file"]
        if _dirty(path):
            print(f"REFUSING: {c['file']} has uncommitted changes", file=sys.stderr)
            return 2
        n = path.read_text().count(c["find"])
        if n != 1:
            print(f"SETUP ERROR {c['id']}: find text occurs {n} times in {c['file']}",
                  file=sys.stderr)
            return 2

    # Baseline: the selected tests must pass on the unmutated tree, or a "kill"
    # would mean nothing.
    selectors = sorted({t for c in cases for t in c["tests"]})
    base = _pytest(selectors)
    if base.returncode != 0:
        print("BASELINE FAILED — fix the tests before judging mutants:\n" +
              base.stdout[-3000:] + base.stderr[-2000:], file=sys.stderr)
        return 2

    rows = []
    for c in cases:
        path = ROOT / c["file"]
        original = path.read_bytes()
        _PENDING[path] = original
        try:
            path.write_bytes(original.replace(c["find"].encode(), c["replace"].encode(), 1))
            res = _pytest(c["tests"])
        finally:
            path.write_bytes(original)
            _PENDING.pop(path, None)
        if res.returncode == 5:
            verdict = "ERROR(no tests collected)"
        elif res.returncode != 0:
            verdict = "killed"
        else:
            verdict = "SURVIVED"
        rows.append((c["id"], c["file"], c["desc"], " ".join(c["tests"]), verdict))
        print(f"{c['id']:5} {verdict:9} {c['desc']}", flush=True)

    print("\n| id | file | mutation | killing tests | result |")
    print("|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    survived = [r for r in rows if r[4] != "killed"]
    print(f"\n{len(rows) - len(survived)} killed, {len(survived)} survived/errored")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
