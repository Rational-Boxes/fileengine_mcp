"""Seeded, bounded random-input helpers (no third-party dependency).

FUZZ_ITERATIONS (default 200) bounds each target; FUZZ_SEED (default 20261230)
fixes the PRNG. Every failure message carries the seed and iteration so a
failing case reproduces with `FUZZ_SEED=<seed> pytest <test>`.
"""
from __future__ import annotations

import os
import random

ITERATIONS = int(os.environ.get("FUZZ_ITERATIONS", "200"))
SEED = int(os.environ.get("FUZZ_SEED", "20261230"))

# Deliberately out-of-range / hostile values, mixed into every target.
HUGE = [2**31, 2**31 - 1, -2**31, 2**63, 2**63 - 1, 2**64, -2**63, 10**30]
NUMBERS = [0, -1, -2**63, *HUGE, float("nan"), float("inf"), float("-inf"), -0.0, 1e308]
STRINGS = [
    "", " ", "\x00", "a\x00b", "x" * 100_000, "../", "../../etc/passwd", "/etc/passwd",
    "%2e%2e%2f", "..%2f..%2f", "\\..\\..\\", "\ud800", "\udfff", "a\ud800b",
    "аdmin",            # Cyrillic a: homoglyph of "admin"
    "ѕуѕtеm_аdmіn",          # all-homoglyph "system_admin"
    "‮txt.exe", "﻿", "​", "*", "(", ")", "\\", "*)(uid=*",
    "null", "None", "NaN", "-1", "9" * 400, "\r\nX-Injected: 1", "\t", "é", "日本語",
]
WRONG_TYPES = [None, [], ["a"], {}, {"a": 1}, 1, 1.5, True, b"bytes", object()]


def rng(salt: str) -> random.Random:
    return random.Random(f"{SEED}:{salt}")


def rand_text(r: random.Random, maxlen: int = 40) -> str:
    alphabet = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                "-_.:/\\*()=,@ %\x00\t\néа​\ud800")
    return "".join(r.choice(alphabet) for _ in range(r.randint(0, maxlen)))


def hostile_string(r: random.Random) -> str:
    """Half the time a fixed hostile value, half a random string."""
    return r.choice(STRINGS) if r.random() < 0.5 else rand_text(r)


def nested_json(depth: int):
    v: object = "leaf"
    for _ in range(depth):
        v = {"a": [v]}
    return v


def where(i: int, salt: str, value) -> str:
    shown = repr(value)
    if len(shown) > 200:
        shown = shown[:200] + f"...(len {len(shown)})"
    return f"[FUZZ_SEED={SEED} target={salt} iteration={i}] input={shown}"
