#!/usr/bin/env python3
"""
pwgen.py — simple secure password generator (single-file)

Features:
- crypto-safe randomness via `secrets`
- options: length, include/exclude upper/lower/digits/symbols
- avoid ambiguous characters (0,O,1,l,I)
- optional deterministic seed for tests (uses `random` when seed provided)
- simple CLI
"""
from __future__ import annotations

import argparse
import random
import secrets
import string
from typing import Optional


AMBIGUOUS = {"l", "I", "1", "O", "0"}
DEFAULT_SAFE_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?"


def _secure_choice(seq: str) -> str:
    return secrets.choice(seq)


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = False,
    seed: Optional[int] = None,
) -> str:
    if length < 1:
        raise ValueError("length must be >= 1")

    categories: list[str] = []
    if use_upper:
        categories.append(string.ascii_uppercase)
    if use_lower:
        categories.append(string.ascii_lowercase)
    if use_digits:
        categories.append(string.digits)
    if use_symbols:
        categories.append(DEFAULT_SAFE_SYMBOLS)

    if not categories:
        raise ValueError("At least one character set must be enabled")

    if avoid_ambiguous:
        categories = ["".join(ch for ch in cat if ch not in AMBIGUOUS) for cat in categories]

    allowed = "".join(categories)
    if not allowed:
        raise ValueError("No characters available after applying options")

    rand = random.Random(seed) if seed is not None else None

    pwd_chars: list[str] = []
    for cat in categories:
        if not cat:
            continue
        if rand is not None:
            pwd_chars.append(rand.choice(cat))
        else:
            pwd_chars.append(_secure_choice(cat))

    remaining = length - len(pwd_chars)
    if remaining < 0:
        raise ValueError("length too small to include at least one char from each enabled set")

    for _ in range(remaining):
        if rand is not None:
            pwd_chars.append(rand.choice(allowed))
        else:
            pwd_chars.append(_secure_choice(allowed))

    if rand is not None:
        rand.shuffle(pwd_chars)
    else:
        secrets.SystemRandom().shuffle(pwd_chars)

    return "".join(pwd_chars)


def cli():
    p = argparse.ArgumentParser(description="Generate a secure password")
    p.add_argument("-n", "--length", type=int, default=16, help="password length")
    p.add_argument("--no-upper", action="store_true", help="disable uppercase letters")
    p.add_argument("--no-lower", action="store_true", help="disable lowercase letters")
    p.add_argument("--no-digits", action="store_true", help="disable digits")
    p.add_argument("--no-symbols", action="store_true", help="disable symbols")
    p.add_argument("--avoid-ambiguous", action="store_true", help="avoid ambiguous chars (0,O,1,l,I)")
    p.add_argument("--seed", type=int, default=None, help="deterministic seed for tests (do NOT use for real security)")
    p.add_argument("--copy", action="store_true", help="copy password to clipboard (requires pyperclip)")
    args = p.parse_args()

    pwd = generate_password(
        length=args.length,
        use_upper=not args.no_upper,
        use_lower=not args.no_lower,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        avoid_ambiguous=args.avoid_ambiguous,
        seed=args.seed,
    )

    print(pwd)
    if args.copy:
        try:
            import pyperclip
            pyperclip.copy(pwd)
            print("(copied to clipboard)")
        except Exception:
            print("(failed to copy — install `pyperclip` if you want clipboard support)")


if __name__ == "__main__":
    cli()
