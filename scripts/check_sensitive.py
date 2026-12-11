#!/usr/bin/env python3
"""Pre-commit guard against committing account IDs, emails, state or raw output.

Usage: check_sensitive.py FILE [FILE ...]
Exits 1 if any file has a problem. Matched values are never printed.
Binary files (including PDFs) are not scanned and need a manual review.
"""

import re
import sys
from pathlib import Path

# Placeholder account IDs used in AWS documentation.
ALLOWED_ACCOUNT_IDS = {"123456789012", "111122223333", "444455556666", "000000000000"}
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com")

FORBIDDEN_PATH = re.compile(r"(^|/)output/|\.tfstate(\..*)?$|\.tfvars$|\.tfplan$")
ACCOUNT_ID = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")


def allowed_domain(domain: str) -> bool:
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS)


def check(path: str) -> list[str]:
    if FORBIDDEN_PATH.search(path):
        return [f"{path}: this file must never be committed"]

    data = Path(path).read_bytes()
    if b"\0" in data:
        return []

    problems = []
    lines = data.decode("utf-8", errors="replace").splitlines()
    for number, line in enumerate(lines, start=1):
        if any(m.group() not in ALLOWED_ACCOUNT_IDS for m in ACCOUNT_ID.finditer(line)):
            problems.append(f"{path}:{number}: possible AWS account ID")
        if any(not allowed_domain(m.group(1)) for m in EMAIL.finditer(line)):
            problems.append(f"{path}:{number}: email address")
    return problems


def main(paths: list[str]) -> int:
    problems = [problem for path in paths for problem in check(path)]
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
