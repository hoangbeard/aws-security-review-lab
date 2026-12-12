#!/usr/bin/env bash
# Check the report PDF: no values that must not be published, no clickable external links, and
# no abbreviation that the glossary leaves unexplained.
#
# The commit checks skip binary files, so a PDF is never scanned when you commit it. Run this
# after scripts/build_report.sh and before you commit the PDF. It prints where a problem is,
# never the value itself.
#
# Needs pdftotext (brew install poppler).
set -euo pipefail

pdf=${1:-report/aws-security-review-sample-report.pdf}
cd "$(dirname "$0")/.."
command -v pdftotext >/dev/null || { echo "pdftotext is not installed: brew install poppler" >&2; exit 1; }
[ -f "$pdf" ] || { echo "$pdf not found: run scripts/build_report.sh first" >&2; exit 1; }

text=$(mktemp)
trap 'rm -f "$text"' EXIT
pdftotext -layout "$pdf" "$text"

problems=0
check() { # description, extended regex, allowed extended regex (optional)
  local hits
  hits=$(grep -noE "$2" "$text" | cut -d: -f1 | sort -un | tr '\n' ' ' || true)
  if [ -n "${3:-}" ]; then
    hits=$(grep -nE "$2" "$text" | grep -vE "$3" | cut -d: -f1 | sort -un | tr '\n' ' ' || true)
  fi
  if [ -n "$hits" ]; then
    echo "FOUND $1 on text lines: $hits"
    problems=1
  fi
}

check "12-digit account ID" '[0-9]{12}' '111122223333|444455556666|000000000000|123456789012'
check "email address or at sign (a line break can hide the rest of an address)" '@'
check "AWS access key" '(AKIA|ASIA)[0-9A-Z]{12,}'
check "External ID" 'sr-[0-9a-f]{16,}'
check "fake lab secret" 'FAKE|password-for-lab'
check "raw resource ID" '(vol|i|sg|subnet|vpc|eni|acl)-[0-9a-f]{8,}'
check "bucket name with random suffix" 'seclab-[a-z]+-[0-9a-f]{8,}'
check "ARN with an account ID" 'arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:' '111122223333'

# Web addresses must be plain text that the reader copies, never links.
links=$(pdfinfo -url "$pdf" | tail -n +2 | wc -l | tr -d ' ')
if [ "$links" -ne 0 ]; then
  echo "FOUND $links clickable external links"
  problems=1
fi

# Every abbreviation in capitals must appear in the glossary. The extra words are plain words
# that the report prints in capitals, and root cause numbers.
unknown=$(python3 -I - "$text" report/glossary.yaml <<'PY'
import re, sys
text = open(sys.argv[1]).read()
known = set(re.findall(r"[A-Za-z0-9]{2,}", open(sys.argv[2]).read()))
known |= {"ACCOUNT", "FAIL", "PASS", "REPORT", "SAMPLE"}
terms = set(re.findall(r"(?<![\w./-])[A-Z]{2,}[A-Za-z0-9]*(?![\w/-])", text))
print(" ".join(sorted(t for t in terms
      if t not in known and t.rstrip("s") not in known and not re.fullmatch(r"RC\d", t))))
PY
)
if [ -n "$unknown" ]; then
  echo "FOUND abbreviations that report/glossary.yaml does not explain: $unknown"
  problems=1
fi

if [ "$problems" -eq 0 ]; then
  echo "OK: no sensitive values, clickable links or unexplained abbreviations in $pdf"
else
  echo "Fix the source (report/ or findings/), rebuild and check again." >&2
  exit 1
fi
