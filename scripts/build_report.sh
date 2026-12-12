#!/usr/bin/env bash
# Build the report PDF from report/report.typ and findings/findings.yaml.
#
# With no argument it builds the report described by report/engagement.yaml. With "multi-account" it
# builds the illustration of several accounts from report/examples/multi-account.yaml.
#
# Needs Typst (brew install typst). The PDF is a binary file, so the commit checks cannot scan it:
# run scripts/check_report.sh before you commit it.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v typst >/dev/null || { echo "typst is not installed: brew install typst" >&2; exit 1; }

case "${1:-}" in
  "")
    input=engagement.yaml
    out=report/aws-security-review-sample-report.pdf
    ;;
  multi-account)
    input=examples/multi-account.yaml
    out=report/aws-security-review-multi-account-example.pdf
    ;;
  *)
    echo "usage: $0 [multi-account]" >&2
    exit 1
    ;;
esac

typst compile --root . --input "engagement=$input" report/report.typ "$out"
echo "Built $out"
