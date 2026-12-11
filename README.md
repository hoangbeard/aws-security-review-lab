# AWS Security Review: Sample Findings Report

> **Lab environment. No client data.**

This repository shows what you receive when you hire me to review your AWS account: how access is granted, how your data is handled, and what the final report looks like.

**Status:** work in progress. The lab, the access templates and the report are not published yet.

## How a review works

1. **Scope.** We agree on accounts, regions, timeline and written authorization.
2. **Access.** You create a read-only role in your account. No access keys are shared.
3. **Assessment.** Automated scan with Prowler, followed by manual review. False positives are removed and findings are grouped into root causes.
4. **Report.** You get a written report and a walkthrough call.
5. **Plan.** For each finding we agree: fix now, fix later, or accept the risk.
6. **Remediation.** Your team applies the fixes.
7. **Re-check.** I verify the fixes and issue the final report.
8. **Offboarding.** You delete the role and I delete your data.

## Granting access

| Method | When to use it |
|---|---|
| CloudFormation (default) | Open a Launch Stack link, paste the External ID I give you, create the stack |
| Terraform (alternative) | Your team manages everything as code |

Both create the same role: read-only, protected by an External ID, and with an expiry date.

## Your data

Only configuration data is collected, it is kept encrypted and separate per client, and it is deleted after the engagement. See [Data handling](docs/DATA_HANDLING.md).

## Repository layout

| Path | Contents |
|---|---|
| `lab/` | Terraform for a deliberately misconfigured AWS account |
| `audit-role/` | The read-only role: `cloudformation/` and `terraform/` |
| `scripts/` | Scan, redaction and safety checks |
| `findings/` | Reviewed and redacted findings |
| `report/` | Report source and PDF |
| `docs/` | [Runbook](docs/RUNBOOK.md) and [data handling](docs/DATA_HANDLING.md) |

> **Warning:** everything under `lab/` is insecure on purpose. Never apply it to an account that holds anything real.
