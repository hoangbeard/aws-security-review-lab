# AWS Security Review: Sample Findings Report

> **Lab environment. No client data.**

This repository shows what you receive when you hire me to review your AWS account: the report, how access is granted and what happens to your data.

**[Read the sample report (PDF)](report/aws-security-review-sample-report.pdf)**

| Executive summary | Findings overview | One finding |
|---|---|---|
| <img src="docs/images/report-summary.png" alt="Executive summary page of the sample report" width="260"> | <img src="docs/images/report-findings.png" alt="Findings overview page of the sample report" width="260"> | <img src="docs/images/report-finding-detail.png" alt="First page of a finding in the sample report" width="260"> |

## What you receive

- An executive summary: the result, the findings by severity and by account, and what to do first.
- A findings table with the affected accounts, the root cause and the effort to fix each issue.
- For each finding: where it was found, the evidence, the impact, the fix in the AWS console, the AWS CLI and Terraform, a command that confirms the fix and the official documentation.
- A 30, 60 and 90 day remediation plan.
- The scope, method, tools and a glossary.

## What the sample review found

The lab is an AWS account that was misconfigured on purpose. The review found 12 issues (1 critical, 4 high, 7 medium) with 4 root causes.

| Root cause | Findings |
|---|---|
| RC1. Identity and access are not least-privilege | F01, F02, F12 |
| RC2. No data protection baseline | F03, F04, F05, F08 |
| RC3. Workloads are not hardened by default | F06, F07, F09 |
| RC4. No detection or audit baseline | F10, F11 |

The automated scan alone reported 9 of the 12. Two more needed manual review to rate or complete them. One, a role that any identity in the account can use, was found only by manual review.

## Reviews with several accounts

You get one report for all of them, with findings counted and listed by account. See the [example layout](report/aws-security-review-multi-account-example.pdf). Only its first account is real; the other two are invented to show the layout.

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
| CloudFormation (default) | Open the link I send you, paste the External ID and create the stack |
| Terraform (alternative) | Your team manages everything as code |

Both create the same [read-only role](audit-role/README.md), protected by an External ID and with an expiry date.

## Your data

Only configuration data is collected, it is kept encrypted and separate for each client, and it is deleted after the engagement. See [data handling](docs/DATA_HANDLING.md).

## Repository layout

| Path | Contents |
|---|---|
| `lab/` | Terraform for a [deliberately misconfigured AWS account](lab/README.md) |
| `audit-role/` | The read-only role: `cloudformation/` and `terraform/` |
| `scripts/` | Scan, report build and safety checks |
| `findings/` | Reviewed and redacted findings |
| `report/` | Report source and PDF |
| `docs/` | [Runbook](docs/RUNBOOK.md) and [data handling](docs/DATA_HANDLING.md) |

To build the lab, scan it and produce the report yourself, follow the [runbook](docs/RUNBOOK.md).

> **Warning:** everything under `lab/` is insecure on purpose. Never apply it to an account that holds anything real.
