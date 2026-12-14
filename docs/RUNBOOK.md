# Runbook

The steps run in order, from an empty lab account to a finished report and back to an empty account.

## Setup

Install the tools used by the commit checks (macOS):

```bash
brew install gitleaks pre-commit
```

Enable the checks in your clone:

```bash
pre-commit install
```

Every commit is then checked for secrets, AWS account IDs, email addresses, Terraform state and raw scan output.

## Choose the lab account

The lab is insecure on purpose and the scan reads the whole account, so use an account that holds nothing you care about.

Check a candidate (read-only calls, takes about a minute). With temporary credentials exported as environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`):

```bash
scripts/check_lab_account.sh
```

Or with a named AWS CLI profile (`aws configure list-profiles` shows them):

```bash
scripts/check_lab_account.sh <profile>
```

Confirm that the last 4 digits of the account ID in the output belong to the account you meant.

A member account of an AWS Organization is fine, but the organization may already apply a trail, GuardDuty, Config or restrictive policies to it.

A good lab account:

- is not the management account of an AWS Organization, and is not a work or production account
- has no EC2 instances, Lambda functions, RDS databases or S3 buckets you need
- has no CloudTrail trail, GuardDuty detector, Config recorder or Security Hub, because the lab reports these as missing
- has no password policy, for the same reason

## Deploy the lab

Estimated cost in `us-east-1`: about $0.12 a day, under $4 if left running for a month.

| Resource | Per month |
|---|---|
| EC2 `t4g.nano` | about $3.10 |
| EBS gp3, 8 GB | about $0.65 |
| S3, two buckets with a few log files | under $0.05 |
| CloudTrail (first copy of management events), IAM, VPC, idle Lambda | free |

Run these from the repository root, signed in to the lab account.

Create your variables file, then open it and type the lab account ID:

```bash
cp lab/terraform.tfvars.example lab/terraform.tfvars
```

```bash
terraform -chdir=lab init
```

Review the plan. A first run shows `18 to add`:

```bash
terraform -chdir=lab plan -out=lab.tfplan
```

```bash
terraform -chdir=lab apply lab.tfplan
```

## Create the audit role in the lab

In the lab one account plays both parts: you act as the client who creates the role, then as the reviewer who assumes it. Run these from the repository root, in one terminal window, signed in to the lab account.

Generate an External ID. It lives in this shell session, so keep the window open:

```bash
export EXTERNAL_ID="sr-$(openssl rand -hex 16)"
```

Create the role (expires in 7 days):

```bash
aws cloudformation deploy \
  --region us-east-1 \
  --stack-name SecurityReviewAccess \
  --template-file audit-role/cloudformation/security-review-access.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedPrincipalArn="arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):root" \
    ExternalId="$EXTERNAL_ID" \
    ExpiresAt="$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ)"
```

Read the role ARN from the stack outputs:

```bash
export ROLE_ARN=$(aws cloudformation describe-stacks --region us-east-1 --stack-name SecurityReviewAccess --query 'Stacks[0].Outputs[?OutputKey==`RoleArn`].OutputValue' --output text)
```

Test that the External ID is enforced. Without it, this must fail with `AccessDenied`:

```bash
aws sts assume-role --role-arn "$ROLE_ARN" --role-session-name no-external-id
```

With it, this must print the ARN of the assumed role:

```bash
aws sts assume-role --role-arn "$ROLE_ARN" --role-session-name with-external-id --external-id "$EXTERNAL_ID" --query AssumedRoleUser.Arn --output text
```

## Check what the audit role can do

Do this before you promise a client anything about what the role can read. The simulator evaluates the role's real policies:

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names s3:GetObject dynamodb:GetItem dynamodb:Scan secretsmanager:GetSecretValue ssm:GetParameter kms:Decrypt sqs:ReceiveMessage lambda:GetFunction lambda:GetFunctionConfiguration iam:CreateUser ec2:ModifyInstanceAttribute \
  --query 'EvaluationResults[].[EvalActionName,EvalDecision]' \
  --output text
```

`allowed` means the role can do it; `implicitDeny` means it cannot. The last two actions are controls and must be denied.

Expected result: everything is `implicitDeny` except `lambda:GetFunctionConfiguration`, which is `allowed`. That is how the review can see environment variables, and why they are redacted in the report. Because `lambda:GetFunction` is denied, the role cannot download function code, so Prowler's check for secrets in Lambda code does not run.

## Scan the lab with Prowler

Do this before enabling IAM Access Analyzer, so that the scan reports it as missing.

Use the same terminal as the previous section: it holds `ROLE_ARN`, `EXTERNAL_ID` and your AWS credentials. The credentials are only used to assume the audit role; Prowler then reads the account as that role.

```bash
scripts/run_prowler.sh
```

The first run downloads the Prowler image (about 760 MB) and the scan takes a few minutes. Only `us-east-1` is scanned, because that is where the lab lives; set `PROWLER_REGION` to scan another region.

Results are written to `output/prowler` as CSV, JSON and HTML. They contain the account ID and are ignored by git, so never copy them into the repository. To read the HTML report:

```bash
open output/prowler/lab.html
```

## Enable IAM Access Analyzer

Use your admin credentials here. The audit role is read-only and cannot create anything, which is the point: enabling a service is a change that the account owner makes.

```bash
aws accessanalyzer create-analyzer --region us-east-1 --analyzer-name seclab-external --type ACCOUNT
```

Wait a few minutes for the first analysis, then read the findings:

```bash
aws accessanalyzer list-findings-v2 --region us-east-1 --analyzer-arn "$(aws accessanalyzer list-analyzers --region us-east-1 --query 'analyzers[?name==`seclab-external`].arn | [0]' --output text)" --query 'findings[].[resourceType,resource,status]' --output text
```

An empty result is expected: nothing in the lab is shared outside the account, and a role that trusts its own account is not external access.

## Build the report

The report reads `findings/findings.yaml` (findings and fixes), `findings/evidence.yaml` (masked scan excerpts) and `report/glossary.yaml` (terms), so edit those and never type findings into the report source. It needs Typst (`brew install typst`) and pdftotext (`brew install poppler`).

`report/engagement.yaml` holds who the report is for: client name, engagement reference, contact, distribution and classification. It also lists the accounts in the review. The values in the repository are fictitious. For a real client, copy `report/`, `findings/` and `scripts/` to the encrypted volume of that client, edit them there and build there, so that no client data enters this repository. The summary text, the 90 day plan and the architecture figure in `report/report.typ` are written for the lab, so rewrite them for the client.

### Accounts

A review of one account and a review of several use the same layout.

- List every account under `accounts` in `report/engagement.yaml`: `code` (A1, A2, ...), `name`, `id`, `environment` and `regions`. Write the ID masked, for example with the last four digits only.
- In `findings/findings.yaml`, give each finding one `affected` entry for each account and resource where it was found: `- {account: A1, resource: "..."}`.
- Give each entry under `scope.resources` its `account`.

The report then counts findings by account, lists them account by account and names the affected accounts on every finding. The build stops if an entry names an account code that is not listed. The excerpts, the scan totals and the architecture figure describe the first account.

`report/examples/multi-account.yaml` shows the layout with three accounts. Only the first is real and the other two are invented, which the PDF says on every page. Do not present it as the result of a review.

```bash
scripts/build_report.sh multi-account
```

```bash
scripts/check_report.sh report/aws-security-review-multi-account-example.pdf
```

### Build from a new scan

After a new scan, rebuild the excerpts. The script reads the raw Prowler output in `output/`, masks account IDs, resource IDs and bucket suffixes, and writes `findings/evidence.yaml`. Read the result before you use it.

```bash
python3 -I scripts/make_evidence.py
```

```bash
scripts/build_report.sh
```

```bash
scripts/check_report.sh
```

The commit checks skip binary files, so they never look inside the PDF. `check_report.sh` extracts its text and fails on account IDs, email addresses, keys, raw resource IDs, clickable external links and abbreviations that the glossary does not explain. Run it every time before you commit the PDF, then open the PDF and read it once yourself.

The README shows three pages of the sample report as pictures. Render them again when the layout changes, then look at each one:

```bash
pdftoppm -r 80 -png -singlefile -f 7 -l 7 report/aws-security-review-sample-report.pdf docs/images/report-summary
```

```bash
pdftoppm -r 80 -png -singlefile -f 8 -l 8 report/aws-security-review-sample-report.pdf docs/images/report-findings
```

```bash
pdftoppm -r 80 -png -singlefile -f 10 -l 10 report/aws-security-review-sample-report.pdf docs/images/report-finding-detail
```

## Give a client a launch link

CloudFormation opens a prefilled stack form from a link only when the template is in Amazon S3, and the client must be able to read it. Host it once in your own account, never in the lab. The template holds no secret, so public read of that one file is acceptable. The cost is a few cents a year at most.

```bash
export TEMPLATE_BUCKET="security-review-templates-$(openssl rand -hex 4)"
```

```bash
aws s3api create-bucket --region us-east-1 --bucket "$TEMPLATE_BUCKET"
```

A new bucket blocks public policies. Allow a policy on this bucket only, and keep ACLs blocked. If Block Public Access is also on for the whole account, that setting wins and the next command fails.

```bash
aws s3api put-public-access-block --region us-east-1 --bucket "$TEMPLATE_BUCKET" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false
```

```bash
aws s3api put-bucket-policy --region us-east-1 --bucket "$TEMPLATE_BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$TEMPLATE_BUCKET/security-review-access.yaml\"}]}"
```

```bash
aws s3 cp --region us-east-1 audit-role/cloudformation/security-review-access.yaml "s3://$TEMPLATE_BUCKET/security-review-access.yaml"
```

Then build a link and an External ID for each client. `--principal-arn` is the role or user you will sign in with.

```bash
python3 -I scripts/make_launch_link.py --template-url "https://$TEMPLATE_BUCKET.s3.us-east-1.amazonaws.com/security-review-access.yaml" --principal-arn <your-principal-arn> --days 30
```

Send the link and the External ID to the client, with these steps:

1. Sign in to the console of the account to be reviewed first, for example through your AWS access portal if you use single sign-on. Then open the link in the same browser. Without a console session the link shows a sign-in page, not the form.
2. Check the account number at the top right of the page.
3. Paste the External ID. The other values are filled in by the link.
4. Tick the box acknowledging that CloudFormation might create IAM resources with custom names, then choose **Create stack**.
5. When the stack shows `CREATE_COMPLETE`, send back the `RoleArn` from its **Outputs** tab.

Export `ROLE_ARN` and `EXTERNAL_ID`, then scan as described above, with `PROWLER_OUTPUT` pointing at the encrypted volume of that client (see [data handling](DATA_HANDLING.md)).

## Destroy the lab

Delete the Access Analyzer and the audit role stack first, then the lab:

```bash
aws accessanalyzer delete-analyzer --region us-east-1 --analyzer-name seclab-external
```

```bash
aws cloudformation delete-stack --region us-east-1 --stack-name SecurityReviewAccess
```

```bash
terraform -chdir=lab destroy
```

The destroy also empties and deletes the two lab buckets, including the CloudTrail log files.

Then confirm the account is empty again:

```bash
scripts/check_lab_account.sh
```

## Common errors

### `AWS account ID not allowed`

You are signed in to a different account from the one in `lab/terraform.tfvars`. This guard is working: switch credentials.

### `Invalid principal in policy` when creating the audit role

The trusted principal is a role or user that does not exist in the account you named. Check the ARN, or use the account root.

### `AccessDenied` when assuming the audit role with the right External ID

The usual causes are an expired `ExpiresAt`, a role ARN from a different stack, or your own identity lacking `sts:AssumeRole`.

### `ExpiredToken`

The temporary credentials have expired. Export new ones and run the command again.

### `AccessDenied ... explicit deny in a service control policy`

Your AWS Organization blocks that setting. Use an account that the policy does not apply to, or adjust the policy for the lab account.

### Commit blocked: `possible AWS account ID` or `email address`

Replace the value with a placeholder (`111122223333`, `name@example.com`) and stage the file again. Do not skip the check with `--no-verify`.

### Commit blocked: `this file must never be committed`

The file is Terraform state, a variables file, a plan or raw output. Unstage it:

```bash
git restore --staged <file>
```

In a repository with no commits yet, use `git rm --cached <file>` instead.
