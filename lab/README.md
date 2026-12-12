# Misconfigured lab

> **Everything here is insecure on purpose. Use a dedicated, empty AWS account.**

| ID | Misconfiguration | File | What limits the real risk |
|---|---|---|---|
| F01 | IAM user allowed `*` on `*` | `iam.tf` | No access key, no console password |
| F02 | Role assumable by any principal in the account | `iam.tf` | Can only reach the lab data bucket |
| F03 | S3 Block Public Access off | `s3.tf` | No public policy or ACL; bucket is empty |
| F04 | S3 versioning off | `s3.tf` | Bucket is empty |
| F05 | S3 does not require TLS | `s3.tf` | Bucket is empty |
| F06 | SSH open to `0.0.0.0/0` | `compute.tf` | VPC has no internet gateway |
| F07 | EC2 allows IMDSv1 | `compute.tf` | No instance profile, so no credentials to steal |
| F08 | EBS volume not encrypted | `compute.tf` | Volume holds only the stock OS image |
| F09 | Secret in a Lambda environment variable | `lambda.tf` | The secret is fake; the function has no trigger |
| F10 | CloudTrail single region, no log file validation | `cloudtrail.tf` | Short-lived lab |
| F11 | GuardDuty, Security Hub, AWS Config not enabled | none | Short-lived lab |
| F12 | No IAM password policy | none | No console users are created |

Deploy and destroy steps are in the [runbook](../docs/RUNBOOK.md).
