# Data handling

How client data is collected, stored and deleted during an AWS security review.

## What is collected

- AWS configuration data read through a read-only role: resource names, ARNs, IAM policies and service settings.
- Scan output, screenshots and review notes.

The role was checked with the IAM policy simulator. It cannot read the contents of S3 objects, DynamoDB items, secrets, parameters or queue messages, and it cannot change anything. It can read configuration, and some configuration values are sensitive, for example Lambda environment variables. These are redacted in the report.

## Storage

- One encrypted volume per client, on a device with full disk encryption.
- Not synced to cloud storage, not included in backups, not sent by email or chat.
- Not uploaded to third-party services, including AI tools, without your written consent.

### How to make the encrypted volume (macOS)

One encrypted disk image per client, named after an internal client reference such as `CLI-001`, not after the client. FileVault must be on (`fdesetup status`).

Create a folder that is outside iCloud Drive and excluded from Time Machine:

```bash
mkdir -p ~/ClientVolumes && tmutil addexclusion ~/ClientVolumes
```

Create the image. It asks for a passphrase: generate a long one in a password manager and save it there.

```bash
hdiutil create -size 2g -type SPARSEBUNDLE -fs APFS -encryption AES-256 -stdinpass -volname CLI-001 ~/ClientVolumes/CLI-001.sparsebundle
```

Open it when you work, and close it when you stop:

```bash
hdiutil attach -stdinpass ~/ClientVolumes/CLI-001.sparsebundle
```

```bash
hdiutil detach /Volumes/CLI-001
```

While it is open, write the scan results straight into it (`PROWLER_OUTPUT=/Volumes/CLI-001/prowler scripts/run_prowler.sh`) and save screenshots and notes there too. Check where your screenshot tool saves by default.

At the end of the engagement, detach the image, delete `~/ClientVolumes/CLI-001.sparsebundle` and delete its passphrase from the password manager.

On Linux, use LUKS. On Windows, use BitLocker. VeraCrypt works on all three.

## Client reference and External ID

Give each client an internal reference (`CLI-001`) and a separate random External ID (`scripts/make_launch_link.py` creates one). Keep the table that links them in a private register, never in this repository or in a report. The External ID is not a password, but there is no reason to print it.

## Retention

All collected data is deleted within 30 days after the final report, unless we agree otherwise in writing.

## Stricter requirements

If your data must not leave your account, the scan can run inside it and write results to an S3 bucket that you own and delete. This needs extra permissions and setup, agreed in advance.

## Offboarding

1. You delete the CloudFormation stack (or run `terraform destroy`).
2. You confirm the deletion, for example with a screenshot of the stack in `DELETE_COMPLETE` state.
3. I try to assume the role again with the same External ID, before its expiry date, and record the `AccessDenied` response:

   ```bash
   date -u
   aws sts assume-role \
     --role-arn <role-arn> \
     --external-id <external-id> \
     --role-session-name access-removal-check
   ```

4. I delete the collected data and send you the statement below.

Step 3 shows that I can no longer get in. It does not show why, because a deleted role, an expired role and a changed trust policy all return the same error. Step 2 is what shows the role was deleted.

## Data deletion statement

Deleting every copy cannot be proven technically, so it is confirmed in writing:

> **Data deletion statement**
>
> Client: `<client name>`
> Engagement: `<reference>`
>
> On `<date>`, I deleted all data collected from the client during this engagement, including scan output, screenshots and notes.
>
> Retained: `<nothing / final report only>`
>
> Name and signature: `<reviewer>`
