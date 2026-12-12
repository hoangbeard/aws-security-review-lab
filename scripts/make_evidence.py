#!/usr/bin/env python3
"""Write findings/evidence.yaml: short, masked excerpts of the scan data for the report.

Reads the Prowler OCSF file in output/ (which git ignores) and keeps only the fields that show
each problem. Account IDs, resource IDs and bucket name suffixes are replaced before anything is
written. Read the result before you commit it.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "output" / "prowler" / "lab.ocsf.json"
TARGET = ROOT / "findings" / "evidence.yaml"


def mask(text: str) -> str:
    text = re.sub(r"(?<!\d)\d{12}(?!\d)", "<account-id>", text)
    text = re.sub(r"\b(vol|i|sg|subnet|vpc|eni|acl|snap)-[0-9a-f]{8,}", r"\1-xxxxxxxx", text)
    return re.sub(r"(seclab-(?:data|trail))-[0-9a-f]{8,}", r"\1-<suffix>", text)


def load() -> list:
    if not SOURCE.is_file():
        sys.exit(f"{SOURCE.relative_to(ROOT)} not found: run scripts/run_prowler.sh first")
    return json.loads(SOURCE.read_text())


def record(results: list, check: str, resource: str | None = None) -> dict:
    """First result of a check, optionally for a resource whose data mentions `resource`."""
    for item in results:
        if item["metadata"]["event_code"] != check:
            continue
        if resource is None or resource in json.dumps(item["resources"][0], default=str):
            return item
    sys.exit(f"No result for check {check} and resource {resource}")


def config(item: dict) -> dict:
    return item["resources"][0].get("data", {}).get("metadata", {})


def pick(source: dict, *keys: str) -> dict:
    return {key: source.get(key) for key in keys}


def build(results: list) -> list:
    entries = []

    def add(finding, check, data, status, reading):
        source = f"Prowler check {check}, result {status}" if check else "Role configuration read by Prowler"
        excerpt = data if isinstance(data, str) else json.dumps(data, indent=2, default=str)
        entries.append((finding, source, mask(excerpt), reading))

    r = record(results, "iam_inline_policy_no_administrative_privileges", "allow-everything")
    add("F01", r["metadata"]["event_code"], pick(config(r), "entity", "name", "type", "document"), r["status_code"],
        "Look at Action and Resource in the policy document: both are \"*\".")

    r = record(results, "iam_role_cross_account_readonlyaccess_policy", "seclab-broad-trust-role")
    trust = config(r).get("assume_role_policy")
    add("F02", None, {"role": "seclab-broad-trust-role", "assume_role_policy": trust}, "",
        "Look at Principal: it ends in :root and there is no Condition block. No Prowler check failed for this role.")

    r = record(results, "s3_bucket_level_public_access_block", "seclab-data")
    add("F03", r["metadata"]["event_code"], {"bucket": config(r)["name"], "public_access_block": config(r)["public_access_block"]},
        r["status_code"], "All four settings are false.")

    r = record(results, "awslambda_function_no_secrets_in_variables", "seclab-app")
    add("F09", r["metadata"]["event_code"], r["status_detail"], r["status_code"],
        "The scanner names the variable that holds a password. It does not print the value.")

    lines = [record(results, c)["status_detail"] for c in ("guardduty_is_enabled", "securityhub_enabled", "config_recorder_all_regions_enabled")]
    # The recorder is named after the account, so the name adds nothing once it is masked.
    lines = [re.sub(r"recorder \d{12} is", "recorder is", line) for line in lines]
    add("F11", "guardduty_is_enabled, securityhub_enabled, config_recorder_all_regions_enabled", "\n".join(lines), "FAIL",
        "One line per service, each reporting that it is not enabled.")

    r = record(results, "s3_bucket_object_versioning", "seclab-data")
    add("F04", r["metadata"]["event_code"], {"bucket": config(r)["name"], "versioning": config(r)["versioning"]},
        r["status_code"], "The value of versioning is false.")

    r = record(results, "s3_bucket_secure_transport_policy", "seclab-data")
    add("F05", r["metadata"]["event_code"], {"bucket": config(r)["name"], "policy": config(r)["policy"]},
        r["status_code"], "The policy is empty, so nothing denies requests without TLS.")

    r = record(results, "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "seclab-ssh-open")
    add("F06", r["metadata"]["event_code"], {"group": config(r)["name"], "ingress_rules": config(r)["ingress_rules"]},
        r["status_code"], "Look at FromPort, ToPort and CidrIp: port 22 is open to 0.0.0.0/0.")

    r = record(results, "ec2_instance_imdsv2_enabled", "i-")
    add("F07", r["metadata"]["event_code"], pick(config(r), "type", "public_ip", "instance_profile", "http_tokens", "http_endpoint"),
        r["status_code"], "http_tokens is optional. The empty public_ip and instance_profile are the lab context.")

    r = record(results, "ec2_ebs_volume_encryption", "vol-")
    add("F08", r["metadata"]["event_code"], pick(config(r), "id", "encrypted"), r["status_code"],
        "The value of encrypted is false.")

    r = record(results, "cloudtrail_log_file_validation_enabled", "seclab-trail")
    add("F10", r["metadata"]["event_code"], pick(config(r), "name", "is_multiregion", "home_region", "is_logging", "log_file_validation_enabled"),
        r["status_code"], "is_multiregion and log_file_validation_enabled are both false, while is_logging is true.")

    r = record(results, "iam_password_policy_minimum_length_14")
    add("F12", r["metadata"]["event_code"], config(r), r["status_code"],
        "length is 8 and all character requirements are false.")

    return entries


def block(text: str, indent: str) -> str:
    return "\n".join(indent + line for line in text.splitlines())


def main() -> int:
    out = ["# Written by scripts/make_evidence.py. Do not edit by hand.", ""]
    for finding, source, excerpt, reading in build(load()):
        out += [f"{finding}:", f"  source: {json.dumps(source)}", f"  reading: {json.dumps(reading)}",
                "  excerpt: |", block(excerpt, "    ")]
    TARGET.write_text("\n".join(out) + "\n")
    print(f"Wrote {TARGET.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
