#!/usr/bin/env python3
"""Compares eval.rs with the IAM policy simulator of a real AWS account.

    IAM_MANTIS_CASES=cases.jsonl cargo test --release dump_cases -- --ignored
    scripts/compare-with-aws.py cases.jsonl [number of cases, default 300]

Calls only iam:SimulateCustomPolicy, which is free and changes nothing. The policies are random and
are passed as arguments; nothing is created. Uses the AWS CLI and its current credentials.
"""
import collections
import concurrent.futures
import json
import random
import subprocess
import sys

KEYS = {  # lower-cased key → (name, type)
    "aws:principaltag/t": ("aws:PrincipalTag/t", "string"),
    "aws:tagkeys": ("aws:TagKeys", "stringList"),
    "aws:multifactorauthage": ("aws:MultiFactorAuthAge", "numeric"),
    "aws:sourceip": ("aws:SourceIp", "ip"),
    "aws:username": ("aws:username", "string"),
}
DECISION = {"allowed": "Allowed", "explicitDeny": "ExplicitlyDenied", "implicitDeny": "ImplicitlyDenied"}


def ask_aws(case):
    context = [
        {"ContextKeyName": KEYS[k][0], "ContextKeyType": KEYS[k][1], "ContextKeyValues": v}
        for k, v in case["ctx"].items()
    ]
    request = {
        "PolicyInputList": [json.dumps(case["policy"])],
        "ActionNames": ["s3:PutObject"],
        "ResourceArns": [case["resource"]],
        "ContextEntries": context,
    }
    out = subprocess.run(
        ["aws", "iam", "simulate-custom-policy", "--output", "json", "--cli-input-json", json.dumps(request)],
        capture_output=True,
        text=True,
    )
    if out.returncode:
        return "error: " + out.stderr.strip()[:200]
    return DECISION[json.loads(out.stdout)["EvaluationResults"][0]["EvalDecision"]]


def main():
    cases = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
    random.seed(1)
    cases = random.sample(cases, min(len(cases), int(sys.argv[2]) if len(sys.argv) > 2 else 300))
    count = collections.Counter()
    # a few at a time: IAM throttles
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for case, got in zip(cases, pool.map(ask_aws, cases)):
            count["agree" if got == case["want"] else "error" if got.startswith("error") else "DIFFER"] += 1
            if got != case["want"]:
                print(json.dumps({"aws": got, **case}))
    print(dict(count))
    sys.exit(count["agree"] != len(cases))


if __name__ == "__main__":
    main()
