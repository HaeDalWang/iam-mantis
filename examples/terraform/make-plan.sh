#!/bin/sh
# Makes plan.json from main.tf. Needs terraform and python3, but no AWS account: the state before the
# change is written by hand, and nothing is refreshed or applied.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/main.tf" "$work/"
python3 - "$work/terraform.tfstate" <<'PY'
import json, sys

account = "123456789012"
github = f"arn:aws:iam::{account}:oidc-provider/token.actions.githubusercontent.com"


def policy(**statement):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **statement}]})


before = {
    ("aws_iam_policy", "reports"): {
        "id": f"arn:aws:iam::{account}:policy/reports",
        "arn": f"arn:aws:iam::{account}:policy/reports",
        "name": "reports",
        "path": "/",
        "policy": policy(Sid="Reports", Action="s3:GetObject", Resource="arn:aws:s3:::acme-reports/*"),
    },
    ("aws_iam_role", "deploy"): {
        "id": "deploy",
        "arn": f"arn:aws:iam::{account}:role/deploy",
        "name": "deploy",
        "path": "/",
        "max_session_duration": 3600,
        "force_detach_policies": False,
        "assume_role_policy": policy(
            Sid="GitHubActions",
            Action="sts:AssumeRoleWithWebIdentity",
            Principal={"Federated": github},
            Condition={
                "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/shop:*"},
            },
        ),
    },
    ("aws_iam_role_policy", "worker"): {
        "id": "worker:queue",
        "name": "queue",
        "role": "worker",
        "policy": policy(
            Action=["sqs:ReceiveMessage", "sqs:DeleteMessage"],
            Resource=f"arn:aws:sqs:us-east-1:{account}:jobs",
        ),
    },
}
state = {
    "version": 4,
    "terraform_version": "1.5.0",
    "serial": 1,
    "lineage": "example",
    "outputs": {},
    "resources": [
        {
            "mode": "managed",
            "type": kind,
            "name": name,
            "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
            "instances": [{"schema_version": 0, "attributes": attributes}],
        }
        for (kind, name), attributes in before.items()
    ],
}
json.dump(state, open(sys.argv[1], "w"))
PY
cd "$work"
terraform init -input=false >/dev/null
terraform plan -refresh=false -input=false -out tfplan >/dev/null
terraform show -json tfplan | python3 -c '
import json, sys
plan = json.load(sys.stdin)
# keep what iam-mantis reads
keep = {k: plan[k] for k in ("format_version", "terraform_version", "resource_changes", "configuration")}
json.dump(keep, sys.stdout, indent=1, sort_keys=True)
print()
' > "$here/plan.json"
