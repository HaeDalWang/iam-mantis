# Compared with other tools

Written by the author of iam-mantis, so read it with that in mind. Facts are from 2026-12-29. "Ran" means we ran the tool on our cases; "read" means its documentation or source. Corrections are welcome.

## Which tool for which question

| Your question | Use |
|---|---|
| Does this change open something, and what exactly? | iam-mantis |
| The same, decided by AWS itself, and I have an account and credentials in CI | [IAM Access Analyzer custom policy checks](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html), for Terraform through [terraform-iam-policy-validator](https://github.com/awslabs/terraform-iam-policy-validator) |
| Which risky permissions exist in my account today? | [Cloudsplaining](https://github.com/salesforce/cloudsplaining) |
| Who in my organization can reach this bucket? | [iam-lens](https://github.com/cloud-copilot/iam-lens), [IAMSpy](https://github.com/WithSecureLabs/IAMSpy) |
| Can someone become admin in several steps? | [iamprover](https://github.com/UTKARSH698/iamprover) |
| Would this one request be allowed? | [iam-simulate](https://github.com/cloud-copilot/iam-simulate), the IAM policy simulator |
| Is my Terraform generally safe? | [Checkov](https://github.com/bridgecrewio/checkov), [Trivy](https://github.com/aquasecurity/trivy) |

## Tools that answer the same question

| | iam-mantis | Access Analyzer CheckNoNewAccess | [tf-iam-diff](https://github.com/Mfused07/tf-iam-diff) 0.2.0 | [iamdiff](https://github.com/IbiliAze/iamdiff) |
|---|---|---|---|---|
| Evidence | ran | ran | ran | ran |
| Answer | a concrete request | pass or fail, and which statement | list of actions with a severity | list of actions |
| AWS account | no | yes | no | no |
| Price | free | $0.0020 per call | free | free |
| Conditions | decided | decided | shown as text | "review manually" |
| Trust and resource policies | yes | yes | yes | no |
| Attached AWS managed policies | with a folder of them | no plan support | three admin policies built in | no |
| SCPs and boundaries | `--with` | no | no | yes, several levels |
| Answers come from AWS | no, [compared with it](ARCHITECTURE.md#how-we-know-it-is-right) | yes | no | no |
| Report formats | text, Markdown, JSON | JSON | text, Markdown, JSON, SARIF | text, Markdown, JSON |
| License | MIT or Apache-2.0 | AWS service | MIT | MIT |

All of the open source tools here, this one included, are young and have few users.

## Four small changes

| Change | Truth | iam-mantis | Access Analyzer | tf-iam-diff | iamdiff |
|---|---|---|---|---|---|
| `s3:GetObject` → also `s3:*Object` | 4 more actions | finds 4 | fail | finds 4 | finds 4 |
| `Deny` with `NotAction: ec2:Describe*` → also `iam:PassRole` | `iam:PassRole` opens | finds it | fail | says a Deny changed | finds it |
| `a/*` → `a/x*` and `a/*` | nothing opens | nothing | pass | 1 new action | widened |
| source IP `52.0.0.0/9` → `/8` | half of `52.0.0.0/8` opens | shows `52.128.0.0` | fail | shows both ranges, no finding | "review manually" |

These cases were chosen to show the difference that led to this tool. They are not a benchmark.

With resource policies, Access Analyzer is broader. It treats every condition key as independent of the caller, so it counts "role A with the `aws:PrincipalArn` of role B" as access. iam-mantis follows what the AWS docs say about who sends which key.

## Where the others are better

- **Access Analyzer** is the reference. If it reports access and iam-mantis does not, please open an issue.
- **tf-iam-diff** has severities, suppressions, SARIF for GitHub code scanning, and recipes for GitLab and Atlantis.
- **iamdiff** can compare live roles.
- **iamprover** follows chains of roles.
- **Checkov and Trivy** cover far more than IAM and are probably in your pipeline already.
