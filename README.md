<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-dark.png">
    <img src="assets/lockup-light.png" alt="iam-mantis" height="44">
  </picture>
</p>

**You changed an AWS policy. What can people do now that they could not do before?**

iam-mantis answers with a request that proves it. It reads policy files or a Terraform plan, runs offline, and needs no AWS account.

[한국어](README.ko.md) · [How it works](docs/ARCHITECTURE.md) · [Compared with other tools](docs/COMPARISON.md) · [Limits](#limits)

## The problem

This looks like "let the job upload too":

```diff
-  "Action": "s3:GetObject",
+  "Action": "s3:*Object",
```

```console
$ iam-mantis diff old.json new.json
● New access: 4 actions (4 write)

  actions  s3:DeleteObject, s3:PutObject, s3:ReplicateObject, s3:RestoreObject
  example  s3:DeleteObject on arn:aws:s3:::acme-reports/x
  allowed  new:Reports
  before   no statement allowed it

● Wildcards also cover actions AWS adds later: s3:*Object
```

A text diff shows which characters changed. What they allow depends on wildcards, `NotAction`, conditions, variables and every Deny in the policy. Reviewers work that out in their heads, or they do not.

## What it does

- **Decides instead of matching text.** Splitting a statement, reordering it or renaming a Terraform resource is not a change. Widening an IP range by one bit is.
- **Shows a request.** Who, which action, on what, under which conditions. A second, separate evaluator checks every example before you see it.
- **Reads the policies people worry about.** Identity policies, SCPs and boundaries, role trust, S3, KMS, SQS, Lambda permissions and other resource policies.
- **Says when it does not know.** What it cannot judge is listed and the exit code is 2. It never turns "not sure" into "fine".

## In a pull request

```console
$ terraform show -json tfplan | iam-mantis plan - --forbid public --forbid secrets --managed policies/
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/plan-dark.png">
  <img src="assets/plan-light.png" alt="iam-mantis finds that every GitHub repository can assume the deploy role, and that ReadOnlyAccess lets the audit role read SSM parameters. The other three changes break no rule.">
</picture>

This is the real output for [examples/terraform](examples/terraform/main.tf). One trust policy lost its condition on the repository, so any repository on GitHub could deploy. And `ReadOnlyAccess` can read parameter values, `SecureString` included if the key allows it.

As a GitHub Action:

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v7
  # ... terraform plan -out tfplan
  - run: terraform show -json tfplan > plan.json
  - uses: HaeDalWang/iam-mantis@v0.1.1
    with:
      plan: plan.json
      forbid: |
        public
        escalation
      comment: true
```

Without `forbid`, any new access fails the step. With it, only what you forbid does, and the rest is still listed. The plan file can contain secrets from your state. iam-mantis only reads it and sends nothing anywhere, but do not upload it as an artifact.

### Rules

| `--forbid` | Fails when this opens |
|---|---|
| `public` | a bucket, key, function or role to strangers: anyone signed out, any AWS account, or any GitHub repository |
| `secrets` | values in Secrets Manager or SSM Parameter Store |
| `escalation` | ways to change one's own permissions, or `iam:PassRole` / `sts:AssumeRole` on every role |
| `data-read` | reading stored data, as AWS classifies actions |
| `never.json` | your own list: a policy file of Deny statements |

## Install

**From source**, with [Rust](https://rustup.rs) 1.88 or later:

```sh
cargo install --git https://github.com/HaeDalWang/iam-mantis
```

**Binary**: Linux, macOS and Windows builds are on the [releases page](https://github.com/HaeDalWang/iam-mantis/releases). It is one file of about 4 MB with nothing to configure.

Try it on the example in this repository:

```sh
iam-mantis plan examples/terraform/plan.json --forbid public
```

## Use

```sh
iam-mantis diff old.json new.json                    # two policies
git show main:policy.json | iam-mantis diff - policy.json
iam-mantis diff old/ new/ --with scp.json            # all policies of a role, under an SCP
iam-mantis check role.json --forbid secrets          # one policy: does it allow this at all?
iam-mantis plan plan.json --format markdown          # or json
```

| Exit code | |
|---|---|
| 0 | nothing opened (or nothing forbidden, with `--forbid`) |
| 1 | something opened |
| 2 | something could not be judged, or the input is wrong |

**AWS managed policies.** A plan names them but does not contain them. iam-mantis knows `AdministratorAccess`. For the rest, pass `--managed` a folder with one file per policy, such as `policies/` in a checkout of [IAMTrail](https://github.com/zoph-io/IAMTrail). Without it, they are listed under "check by hand".

## Limits

Read these before you let it guard something.

- It compares policies, not accounts. "New access" means these policies allow it. Another policy, an SCP or a missing permission on the other side may still block it.
- It has been checked against brute force, another open source evaluator, the IAM policy simulator and Access Analyzer ([numbers](docs/ARCHITECTURE.md#how-we-know-it-is-right)). The comparison with AWS used random S3 policies, so other services are less tested.
- In a Terraform plan, a `dynamic` block whose content is completely unknown leaves no trace in the JSON, so it cannot be listed. Everything else that is unknown is.
- It does not follow chains such as "can pass a role, so can become admin". `--forbid escalation` flags the first step.
- `NotPrincipal`, CloudFormation and CDK are not supported.
- AWS adds actions every week. The built-in list has a date, shown by `--version`.

If your question is "which of my roles are risky today?", use [Cloudsplaining](https://github.com/salesforce/cloudsplaining) or IAM Access Analyzer. [The comparison](docs/COMPARISON.md) says when each tool is the better choice.

## How it works

```mermaid
flowchart LR
  A[old policies] --> F
  B[new policies] --> F
  F["formula:<br>new allows ∧ old does not"] --> S[solver]
  C[AWS action list] --> S
  S -->|request| E[separate evaluator]
  E -->|agrees| R[finding]
  S -->|proved impossible| N[no new access]
  S -->|gave up| U[undecided]
```

For each of the 24,000 actions AWS publishes, it asks whether some request makes the formula true. Wildcards are matched symbolically, so there is no list of sample ARNs that could miss a case. [Architecture](docs/ARCHITECTURE.md) has the details.

## Contributing

The most useful thing you can send is a policy pair where iam-mantis is wrong. [Open an issue](https://github.com/HaeDalWang/iam-mantis/issues/new/choose), or see [CONTRIBUTING.md](CONTRIBUTING.md). Plans are in the [roadmap](docs/ROADMAP.md).

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice. Not affiliated with Amazon Web Services.

The name is after the mantis shrimp, which sees more kinds of light than anyone else in the water.
