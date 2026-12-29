# Architecture

One binary, one dependency (`serde_json`), no network access.

```
main.rs     command line
plan.rs     Terraform plan JSON → old and new policies per role, bucket, ...
policy.rs   policy JSON → statements. Anything unknown is an error
rules.rs    --forbid: built-in rules and policy files
catalog.rs  the AWS action list compiled into the binary
report.rs   asks the question for every action and groups the answers
engine.rs   one question → one formula, for several values of policy variables
solve.rs    finds a request that makes the formula true
glob.rs     finds the shortest string that matches these patterns and not those
eval.rs     decides one request the way AWS documents it
render.rs   text, Markdown, JSON
```

## The question

For one action, a statement applies to a request if the principal, the resource and every condition match. Each of these is a yes/no fact. "The new policy allows it and the old one does not" is a formula over such facts:

```
(some Allow applies ∧ no Deny applies)  in every layer of the new side
∧ ¬( the same for the old side )
```

Actions that are covered by the same statements and have the same resource types and condition keys give the same formula. So 24,000 actions become a few to a few hundred questions.

## Finding a request

The solver tries truth values for the facts and checks after each step that they are possible together. The resource, the principal and each condition key are independent, so each is checked alone:

- **Strings** (ARNs, tags, `StringLike`): "matches these patterns, not those" is run as an automaton over all patterns at once, breadth first. The first string found is also the shortest. If there is none, that is a proof, not a guess.
- **Numbers, dates, IP addresses**: only values next to a boundary matter. `aws:SourceIp` is never a private address.
- **Missing keys**: every key can also be absent, unless AWS documents that it is always there. This matters for `IfExists`, `Null`, negated operators and `ForAllValues`.
- **Policy variables** like `${aws:username}`: tried with a stand-in, with values from conditions on the same key, and with none. If only "it could be anything" leads to an answer, the result is undecided.
- **Principals**: a caller is anonymous, an AWS role or user, a service, or a federated identity. Each can send different condition keys. `aws:PrincipalArn` and `aws:PrincipalAccount` follow from the principal.

There are limits on the number of steps and automaton states. Reaching one means undecided.

## Tiers

| Shown as | Meaning |
|---|---|
| New access | action, ARN format and condition keys all fit the AWS catalog |
| Deny removed | this policy never allowed it, but its Deny is gone. Opens if another policy allows it |
| Wildcards also cover actions AWS adds later | `s3:Get*` will match actions that do not exist yet |
| Only with names or formats AWS does not list | probably cannot happen, shown to be safe |

## Terraform plans

Policies are grouped by what they are attached to, not by address. Unchanged policies of the same role count on both sides, so moving a statement between two policies of one role opens nothing. Two provider configurations may be two accounts, so their roles are kept apart even if they share a name.

A new policy that is attached in the same plan has no ARN yet. iam-mantis follows the reference and judges it as part of the role.

Three kinds of change end up under "check by hand": values known only after apply, grants without a policy document (EKS access entries, Lake Formation, ...), and policies the parser refuses. The types of all other changed resources are named at the end, so that a missing one can be noticed.

`--with` takes two kinds of limits. SCPs and permissions boundaries limit the holder of an identity policy, so they are used for identity policies only: they do not stop a stranger from using a public bucket. Resource control policies, which have a `Principal`, are used for resource policies only.

SCPs and VPC endpoint policies grant nothing themselves. A change that widens one is reported as "no longer blocked by this guardrail".

## Where AWS is ambiguous

The IAM documentation says two different things about a `NotResource` with a variable that has no value: that the statement is invalid, and that it matches no resource. iam-mantis solves for both. If they disagree, the answer is undecided. The policy simulator follows the second reading in all 35 cases we tried, but it is not the documentation.

## How we know it is right

Every example is checked by `eval.rs`, which shares no logic with the solver. If they disagree, the program stops with an error. That guards against false alarms. The dangerous mistake is a false "no new access", so that is where the tests are:

| Check | Result for 0.1.0 |
|---|---|
| Random policy pairs in a small world, compared with trying every request (`cargo test brute_force`, half of them resource policies) | 64,000 pairs, no missed request: 38,011 open something, 25,455 open nothing, 534 undecided |
| The same evaluator against [iam-simulate](https://github.com/cloud-copilot/iam-simulate), an independent open source implementation | 23,721 requests, 23,639 agree with one of the two readings above. The other 82 come down to four differences in IP ranges of `/0`, IPv6 against IPv4 ranges, negated operators with an empty variable, and `ForAnyValue...IfExists` |
| Every change AWS made to its managed policies in seven years | 3,807 pairs: 255 open nothing, 3,551 open something, 1 undecided. No crash, nothing unreadable |
| 15 bugs planted on purpose | 14 caught by the tests. The other one changes only a message |

Compared with AWS on 2026-12-29:

| Check | Result |
|---|---|
| Single requests, IAM policy simulator (`iam:SimulateCustomPolicy`) | 535 random identity policy requests, all agree |
| "Does this open something?", Access Analyzer (`CheckNoNewAccess`) | 64 pairs of identity policies, all agree. 30 pairs of resource policies: 26 agree, in 2 iam-mantis is undecided, and in 2 Access Analyzer reports access for a role that counts as an AWS service, which the [docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalisawsservice) rule out |

The first round of this comparison found a mistake: iam-mantis counted private address ranges in `aws:SourceIp` as access. It is fixed. The policies are random and use S3 only, so this does not cover every service.

`scripts/compare-with-aws.py` repeats the first check with your own account. It only reads, and it is free.

To repeat the first check with more pairs: `IAM_MANTIS_FUZZ=4000 cargo test --release brute_force -- --nocapture`.

## Performance

Reading the catalog takes most of a normal run, which is about 0.05 s. The slowest pair in the managed policy history, with 161 statements, takes several seconds.

## The catalog

`catalog/build.sh` downloads the [AWS service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html), which is public and needs no account, and keeps names, access levels, resource types, ARN formats and condition keys. A weekly workflow opens a pull request when it changes.
