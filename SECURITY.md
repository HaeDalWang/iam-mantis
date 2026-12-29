# Security

Please report privately through [GitHub security advisories](https://github.com/HaeDalWang/iam-mantis/security/advisories/new).

What counts:

- **A false "no new access"**: a policy change that opens something in AWS while iam-mantis exits with 0. Send the smallest old and new policy that show it, with account IDs replaced.
- A policy or plan that makes iam-mantis run code, read files it was not given, or write control characters or Markdown of its own into the output.
- Anything in the GitHub Action that a pull request author could abuse.

A false alarm is a normal bug: please open an issue.

This is a volunteer project. Expect a first answer within a week. Fixes go into the latest version only.

## What it touches

iam-mantis reads the files you name and writes to standard output. It makes no network requests. A Terraform plan can contain secrets; iam-mantis prints only addresses, policy statements, ARNs and condition values. The GitHub Action downloads a release of this repository, checks its SHA-256 checksum and uses the token only for that and for the comment. The checksum comes from the same release, so it guards against broken downloads. For proof of origin, check the attestation: `gh attestation verify <file> --repo HaeDalWang/iam-mantis`.
