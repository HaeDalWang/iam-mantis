# Roadmap

Ordered by how much each item would change whether you can rely on the answer. No dates.

## Next

- **Compare with live AWS.** `scripts/compare-with-aws.py` against the policy simulator, and the four cases in [COMPARISON.md](COMPARISON.md) against `CheckNoNewAccess`. Until this is done the version stays below 1.0.
- **Resolve references in Terraform plans** that are known only after apply, such as a bucket ARN inside a policy. A stand-in ARN would turn many "check by hand" lines into answers.
- **Identity and resource policies together**, for requests inside one account.

## Later

- SARIF, for GitHub code scanning
- CloudFormation change sets and CDK
- Suppressing a known finding, with a reason
- `NotPrincipal`
- Homebrew formula and crates.io

## Not planned

- Calling AWS. Offline is the point.
- Scanning a whole account for risks. Good tools exist, see [COMPARISON.md](COMPARISON.md).
- Multi-step escalation paths.
- Other clouds.

## Versions

[Semantic versioning](https://semver.org). Before 1.0, a minor version may change output and options. These count as breaking: exit codes, the JSON format (`"format": 1`), option names, and what the built-in rules cover. A new catalog alone is a patch release.

To release: update the version in `Cargo.toml` and `action.yml` and the changelog, merge, push a tag `v0.1.0`. The workflow builds everything and leaves a draft release. Check it, then publish.
