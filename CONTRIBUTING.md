# Contributing

## A wrong answer is worth more than a patch

If iam-mantis says something AWS does not do, or misses something AWS does, [send the policy pair](https://github.com/HaeDalWang/iam-mantis/issues/new?template=wrong-answer.yml). Replace names and account IDs. If it says "no new access" about something that opens, report it [privately](SECURITY.md).

## Change the code

You need Rust 1.88 or later, nothing else.

```sh
cargo test --release                                   # a few seconds
cargo clippy --release --all-targets -- -D warnings
cargo fmt
cargo run --release -- plan examples/terraform/plan.json
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the pieces fit together.

A change in what counts as allowed needs:

1. A link to the AWS documentation, or a real request that shows it.
2. The change in both `solve.rs` and `eval.rs`. They share no logic on purpose: each checks the other.
3. The new element in the generator in `fuzz.rs`, so that brute force covers it.

For a new kind of Terraform resource, add a test to `tests/cli.rs` with a real plan or a cut-down one.

Two rules decide most design questions:

- **Never turn "not sure" into "nothing opens".** Undecided is a fine answer.
- **No new dependency for a few lines of code.** People run this next to their secrets.

New commands, options and output formats: please open an issue first. AI-assisted patches are fine if you understand and tested them yourself.

By contributing you agree that your work is licensed under MIT and Apache-2.0, like the rest.
