**What changes, and for whom?**

**How do you know it is right?** For a change in what counts as allowed: a link to the AWS docs, or a real request.

- [ ] A test fails without this change
- [ ] `cargo fmt --check`, `cargo clippy --release --all-targets -- -D warnings` and `cargo test --release` pass
- [ ] If policy semantics changed: both `solve.rs` and `eval.rs`, and the generator in `fuzz.rs`
