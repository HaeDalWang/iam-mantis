# iam-mantis

- The worst bug is saying "no new access" when something opens. If unsure, return `Outcome::Unknown` or add to `Plan::skipped`.
- `eval.rs` shares no wildcard or condition logic with `glob.rs` and `solve.rs`, so that they cannot share a bug. Keep it that way.
- To change IAM semantics, find the sentence in the AWS docs first, then change both sides.
- Where the AWS docs contradict themselves, do not pick a side. Solve for both, as `NullRule` does, and report only what opens under both.
- Never guess a value format from the name of a condition key. People choose tag names (`aws:PrincipalTag/learn` is not an ARN).
- New semantics also go into the policy generator and `World` in `fuzz.rs`. Otherwise brute force does not test them.
- Text from policies and plans is untrusted. Print it only through `clean()` or `code()` in `render.rs`.
- Check with `cargo test --release` (seconds; debug builds are slow). After changing the solver or the evaluator also run `IAM_MANTIS_FUZZ=2000 cargo test --release brute_force`.
- No customer names, real account IDs or real plans in tests and examples. Account IDs: `123456789012`, `111122223333`, `444455556666`.
- Do not push, tag or publish without the owner's word.
