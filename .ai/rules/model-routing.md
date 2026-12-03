# Model Routing for Rust Work

The compiler loop is where Rust work burns the most tokens: each round re-reads the main session's whole context and adds another compiler dump to it. Keep that loop out of the expensive model.

1. Run the free fixes first: `cargo fmt --all`, then `cargo clippy --fix --allow-dirty -p <crate> --all-targets --all-features`.
2. Read what remains in short form: `cargo clippy -p <crate> --all-targets --all-features --message-format short -- -D warnings 2>&1 | tail -n 40`.
3. If more than one or two errors remain, or the fix is not obvious from that output, hand the loop to a fixer agent (`model: "haiku"`, `effort: "low"`) with the fix-loop brief in `/feature-conductor`. It fixes mechanical errors only and reports design errors (trait bounds, lifetimes across `.await`, `Send`, a type that does not fit its port) back instead of guessing.
4. After three failed rounds, escalate one tier (Sonnet, then the main session) with the fixer's report attached.
5. Never let any tier pass the gate by adding `#[allow(...)]`, silencing an error with `unwrap()` or `clone()`, or skipping a test.

For a whole feature, follow `/feature-conductor`.
