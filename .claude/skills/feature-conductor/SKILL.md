---
name: feature-conductor
description: Plan and build a feature as its conductor, routing every task to the cheapest model tier that keeps the quality bar (tools, Haiku, Sonnet, Opus, Fable) and handing compile, lint, and test fix loops to small models instead of the main session. Use when planning or implementing a feature, domain, or change that spans several files, crates, or steps, when a Rust build or Clippy loop starts, or when the owner asks to save tokens, cost, or time.
---

# Feature Conductor

The session that plans a feature becomes its conductor, like a project manager. It owns the plan, the interfaces, the hard parts, and the final verdict, and it hands every task that a cheaper model can finish to that model. The goal is the same quality at a lower cost per finished feature and a shorter wall clock.

`/agent-workflows` still applies: at most 2 agents at a time, risk-based reviews, autonomy, resumable work. This skill decides **who** does each task.

## When to Conduct

- Conduct when the work spans several files or crates, has more than about four steps, or will need a compile and fix loop.
- Work alone when the change is small (a few files, one obvious path), or when writing the brief would take longer than doing the work.
- The owner's word wins: when they name a model for a task, use it.

## Why It Pays

Every turn of the main session re-reads its whole context. Eight rounds of `cargo clippy` inside a conductor that holds a long conversation re-read that conversation eight times, and every compiler dump then stays in it, making each later turn dearer too. The same loop in a fresh Haiku agent starts from a short brief, costs a small fraction, and returns one short report. Delegation saves twice: a cheaper rate, and a smaller context for the expensive model.

## Tiers

Rates are per million input / output tokens, first-party API, as of December 2026. Check the current rate card (the `claude-api` skill or Anthropic's pricing page) before quoting them; the ratios matter more than the numbers.

| Tier | Agent `model`, `effort` | Rate | Give it |
| --- | --- | --- | --- |
| 0. Tools | none | free | Whatever a command does deterministically: `make format` (`cargo fmt`, Biome, markdownlint fixes), `cargo clippy --fix`, `make contracts` |
| 1. Haiku | `haiku`, `low` | $0.10 / $0.50 | Mechanical work with an oracle (a command that says pass or fail): compile and lint fix loops, renames and file moves, fixture and snapshot updates, boilerplate that copies a named example exactly, running a suite and summarizing the failures, finding files (`Explore` agent) |
| 2. Sonnet | `sonnet`, `medium` | $2 / $10 | Well-specified work that follows an existing pattern once the conductor has fixed the types: tests written from a spec, the TypeScript contracts and Zod schemas after `make contracts`, the example server, docs and changelog, low-risk diff reviews |
| 3. Opus | `opus`, `high` (usually the conductor itself) | $4 / $20 | The plan, interfaces and contracts, core domain logic, every high-risk area in `/agent-workflows`, integration, non-obvious failures, high-risk reviews |
| 4. Fable | `fable`, `high` | $8 / $40 | Escalation only: a problem Opus failed on twice, a decision that is expensive to reverse (schema shape, public API, security model), or the final review of a high-risk feature when the owner wants the strongest check |

Pass `model` and `effort` on every Agent call (this skill asks for those effort levels explicitly). In a Workflow script, `agent()` takes the same two options; use a Workflow only when the owner opted into one.

### Picking a Tier

This library is authentication, so most of it is high risk: services and value objects in `rsauth-core`, `rsauth-crypto`, `rsauth-microsoft`, the guard and extractors in `rsauth-axum`, migrations, and anything that touches tokens, passwords, or lockout stay with Opus. The cheap tiers earn their keep on the fix loop, tests, contracts, docs, and examples.

1. Start at the cheapest tier that could finish the task.
2. Raise it one tier for each that holds: the task touches a high-risk area; the spec leaves real decisions open; no command can check the result; a mistake would be expensive to find later (data loss, a security hole, a migration).
3. Haiku only with an oracle and no design decision, and never in a high-risk area, however mechanical the edit looks.
4. Interfaces, high-risk code, and the final verdict never go below Opus.
5. Judge cost per **finished** task: a cheap attempt that fails and is redone costs both. When a tier fails a kind of task twice in this feature, route that kind one tier higher for the rest of it.
6. When unsure between two tiers, take the higher one.

## The Run

### 1. Discover

- Scout cheaply: an `Explore` agent on Haiku maps the files, the existing pattern to copy, and the tests; Sonnet when the search needs judgment. Read only the excerpts you need.
- Ask the owner's questions now, batched, with the question tool (`/agent-workflows`).

### 2. Plan

Write the plan into the roadmap file (`/agent-workflows`, Resumable Work) as a task table:

| Id | Task | Tier | Why | Depends on | Gate | Files |
| --- | --- | --- | --- | --- | --- | --- |
| f1.a | Value objects, port, service, `AuthError` cases | Opus (conductor) | Interfaces every later task builds on, and high risk | none | `cargo test -p rsauth-core` | `crates/rsauth-core/src/...` |
| f1.b | Contract structs' Zod schemas and their tests | Sonnet | Follows the existing schemas against fixed Rust structs | f1.a | `make contracts`, `pnpm test` | `packages/contracts/ts/...` |
| f1.c | Clippy and import-path fixes | Haiku | Mechanical; Clippy is the oracle | f1.b | `cargo clippy -p rsauth-core --all-targets --all-features -- -D warnings` | as reported |

Order it so interfaces come first, and pair independent tasks to run together.

### 3. Fix the Interfaces First

The conductor writes the types, traits, signatures, contract structs, and any migration itself, plus a test that states each rule, and leaves the bodies to workers. A worker that fills a body against fixed signatures cannot take a design decision by accident, which is what makes a cheap tier safe.

### 4. Dispatch

Brief every worker with this template; the brief is all it knows.

```text
Goal: <one sentence>.
Read: <exact files and spec section>. Copy the pattern in <example file>.
Fixed: <types, signatures, tests, and files you must not change>.
Do: <steps>.
Done when: <commands> pass.
Never: change a public signature or a test's expectation; touch files outside the list;
  add #[allow(...)], unwrap() or clone() just to silence an error; skip or ignore a test;
  loosen a lint or a check.
If blocked: stop and report the first error verbatim (at most 20 lines) and what you
  tried. Do not guess at design.
Report: files changed, commands run with pass or fail, anything left. Under 150 words.
```

- At most 2 agents at once. Two Cargo jobs at once wait on the same build lock, so pair a Rust task with a TypeScript or docs task where possible, and never give two parallel workers the same files (otherwise run them in sequence, or use `isolation: "worktree"`).
- Workers commit and push each finished sub-step with the step id as scope (`/agent-workflows`).

### 5. The Compile and Lint Loop

1. **Tools first.** `cargo fmt --all`, then `cargo clippy --fix --allow-dirty -p <crate> --all-targets --all-features`, and `pnpm check:fix:all` when TypeScript changed.
2. **Measure in short form.** `cargo clippy -p <crate> --all-targets --all-features --message-format short -- -D warnings 2>&1 | tail -n 40`. Clean means done.
3. **Hand the rest to a Haiku fixer** with the brief above, `Done when` set to that command plus `bash scripts/lint-rust-imports.sh`, and three rounds at most. It fixes mechanical errors (missing imports, unused items, an obvious borrow or annotation, `super::` paths, named lints) and reports design errors verbatim: a trait bound that does not hold, lifetimes across `.await`, `Send` or `Sync`, a type that does not fit its port.
4. **Escalate** one tier with the fixer's report attached: Haiku, then Sonnet, then the conductor.
5. **Check the fix.** Read `git diff --stat` and every hunk that touches logic or a signature; revert anything on the brief's Never list.

Fix it yourself only when one or two errors remain and the fix is obvious from one short output.

### 6. Verify and Review

- Each task passes its own gate before the next one builds on it.
- The conductor runs the full gate itself at the end: `make check 2>&1 | tail -n 60`, and only the failing step's output when it fails; `make test-db` too when Postgres is up, else say it did not run.
- Reviews follow the risk table in `/agent-workflows`. A reviewer is never a lower tier than the author of the code, except for docs. Low risk: one Sonnet reviewer. High risk: an Opus reviewer and an Opus security reviewer; Fable only when the owner asks for the strongest check.
- The conductor reads the diff of core logic and high-risk code itself, whoever wrote it.

### 7. Report

End with one table (task, tier used, escalations, gate result), what skipped and why, and which tier did most of the work.

## Escalation Ladder

- A worker that fails its gate after its rounds, or reports a design blocker, goes one tier up with its report and brief attached, never a blank restart.
- Haiku, Sonnet, the conductor (Opus), then Fable once with a full brief. If Fable also fails, ask the owner with the question tool and keep working on everything that does not depend on the answer.
- Never escalate by loosening the gate.
