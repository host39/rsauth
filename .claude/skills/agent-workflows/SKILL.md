---
name: agent-workflows
description: The owner's standing configuration for multi-agent work (workflows, subagents, parallel tracks, reviews and verification, model choice, CI runners). Use when planning or running a workflow or subagents, deciding how to review or verify work, picking a model for an agent, splitting work into phases, or writing GitHub Actions jobs.
---

# Agent Workflows

The owner's standing decisions for building with multiple AI agents. Apply them to every project unless the owner says otherwise in the conversation.

## Concurrency and Token Budget

- Run **at most 2 agents at the same time**. The owner's token quota regenerates every six hours, and more parallel agents drain it before it refills. Split larger fan-outs into pairs.
- Prefer fewer, well-briefed agents over many small ones. Point agents at the exact spec sections and files they need instead of asking them to read everything.
- When the owner asks how much budget a plan will use, estimate it from what comparable finished steps cost and say which parts are uncertain.

## Autonomy and Questions

The owner starts long runs and then does other things. Waiting idle for a reply wastes hours.

- Keep going through every planned phase to the end without pausing between phases. Do not stop to report and wait; report and continue.
- Ask questions early (at the start, while the owner is present) or batch them at the end. Ask only with the interactive question tool (multiple-choice options plus "Other"), because it sends the owner a phone notification; a question in plain chat text goes unseen. While a question is open, keep doing every piece of work that does not depend on the answer.
- Make reasonable decisions where the spec is silent, record them (track notes, ADRs, or the roadmap), and keep going.
- When a usage or spend limit stops the run, schedule a resume for the reset time and continue automatically when it arrives. No approval is needed.
- Cloud sessions may refuse to push git tags. Create the tag locally and ask the owner (with the question tool, at the end) to create it on GitHub.

## Resumable Work

The owner may pause the run at any time and resume hours later.

1. Keep a roadmap file with one checkbox per step (for example `docs/design/roadmap.md`) and a "How to Resume" section.
2. Every agent commits and pushes after each finished sub-step. Commit subjects use the step id as the scope (`feat(p2.b): ...`) and a `Roadmap-Step:` trailer.
3. An agent that must stop early pushes a `wip(<step>): ...` commit that says what remains.
4. Workflows are written so a resumed run skips finished steps (finished agent calls replay from cache; finished work is already on the branch).

## Verification Strategy

Goal: catch problems early with as few tokens as possible, without lowering quality.

1. **Automated gate first (cheap).** Every step passes `make check`, its own tests, and CI on the pushed commit. Implementers write a test for every rule they implement.
2. **Self-review.** Before committing, the implementing agent checks its own diff against the project rules and the spec section it implemented. Its context is already loaded, so this costs little.
3. **Diff-scoped reviews.** Reviewers read `git diff <last-reviewed>..HEAD` and the files it touches, not the whole repository.
4. **Review depth follows risk:**

   | Risk | Examples | Review |
   | --- | --- | --- |
   | High | Authentication, sessions, secrets and encryption, tenant isolation (one user must never see another's data), outbound requests (SSRF), tool or permission approvals, schedulers, concurrency and run state, migrations (schema, foreign keys, cascades), protocol adapters | One combined reviewer plus one security reviewer, right after the phase |
   | Low | Display-only web screens, styling, docs, CI wiring that its own run proves, test additions, mechanical refactors | One combined reviewer, batched every two phases |

5. **One fixer per review round.** The fixer confirms each finding itself before changing code, fixes confirmed high and medium findings plus cheap low ones, and skips (with a reason) findings it can show are wrong. No separate "verify the finding" agent.
6. **Final gate.** The last hardening phase runs a full multi-lens review (correctness, security, layering rules, UX, footprint) over the whole codebase.

## Model Choice

`/feature-conductor` holds the full tier table (tools, Haiku, Sonnet, Opus, Fable), how a conductor routes each task, and the escalation ladder. The standing limits:

- **Tools first** (free): formatting, autofixable lints, and code generation run as commands before any model sees them.
- **Haiku**, only for mechanical work that a command checks and that touches no high-risk area:
  - Compile, Clippy, and lint fix loops, with design errors reported back instead of fixed.
  - Renames, moving files, fixture and snapshot updates.
  - Running a test suite and summarizing the failures; finding files.
- **Sonnet**, only when the task is low risk, involves no security concern, and a missed issue would be cheap to fix later:
  - Diff reviews of docs, README, and changelog.
  - Diff reviews of display-only web screens (layout, styling, empty and loading states).
  - CI and workflow configuration whose own run proves it works.
  - Adding Bruno or other tests, checking generated contract drift.
  - Code that follows an existing pattern against types the full model already fixed.
- **Full model** (Opus) for everything else, always including the high-risk areas in the table above, interfaces, all core logic, and the final review.
- **Fable** for escalation only: a problem the full model failed on twice, a decision that is expensive to reverse, or a final high-risk review the owner asks for.
- When unsure, use the higher tier.
- Workflow summaries say which steps used which tier.

## GitHub Actions Runners

Use the smallest runner that finishes the job:

| Job | Runner |
| --- | --- |
| Lint, Markdown, TypeScript type-check, web build, path filters | `ubuntu-slim` (1 vCPU, 5 GB, 15-minute cap, no Docker) |
| Rust build, Clippy, tests, jobs that need a Postgres service | `ubuntu-latest` |
| Linux desktop bundles (glibc floor matters) | a pinned `ubuntu-XX.04` |
| Android builds | `ubuntu-latest` |
| macOS or iOS builds | `macos-latest`, only when needed (tags or manual dispatch) |

Check the current runner catalog before relying on these numbers; it changes.
