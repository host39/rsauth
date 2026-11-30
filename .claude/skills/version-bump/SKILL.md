---
name: version-bump
description: Changes the version of rsauth (the crates, the `@rsauth/contracts` package, the changelog). Use ONLY when the owner explicitly asks for a new version, for example "bump rsauth to 0.2.0" or "release 0.1.1". Never on your own initiative, never because a change looks breaking, and never as part of other work.
---

# Version Bump

The owner decides every version. Until `1.0.0`, the version changes **only when the owner says so**, to the number the owner names; a breaking change does not bump it by itself, and agents never propose a bump as part of other work. From `1.0.0` on, versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (breaking changes bump the major, additions the minor, fixes the patch), and the owner still says when a release happens.

Until the owner asks, every change goes under `## [Unreleased]` in `CHANGELOG.md` and the version stays as it is.

## Where the Version Lives

One version covers the whole repository. Change all of these together, in one commit:

| File | What to change |
| --- | --- |
| `Cargo.toml` | `[workspace.package] version` (every crate inherits it) |
| `Cargo.lock` | Refreshed by `cargo check --workspace` after the change above; commit it |
| `packages/contracts/package.json` | `"version"` of `@rsauth/contracts` (same version as the crates) |
| `package.json` | `"version"` of the root workspace package |
| `CHANGELOG.md` | Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, add a fresh empty `## [Unreleased]` above it (`Nothing yet.`), and update the compare links at the bottom (`[Unreleased]: .../compare/vX.Y.Z...HEAD`, `[X.Y.Z]: .../releases/tag/vX.Y.Z`) |
| `README.md` | The "Status" paragraph, if it names the version |
| `docs/design/rsauth.md` | The `Status:` line, if it names the version |

Do not change versions inside released changelog entries, migrations, or the upgrade harness's manifest `FORMAT` (that is a file format number, not the release version).

## Steps

1. Confirm the target version is the one the owner named, and that the repository is on the branch the owner wants released.
2. Edit the files in the table. Write the release's upgrade notes under its new heading if the Unreleased section lacks them (schema changes, breaking changes, whether it may be skipped).
3. Run `cargo check --workspace` (refreshes `Cargo.lock`), then `make check`. `rsauth::VERSION` comes from `Cargo.toml`, so nothing else needs editing.
4. Commit as `chore(release): vX.Y.Z` and push.
5. Tag `vX.Y.Z` on that commit locally (`git tag vX.Y.Z`). Cloud sessions usually cannot push tags: try `git push origin vX.Y.Z`, and if it is refused, ask the owner to push the tag.
6. Tell the owner which applications pin rsauth (Copilot pins it in its root `Cargo.toml` and `packages/contracts/package.json`); moving their pins is a separate step the owner asks for.
