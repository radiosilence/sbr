# sbr: working notes for Claude

sbr is a sing-box-compatible proxy core in Rust, with the Apple app and its
packet tunnel extension in this repository (README.md, apple/README.md,
ARCHITECTURE.md).

## Merging: test on main

Main is where changes get tested. Every push to main uploads an iOS build to
TestFlight's internal testers at once, and main's CI runs every check, so a
change reaches a phone fastest by being on main. A PR runs the checks on Linux
alone and builds nothing: the Apple job, the musl command line and the OpenWrt
packages run on main, so no PR holds a macOS runner (koan's STANDARD §16).

- Once a change is reviewed (`/code-review` with its findings fixed, or the
  user's go-ahead), squash-merge it to main straight away with the admin
  bypass, without waiting for the PR's CI:
  `gh api -X PUT repos/radiosilence/sbr/pulls/N/merge -f merge_method=squash -f sha=<head>`.
  A draft must be marked ready first
  (`gh api -X POST repos/radiosilence/sbr/pulls/N/ccr/ready_for_review`).
- If main goes red, fix forward: a PR off main with the fix, reviewed and
  merged the same way.
- PR CI is advice, not a gate. On the owner's own PRs it skips the macOS
  `Apple` job; other people's PRs run it and must pass `Checks` to merge.
  Read a failure it reports, but do not wait on it or re-run a PR's macOS
  jobs: the account's macOS runners are few and main's TestFlight build
  needs them. Cancel a PR's run once it is merged.
- A merge to main cancels main's run in progress, its TestFlight upload
  included, and the newer run uploads instead. When the user is waiting on a
  particular build, let it upload before merging the next change.
- Releases are the exception: the `Release` workflow
  (`gh workflow run release.yml -R radiosilence/sbr -f bump=patch|minor|major`),
  or `mise run release patch|minor|major` at a terminal, opens the release PR,
  merged the same way, but CD publishes nothing until `Checks` has passed on
  main. Merging anything else to main before the release is published cancels
  its run.

## Every change

- A changelog fragment under `changelog.d/unreleased/<section>/<pr>-<slug>.md`
  (changelog.d/README.md); CHANGELOG.md is generated, never edited.
- Docs that describe the behaviour change in the same PR: README.md,
  apple/README.md, apple/App/README.md, docs/threat-model.md, and the site
  (`site/public/`: features, censorship, compare and privacy). The privacy
  page lists every request sbr makes on its own; a new one updates it.
- Before pushing: `cargo fmt --all`, clippy with `-D warnings` and the tests
  for the crates touched. sbr-gui and sbr-tunnel-ext build only for Apple
  targets; type-check them from Linux with `apple/check-apple-targets.sh`.
- Develop on the branch the session names; never push to main directly.
