# Progress log

Append one entry per session, newest at the bottom. Keep each entry short and factual.

## Template

### YYYY-MM-DD — Phase N: title — session K
- **Done:** what was completed, with commit hashes.
- **Verification:** commands run, and whether they passed.
- **Decisions and why:** anything decided that isn't already in SPEC or an ADR.
- **Deviations from the spec:** what differs, and why.
- **Open issues:** bugs, risks or questions for the human.
- **Usage:** whether the session ended because of plan limits.
- **Exact next step:** the first thing the next session should do.

## Log

### 2026-12-01 — Phases 0–8: full implementation — session 1
- **Done:** every phase implemented in one session at the user's request ("do the project fully"): discovery for Claude Code, Codex, OpenClaw and any path; all 36 rules (VK101–VK604); the engine with VK205 merge, dedupe, ordering and suppressions; text, JSON, SARIF, diff and run reports; `vetkit.lock` and `diff`; the bubblewrap sandbox with doctor, canaries, proxy, DNS logger, inotify watcher, capability drop and write diff; `vetkit demo`; the npm wrapper and pack script; GoReleaser and CI config; README, CONTRIBUTING, CHANGELOG, LICENSE, ADRs 0001–0005 and launch drafts.
- **Verification:** `make check` passes (vet, golangci-lint v2.15.0 with 0 issues, `go test -race ./...`). `make sandbox-test` passes against bubblewrap 0.9.0 (AC4.1–AC4.10, AC5.2). `make e2e` passes `TestE2EMainFlow` (SPEC §13.2 steps 1–9) and AC5.4. `goreleaser check` validates (with a temporary origin remote), and `goreleaser release --snapshot --clean` produced the four archives and `checksums.txt`; `scripts/npm-pack.mjs` produced five tarballs with no install scripts. Dogfood: `vetkit audit . --fail-on medium` exits 0. Performance: audit of 200 components 0.06 s; 25 µs per shell command; `demo --no-run` < 0.1 s; sandbox start-up ~0.1 s.
- **Decisions and why:** module path and `<owner>` are `natnex` (the local username), because `gh` isn't installed here to look up the GitHub login; change both with one search-and-replace if the GitHub login differs. `<npm-scope>` is left open: `npm-pack.mjs` takes `--scope`, and the wrapper reads the platform package names from its own `package.json`. JSON and SARIF output also sanitize snippets and notes, so `jq -r` can't print hidden or control characters. Masked secrets show only their first 4 characters. Lockfile paths are relative to the component's own root (skill or plugin folder) when it has one, matching the SPEC §4.7 diff example.
- **Deviations from the spec:** no GitHub repo, branches, PRs, CI runs or branch protection (no `gh` CLI and no push was authorized); all work is local commits on `main` instead of one branch and PR per phase. `mvdan.cc/sh/v3` is v3.14.1 (current) rather than v3.13.x; `go.mod` still says `go 1.26.0`. Commits are grouped by layer rather than the planned per-phase messages.
- **Open issues:** this machine loads AppArmor's `bwrap-userns-restrict-patched` profile, so DNS logging is unavailable here (`doctor` says `sandbox: ready (DNS logging unavailable)`); DNS assertions skip with a logged reason. The README GIF (`docs/vetkit.gif`) isn't recorded: VHS, ttyd and ffmpeg aren't installed. The clean-machine Docker test didn't run: the user isn't in the `docker` group.
- **Usage:** the session did not end because of plan limits.
- **Exact next step:** confirm the GitHub login and npm scope (SPEC §12), then `gh repo create vetkit --public --source . --remote origin --push`, protect main once CI has run, record the GIF with `vhs demo/vetkit.tape`, run the clean-machine test, rename `Unreleased` in CHANGELOG, and tag v1.0.0.

### 2026-12-01 — Phase 0: resolve open decisions — session 2
- **Done:** the GitHub login is `nahoomg` (from `gh api user`), so the module path, README, SPEC, npm wrapper and SARIF `informationUri` now use `github.com/nahoomg/vetkit`; LICENSE names `nahom`. The npm scope is still open.
- **Exact next step:** create `nahoomg/vetkit`, push main, run CI once on a PR, then protect main.

### 2026-12-01 — Phase 0: GitHub setup — session 2
- **Done:** created the public repo `nahoomg/vetkit` and pushed main; merge commits only, branches deleted on merge; main protected (required check `ci`, admins enforced, no force pushes or deletions).
- **Verification:** CI run 46635892222 passed every job: lint, test (1.26.x), test (1.27.x), sandbox, ci.
- **Deviations from the spec:** the first CI run was on the push to main, not a PR, because all phases were already committed locally.
- **Clean-machine test:** in `ubuntu:24.04` with the snapshot `vetkit_linux_amd64.tar.gz`, `vetkit demo --no-run` printed all 9 findings 72.6 s after the first command (mostly `apt-get install ca-certificates`), under the 2-minute target.
- **Open issues:** README GIF and npm scope are still open; `apt` could not reach the Ubuntu mirror for `ffmpeg` and `ttyd` (IPv6 unreachable).
- **Exact next step:** record the GIF, pick the npm scope, then rename `Unreleased` in CHANGELOG and tag v1.0.0 with the human's approval.
