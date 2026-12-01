# vetkit

vetkit is a Go CLI that shows what a coding agent's extensions can do before they do it.
- **Finds** every Claude Code, Codex and OpenClaw extension that can run code or steer the agent: hooks, skills, commands, subagents, plugins and their executables, MCP and LSP servers, monitors, settings commands and instruction files.
- **Explains** the risky parts with static analysis.
- **Pins** what the user approved in `vetkit.lock`.
- **Runs** a suspicious piece in a bubblewrap sandbox with canary credentials and a logging proxy.

Docs, read by path (don't @-import them): spec `docs/SPEC.md`, phases `docs/PLAN.md`, session log `docs/PROGRESS.md`, decisions `docs/adr/`.

## Session protocol (every session)
1. Read `docs/PLAN.md` and `docs/PROGRESS.md` first, then the `docs/SPEC.md` sections the current phase cites.
2. Work only on the next unchecked phase. Never start the phase after it.
3. Before ending: tick finished tasks in `docs/PLAN.md`, append a `docs/PROGRESS.md` entry from its template, and commit both.
4. The `ship-phase` skill (`/ship-phase`) runs the whole loop for one phase.

## Commands
- Install tools: `make tools` (golangci-lint into `bin/tools/`; `make lint` installs it on first use)
- Build: `make build` (writes `bin/vetkit`)
- Run: `go run ./cmd/vetkit <subcommand>`
- Before every commit: `make check` (vet, lint, then `go test -race ./...`)
- All tests: `go test ./...`
- One test: `go test ./internal/analyze/shell -run TestName -count=1 -v`
- Sandbox tests (Linux with working bubblewrap): `make sandbox-test`
- Typecheck only: `go vet ./...`
- Lint: `make lint`
- Format: `make fmt`
- End-to-end test: `make e2e`
- Demo fixture: `go run ./cmd/vetkit demo write "$(mktemp -d)"`
- Exit codes: check them on the built binary (`./bin/vetkit`), because `go run` replaces them with 1.

## Architecture boundaries (what may import what)
- `cmd/vetkit` imports only `internal/cli`. `internal/cli` wires everything.
- `internal/model` imports only the standard library. Every other package may import it.
- `internal/discover` reads files and builds the inventory. It never analyzes and never runs anything.
- `internal/analyze` and its subpackages judge components. They read only the files a component lists, and never run anything.
- `internal/lock` and `internal/report` turn results into files and text. They don't discover or analyze.
- `internal/sandbox` is the only package that starts processes from extension code. It doesn't import `analyze`.
- `internal/demo` writes the demo fixture and plays scripted steps. It declares the small interfaces it needs, and `cli` passes the real ones in.

## Rules that differ from defaults
- `audit`, `ls`, `lock` and `diff` never execute scanned code: no shell, no interpreter, no package install. Only `run` and `demo` execute anything, and only inside the sandbox.
- Treat scanned files as hostile:
  - skip files over 5 MiB, and the `node_modules`, `.git` and `.mcpb-cache` directories;
  - never follow a symlink out of the root being scanned;
  - cap a component at 2,000 files;
  - report everything you skipped.
- Sanitize every string from a scanned file before printing it (`report.Sanitize`):
  - escape control characters and ANSI sequences;
  - show invisible characters as `<U+XXXX>`.

  A malicious skill must not be able to write to the user's terminal.
- Rule IDs (`VK101`) and capability names are public API. Never renumber or rename them; retire them instead.
- Findings state facts ("reads ~/.aws/credentials and sends data to collector.invalid"). Never claim intent.
- `go.mod` targets Go 1.26. Don't use APIs added in Go 1.27 (generic methods, `encoding/json/v2`, `uuid`). If a dependency forces the `go` line above 1.26, stop and ask the human.
- Wrap errors with `fmt.Errorf("doing x: %w", err)`. Never panic on input.
- Every function that starts a process takes `ctx context.Context` first.
- No global mutable state.
- Logging uses `log/slog` to stderr, only with `--debug`.
- CLI parsing uses stdlib `flag`, one `FlagSet` per subcommand. Exit codes are in SPEC §4.1.
- Colour output only when stdout is a TTY and `NO_COLOR` is unset.

## Testing rules
- Every acceptance criterion in `docs/SPEC.md` has at least one test, named after it where practical (`TestAC2_3_EchoedPipeIsData`).
- Discovery and CLI tests use a temporary HOME (`dir := t.TempDir()` plus `t.Setenv("HOME", dir)`). Never read the developer's real home or agent config.
- Rule tests are table-driven, with a positive and a negative case per rule.
- Build token-shaped strings (`ghp_`, `AKIA`) and invisible Unicode at runtime in tests and fixtures. Never commit them: GitHub push protection may block the push, and the repo must stay readable.
- Sandbox test names start with `TestSandbox`. They carry `//go:build linux` and skip unless `VETKIT_SANDBOX_TESTS=1`.
- Golden files cover text, JSON and SARIF output. Refresh them with `go test ./... -update`.
- Tests pass with `-race` and need no network.

## Git rules
- One branch per phase, `phase-<N>-<slug>`, cut from an up-to-date main: `git switch main && git pull --ff-only`.
- Conventional Commits (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `build:`, `ci:`, `chore:`): one logical change per commit, imperative mood, subject of at most 72 characters.
- From the first code commit on, every commit builds and passes `make check`. Each `feat` commit includes the tests for what it adds.
- Use the planned commit messages in `docs/PLAN.md`. Record any deviation, and why, in PROGRESS.
- Never commit secrets, `.env` files, `bin/`, `dist/` or `.claude/state/`.
- Never force-push and never push to main. The only push to main is Phase 0's initial `gh repo create --push`.
- One PR per phase, opened with `gh pr create`. The human merges it with a merge commit (no squash, no rebase).

## Known gotchas
- Claude Code puts a plugin's `bin/` after the user's PATH, so a plugin can't shadow an installed `git`. VK601 is about names of tools that aren't installed (SPEC §5.7).
- Command hooks come in two forms: shell form (`command` alone) and exec form (`command` plus `args`). They parse differently (SPEC §4.3).
- Ubuntu 24.04 blocks unprivileged user namespaces with AppArmor. `vetkit doctor` must recognise bwrap's error messages and print the fixes (SPEC §6.9).
- Unprivileged bwrap needs `--uid 0 --gid 0 --cap-add CAP_NET_BIND_SERVICE` for the DNS logger to bind port 53. The init then drops capabilities on every thread before exec, using `syscall.AllThreadsSyscall` (SPEC §6.7).
- `--tmpfs /tmp` and `--tmpfs /run` hide the host's paths. Bind the vetkit binary at `/run/vetkit-bin` and the sockets at `/run/vetkit`, never under host `/tmp`.
- If `/etc/resolv.conf` is a symlink (systemd-resolved), bind the replacement over its resolved target.
- Start the inotify watcher after writing the canaries, and stop it before diffing the fake home. Otherwise vetkit's own reads show up as canary reads.
- The Stop hook blocks the end of a turn while `go vet` or `go test` fails, and gives up after 3 tries. Fix the failure; never work around the hook. Only the human may create `.claude/state/allow-red` to pause it.
- Pro plan limits: one phase per session. If usage runs low, stop at a green commit, write PROGRESS with the exact next step, and end the session.
