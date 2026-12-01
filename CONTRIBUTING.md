# Contributing to vetkit

## Setup

You need Go 1.26 or later, `make`, `git` and `jq`. For sandbox work you also need bubblewrap (`sudo apt install bubblewrap`).

```bash
make tools
```

```bash
make build
```

## Before every commit

```bash
make check
```

`make check` runs `go vet`, golangci-lint and `go test -race ./...`. Sandbox tests run with `make sandbox-test` on Linux with a working bubblewrap; the end-to-end test runs with `make e2e`.

Tests never read your real home: they use a temporary `HOME`. Token-shaped strings and invisible Unicode are built at runtime, never committed.

## Adding a rule

1. Pick the next free ID in the right range (VK1xx hidden text, VK2xx shell, VK3xx scripts, VK4xx MCP, VK5xx settings and hooks, VK6xx plugins). IDs and capability names are public API: never renumber or rename one; retire it instead.
2. Add its metadata to `internal/model/rules.go`: name, severity, capabilities, title and description. Findings state facts, never intent.
3. Implement it in the matching analyzer under `internal/analyze/`.
4. Add a positive and a negative case to that analyzer's table-driven test.
5. Refresh golden files if output changed: `go test ./internal/report -update`.

## Pull requests

One logical change per commit, with [Conventional Commits](https://www.conventionalcommits.org/) subjects (`feat:`, `fix:`, `test:`, `docs:`...). Each `feat` commit includes its tests and passes `make check`. Open the PR against `main`; it's merged with a merge commit once CI is green.
