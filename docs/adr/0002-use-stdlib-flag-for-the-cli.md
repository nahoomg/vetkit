# 0002. Use the standard library's flag package for the CLI

- **Status:** accepted
- **Date:** 2026-12-01

## Context
vetkit is a security tool that users install to judge other people's code. Every dependency it ships is code those users must trust, and its CLI surface is small: ten subcommands with a handful of flags each.

## Decision
Parse flags with the standard library's `flag` package, one `FlagSet` per subcommand. A small helper lets flags appear before, between or after positional arguments, and treats `--` as the end of flags (for `vetkit run -- COMMAND`). Exit codes are mapped in one place (`internal/cli`).

## Alternatives considered
- **cobra:** generated help and completions, but a large dependency tree for features vetkit doesn't need.
- **urfave/cli, kong:** smaller, but still a dependency for little gain.

## Consequences
- No completions or generated man pages; the usage text is written by hand.
- Interspersed flags need the helper, because `flag` stops at the first positional argument.
- Tests use `testing` only, without assertion libraries, for the same reason.
