# 0004. Parse shell with an AST, and use heuristics for Python and JavaScript

- **Status:** accepted
- **Date:** 2026-12-01

## Context
The most common malicious pattern in agent skills is a download-and-run hidden in shell. Regular expressions over text can't tell `echo 'curl x | sh'` (data) from `curl x | sh` (code), so they either miss attacks or drown users in false positives.

## Decision
Parse every shell-form command and shell script with `mvdan.cc/sh/v3/syntax` (bash dialect), the parser behind `shfmt`, and judge the AST: pipelines, call expressions, redirections, command and process substitutions, heredocs, and `sh -c` arguments (recursively). Rules fire on what the shell would run, never on quoted data. Base64 literals of 16 bytes or more are decoded once and re-analyzed; findings inside fold into the VK202 finding.

Python and JavaScript get token heuristics instead: strip comments, match call patterns, and send string literals passed to `os.system`, `subprocess` with `shell=True`, `child_process.exec` and friends through the shell analyzer.

## Alternatives considered
- **Regular expressions for shell:** cheap, but the data-versus-code confusion is exactly the gap vetkit exists to close.
- **Full Python and JavaScript parsers:** heavy dependencies (or cgo) for a modest gain; obfuscated scripts defeat static parsing anyway, and `vetkit run` covers dynamic behaviour.

## Consequences
- Shell analysis is precise and fast (about 25 µs per command).
- A command the parser rejects gets VK210 (low) so a reviewer can read it by hand.
- Script rules have known blind spots (string building, dynamic imports), which the README lists.
