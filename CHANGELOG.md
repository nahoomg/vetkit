# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added
- Discovery of Claude Code, Codex and OpenClaw components: hooks, skills, commands, subagents, plugins (with executables, monitors, MCP and LSP servers), MCP servers, settings commands, `notify` and instruction files, plus `vetkit audit PATH` path detection.
- Static analysis: hidden text (VK1xx), shell with a real bash parser (VK2xx), Python and JavaScript heuristics (VK3xx), MCP config (VK4xx), settings, hooks and plugin executables (VK5xx, VK6xx).
- Text, JSON and SARIF 2.1.0 reports, with sanitized output.
- `vetkit.lock` and `vetkit diff`.
- `vetkit run`: a bubblewrap sandbox with canary credentials, a logging proxy, a DNS logger, a canary watcher and a write diff; `vetkit doctor`.
- `vetkit demo`, an inert fixture that reaches the magic moment in seconds.
- npm packages without install scripts.
