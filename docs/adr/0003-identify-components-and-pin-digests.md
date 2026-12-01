# 0003. Identify components by agent, scope, kind and name, and pin them by digest

- **Status:** accepted
- **Date:** 2026-12-01

## Context
`vetkit.lock` must say "this is what you approved" and `vetkit diff` must say what changed since. That needs an identity that stays stable across runs and machines, and a fingerprint that changes when anything that matters changes.

## Decision
- **ID:** `<agent>:<scope>:<kind>:<name>`. Hooks have no names, so their name is `<Event>/<matcher or *>/<first 8 hex of the SHA-256 of the handler's canonical JSON>`. A changed hook therefore shows as one removal plus one addition, which is what a reviewer needs to see.
- **Digest:** the SHA-256 over one sorted line per file (`<relative path>\t<644|755>\t<SHA-256>`) plus a final `config\t<SHA-256 of the canonical JSON of the declaring fragment>` line. Paths are relative to the component's own root (a skill or plugin folder) when it has one, else to the scan root, so the lockfile is portable.
- **Lockfile:** components and file keys sorted, 2-space indentation, trailing newline, no timestamps. Two runs on the same inputs are byte-identical.
- The project lock covers `project` and `local` scopes; `~/.config/vetkit/user.lock` covers user, managed and plugin components and isn't committed.

## Alternatives considered
- **Hashing whole directories with mtimes:** not reproducible across clones.
- **Naming hooks by position:** reordering hooks would look like edits.
- **One lockfile for everything:** would mix machine-specific user config into the repository.

## Consequences
- Editing one character of a hook's command changes its ID. Diff output explains this by showing the old one removed and the new one added.
- The same skipped-file rules (size, `node_modules`, symlinks) apply to digests, so dependencies inside a skill don't churn the lockfile.
- The lockfile records the tool version, so a lockfile written by a newer major version is rejected with exit 3.
