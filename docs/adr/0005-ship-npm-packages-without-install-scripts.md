# 0005. Ship npm packages without install scripts

- **Status:** accepted
- **Date:** 2026-12-01

## Context
`npx vetkit` is the easiest way for JavaScript users to try vetkit. The usual way to ship a native binary on npm is a `postinstall` script that downloads it. That's the download-and-run pattern vetkit warns about, and many users and CI systems disable install scripts.

## Decision
Publish five packages at the same version:
- `vetkit`: a small Node wrapper (`bin/vetkit.js`) with `optionalDependencies` on four platform packages;
- `@<scope>/vetkit-{linux,darwin}-{x64,arm64}`: each sets `os` and `cpu` and holds the binary at `bin/vetkit`.

npm installs only the platform package that matches. The wrapper finds it with `require.resolve`, runs it with `spawnSync` and `stdio: "inherit"`, and exits with its status. No package has `preinstall`, `install` or `postinstall`. `scripts/npm-pack.mjs` builds the packages from GoReleaser's `dist/artifacts.json`.

## Alternatives considered
- **postinstall download:** the pattern vetkit flags, and broken under `--ignore-scripts`.
- **One package with every binary:** four times the download for every user.

## Consequences
- Unsupported platforms get a clear message pointing at `go install`.
- The first publish happens from the maintainer's machine; npm trusted publishing (OIDC) needs the packages to exist first and is a stretch goal.
