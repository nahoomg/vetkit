#!/usr/bin/env node
// vetkit npm wrapper: finds the prebuilt binary in the platform package that
// npm installed as an optional dependency, and runs it. No install scripts.
"use strict";

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const platforms = {
  "linux-x64": "linux-x64",
  "linux-arm64": "linux-arm64",
  "darwin-x64": "darwin-x64",
  "darwin-arm64": "darwin-arm64",
};

const key = `${process.platform}-${process.arch}`;
const suffix = platforms[key];
const pkg = require(path.join(__dirname, "..", "package.json"));
const name = suffix && Object.keys(pkg.optionalDependencies || {}).find((d) => d.endsWith(`/vetkit-${suffix}`));

let binary;
if (name) {
  try {
    binary = require.resolve(`${name}/bin/vetkit`);
  } catch {
    binary = undefined;
  }
}
if (!binary) {
  console.error(
    `No prebuilt vetkit binary for ${process.platform}-${process.arch}. Install with: go install github.com/natnex/vetkit/cmd/vetkit@latest`,
  );
  process.exit(1);
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`vetkit: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status === null ? 1 : result.status);
