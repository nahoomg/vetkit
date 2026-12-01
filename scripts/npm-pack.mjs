#!/usr/bin/env node
// Builds the vetkit npm packages from GoReleaser output (SPEC §10.6):
// one wrapper package plus one package per platform, none with install
// scripts. Usage:
//   node scripts/npm-pack.mjs --scope <npm-scope> --version 1.0.0 [--dist dist] [--publish]
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const opts = { dist: "dist", publish: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--publish") opts.publish = true;
    else if (a === "--scope" || a === "--version" || a === "--dist") opts[a.slice(2)] = argv[++i];
    else throw new Error(`unknown argument ${a}`);
  }
  if (!opts.scope || !opts.version) throw new Error("--scope and --version are required");
  opts.scope = opts.scope.replace(/^@/, "");
  return opts;
}

const targets = [
  { goos: "linux", goarch: "amd64", os: "linux", cpu: "x64" },
  { goos: "linux", goarch: "arm64", os: "linux", cpu: "arm64" },
  { goos: "darwin", goarch: "amd64", os: "darwin", cpu: "x64" },
  { goos: "darwin", goarch: "arm64", os: "darwin", cpu: "arm64" },
];

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const dist = path.resolve(root, opts.dist);
  const artifacts = JSON.parse(readFileSync(path.join(dist, "artifacts.json"), "utf8"));
  const out = path.join(dist, "npm");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const common = {
    version: opts.version,
    license: "MIT",
    homepage: "https://github.com/nahoomg/vetkit",
    repository: { type: "git", url: "git+https://github.com/nahoomg/vetkit.git" },
  };
  const optional = {};
  const dirs = [];
  for (const t of targets) {
    const art = artifacts.find((a) => a.type === "Binary" && a.goos === t.goos && a.goarch === t.goarch);
    if (!art) throw new Error(`no ${t.goos}/${t.goarch} binary in artifacts.json`);
    const name = `@${opts.scope}/vetkit-${t.os}-${t.cpu}`;
    const dir = path.join(out, `vetkit-${t.os}-${t.cpu}`);
    mkdirSync(path.join(dir, "bin"), { recursive: true });
    const src = path.isAbsolute(art.path) ? art.path : path.join(root, art.path);
    copyFileSync(src, path.join(dir, "bin", "vetkit"));
    chmodSync(path.join(dir, "bin", "vetkit"), 0o755);
    writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name, ...common, description: `vetkit binary for ${t.os}-${t.cpu}`, os: [t.os], cpu: [t.cpu], files: ["bin/vetkit"] }, null, 2) + "\n",
    );
    optional[name] = opts.version;
    dirs.push(dir);
  }
  const main = path.join(out, "vetkit");
  mkdirSync(path.join(main, "bin"), { recursive: true });
  copyFileSync(path.join(root, "npm", "bin", "vetkit.js"), path.join(main, "bin", "vetkit.js"));
  chmodSync(path.join(main, "bin", "vetkit.js"), 0o755);
  for (const f of ["README.md", "LICENSE"]) {
    if (existsSync(path.join(root, f))) copyFileSync(path.join(root, f), path.join(main, f));
  }
  writeFileSync(
    path.join(main, "package.json"),
    JSON.stringify(
      {
        name: "vetkit",
        ...common,
        description: "Shows what your coding agent's extensions can do before they do it",
        bin: { vetkit: "bin/vetkit.js" },
        files: ["bin/vetkit.js", "README.md", "LICENSE"],
        engines: { node: ">=18" },
        optionalDependencies: optional,
      },
      null,
      2,
    ) + "\n",
  );
  dirs.push(main);
  for (const dir of dirs) {
    execFileSync("npm", ["pack", "--pack-destination", out], { cwd: dir, stdio: ["ignore", "inherit", "inherit"] });
  }
  if (opts.publish) {
    for (const dir of dirs) {
      execFileSync("npm", ["publish", "--access", "public"], { cwd: dir, stdio: "inherit" });
    }
  }
}

try {
  main();
} catch (err) {
  console.error(`npm-pack: ${err.message}`);
  process.exit(1);
}
