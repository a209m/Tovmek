#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");

const TARGETS = {
  "darwin-arm64": { pkg: "tovmek-darwin-arm64", bin: "tovmek" },
  "darwin-x64": { pkg: "tovmek-darwin-x64", bin: "tovmek" },
  "linux-x64": { pkg: "tovmek-linux-x64", bin: "tovmek" },
  "linux-arm64": { pkg: "tovmek-linux-arm64", bin: "tovmek" },
  "win32-x64": { pkg: "tovmek-win32-x64", bin: "tovmek.exe" },
  "win32-arm64": { pkg: "tovmek-win32-x64", bin: "tovmek.exe" },
};

const key = `${process.platform}-${process.arch}`;
const target = TARGETS[key];
if (!target) {
  console.error(
    `tovmek: unsupported platform ${key}. Pre-built binaries cover darwin/linux (x64, arm64) and win32 (x64).`
  );
  process.exit(2);
}

let binPath;
try {
  binPath = require.resolve(`${target.pkg}/bin/${target.bin}`);
} catch {
  console.error(
    `tovmek: missing platform binary package '${target.pkg}'.\n` +
      `Reinstall without --no-optional, or install directly from https://github.com/a209m/Tovmek/releases/latest`
  );
  process.exit(2);
}

const result = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`tovmek: failed to launch ${binPath}: ${result.error.message}`);
  process.exit(2);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status === null ? 1 : result.status);
