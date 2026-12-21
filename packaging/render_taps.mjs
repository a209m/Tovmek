#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const opts = {
    version: null,
    checksums: null,
    homebrew: null,
    scoop: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (a === "--checksums" && argv[i + 1]) {
      opts.checksums = path.resolve(argv[++i]);
    } else if (a === "--homebrew" && argv[i + 1]) {
      opts.homebrew = path.resolve(argv[++i]);
    } else if (a === "--scoop" && argv[i + 1]) {
      opts.scoop = path.resolve(argv[++i]);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!opts.version || !/^[0-9A-Za-z._-]+$/.test(opts.version)) {
    throw new Error("Missing or invalid --version <X.Y.Z>");
  }
  if (!opts.checksums) {
    throw new Error("Missing --checksums <path>");
  }
  if (!opts.homebrew && !opts.scoop) {
    throw new Error("Provide at least one of --homebrew <path> or --scoop <path>");
  }
  return opts;
}

function parseChecksums(text) {
  const map = new Map();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) {
      map.set(parts[1].replace(/^\*/, ""), parts[0].toLowerCase());
    }
  }
  return map;
}

function requireHash(map, filename) {
  const hash = map.get(filename);
  if (!hash || !/^[0-9a-f]{64}$/.test(hash)) {
    throw new Error(`Missing or invalid SHA-256 hash for ${filename}`);
  }
  return hash;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const v = opts.version;
  const tag = `v${v}`;
  const sums = parseChecksums(readFileSync(opts.checksums, "utf8"));

  if (opts.homebrew) {
    const tmplPath = path.join(SCRIPT_DIR, "homebrew", "tovmek.rb.tmpl");
    let out = readFileSync(tmplPath, "utf8");
    const replacements = {
      "{{VERSION}}": v,
      "{{SHA256_DARWIN_ARM64}}": requireHash(sums, `tovmek-${tag}-aarch64-apple-darwin.tar.gz`),
      "{{SHA256_DARWIN_X86_64}}": requireHash(sums, `tovmek-${tag}-x86_64-apple-darwin.tar.gz`),
      "{{SHA256_LINUX_ARM64}}": requireHash(sums, `tovmek-${tag}-aarch64-unknown-linux-gnu.tar.gz`),
      "{{SHA256_LINUX_X86_64}}": requireHash(sums, `tovmek-${tag}-x86_64-unknown-linux-musl.tar.gz`),
    };
    for (const [k, val] of Object.entries(replacements)) {
      out = out.replaceAll(k, val);
    }
    out = out.replace(/\r\n/g, "\n");
    if (out.includes("{{")) {
      throw new Error("Unresolved placeholder in rendered Homebrew formula");
    }
    mkdirSync(path.dirname(opts.homebrew), { recursive: true });
    writeFileSync(opts.homebrew, out);
    console.log(`Rendered ${opts.homebrew}`);
  }

  if (opts.scoop) {
    const tmplPath = path.join(SCRIPT_DIR, "scoop", "tovmek.json.tmpl");
    let out = readFileSync(tmplPath, "utf8");
    const replacements = {
      "{{VERSION}}": v,
      "{{SHA256_WINDOWS_X86_64}}": requireHash(sums, `tovmek-${tag}-x86_64-pc-windows-msvc.zip`),
    };
    for (const [k, val] of Object.entries(replacements)) {
      out = out.replaceAll(k, val);
    }
    out = out.replace(/\r\n/g, "\n");
    if (out.includes("{{")) {
      throw new Error("Unresolved placeholder in rendered Scoop manifest");
    }
    JSON.parse(out);
    mkdirSync(path.dirname(opts.scoop), { recursive: true });
    writeFileSync(opts.scoop, out);
    console.log(`Rendered ${opts.scoop}`);
  }
}

try {
  main();
} catch (err) {
  console.error(err.message || err);
  process.exit(1);
}
