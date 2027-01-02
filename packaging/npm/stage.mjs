#!/usr/bin/env node
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO = "a209m/Tovmek";
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "../..");

const PLATFORMS = [
  {
    pkg: "tovmek-darwin-arm64",
    target: "aarch64-apple-darwin",
    os: ["darwin"],
    cpu: ["arm64"],
    ext: "tar.gz",
    bin: "tovmek",
  },
  {
    pkg: "tovmek-darwin-x64",
    target: "x86_64-apple-darwin",
    os: ["darwin"],
    cpu: ["x64"],
    ext: "tar.gz",
    bin: "tovmek",
  },
  {
    pkg: "tovmek-linux-x64",
    target: "x86_64-unknown-linux-musl",
    os: ["linux"],
    cpu: ["x64"],
    ext: "tar.gz",
    bin: "tovmek",
  },
  {
    pkg: "tovmek-linux-arm64",
    target: "aarch64-unknown-linux-gnu",
    os: ["linux"],
    cpu: ["arm64"],
    ext: "tar.gz",
    bin: "tovmek",
  },
  {
    pkg: "tovmek-win32-x64",
    target: "x86_64-pc-windows-msvc",
    os: ["win32"],
    cpu: ["x64", "arm64"],
    ext: "zip",
    bin: "tovmek.exe",
  },
];

function parseArgs(argv) {
  const opts = {
    version: null,
    dist: null,
    out: path.join(REPO_ROOT, "target", "npm-stage"),
    publish: false,
    dryRun: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (a === "--dist" && argv[i + 1]) {
      opts.dist = path.resolve(argv[++i]);
    } else if (a === "--out" && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (a === "--publish") {
      opts.publish = true;
    } else if (a === "--dry-run") {
      opts.dryRun = true;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

function readCargoVersion() {
  const cargo = readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const m = cargo.match(/^version\s*=\s*"([^"]+)"/m);
  if (!m) throw new Error("Could not read version from Cargo.toml");
  return m[1];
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

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function run(cmd, args, cwd) {
  const res = spawnSync(cmd, args, {
    cwd,
    stdio: "inherit",
    shell: process.platform === "win32" && cmd === "npm",
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} exited with ${res.status}`);
  }
}

async function fetchBuffer(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function extractArchive(archivePath, outDir, ext, bin) {
  if (ext === "tar.gz") {
    run("tar", ["-xzf", archivePath, "-C", outDir, bin]);
    return;
  }
  if (process.platform === "win32") {
    const tar = spawnSync("tar", ["-xf", archivePath, "-C", outDir, bin], {
      stdio: "inherit",
    });
    if (tar.status === 0) return;
    run("powershell", [
      "-NoProfile",
      "-Command",
      `Expand-Archive -Path '${archivePath.replace(/'/g, "''")}' -DestinationPath '${outDir.replace(/'/g, "''")}' -Force`,
    ]);
    return;
  }
  const unzip = spawnSync("unzip", ["-oq", archivePath, bin, "-d", outDir], {
    stdio: "inherit",
  });
  if (unzip.status === 0) return;
  run("tar", ["-xf", archivePath, "-C", outDir, bin]);
}

async function isPublishedOnNpm(pkgName, version) {
  const url = `https://registry.npmjs.org/${encodeURIComponent(pkgName)}/${encodeURIComponent(version)}`;
  const res = await fetch(url);
  if (res.status === 200) return true;
  if (res.status === 404) return false;
  throw new Error(
    `Unexpected HTTP ${res.status} checking npm registry for ${pkgName}@${version} (${url})`
  );
}

function rewriteNpmReadmeLinks(markdown) {
  const rawBase = `https://github.com/${REPO}/raw/main/`;
  const blobBase = `https://github.com/${REPO}/blob/main/`;
  return markdown
    .replace(/(?<=["(])(?:\.\/)?assets\/([^")\s]+)/g, `${rawBase}assets/$1`)
    .replace(/(?<=["(])(?:\.\/)?docs\/([^")\s]+)/g, `${blobBase}docs/$1`)
    .replace(
      /(?<=\()(?:\.\/)?((?:LICENSE|[A-Za-z0-9._-]+\.(?:md|yml|yaml))(?:#[^)\s]*)?)(?=\))/g,
      `${blobBase}$1`
    );
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const version = opts.version || readCargoVersion();
  const tag = `v${version}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${tag}`;

  rmSync(opts.out, { recursive: true, force: true });
  const cacheDir = path.join(opts.out, "_archives");
  mkdirSync(cacheDir, { recursive: true });

  const sumsText = opts.dist
    ? readFileSync(path.join(opts.dist, "SHA256SUMS.txt"), "utf8")
    : (await fetchBuffer(`${baseUrl}/SHA256SUMS.txt`)).toString("utf8");
  const checksums = parseChecksums(sumsText);

  const licensePath = path.join(REPO_ROOT, "LICENSE");
  const readmePath = path.join(REPO_ROOT, "README.md");

  const pkgDirs = [];
  for (const p of PLATFORMS) {
    const archive = `tovmek-${tag}-${p.target}.${p.ext}`;
    const expected = checksums.get(archive);
    if (!expected) {
      throw new Error(`Missing SHA256SUMS.txt entry for ${archive}`);
    }

    let archivePath;
    if (opts.dist) {
      archivePath = path.join(opts.dist, archive);
      if (!existsSync(archivePath)) {
        throw new Error(`Missing archive in --dist: ${archivePath}`);
      }
    } else {
      console.log(`Downloading ${archive}...`);
      const data = await fetchBuffer(`${baseUrl}/${archive}`);
      archivePath = path.join(cacheDir, archive);
      writeFileSync(archivePath, data);
    }

    const actual = sha256Hex(readFileSync(archivePath));
    if (actual !== expected) {
      throw new Error(
        `SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}`
      );
    }
    console.log(`Verified ${archive} (${actual.slice(0, 12)}...)`);

    const pkgDir = path.join(opts.out, p.pkg);
    const binDir = path.join(pkgDir, "bin");
    mkdirSync(binDir, { recursive: true });

    extractArchive(archivePath, binDir, p.ext, p.bin);
    const binPath = path.join(binDir, p.bin);
    if (!existsSync(binPath)) {
      throw new Error(`Expected binary not found after extraction: ${binPath}`);
    }
    if (!p.os.includes("win32")) {
      chmodSync(binPath, 0o755);
    }

    copyFileSync(licensePath, path.join(pkgDir, "LICENSE"));
    writeFileSync(
      path.join(pkgDir, "package.json"),
      JSON.stringify(
        {
          name: p.pkg,
          version,
          description: `Platform binary for tovmek (${p.target})`,
          license: "AGPL-3.0-only",
          os: p.os,
          cpu: p.cpu,
          files: ["bin/"],
          repository: {
            type: "git",
            url: `git+https://github.com/${REPO}.git`,
          },
          homepage: `https://github.com/${REPO}#readme`,
        },
        null,
        2
      ) + "\n"
    );
    pkgDirs.push(pkgDir);
  }

  // Stage wrapper package last so optionalDependencies publish after platform binaries.
  const wrapperDir = path.join(opts.out, "tovmek");
  const wrapperBinDir = path.join(wrapperDir, "bin");
  mkdirSync(wrapperBinDir, { recursive: true });

  const templatePkg = JSON.parse(
    readFileSync(path.join(SCRIPT_DIR, "tovmek", "package.json"), "utf8")
  );
  templatePkg.version = version;
  templatePkg.optionalDependencies = Object.fromEntries(
    PLATFORMS.map((p) => [p.pkg, version])
  );
  writeFileSync(
    path.join(wrapperDir, "package.json"),
    JSON.stringify(templatePkg, null, 2) + "\n"
  );

  const binJs = readFileSync(
    path.join(SCRIPT_DIR, "tovmek", "bin", "tovmek.js"),
    "utf8"
  ).replace(/\r\n/g, "\n");
  const destBinJs = path.join(wrapperBinDir, "tovmek.js");
  writeFileSync(destBinJs, binJs);
  chmodSync(destBinJs, 0o755);

  writeFileSync(
    path.join(wrapperDir, "README.md"),
    rewriteNpmReadmeLinks(readFileSync(readmePath, "utf8"))
  );
  copyFileSync(licensePath, path.join(wrapperDir, "LICENSE"));
  rmSync(cacheDir, { recursive: true, force: true });

  console.log(`Staged 6 npm packages in ${opts.out}`);

  if (opts.publish) {
    const publishArgs = ["publish", "--access", "public"];
    if (opts.dryRun) publishArgs.push("--dry-run");
    for (const dir of [...pkgDirs, wrapperDir]) {
      const name = path.basename(dir);
      if (!opts.dryRun && (await isPublishedOnNpm(name, version))) {
        console.log(`Skipping ${name}@${version} (already published on npm)`);
        continue;
      }
      console.log(`Publishing ${name}...`);
      run("npm", publishArgs, dir);
    }
  }
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
