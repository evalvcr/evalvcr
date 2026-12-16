#!/usr/bin/env node
// scripts/verify-reproducible-build.mjs
// language: JavaScript (ESM) | runtime: Node >= 20 | zero-dep deterministic npm + Python build verifier

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const SOURCE_DATE_EPOCH = process.env.SOURCE_DATE_EPOCH ?? "1700000000";

const NPM_PACKAGES = [
  { name: "evalvcr", dir: "packages/core" },
  { name: "@evalvcr/scorers", dir: "packages/scorers" },
  { name: "@evalvcr/storage-neon", dir: "packages/storage-neon" },
];

const HELP = `evalvcr verify-reproducible-build: verify deterministic npm & Python package archives

Usage:
  node scripts/verify-reproducible-build.mjs [--json]
  node scripts/verify-reproducible-build.mjs --help

Runs two clean builds with SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}:
  1. Rebuilds workspace packages cleanly and packs npm .tgz tarballs twice via pnpm pack,
     verifying byte-identical .tgz SHA-256 and canonical unpacked content-manifest SHA-256.
  2. Packs python/evalvcr deterministically twice with SOURCE_DATE_EPOCH (plus PEP 517
     wheel/sdist parity when the optional python "build" module is installed), verifying
     byte-identical SHA-256 digests across both runs.
`;

function failArgs(message) {
  process.stderr.write(`evalvcr verify:reproducible: ${message}\n`);
  process.exit(2);
}

function parseArgs(argv) {
  let jsonOutput = false;
  for (const arg of argv) {
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(HELP);
      process.exit(0);
    }
    if (arg === "--json") {
      jsonOutput = true;
      continue;
    }
    failArgs(`unknown flag "${arg}"`);
  }
  return { jsonOutput };
}

function sha256Buffer(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  return sha256Buffer(readFileSync(filePath));
}

function runCommand(cmd, args, env) {
  const isWin = process.platform === "win32";
  const bin = isWin && (cmd === "pnpm" || cmd === "npm") ? "cmd.exe" : cmd;
  const fullArgs = isWin && (cmd === "pnpm" || cmd === "npm") ? ["/d", "/s", "/c", cmd, ...args] : args;
  const res = spawnSync(bin, fullArgs, {
    cwd: repoRoot,
    env,
    encoding: "utf8",
  });
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${cmd} ${args.join(" ")}), exit ${res.status}:\n${res.stderr || res.stdout}`
    );
  }
  return res.stdout;
}

function clampMtimesRecursive(dirPath, epochSec) {
  if (!existsSync(dirPath)) return;
  const dt = new Date(epochSec * 1000);
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      clampMtimesRecursive(full, epochSec);
    }
    utimesSync(full, dt, dt);
  }
}

function parseTarManifest(tgzPath) {
  const tarBuf = gunzipSync(readFileSync(tgzPath));
  const entries = [];
  let offset = 0;
  let paxPath = null;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    const isZeroBlock = header.every((byte) => byte === 0);
    if (isZeroBlock) break;

    const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const rawPrefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const rawSize = header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
    const typeFlag = String.fromCharCode(header[156] || 48);
    const size = rawSize ? Number.parseInt(rawSize, 8) : 0;

    offset += 512;
    const data = tarBuf.subarray(offset, offset + size);
    offset += Math.ceil(size / 512) * 512;

    if (typeFlag === "x" || typeFlag === "g") {
      const paxText = data.toString("utf8");
      const match = paxText.match(/path=([^\n]+)/);
      if (match) paxPath = match[1];
      continue;
    }

    const fullPath = paxPath ?? (rawPrefix ? `${rawPrefix}/${rawName}` : rawName);
    paxPath = null;

    if (typeFlag === "0" || typeFlag === "\0" || typeFlag === "") {
      entries.push({
        path: fullPath,
        size,
        sha256: sha256Buffer(data),
      });
    }
  }

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return {
    fileCount: entries.length,
    manifestSha256: sha256Buffer(Buffer.from(JSON.stringify(entries), "utf8")),
    entries,
  };
}

function buildAndPackNpm(outDir, epochNum, env) {
  for (const pkg of NPM_PACKAGES) {
    rmSync(resolve(repoRoot, pkg.dir, "dist"), { recursive: true, force: true });
  }
  runCommand("pnpm", ["build"], env);
  for (const pkg of NPM_PACKAGES) {
    clampMtimesRecursive(resolve(repoRoot, pkg.dir, "dist"), epochNum);
  }

  const results = {};
  for (const pkg of NPM_PACKAGES) {
    const pkgOutDir = join(outDir, pkg.name.replace(/^@/, "").replace(/\//g, "__"));
    runCommand("pnpm", ["--filter", pkg.name, "pack", "--pack-destination", pkgOutDir], env);
    const tgzFiles = readdirSync(pkgOutDir)
      .filter((name) => name.endsWith(".tgz"))
      .sort();
    if (tgzFiles.length !== 1) {
      throw new Error(`Expected 1 .tgz for ${pkg.name}, found ${tgzFiles.length}`);
    }
    const tgzPath = join(pkgOutDir, tgzFiles[0]);
    const manifest = parseTarManifest(tgzPath);
    results[pkg.name] = {
      tarball: tgzFiles[0],
      tarballSha256: sha256File(tgzPath),
      manifestSha256: manifest.manifestSha256,
      fileCount: manifest.fileCount,
    };
  }
  return results;
}

function findPython() {
  const candidates =
    process.platform === "win32" ? ["python", "python3"] : ["python3", "python"];
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8" });
    if (!probe.error && probe.status === 0) {
      return candidate;
    }
  }
  throw new Error("No Python 3 interpreter found on PATH for python/evalvcr reproducibility check");
}

function verifyPythonReproducibility(epochNum, env) {
  const pythonBin = findPython();
  const pyScript = `
import gzip, hashlib, importlib.util, io, json, os, pathlib, subprocess, sys, tarfile, tempfile

repo_root = pathlib.Path(sys.argv[1])
epoch = int(sys.argv[2])
py_root = repo_root / "python" / "evalvcr"

def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def collect_source_files():
    files = []
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        p = py_root / name
        if p.is_file():
            files.append(p)
    src_root = py_root / "src"
    for p in sorted(src_root.rglob("*")):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            continue
        files.append(p)
    files.sort(key=lambda item: item.relative_to(py_root).as_posix())
    return files

def build_deterministic_tarball(dest: pathlib.Path) -> tuple[str, int]:
    files = collect_source_files()
    with dest.open("wb") as raw_fp:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fp, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for p in files:
                    rel = p.relative_to(py_root).as_posix()
                    data = p.read_bytes()
                    info = tarfile.TarInfo(name=f"evalvcr/{rel}")
                    info.size = len(data)
                    info.mtime = epoch
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tf.addfile(info, io.BytesIO(data))
    return sha256_file(dest), len(files)

with tempfile.TemporaryDirectory(prefix="evalvcr-py-repro-") as tmp:
    tmp_path = pathlib.Path(tmp)
    a1 = tmp_path / "run1.tar.gz"
    a2 = tmp_path / "run2.tar.gz"
    h1, count1 = build_deterministic_tarball(a1)
    h2, count2 = build_deterministic_tarball(a2)
    result = {
        "mode": "stdlib",
        "fileCount": count1,
        "archiveSha256Run1": h1,
        "archiveSha256Run2": h2,
        "ok": h1 == h2 and count1 == count2 and count1 > 0,
    }

    has_build = bool(importlib.util.find_spec("build")) and bool(importlib.util.find_spec("setuptools"))
    if has_build:
        d1 = tmp_path / "dist1"
        d2 = tmp_path / "dist2"
        d1.mkdir()
        d2.mkdir()
        sub_env = dict(os.environ)
        sub_env["SOURCE_DATE_EPOCH"] = str(epoch)
        r1 = subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(d1), str(py_root)], env=sub_env, capture_output=True, text=True)
        r2 = subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(d2), str(py_root)], env=sub_env, capture_output=True, text=True)
        if r1.returncode != 0 or r2.returncode != 0:
            result["ok"] = False
            result["pep517Error"] = (r1.stderr or r2.stderr).strip()
        else:
            f1 = {p.name: sha256_file(p) for p in sorted(d1.iterdir()) if p.is_file()}
            f2 = {p.name: sha256_file(p) for p in sorted(d2.iterdir()) if p.is_file()}
            result["mode"] = "pep517+stdlib"
            result["pep517Run1"] = f1
            result["pep517Run2"] = f2
            result["pep517Ok"] = f1 == f2 and len(f1) > 0
            result["ok"] = result["ok"] and result["pep517Ok"]

    print(json.dumps(result))
`;
  const res = spawnSync(pythonBin, ["-c", pyScript, repoRoot, String(epochNum)], {
    cwd: repoRoot,
    env,
    encoding: "utf8",
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`Python reproducibility check failed:\n${res.stderr || res.stdout}`);
  }
  return JSON.parse(res.stdout.trim());
}

function main() {
  const { jsonOutput } = parseArgs(process.argv.slice(2));
  const epochNum = Number(SOURCE_DATE_EPOCH);
  if (!Number.isInteger(epochNum) || epochNum < 0) {
    failArgs(`invalid SOURCE_DATE_EPOCH "${SOURCE_DATE_EPOCH}"`);
  }

  const env = {
    ...process.env,
    SOURCE_DATE_EPOCH: String(epochNum),
    TZ: "UTC",
  };

  const workDir = mkdtempSync(join(tmpdir(), "evalvcr-repro-"));
  try {
    const run1 = buildAndPackNpm(join(workDir, "run1"), epochNum, env);
    const run2 = buildAndPackNpm(join(workDir, "run2"), epochNum, env);

    const npmChecks = NPM_PACKAGES.map((pkg) => {
      const a = run1[pkg.name];
      const b = run2[pkg.name];
      const tarballMatch = a.tarballSha256 === b.tarballSha256;
      const manifestMatch = a.manifestSha256 === b.manifestSha256;
      return {
        package: pkg.name,
        tarball: a.tarball,
        fileCount: a.fileCount,
        tarballSha256: a.tarballSha256,
        manifestSha256: a.manifestSha256,
        tarballMatch,
        manifestMatch,
        ok: tarballMatch && manifestMatch && a.fileCount > 0,
      };
    });

    const pythonCheck = verifyPythonReproducibility(epochNum, env);
    const ok = npmChecks.every((c) => c.ok) && pythonCheck.ok === true;

    const report = {
      schemaVersion: "evalvcr.reproducible-build.v1",
      sourceDateEpoch: epochNum,
      ok,
      npm: npmChecks,
      python: pythonCheck,
    };

    if (jsonOutput) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      for (const c of npmChecks) {
        process.stdout.write(
          `${c.ok ? "PASS" : "FAIL"} npm ${c.package} (${c.fileCount} files, tgz=${c.tarballSha256.slice(0, 16)}..., manifest=${c.manifestSha256.slice(0, 16)}...)\n`
        );
      }
      process.stdout.write(
        `${pythonCheck.ok ? "PASS" : "FAIL"} python evalvcr [${pythonCheck.mode}] (${pythonCheck.fileCount} files, archive=${pythonCheck.archiveSha256Run1.slice(0, 16)}...)\n`
      );
      process.stdout.write(
        `evalvcr verify:reproducible (SOURCE_DATE_EPOCH=${epochNum}): ${ok ? "PASS" : "FAIL"}\n`
      );
    }

    if (!ok) {
      process.exit(1);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

main();
