#!/usr/bin/env node
/**
 * Airlock Core — Offline Release & Rollback Rehearsal Automation (NO PUBLISHING)
 *
 * Licensed under the Apache License, Version 2.0 (LICENSE).
 * Zero third-party runtime dependencies (Node.js 22+ built-ins only).
 *
 * STRICT SAFETY INVARIANTS:
 *   - NEVER runs `npm publish`, NEVER pushes to git remotes, NEVER creates GitHub releases.
 *   - NEVER accesses external networks (`npm_config_offline=true`).
 *   - Rejects `--publish` or any publish/push/registry flags with exit code 2.
 *   - Writes rehearsal outputs strictly outside the git repository (temp dir or external `--out-dir`).
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

const DEFAULT_FALLBACK_REF = "v0.1.0";
const DEFAULT_FALLBACK_SHA = "8ae902a5b23bf920dee258d37fb1675b8be5d8ed";
const MAX_PACK_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB

const CORE_PACKAGE_DIRS = [
  "packages/engine",
  "packages/evidence",
  "packages/authoring",
  "packages/snapshots",
];

const FORBIDDEN_PUBLISH_FLAGS = new Set([
  "--publish",
  "-p",
  "--push",
  "--tag-push",
  "--registry",
  "--otp",
  "--access",
  "--create-release",
  "--github-release",
  "publish",
]);

const FORBIDDEN_PACK_FILE_PATTERNS = [
  /(^|\/)\.local-keys(\/|$)/,
  /-keypair\.json$/,
  /\.keypair\.json$/,
  /(^|\/)id\.json$/,
  /(^|\/)\.env(\.|$)/,
  /\.pem$/,
  /\.key$/,
  /(^|\/)\.DS_Store$/,
  /(^|\/)\.git(\/|$)/,
  /(^|\/)node_modules(\/|$)/,
  /(^|\/)\.toolchains(\/|$)/,
  /(^|\/)test-ledger(\/|$)/,
  /(^|\/)browser-compiler\.wasm$/,
  /(^|\/)stdlib-verify-.*\.vfs$/,
];

function createOfflineEnv(npmCacheDir) {
  return {
    ...process.env,
    npm_config_offline: "true",
    npm_config_audit: "false",
    npm_config_fund: "false",
    npm_config_update_notifier: "false",
    npm_config_cache: npmCacheDir,
    GIT_TERMINAL_PROMPT: "0",
  };
}

function printHelp() {
  console.log(`Airlock Core — Offline Release & Rollback Rehearsal (NO PUBLISHING)

Usage:
  node scripts/rehearse-release.mjs [options]

Options:
  --out-dir <path>         Write rehearsal artifacts to an external directory outside git.
                           If omitted, uses a temporary directory and removes it on exit.
  --allow-dirty            Allow running with uncommitted local changes (flagged in report).
  --fallback-ref <ref>     Local git ref/tag for rollback rehearsal (default: ${DEFAULT_FALLBACK_REF}).
  --fallback-sha <sha>     Expected 40-char commit SHA for fallback ref
                           (default: ${DEFAULT_FALLBACK_SHA}).
  --target-version <ver>   Draft release version heading (default: root package.json version).
  --help, -h               Show this help text.

Safety:
  Publishing, pushing, and network access are strictly prohibited. Passing --publish
  or any publish/push/registry flag exits immediately with code 2.`);
}

function parseArgs(argv) {
  const opts = {
    outDir: null,
    allowDirty: false,
    fallbackRef: DEFAULT_FALLBACK_REF,
    fallbackSha: DEFAULT_FALLBACK_SHA,
    targetVersion: null,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const flagName = arg.includes("=") ? arg.slice(0, arg.indexOf("=")) : arg;

    if (
      FORBIDDEN_PUBLISH_FLAGS.has(flagName) ||
      /^--publish/i.test(flagName) ||
      /^--push/i.test(flagName) ||
      /^--registry/i.test(flagName)
    ) {
      console.error(
        `[BLOCKED] Publish/network flag "${arg}" is strictly prohibited. ` +
          `scripts/rehearse-release.mjs is offline-only and never publishes packages or pushes tags.`
      );
      process.exit(2);
    }

    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--allow-dirty") {
      opts.allowDirty = true;
    } else if (arg === "--out-dir") {
      opts.outDir = argv[++i];
      if (!opts.outDir) {
        throw new Error("--out-dir requires a path argument");
      }
    } else if (arg.startsWith("--out-dir=")) {
      opts.outDir = arg.slice("--out-dir=".length);
    } else if (arg === "--fallback-ref") {
      opts.fallbackRef = argv[++i];
      if (!opts.fallbackRef) {
        throw new Error("--fallback-ref requires a value");
      }
    } else if (arg.startsWith("--fallback-ref=")) {
      opts.fallbackRef = arg.slice("--fallback-ref=".length);
    } else if (arg === "--fallback-sha") {
      opts.fallbackSha = argv[++i];
      if (!opts.fallbackSha) {
        throw new Error("--fallback-sha requires a value");
      }
    } else if (arg.startsWith("--fallback-sha=")) {
      opts.fallbackSha = arg.slice("--fallback-sha=".length);
    } else if (arg === "--target-version") {
      opts.targetVersion = argv[++i];
      if (!opts.targetVersion) {
        throw new Error("--target-version requires a value");
      }
    } else if (arg.startsWith("--target-version=")) {
      opts.targetVersion = arg.slice("--target-version=".length);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

function sha256Buffer(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  return sha256Buffer(readFileSync(filePath));
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function isInsideRepo(candidatePath) {
  const absCandidate = resolve(candidatePath);
  const rel = relative(REPO_ROOT, absCandidate);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function runCmd(cmd, args, options = {}) {
  const { env, ...rest } = options;
  return execFileSync(cmd, args, {
    encoding: "utf8",
    env: env ?? process.env,
    maxBuffer: 20 * 1024 * 1024,
    ...rest,
  });
}

function countSha256SumsEntries(filePath) {
  const lines = readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
  return lines.length;
}

function buildCompatibilityMatrix({ rootPkg, gitCommit, fallbackRef, fallbackCommit }) {
  const enginePinsPath = join(REPO_ROOT, "packages/engine/pins.json");
  const modelsManifestPath = join(REPO_ROOT, "packages/engine/dist/models-manifest.json");
  const evidenceSchemaPath = join(
    REPO_ROOT,
    "packages/evidence/schemas/al9.evidence-bundle.v1.schema.json"
  );
  const authoringManifestPath = join(REPO_ROOT, "packages/authoring/dist/authoring-manifest.json");
  const snapshotManifestPath = join(
    REPO_ROOT,
    "packages/snapshots/dist/season-1-synthetic.manifest.json"
  );
  const merkleGoldenPath = join(REPO_ROOT, "packages/snapshots/fixtures/golden-merkle-v1.json");

  const enginePins = JSON.parse(readFileSync(enginePinsPath, "utf8"));
  const authoringManifest = JSON.parse(readFileSync(authoringManifestPath, "utf8"));

  const packages = CORE_PACKAGE_DIRS.map((relDir) => {
    const pkgJsonPath = join(REPO_ROOT, relDir, "package.json");
    const sumsPath = join(REPO_ROOT, relDir, "SHA256SUMS");
    const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
    const runtimeDependencyCount = Object.keys(pkg.dependencies ?? {}).length;
    const exportsCount = pkg.exports ? Object.keys(pkg.exports).length : 0;

    return {
      name: pkg.name,
      path: relDir,
      version: pkg.version,
      private: Boolean(pkg.private),
      license: pkg.license ?? "UNSPECIFIED",
      nodeEngine: pkg.engines?.node ?? "unspecified",
      runtimeDependencyCount,
      exportsCount,
      sha256SumsPath: `${relDir}/SHA256SUMS`,
      sha256SumsEntryCount: countSha256SumsEntries(sumsPath),
      sha256SumsSha256: sha256File(sumsPath),
    };
  }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const matrixCore = {
    schema: "al9.compatibility-matrix.v1",
    repository: {
      name: rootPkg.name,
      version: rootPkg.version,
      license: rootPkg.license,
      docsLicense: "CC-BY-4.0",
      gitCommit,
      fallbackRef,
      fallbackCommit,
    },
    runtimeRequirements: {
      node: rootPkg.engines?.node ?? ">=22.0.0",
      python: ">=3.9 (stdlib only, for Mode A oracle parity)",
    },
    pinnedToolchains: {
      blood: {
        releaseTag: enginePins.blood.releaseTag,
        commit: enginePins.blood.commit,
        versionString: enginePins.blood.versionString,
      },
      wasiSdk: {
        releaseTag: enginePins.wasiSdk.releaseTag,
        dirName: enginePins.wasiSdk.dirName,
        clangVersion: enginePins.wasiSdk.clangVersion,
        wasmLdVersion: enginePins.wasiSdk.wasmLdVersion,
      },
      verifyPackage: {
        name: enginePins.verifyPackage.name,
        version: enginePins.verifyPackage.version,
        lockHash: enginePins.verifyPackage.lockHash,
      },
    },
    formats: {
      "al9-engine-v1": {
        owner: "@al9/engine",
        pinsPath: "packages/engine/pins.json",
        pinsSha256: sha256File(enginePinsPath),
        manifestPath: "packages/engine/dist/models-manifest.json",
        manifestSha256: sha256File(modelsManifestPath),
      },
      "al9.evidence-bundle.v1": {
        owner: "@al9/evidence",
        schemaPath: "packages/evidence/schemas/al9.evidence-bundle.v1.schema.json",
        schemaSha256: sha256File(evidenceSchemaPath),
      },
      "al9.merkle.v1": {
        owner: "@airlock-nine/snapshots",
        manifestPath: "packages/snapshots/dist/season-1-synthetic.manifest.json",
        manifestSha256: sha256File(snapshotManifestPath),
        goldenVectorsPath: "packages/snapshots/fixtures/golden-merkle-v1.json",
        goldenVectorsSha256: sha256File(merkleGoldenPath),
      },
      AL9VFS1: {
        owner: "@al9/authoring",
        manifestPath: "packages/authoring/dist/authoring-manifest.json",
        manifestSha256: sha256File(authoringManifestPath),
        vfsSha256: authoringManifest.artifacts.vfsPack.sha256,
        totalFiles: authoringManifest.artifacts.vfsPack.totalFiles,
        tier2CacheName: authoringManifest.tier2Cache.cacheName,
      },
    },
    packages,
    plannedPackages: [
      {
        name: "@al9/cli",
        status: "planned",
        initialVersionPolicy: "0.1.0",
        targetFormats: ["al9-engine-v1", "al9.evidence-bundle.v1", "al9.merkle.v1"],
      },
      {
        name: "@al9/sdk",
        status: "planned",
        initialVersionPolicy: "0.1.0",
        targetFormats: ["al9-engine-v1", "al9.evidence-bundle.v1", "al9.merkle.v1", "AL9VFS1"],
      },
    ],
  };

  const matrixDigestSha256 = sha256Buffer(Buffer.from(canonicalJson(matrixCore), "utf8"));
  return {
    ...matrixCore,
    matrixDigestSha256,
  };
}

function inspectPackageTarballs(offlineEnv) {
  const results = [];
  let allPassed = true;

  for (const relDir of CORE_PACKAGE_DIRS) {
    const pkgDir = join(REPO_ROOT, relDir);
    const raw = runCmd("npm", ["pack", "--dry-run", "--json"], { cwd: pkgDir, env: offlineEnv });
    const parsed = JSON.parse(raw);
    const entry = Array.isArray(parsed) ? parsed[0] : parsed;
    const files = entry.files ?? [];

    const issues = [];
    let maxFileBytes = 0;

    if (files.length === 0) {
      issues.push("empty tarball file list");
    }

    for (const f of files) {
      if (f.size > maxFileBytes) maxFileBytes = f.size;
      if (f.size > MAX_PACK_FILE_BYTES) {
        issues.push(`oversized file: ${f.path} (${f.size} bytes > ${MAX_PACK_FILE_BYTES})`);
      }
      if (FORBIDDEN_PACK_FILE_PATTERNS.some((re) => re.test(f.path))) {
        issues.push(`forbidden packed file: ${f.path}`);
      }
    }

    const passed = issues.length === 0;
    if (!passed) allPassed = false;

    results.push({
      package: entry.name,
      path: relDir,
      version: entry.version,
      filename: entry.filename,
      entryCount: entry.entryCount ?? files.length,
      packedSizeBytes: entry.size,
      unpackedSizeBytes: entry.unpackedSize,
      maxFileBytes,
      integrity: entry.integrity,
      passed,
      issues,
    });
  }

  return { allPassed, results };
}

function renderReleaseNotes({ targetVersion, matrix, packSummary }) {
  const pkgRows = matrix.packages
    .map(
      (p) =>
        `| \`${p.name}\` | \`${p.version}\` | \`${p.nodeEngine}\` | \`${p.runtimeDependencyCount}\` | \`${p.sha256SumsEntryCount}\` | \`${p.sha256SumsSha256.slice(0, 16)}...\` |`
    )
    .join("\n");

  const packRows = packSummary.results
    .map(
      (r) =>
        `| \`${r.package}\` | \`${r.filename}\` | \`${r.entryCount}\` | \`${r.packedSizeBytes}\` | \`${r.unpackedSizeBytes}\` | \`${r.passed ? "PASS" : "FAIL"}\` |`
    )
    .join("\n");

  return `# Airlock Core v${targetVersion} — Release Notes (Offline Rehearsal Draft)

> Generated offline by \`scripts/rehearse-release.mjs\`. **NO PUBLISHING PERFORMED.**

- **Repository Commit:** \`${matrix.repository.gitCommit}\`
- **Known-Good Fallback:** \`${matrix.repository.fallbackRef}\` (\`${matrix.repository.fallbackCommit}\`)
- **Compatibility Matrix Digest (SHA-256):** \`${matrix.matrixDigestSha256}\`
- **Runtime Requirements:** Node.js \`${matrix.runtimeRequirements.node}\`, Python \`${matrix.runtimeRequirements.python}\`
- **Pinned Toolchains:** Blood \`${matrix.pinnedToolchains.blood.releaseTag}\` (\`${matrix.pinnedToolchains.blood.commit.slice(0, 12)}\`), \`${matrix.pinnedToolchains.wasiSdk.dirName}\`, \`pkg/verify ${matrix.pinnedToolchains.verifyPackage.version}\`

---

## Package Versions & \`SHA256SUMS\` Integrity

| Package | Version | Node Engine | Runtime Deps | \`SHA256SUMS\` Entries | \`SHA256SUMS\` SHA-256 |
|---|---|---|---:|---:|---|
${pkgRows}

## Format & Protocol Compatibility

- **\`al9-engine-v1\`** (\`@al9/engine\`): \`models-manifest.json\` SHA-256 \`${matrix.formats["al9-engine-v1"].manifestSha256}\`
- **\`al9.evidence-bundle.v1\`** (\`@al9/evidence\`): schema SHA-256 \`${matrix.formats["al9.evidence-bundle.v1"].schemaSha256}\`
- **\`al9.merkle.v1\`** (\`@airlock-nine/snapshots\`): manifest SHA-256 \`${matrix.formats["al9.merkle.v1"].manifestSha256}\`
- **\`AL9VFS1\`** (\`@al9/authoring\`): manifest SHA-256 \`${matrix.formats.AL9VFS1.manifestSha256}\`, VFS SHA-256 \`${matrix.formats.AL9VFS1.vfsSha256}\`

## Offline Tarball Dry-Run Summary

| Package | Tarball Filename | Entries | Packed Bytes | Unpacked Bytes | Hygiene Gate |
|---|---|---:|---:|---:|---|
${packRows}

## Breaking Changes & Migration

- **Breaking Changes:** None in this rehearsal candidate. (Policy: zero breaking changes without migration guidance; see \`MIGRATION-AND-ROLLBACK.md\`.)

## Scientific Integrity & Safety Attestations

- Non-false-pass invariants preserved (\`PASS\`, \`FAIL\`, \`INCONCLUSIVE\`, \`CANCELLED\`, \`ERROR\`, \`COMPILE_ERROR\`).
- Mode A (\`@al9/engine\`) and Mode B (\`@al9/authoring\`) metrics and execution contexts remain strictly separated.
- Experimental Solana programs remain scoped to Devnet/Localnet only (\`audited: false\`, \`mainnetAuthorized: false\`).

## Offline Verification

\`\`\`bash
npm run validate:artifacts
npm run test:release
\`\`\`
`;
}

function renderMigrationAndRollback({ targetVersion, matrix }) {
  const ref = matrix.repository.fallbackRef;
  const sha = matrix.repository.fallbackCommit;
  const cacheName = matrix.formats.AL9VFS1.tier2CacheName;

  return `# Airlock Core v${targetVersion} — Migration & Rollback Checklist

> Generated offline by \`scripts/rehearse-release.mjs\`. **NO PUBLISHING PERFORMED.**

- **Candidate Commit:** \`${matrix.repository.gitCommit}\`
- **Verified Fallback Baseline:** \`${ref}\` (\`${sha}\`)
- **Compatibility Matrix Digest:** \`${matrix.matrixDigestSha256}\`

---

## 1. Breaking-Change & Migration Gate

- [x] Zero breaking changes to \`al9-engine-v1\`, \`al9.evidence-bundle.v1\`, \`al9.merkle.v1\`, or \`AL9VFS1\`.
- [x] Zero third-party runtime dependencies across all 4 core packages.
- [x] Existing \`al9.evidence-bundle.v1\` bundles remain verifiable via \`@al9/evidence\`.
- [ ] *(If a future PR introduces a breaking change)* Document impact summary, before/after migration examples, replay impact, and rollback triggers before tagging.

---

## 2. Consumer Rollback Procedure (Pinned to \`${ref}\`)

\`\`\`bash
# 1. Verify fallback tag resolves to the known-good commit SHA
git fetch --tags origin
test "$(git rev-parse ${ref}^{commit})" = "${sha}"

# 2. Check out the pinned fallback release
git checkout -b rollback/${ref} ${sha}

# 3. Run full offline artifact validation
npm run validate:artifacts
\`\`\`

---

## 3. Maintainer Non-Destructive Revert on \`main\`

\`\`\`bash
git checkout -b revert/restore-${ref} main
git revert -m 1 <bad-merge-sha> --no-edit
npm run validate:artifacts
git commit -s --amend --no-edit
\`\`\`

---

## 4. Mode B Browser Cache Invalidation

Mode B Tier-2 Cache Storage keys include the short SHA-256 prefix of \`browser-compiler.wasm\` (current manifest cache key: \`${cacheName}\`). Rolling back \`packages/authoring/dist/authoring-manifest.json\` isolates the cache namespace automatically; hosts should also purge stale \`al9-authoring-tier2-*\` Cache Storage entries if downgrading a locally built Mode B binary.
`;
}

function runRollbackRehearsal({ fallbackRef, expectedFallbackSha, offlineEnv }) {
  const resolvedSha = runCmd("git", ["rev-parse", `${fallbackRef}^{commit}`], {
    cwd: REPO_ROOT,
    env: offlineEnv,
  }).trim();

  if (expectedFallbackSha && resolvedSha !== expectedFallbackSha) {
    return {
      passed: false,
      ref: fallbackRef,
      expectedCommit: expectedFallbackSha,
      verifiedHeadCommit: resolvedSha,
      validationPassed: false,
      detail: `Fallback ref ${fallbackRef} resolved to ${resolvedSha}, expected ${expectedFallbackSha}`,
    };
  }

  const rollbackDir = mkdtempSync(join(tmpdir(), "airlock-core-rollback-"));
  try {
    // Strictly offline local clone from current repo object store (no network)
    runCmd("git", ["clone", "--local", "--no-checkout", "--quiet", REPO_ROOT, rollbackDir], {
      env: offlineEnv,
    });
    runCmd("git", ["checkout", "--detach", "--quiet", resolvedSha], {
      cwd: rollbackDir,
      env: offlineEnv,
    });

    const headSha = runCmd("git", ["rev-parse", "HEAD"], {
      cwd: rollbackDir,
      env: offlineEnv,
    }).trim();
    if (headSha !== resolvedSha) {
      return {
        passed: false,
        ref: fallbackRef,
        expectedCommit: expectedFallbackSha || resolvedSha,
        verifiedHeadCommit: headSha,
        validationPassed: false,
        detail: `Rollback checkout HEAD mismatch: got ${headSha}, expected ${resolvedSha}`,
      };
    }

    runCmd("npm", ["run", "validate:artifacts"], {
      cwd: rollbackDir,
      env: offlineEnv,
      stdio: "pipe",
    });

    return {
      passed: true,
      ref: fallbackRef,
      expectedCommit: expectedFallbackSha || resolvedSha,
      verifiedHeadCommit: headSha,
      validationPassed: true,
      detail: `Clean isolated checkout of ${fallbackRef} (${headSha}) passed npm run validate:artifacts offline`,
    };
  } catch (err) {
    return {
      passed: false,
      ref: fallbackRef,
      expectedCommit: expectedFallbackSha || resolvedSha,
      verifiedHeadCommit: resolvedSha,
      validationPassed: false,
      detail: `Rollback validation failed: ${err.message}`,
    };
  } finally {
    rmSync(rollbackDir, { recursive: true, force: true });
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.outDir && isInsideRepo(opts.outDir)) {
    console.error(
      `[FAIL] --out-dir must be outside the git repository to avoid polluting tracked files: ${opts.outDir}`
    );
    process.exit(1);
  }

  const tempStaging = opts.outDir === null;
  const outDir = tempStaging
    ? mkdtempSync(join(tmpdir(), "airlock-core-rehearsal-"))
    : resolve(opts.outDir);
  const npmCacheDir = mkdtempSync(join(tmpdir(), "airlock-core-npm-cache-"));
  const offlineEnv = createOfflineEnv(npmCacheDir);

  mkdirSync(outDir, { recursive: true });

  const gates = [];
  const recordGate = (id, name, passed, detail) => {
    gates.push({ id, name, passed, detail });
    const tag = passed ? "PASS" : "FAIL";
    console.log(`  [${tag}] ${name} — ${detail}`);
  };

  console.log("=== Airlock Core — Offline Release & Rollback Rehearsal (NO PUBLISHING) ===");

  try {
    // Gate 1: Explicit no-publish / offline policy
    recordGate(
      "no_publish_policy",
      "Offline & no-publish guard",
      true,
      "publishAttempted=false, networkUsed=false"
    );

    // Gather git metadata
    const gitCommit = runCmd("git", ["rev-parse", "HEAD"], {
      cwd: REPO_ROOT,
      env: offlineEnv,
    }).trim();
    const gitBranch = runCmd("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
      cwd: REPO_ROOT,
      env: offlineEnv,
    }).trim();
    const porcelain = runCmd("git", ["status", "--porcelain"], {
      cwd: REPO_ROOT,
      env: offlineEnv,
    }).trim();
    const workingTreeClean = porcelain.length === 0;

    // Gate 2: Clean git working tree
    const cleanTreeGatePassed = workingTreeClean || opts.allowDirty;
    recordGate(
      "clean_git_tree",
      "Git working tree check",
      cleanTreeGatePassed,
      workingTreeClean
        ? `Clean tree at ${gitBranch} (${gitCommit.slice(0, 12)})`
        : opts.allowDirty
          ? `Dirty working tree explicitly allowed via --allow-dirty (${porcelain.split("\n").length} modified/untracked path(s))`
          : `Dirty working tree (${porcelain.split("\n").length} modified/untracked path(s)); commit or pass --allow-dirty`
    );

    // Gate 3: Offline artifact validation
    let validatePassed = false;
    let validateDetail = "";
    try {
      runCmd("npm", ["run", "validate:artifacts"], {
        cwd: REPO_ROOT,
        env: offlineEnv,
        stdio: "pipe",
      });
      validatePassed = true;
      validateDetail = "npm run validate:artifacts exited 0 (hygiene, SHA256SUMS, all offline suites, CLI demos)";
    } catch (err) {
      validatePassed = false;
      validateDetail = `npm run validate:artifacts failed: ${err.message}`;
    }
    recordGate("validate_artifacts", "Offline artifact validation", validatePassed, validateDetail);

    // Gate 4: Compatibility matrix generation & zero-dep verification
    const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8"));
    const targetVersion = opts.targetVersion ?? rootPkg.version;
    const fallbackCommit = runCmd("git", ["rev-parse", `${opts.fallbackRef}^{commit}`], {
      cwd: REPO_ROOT,
      env: offlineEnv,
    }).trim();

    const matrix = buildCompatibilityMatrix({
      rootPkg,
      gitCommit,
      fallbackRef: opts.fallbackRef,
      fallbackCommit,
    });

    const nonzeroDeps = matrix.packages.filter((p) => p.runtimeDependencyCount > 0);
    const matrixPassed = nonzeroDeps.length === 0 && matrix.packages.length === 4;
    recordGate(
      "compatibility_matrix",
      "Deterministic compatibility matrix",
      matrixPassed,
      matrixPassed
        ? `4 core packages, 0 runtime deps, 4 versioned formats, digest=${matrix.matrixDigestSha256.slice(0, 16)}...`
        : `Unexpected runtime dependencies in: ${nonzeroDeps.map((p) => p.name).join(", ")}`
    );

    // Gate 5: Offline npm pack --dry-run inspection
    const packSummary = inspectPackageTarballs(offlineEnv);
    recordGate(
      "offline_pack_dry_run",
      "Offline tarball dry-run hygiene",
      packSummary.allPassed,
      packSummary.allPassed
        ? `${packSummary.results.length} packages packed cleanly (dry-run); 0 secrets, 0 oversized binaries`
        : `Pack issues: ${packSummary.results
            .filter((r) => !r.passed)
            .map((r) => `${r.package}: ${r.issues.join("; ")}`)
            .join(" | ")}`
    );

    // Gate 6: Write deterministic matrix, release notes draft, and migration/rollback checklist
    const matrixPath = join(outDir, "compatibility-matrix.json");
    const releaseNotesPath = join(outDir, "RELEASE-NOTES.md");
    const migrationPath = join(outDir, "MIGRATION-AND-ROLLBACK.md");
    const reportPath = join(outDir, "rehearsal-report.json");

    writeFileSync(matrixPath, `${JSON.stringify(matrix, null, 2)}\n`, "utf8");
    writeFileSync(
      releaseNotesPath,
      renderReleaseNotes({ targetVersion, matrix, packSummary }),
      "utf8"
    );
    writeFileSync(migrationPath, renderMigrationAndRollback({ targetVersion, matrix }), "utf8");

    const artifactsExist =
      existsSync(matrixPath) && existsSync(releaseNotesPath) && existsSync(migrationPath);
    recordGate(
      "release_artifacts_generated",
      "Release draft artifacts generated",
      artifactsExist,
      "compatibility-matrix.json, RELEASE-NOTES.md, MIGRATION-AND-ROLLBACK.md"
    );

    // Gate 7: Automated rollback rehearsal against fallback baseline
    const rollback = runRollbackRehearsal({
      fallbackRef: opts.fallbackRef,
      expectedFallbackSha: opts.fallbackSha,
      offlineEnv,
    });
    recordGate("rollback_rehearsal", "Automated rollback rehearsal", rollback.passed, rollback.detail);

    const overallPassed = gates.every((g) => g.passed);

    const report = {
      schema: "al9.release-rehearsal-report.v1",
      publishAttempted: false,
      networkUsed: false,
      overallPassed,
      targetVersion,
      repository: {
        name: rootPkg.name,
        commit: gitCommit,
        branch: gitBranch,
        workingTreeClean,
        allowDirty: opts.allowDirty,
      },
      fallback: {
        ref: rollback.ref,
        expectedCommit: rollback.expectedCommit,
        verifiedHeadCommit: rollback.verifiedHeadCommit,
        validationPassed: rollback.validationPassed,
      },
      matrixDigestSha256: matrix.matrixDigestSha256,
      gates,
      packages: packSummary.results,
      artifacts: [
        "compatibility-matrix.json",
        "RELEASE-NOTES.md",
        "MIGRATION-AND-ROLLBACK.md",
        "rehearsal-report.json",
      ],
    };

    writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");

    const passedCount = gates.filter((g) => g.passed).length;
    console.log(`\nRehearsal summary: ${passedCount}/${gates.length} gates passed.`);
    console.log(
      `publishAttempted=${report.publishAttempted} networkUsed=${report.networkUsed} matrixDigest=${matrix.matrixDigestSha256}`
    );
    if (!tempStaging) {
      console.log(`Artifacts written to: ${outDir}`);
    }

    if (!overallPassed) {
      process.exit(1);
    }
  } finally {
    rmSync(npmCacheDir, { recursive: true, force: true });
    if (tempStaging) {
      rmSync(outDir, { recursive: true, force: true });
    }
  }
}

try {
  main();
} catch (err) {
  console.error(`[ERROR] ${err.message}`);
  process.exit(1);
}
