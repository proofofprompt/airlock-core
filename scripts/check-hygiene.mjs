#!/usr/bin/env node
/**
 * Airlock Core — Repository Hygiene & Public-Release Boundary Check
 *
 * Enforces:
 *   1. Zero private internal references (AN-R01, AN-R02, AN-00, apps/studio, tils-airlock, etc.)
 *   2. Zero secret/keypair files or embedded private-key material
 *   3. No tracked or non-ignored files exceeding 10 MiB (10,485,760 bytes)
 *   4. Required legal and governance files present
 *   5. Experimental Solana & snapshot manifests enforce audited=false, mainnetAuthorized=false, non-mainnet cluster
 */

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

let checks = 0;
let failures = 0;

function pass(label, detail = "") {
  checks += 1;
  console.log(`  [PASS] ${label}${detail ? ` — ${detail}` : ""}`);
}

function fail(label, detail = "") {
  checks += 1;
  failures += 1;
  console.error(`  [FAIL] ${label}${detail ? ` — ${detail}` : ""}`);
}

console.log("=== Airlock Core Repository Hygiene Check ===");

// ---------------------------------------------------------------------------
// 1. Required Legal & Governance Files
// ---------------------------------------------------------------------------
const requiredRootFiles = [
  "LICENSE",
  "LICENSE-DOCS",
  "NOTICE",
  "THIRD-PARTY-NOTICES.txt",
  "TRADEMARK.md",
  "README.md",
  "CONTRIBUTING.md",
  "CODE_OF_CONDUCT.md",
  "SECURITY.md",
  "CHANGELOG.md",
];

const missingLegal = requiredRootFiles.filter((f) => !existsSync(resolve(REPO_ROOT, f)));
if (missingLegal.length === 0) {
  pass("Required legal & governance files", `${requiredRootFiles.length} required files present`);
} else {
  fail("Required legal & governance files", `Missing: ${missingLegal.join(", ")}`);
}

// ---------------------------------------------------------------------------
// 2. Walk Repository Files (excluding .git, node_modules, target, .toolchains)
// ---------------------------------------------------------------------------
const SKIP_DIRS = new Set([".git", "node_modules", "target", ".anchor", ".toolchains", "test-ledger"]);
const IGNORED_LARGE_RELPATHS = new Set([
  "packages/authoring/dist/browser-compiler.wasm",
  "packages/authoring/dist/stdlib-verify-v0.0.24.vfs",
]);

const allFiles = [];
function walk(dir) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full);
    } else if (st.isFile()) {
      allFiles.push({ full, rel: relative(REPO_ROOT, full).replace(/\\/g, "/"), size: st.size });
    }
  }
}
walk(REPO_ROOT);

// ---------------------------------------------------------------------------
// 3. Forbidden Secret / Keypair Filenames & File-Size Cap (<= 10 MiB)
// ---------------------------------------------------------------------------
const forbiddenFilePatterns = [
  /(^|\/)\.local-keys(\/|$)/,
  /-keypair\.json$/,
  /\.keypair\.json$/,
  /(^|\/)id\.json$/,
  /(^|\/)\.env(\.|$)/,
  /\.pem$/,
  /\.key$/,
];

const badFiles = allFiles.filter((f) => forbiddenFilePatterns.some((re) => re.test(f.rel)));
if (badFiles.length === 0) {
  pass("Secret/keypair filename hygiene", `${allFiles.length} files scanned; 0 forbidden files`);
} else {
  fail("Secret/keypair filename hygiene", `Forbidden files found: ${badFiles.map((f) => f.rel).join(", ")}`);
}

const MAX_BYTES = 10485760; // 10 MiB
const oversized = allFiles.filter((f) => f.size > MAX_BYTES && !IGNORED_LARGE_RELPATHS.has(f.rel));
if (oversized.length === 0) {
  pass("File size hygiene (<= 10 MiB)", "All publishable files within 10 MiB cap");
} else {
  fail(
    "File size hygiene (<= 10 MiB)",
    `Oversized files: ${oversized.map((f) => `${f.rel} (${f.size} B)`).join(", ")}`
  );
}

// Also verify large ignored binaries are NOT git-tracked
try {
  const trackedRaw = execFileSync("git", ["ls-files"], { cwd: REPO_ROOT, encoding: "utf8" });
  const trackedSet = new Set(trackedRaw.split("\n").filter(Boolean));
  const badTrackedLarge = [...IGNORED_LARGE_RELPATHS].filter((p) => trackedSet.has(p));
  if (badTrackedLarge.length === 0) {
    pass("Large Mode B binaries not git-tracked", "0 oversized authoring binaries tracked");
  } else {
    fail("Large Mode B binaries not git-tracked", `Tracked oversized binaries: ${badTrackedLarge.join(", ")}`);
  }
} catch {
  // Non-fatal if git metadata is unavailable
}

// ---------------------------------------------------------------------------
// 4. Content Scan: Secrets & Private Internal AL9 References
// ---------------------------------------------------------------------------
const TEXT_EXT_RE = /\.(md|txt|json|js|mjs|cjs|sh|yml|yaml|toml|rs|blood|py)$/i;
const pemRe = /-----BEGIN (RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/;
const keypairArrRe = /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/;

// Exclude this script itself from private-reference pattern matching
const SELF_REL = "scripts/check-hygiene.mjs";
const privateRefPatterns = [
  { name: "AN-R01", re: /\bAN-R01\b/ },
  { name: "AN-R02", re: /\bAN-R02\b/ },
  { name: "AN-00", re: /\bAN-00\b/ },
  { name: "AL9-PUB-001", re: /\bAL9-PUB-001\b/i },
  { name: "ENG-BLK-", re: /\bENG-BLK-\d+/ },
  { name: "R2-E6-", re: /\bR2-E6-\d+/ },
  { name: "SPEC.md", re: /\bSPEC\.md\b/ },
  { name: "apps/studio", re: /apps\/studio/ },
  { name: "tils-airlock", re: /tils-airlock/ },
  { name: "hardcoded /Users/ path", re: /\/Users\/[A-Za-z0-9._-]+\// },
  { name: "hardcoded /home/ path", re: /\/home\/[A-Za-z0-9._-]+\// },
];

// Immutable wire-ABI / legacy compatibility fixture tokens that are cryptographically hashed
// or required for backwards-compatible import verification (never whole-file skips except the
// hashed legacy v0 JSON fixture whose RFC 8785 digest is verified by test/run-tests.mjs).
const HASHED_LEGACY_FIXTURES = new Set([
  "packages/evidence/test/fixtures/m0-unguarded.blood.json",
  "packages/authoring/source/browser-compiler/main.blood",
]);

const secretHits = [];
const privateRefHits = [];

for (const f of allFiles) {
  if (!TEXT_EXT_RE.test(f.rel) && !requiredRootFiles.includes(f.rel)) continue;
  if (f.size > 2 * 1024 * 1024) continue;
  const text = readFileSync(f.full, "utf8");
  if (pemRe.test(text) || keypairArrRe.test(text)) {
    secretHits.push(f.rel);
  }
  if (f.rel === SELF_REL) continue;
  for (const pat of privateRefPatterns) {
    // Only exempt AN-R01 / AN-R02 inside the two cryptographically-pinned legacy/ABI files
    if (HASHED_LEGACY_FIXTURES.has(f.rel) && (pat.name === "AN-R01" || pat.name === "AN-R02")) {
      continue;
    }
    if (pat.re.test(text)) {
      privateRefHits.push(`${f.rel} (${pat.name})`);
    }
  }
}

if (secretHits.length === 0) {
  pass("Secret/private-key content scan", "0 PEM keys or 64-byte keypair arrays detected");
} else {
  fail("Secret/private-key content scan", `Potential secret material in: ${secretHits.join(", ")}`);
}

if (privateRefHits.length === 0) {
  pass("Private internal reference scan", "0 private AL9/Studio/research references detected");
} else {
  fail("Private internal reference scan", `Found private references:\n    ${privateRefHits.join("\n    ")}`);
}

// ---------------------------------------------------------------------------
// 5. Experimental Solana & Snapshot Manifest Safety Guards
// ---------------------------------------------------------------------------
const manifestPaths = [
  "solana/manifests/devnet-registry.json",
  "solana/manifests/devnet-drop.json",
  "solana/manifests/localnet-registry.json",
  "solana/manifests/localnet-drop.json",
  "packages/snapshots/dist/season-1-synthetic.manifest.json",
];

let manifestsChecked = 0;
let manifestErrors = [];

for (const rel of manifestPaths) {
  const full = resolve(REPO_ROOT, rel);
  if (!existsSync(full)) continue;
  manifestsChecked += 1;
  try {
    const obj = JSON.parse(readFileSync(full, "utf8"));
    if (obj.cluster === "mainnet-beta" || obj.cluster === "mainnet") {
      manifestErrors.push(`${rel}: forbidden mainnet cluster (${obj.cluster})`);
    }
    if (obj.audited !== undefined && obj.audited !== false) {
      manifestErrors.push(`${rel}: audited must be false`);
    }
    if (obj.mainnetAuthorized !== undefined && obj.mainnetAuthorized !== false) {
      manifestErrors.push(`${rel}: mainnetAuthorized must be false`);
    }
  } catch (err) {
    manifestErrors.push(`${rel}: invalid JSON (${err.message})`);
  }
}

if (manifestErrors.length === 0) {
  pass("Manifest safety flags", `${manifestsChecked} manifest(s) verified (audited=false, non-mainnet)`);
} else {
  fail("Manifest safety flags", manifestErrors.join("; "));
}

console.log(`\nHygiene summary: ${checks - failures}/${checks} checks passed.`);
if (failures > 0) {
  process.exit(1);
}
