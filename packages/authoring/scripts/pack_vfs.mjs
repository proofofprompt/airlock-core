#!/usr/bin/env node
/**
 * Reproducible AL9VFS1 Virtual Filesystem Pack Builder & Inspector.
 *
 * Packs all 387 unmodified Blood v0.0.24 `std` files + 17 unmodified
 * `pkg/verify 0.1.0` files (404 files total) into a deterministic binary pack
 * consumed by `browser-compiler.wasm` (`blood_browser_compile_eval_vfs_budget`).
 *
 * Strictly relative paths; defaults upstream source resolution to
 * `${AIRLOCK_TOOLCHAIN_CACHE:-${TMPDIR:-/tmp}/airlock-core-toolchains}/upstream-blood-v0.0.24` (outside Git).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_DIR = path.resolve(SCRIPT_DIR, "..");

const DEFAULT_CACHE_ROOT =
  process.env.AIRLOCK_TOOLCHAIN_CACHE ||
  path.join(process.env.TMPDIR || os.tmpdir(), "airlock-core-toolchains");

function resolveUpstreamDir(explicitDir) {
  if (explicitDir) return path.resolve(explicitDir);
  const envDir = process.env.AL9_BLOOD_UPSTREAM_DIR;
  if (envDir) return path.resolve(envDir);
  const cacheCandidate = path.join(DEFAULT_CACHE_ROOT, "upstream-blood-v0.0.24");
  if (fs.existsSync(path.join(cacheCandidate, "std"))) {
    return cacheCandidate;
  }
  return cacheCandidate;
}

export function walkBlood(dir, root) {
  let out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      out = out.concat(walkBlood(full, root));
    } else if (
      ent.name.endsWith(".blood") &&
      !ent.name.endsWith("_tests.blood") &&
      !ent.name.endsWith("_spec.blood") &&
      ent.name !== "package.blood"
    ) {
      out.push(path.relative(root, full).split(path.sep).join("/"));
    }
  }
  return out.sort();
}

export function classifyStdBatch(relPath) {
  if (relPath.startsWith("std/ws/")) return "ws";
  if (
    relPath.startsWith("std/sim/") ||
    relPath === "std/test.blood" ||
    relPath.startsWith("std/test/") ||
    relPath === "std/tape/shrink.blood" ||
    relPath.startsWith("std/cli/testing/") ||
    relPath === "std/perf/epoch_lock.blood" ||
    relPath === "std/perf/paired.blood" ||
    relPath === "std/perf/stats.blood"
  ) {
    return "testing";
  }
  return "std";
}

export function encodeVfsPack(entries) {
  const chunks = [];
  const header = Buffer.alloc(12);
  header.write("AL9VFS1\0", 0, 8, "ascii");
  header.writeUInt32LE(entries.length, 8);
  chunks.push(header);
  for (const e of entries) {
    const pBuf = Buffer.from(e.path, "utf8");
    const bBuf = Buffer.from(e.batch, "utf8");
    const tBuf = Buffer.from(e.text, "utf8");
    const meta = Buffer.alloc(1 + 4);
    meta.writeUInt8(e.pkg_kind, 0);
    meta.writeUInt32LE(pBuf.length, 1);
    chunks.push(meta, pBuf);
    const bl = Buffer.alloc(4);
    bl.writeUInt32LE(bBuf.length, 0);
    chunks.push(bl, bBuf);
    const tl = Buffer.alloc(4);
    tl.writeUInt32LE(tBuf.length, 0);
    chunks.push(tl, tBuf);
  }
  return Buffer.concat(chunks);
}

export function decodeVfsPack(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  if (buf.length < 12) {
    throw new Error("AL9VFS1 pack too short");
  }
  const magic = buf.subarray(0, 8).toString("ascii");
  if (magic !== "AL9VFS1\0") {
    throw new Error(`Invalid AL9VFS1 magic: ${JSON.stringify(magic)}`);
  }
  const count = buf.readUInt32LE(8);
  let pos = 12;
  const entries = [];
  for (let i = 0; i < count; i += 1) {
    const pkg_kind = buf.readUInt8(pos);
    pos += 1;
    const pLen = buf.readUInt32LE(pos);
    pos += 4;
    const pStr = buf.subarray(pos, pos + pLen).toString("utf8");
    pos += pLen;
    const bLen = buf.readUInt32LE(pos);
    pos += 4;
    const bStr = buf.subarray(pos, pos + bLen).toString("utf8");
    pos += bLen;
    const tLen = buf.readUInt32LE(pos);
    pos += 4;
    const tStr = buf.subarray(pos, pos + tLen).toString("utf8");
    pos += tLen;
    entries.push({ pkg_kind, path: pStr, batch: bStr, text: tStr });
  }
  if (pos !== buf.length) {
    throw new Error(`Trailing bytes in AL9VFS1 pack: pos=${pos}, len=${buf.length}`);
  }
  return entries;
}

const IS_MAIN = path.resolve(process.argv[1] || "") === fileURLToPath(import.meta.url);
if (IS_MAIN) {
  const args = process.argv.slice(2);
  let mode = "full";
  let outPath = path.join(PKG_DIR, "dist", "stdlib-verify-v0.0.24.vfs");
  let upstreamArg = null;
  let inspectPath = null;

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--mode") mode = args[++i];
    else if (args[i] === "--out") outPath = path.resolve(args[++i]);
    else if (args[i] === "--upstream") upstreamArg = args[++i];
    else if (args[i] === "--inspect") inspectPath = path.resolve(args[++i]);
  }

  if (inspectPath) {
    const raw = fs.readFileSync(inspectPath);
    const entries = decodeVfsPack(raw);
    const stdCount = entries.filter((e) => e.pkg_kind === 0).length;
    const verifyCount = entries.filter((e) => e.pkg_kind === 1).length;
    const customCount = entries.filter((e) => e.pkg_kind === 2).length;
    const sha = crypto.createHash("sha256").update(raw).digest("hex");
    console.log(
      JSON.stringify(
        {
          file: inspectPath,
          total_files: entries.length,
          std_files: stdCount,
          verify_files: verifyCount,
          custom_files: customCount,
          raw_bytes: raw.length,
          sha256: sha,
        },
        null,
        2
      )
    );
    process.exit(0);
  }

  const upstreamDir = resolveUpstreamDir(upstreamArg);
  if (!fs.existsSync(path.join(upstreamDir, "std"))) {
    console.error(`Upstream Blood v0.0.24 source tree not found at: ${upstreamDir}`);
    process.exit(1);
  }

  const entries = [];
  let stdCount = 0;
  let verifyCount = 0;

  if (mode === "full" || mode === "std-only") {
    const stdFiles = walkBlood(path.join(upstreamDir, "std"), upstreamDir);
    stdCount = stdFiles.length;
    for (const rel of stdFiles) {
      entries.push({
        pkg_kind: 0,
        path: rel,
        batch: classifyStdBatch(rel),
        text: fs.readFileSync(path.join(upstreamDir, rel), "utf8"),
      });
    }
  }
  if (mode === "full") {
    const verifyFiles = walkBlood(path.join(upstreamDir, "pkg", "verify"), upstreamDir);
    verifyCount = verifyFiles.length;
    for (const rel of verifyFiles) {
      entries.push({
        pkg_kind: 1,
        path: rel,
        batch: "verify",
        text: fs.readFileSync(path.join(upstreamDir, rel), "utf8"),
      });
    }
  }

  const buf = encodeVfsPack(entries);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, buf);
  const gz = zlib.gzipSync(buf, { level: 9 });
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  console.log(
    JSON.stringify(
      {
        mode,
        upstream: upstreamDir,
        total_files: entries.length,
        std_files: stdCount,
        verify_files: verifyCount,
        raw_bytes: buf.length,
        gzip9_bytes: gz.length,
        sha256: sha,
        out: outPath,
      },
      null,
      2
    )
  );
}
