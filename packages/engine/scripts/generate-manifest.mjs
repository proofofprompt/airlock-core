#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { canonicalizeJson } from "../src/jcs.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ENGINE_ROOT = resolve(__dirname, "..");

const REQUIRED_EXPORTS = [
  "memory",
  "blood_alloc",
  "blood_free",
  "model_root",
  "model_metadata",
  "model_verify_run",
  "model_step",
  "model_check_state",
  "model_actions_mask",
];

const MODEL_SPECS = [
  {
    key: "m0-guarded",
    shortId: "M0",
    variant: "guarded",
    wasmRelPath: "dist/models/m0-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m0_core/m0_core.blood",
      "blood/m0_guarded/m0_guarded.blood",
    ],
  },
  {
    key: "m0-teaching",
    shortId: "M0",
    variant: "teaching",
    wasmRelPath: "dist/models/m0-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m0_core/m0_core.blood",
      "blood/m0_teaching/m0_teaching.blood",
    ],
  },
  {
    key: "m1-guarded",
    shortId: "M1",
    variant: "guarded",
    wasmRelPath: "dist/models/m1-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m1_core/m1_core.blood",
      "blood/m1_guarded/m1_guarded.blood",
    ],
  },
  {
    key: "m1-teaching",
    shortId: "M1",
    variant: "teaching",
    wasmRelPath: "dist/models/m1-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m1_core/m1_core.blood",
      "blood/m1_teaching/m1_teaching.blood",
    ],
  },
  {
    key: "m2-guarded",
    shortId: "M2",
    variant: "guarded",
    wasmRelPath: "dist/models/m2-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m2_core/m2_core.blood",
      "blood/m2_guarded/m2_guarded.blood",
    ],
  },
  {
    key: "m2-teaching",
    shortId: "M2",
    variant: "teaching",
    wasmRelPath: "dist/models/m2-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m2_core/m2_core.blood",
      "blood/m2_teaching/m2_teaching.blood",
    ],
  },
  {
    key: "m3-guarded",
    shortId: "M3",
    variant: "guarded",
    wasmRelPath: "dist/models/m3-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m3_core/m3_core.blood",
      "blood/m3_guarded/m3_guarded.blood",
    ],
  },
  {
    key: "m3-teaching",
    shortId: "M3",
    variant: "teaching",
    wasmRelPath: "dist/models/m3-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m3_core/m3_core.blood",
      "blood/m3_teaching/m3_teaching.blood",
    ],
  },
  {
    key: "m4-guarded",
    shortId: "M4",
    variant: "guarded",
    wasmRelPath: "dist/models/m4-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m4_core/m4_core.blood",
      "blood/m4_guarded/m4_guarded.blood",
    ],
  },
  {
    key: "m4-teaching",
    shortId: "M4",
    variant: "teaching",
    wasmRelPath: "dist/models/m4-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m4_core/m4_core.blood",
      "blood/m4_teaching/m4_teaching.blood",
    ],
  },
  {
    key: "m5-guarded",
    shortId: "M5",
    variant: "guarded",
    wasmRelPath: "dist/models/m5-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m5_core/m5_core.blood",
      "blood/m5_guarded/m5_guarded.blood",
    ],
  },
  {
    key: "m5-teaching",
    shortId: "M5",
    variant: "teaching",
    wasmRelPath: "dist/models/m5-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m5_core/m5_core.blood",
      "blood/m5_teaching/m5_teaching.blood",
    ],
  },
  {
    key: "m6-guarded",
    shortId: "M6",
    variant: "guarded",
    wasmRelPath: "dist/models/m6-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m6_core/m6_core.blood",
      "blood/m6_guarded/m6_guarded.blood",
    ],
  },
  {
    key: "m6-teaching",
    shortId: "M6",
    variant: "teaching",
    wasmRelPath: "dist/models/m6-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m6_core/m6_core.blood",
      "blood/m6_teaching/m6_teaching.blood",
    ],
  },
  {
    key: "m7-guarded",
    shortId: "M7",
    variant: "guarded",
    wasmRelPath: "dist/models/m7-guarded.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m7_core/m7_core.blood",
      "blood/m7_guarded/m7_guarded.blood",
    ],
  },
  {
    key: "m7-teaching",
    shortId: "M7",
    variant: "teaching",
    wasmRelPath: "dist/models/m7-teaching.wasm",
    sourceFiles: [
      "blood/common/json_util.blood",
      "blood/common/bounded_bfs.blood",
      "blood/m7_core/m7_core.blood",
      "blood/m7_teaching/m7_teaching.blood",
    ],
  },
];

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256Text(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// Parse WASM section 5 (Memory) to extract initial & maximum pages directly from binary.
function inspectWasmMemoryLimits(bytes) {
  let pos = 8; // skip \0asm + version
  const readLeb = () => {
    let val = 0;
    let shift = 0;
    while (pos < bytes.length) {
      const b = bytes[pos++];
      val |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    return val >>> 0;
  };
  while (pos < bytes.length) {
    const secId = bytes[pos++];
    const secLen = readLeb();
    const secEnd = pos + secLen;
    if (secId === 5) {
      const count = readLeb();
      if (count < 1) return null;
      const flags = readLeb();
      const initialPages = readLeb();
      const hasMax = (flags & 0x01) !== 0;
      const maxPages = hasMax ? readLeb() : null;
      return {
        initialPages,
        maxPages,
        initialBytes: initialPages * 65536,
        maxBytes: maxPages !== null ? maxPages * 65536 : null,
      };
    }
    pos = secEnd;
  }
  return null;
}

function readModelMetadata(wasmBytes) {
  const mod = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`Expected 0 host imports, got ${imports.length}`);
  }
  const exportNames = WebAssembly.Module.exports(mod).map((e) => e.name).sort();
  for (const req of REQUIRED_EXPORTS) {
    if (!exportNames.includes(req)) {
      throw new Error(`Missing required WASM export: ${req}`);
    }
  }
  const inst = new WebAssembly.Instance(mod, {});
  if (typeof inst.exports.__wasm_call_ctors === "function") {
    inst.exports.__wasm_call_ctors();
  }
  const magic = inst.exports.model_root(0) >>> 0;
  if (magic !== 0x414c3931) {
    throw new Error(`Unexpected model_root(0) magic: 0x${magic.toString(16)}`);
  }
  const cap = 65536;
  const ptr = inst.exports.blood_alloc(cap, 16) >>> 0;
  if (!ptr) throw new Error("blood_alloc failed");
  try {
    const n = inst.exports.model_metadata(ptr, cap);
    if (n < 0) throw new Error(`model_metadata failed with code ${n}`);
    const jsonBytes = new Uint8Array(inst.exports.memory.buffer, ptr, n);
    const meta = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(jsonBytes));
    return { meta, importsCount: imports.length, exportNames };
  } finally {
    inst.exports.blood_free(ptr, cap);
  }
}

const pins = JSON.parse(readFileSync(resolve(ENGINE_ROOT, "pins.json"), "utf8"));
const lockText = readFileSync(resolve(ENGINE_ROOT, "blood/package.lock"), "utf8");
const lockSha256 = sha256Text(lockText);

const models = [];
for (const spec of MODEL_SPECS) {
  const wasmPath = resolve(ENGINE_ROOT, spec.wasmRelPath);
  const wasmBytes = readFileSync(wasmPath);
  const wasmSha256 = sha256Buf(wasmBytes);
  const wasmGzipBytes = gzipSync(wasmBytes, { level: 9 }).byteLength;
  const memLimits = inspectWasmMemoryLimits(wasmBytes);
  if (!memLimits || memLimits.maxBytes !== pins.wasmLink.maxMemoryBytes) {
    throw new Error(
      `${spec.key}: expected --max-memory=${pins.wasmLink.maxMemoryBytes}, got ${JSON.stringify(memLimits)}`
    );
  }
  const { meta, importsCount, exportNames } = readModelMetadata(wasmBytes);

  const sourceDigests = {};
  const combinedSourceParts = [];
  for (const rel of spec.sourceFiles) {
    const content = readFileSync(resolve(ENGINE_ROOT, rel), "utf8");
    const h = sha256Text(content);
    sourceDigests[rel] = h;
    combinedSourceParts.push(`${rel}:${h}`);
  }
  const sourceBundleSha256 = sha256Text(combinedSourceParts.join("\n"));

  const descriptorCore = {
    schema: "al9.model-descriptor.v1",
    abiVersion: meta.abiVersion,
    modelKey: meta.modelKey,
    modelId: meta.modelId,
    shortId: meta.shortId,
    title: meta.title,
    variant: meta.variant,
    description: meta.description,
    initialStateId: meta.initialStateId,
    stateIdDomainSize: meta.stateIdDomainSize,
    initialState: meta.initialState,
    finiteDomains: meta.finiteDomains,
    actionOrder: meta.actionOrder,
    allowedTransitions: meta.allowedTransitions,
    assumptions: meta.assumptions,
    invariants: meta.invariants,
    expectedOutcome: meta.expectedOutcome,
    knownLimitations: meta.knownLimitations,
    disclaimer: meta.disclaimer,
    sourceFiles: spec.sourceFiles,
    sourceDigests,
    sourceBundleSha256,
    wasmPath: spec.wasmRelPath,
    wasmBytes: wasmBytes.byteLength,
    wasmGzipBytes,
    wasmSha256,
    hostImports: importsCount,
    exports: exportNames,
    memoryLimits: memLimits,
  };
  const descriptorDigest = sha256Text(canonicalizeJson(descriptorCore));

  models.push({
    ...descriptorCore,
    descriptorDigest,
  });
}

const manifestBody = {
  schema: "al9.models-manifest.v1",
  engineVersion: "1.0.0",
  abiVersion: pins.abiVersion,
  pins: {
    bloodTag: pins.blood.releaseTag,
    bloodCommit: pins.blood.commit,
    bloodVersionString: pins.blood.versionString,
    verifyPackage: `${pins.verifyPackage.name} ${pins.verifyPackage.version}`,
    verifyLockHash: pins.verifyPackage.lockHash,
    packageLockSha256: lockSha256,
    wasiSdk: `${pins.wasiSdk.releaseTag} (${pins.wasiSdk.clangVersion}, ${pins.wasiSdk.wasmLdVersion})`,
    wasmLink: pins.wasmLink,
  },
  operationalLimits: pins.operationalLimits,
  models,
};

const manifestDigest = sha256Text(canonicalizeJson(manifestBody));
const finalManifest = {
  ...manifestBody,
  manifestDigest,
};

const outPath = resolve(ENGINE_ROOT, "dist/models-manifest.json");
writeFileSync(outPath, JSON.stringify(finalManifest, null, 2) + "\n", "utf8");
console.log(`Generated ${outPath}`);
console.log(`  models: ${models.length}`);
console.log(`  manifestDigest (RFC 8785): ${manifestDigest}`);
for (const m of models) {
  console.log(
    `  - ${m.modelKey.padEnd(12)} raw=${String(m.wasmBytes).padStart(6)} B  gz=${String(m.wasmGzipBytes).padStart(5)} B  imports=${m.hostImports}  maxMem=${m.memoryLimits.maxBytes / 1048576}MiB  sha256=${m.wasmSha256.slice(0, 16)}...`
  );
}
