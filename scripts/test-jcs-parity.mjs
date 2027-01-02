#!/usr/bin/env node
/**
 * Cross-package RFC 8785 (JCS) parity check for the three zero-dependency
 * canonicalizers: @al9/engine, @al9/evidence and @airlock-nine/snapshots.
 *
 * Offline by design: the packages are imported through their source entry
 * points (like examples/cli-demo/demo.mjs) so the check needs no install.
 * Vectors: packages/evidence/test/fixtures/corpus/positive/jcs-canonical-vectors.json.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalizeJson as engineCanonicalize } from "../packages/engine/src/jcs.js";
import { canonicalizeJcs as evidenceCanonicalize } from "../packages/evidence/src/jcs.js";
import { canonicalizeJson as snapshotsCanonicalize } from "../packages/snapshots/src/jcs.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const VECTORS_PATH = resolve(
  REPO_ROOT,
  "packages/evidence/test/fixtures/corpus/positive/jcs-canonical-vectors.json",
);

const implementations = [
  { name: "@al9/engine", canonicalize: engineCanonicalize },
  { name: "@al9/evidence", canonicalize: evidenceCanonicalize },
  { name: "@airlock-nine/snapshots", canonicalize: snapshotsCanonicalize },
];

const fixture = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
assert.equal(fixture.schema, "al9.jcs-test-vectors.v1", "unexpected vector schema");
assert.ok(Array.isArray(fixture.vectors) && fixture.vectors.length > 0, "no vectors in fixture");

let checks = 0;
let failures = 0;

function check(label, fn) {
  checks += 1;
  try {
    fn();
    console.log(`  [PASS] ${label}`);
  } catch (error) {
    failures += 1;
    console.error(`  [FAIL] ${label}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function clone(value) {
  return structuredClone(value);
}

console.log("=== RFC 8785 JCS cross-package parity ===");

for (const vector of fixture.vectors) {
  const id = vector.id;
  const expected = vector.expectedCanonicalJson;
  const expectedHex = vector.expectedUtf8Hex;
  const expectedSha = vector.expectedSha256;
  const outputs = [];

  for (const impl of implementations) {
    check(`${id} — ${impl.name} matches expected canonical JSON`, () => {
      const out = impl.canonicalize(clone(vector.input));
      assert.equal(out, expected);
    });
    check(`${id} — ${impl.name} UTF-8 hex and SHA-256 match the fixture`, () => {
      const out = impl.canonicalize(clone(vector.input));
      const bytes = Buffer.from(out, "utf8");
      assert.equal(bytes.toString("hex"), expectedHex);
      assert.equal(sha256Hex(bytes), expectedSha);
    });
    outputs.push({ name: impl.name, out: impl.canonicalize(clone(vector.input)) });
  }

  check(`${id} — all three implementations are byte-identical`, () => {
    for (const { name, out } of outputs) {
      assert.equal(out, outputs[0].out, `${name} differs from ${outputs[0].name}`);
    }
  });
}

// Extra edge cases the shared vectors do not spell out: -0 inside values.
const negativeZeroInputs = [
  { label: "-0", value: -0, expected: "0" },
  { label: "-0 inside an object", value: { a: -0, b: 0 }, expected: '{"a":0,"b":0}' },
  { label: "-0 inside an array", value: [-0, 0], expected: "[0,0]" },
];
for (const { label, value, expected } of negativeZeroInputs) {
  for (const impl of implementations) {
    check(`${label} — ${impl.name} canonicalizes to ${expected}`, () => {
      assert.equal(impl.canonicalize(value), expected);
    });
  }
}

// All three must reject non-finite numbers by throwing.
const nonFinite = [
  ["NaN", Number.NaN],
  ["Infinity", Number.POSITIVE_INFINITY],
  ["-Infinity", Number.NEGATIVE_INFINITY],
];
for (const [label, value] of nonFinite) {
  for (const impl of implementations) {
    check(`rejects ${label} — ${impl.name}`, () => {
      assert.throws(() => impl.canonicalize(value));
      assert.throws(() => impl.canonicalize({ nested: [value] }));
    });
  }
}

console.log(`JCS parity: ${checks - failures}/${checks} checks passed`);
if (failures > 0) {
  console.error(`JCS parity FAILED: ${failures} check(s) failed`);
  process.exit(1);
}
