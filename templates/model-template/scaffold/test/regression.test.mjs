#!/usr/bin/env node
/**
 * Model Package Regression Test Template
 *
 * Replace `PACKAGE_DIR` if relocating this test file, then run with:
 *   node test/regression.test.mjs
 */

import assert from "node:assert/strict";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { validateModelPackage } from "../../../tools/model-template/validate-model.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PACKAGE_DIR = resolve(__dirname, "..");

const result = await validateModelPackage(PACKAGE_DIR, { requireReplay: true });

assert.equal(
  result.ok,
  true,
  `Model package validation failed: ${JSON.stringify(result.errors, null, 2)}`
);
assert.equal(result.variants.guarded?.verdict, "PASS");
assert.equal(result.variants.teaching?.verdict, "FAIL");

console.log(`[PASS] ${result.modelId}: guarded=PASS, teaching=FAIL (replay verified)`);
