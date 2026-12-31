#!/usr/bin/env node
/**
 * Airlock Core — Automated Model Package Validator (`al9.model-package.v1`)
 *
 * Zero third-party runtime dependencies (Node.js >= 22 built-ins + workspace packages only).
 *
 * Validates:
 *   1. Strict JSON parsing (`parseStrictJson` from `@al9/evidence`)
 *   2. Required manifest fields (`id`, `name`, `plainLanguageRule`, `assumptions`,
 *      `bounds`, `exclusions`, `invariants`, `variants.guarded`, `variants.teaching`,
 *      `nonAuditDisclosure`)
 *   3. Existence of formal model files and linked `al9.evidence-bundle.v1` bundles
 *   4. Structural and RFC 8785 digest integrity of both evidence bundles (`parseAndValidateBundle`)
 *   5. Cross-consistency between manifest expectations and evidence bundles
 *   6. Independent WASM replay (`verifyModeABundle`) when a pinned WASM build is installed:
 *      - teaching: `REPLAY_VERIFIED` + `SHORTEST_PATH_CONFIRMED`
 *      - guarded:  `PASS_RECHECKED`
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  MODES,
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  VERDICTS,
  parseAndValidateBundle,
  parseStrictJson,
  verifyModeABundle,
} from "../../packages/evidence/src/index.js";
import { createInstalledTrustedBuildResolver } from "../../packages/cli/src/model-registry.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "../..");
export const DEFAULT_MODEL_DIR = resolve(REPO_ROOT, "templates/model-template/example-m0");

export const MODEL_PACKAGE_SCHEMA = "al9.model-package.v1";

export const ERROR_CODES = Object.freeze({
  PARSE_ERROR: "PARSE_ERROR",
  INVALID_SCHEMA: "INVALID_SCHEMA",
  MISSING_INVARIANT: "MISSING_INVARIANT",
  MISSING_WITNESS: "MISSING_WITNESS",
  MISSING_EXPECTED_RESULT: "MISSING_EXPECTED_RESULT",
  MISSING_ASSUMPTIONS_OR_EXCLUSIONS: "MISSING_ASSUMPTIONS_OR_EXCLUSIONS",
  MISSING_BOUNDS: "MISSING_BOUNDS",
  MISSING_MODEL_FILE: "MISSING_MODEL_FILE",
  MISSING_EVIDENCE_FILE: "MISSING_EVIDENCE_FILE",
  INVALID_EVIDENCE_BUNDLE: "INVALID_EVIDENCE_BUNDLE",
  EVIDENCE_MISMATCH: "EVIDENCE_MISMATCH",
  REPLAY_REJECTED: "REPLAY_REJECTED",
});

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isNonEmptyString(v) {
  return typeof v === "string" && v.trim().length > 0;
}

function isPositiveSafeInt(v) {
  return typeof v === "number" && Number.isInteger(v) && Number.isSafeInteger(v) && v >= 1;
}

function isNonNegativeSafeInt(v) {
  return typeof v === "number" && Number.isInteger(v) && Number.isSafeInteger(v) && v >= 0;
}

function resolveContainedPath(baseDir, relPath) {
  if (!isNonEmptyString(relPath)) return null;
  if (isAbsolute(relPath)) return null;
  const resolved = resolve(baseDir, relPath);
  const rel = relative(baseDir, resolved);
  if (rel.startsWith("..") || isAbsolute(rel)) return null;
  return resolved;
}

function pushError(errors, code, path, message) {
  errors.push({ code, path, message });
}

function resolveManifestPath(targetPath) {
  const abs = resolve(targetPath);
  if (!existsSync(abs)) {
    return { ok: false, manifestPath: abs, packageDir: dirname(abs), error: `Path does not exist: ${targetPath}` };
  }
  const st = statSync(abs);
  if (st.isDirectory()) {
    const manifestPath = resolve(abs, "model.json");
    if (!existsSync(manifestPath)) {
      return {
        ok: false,
        manifestPath,
        packageDir: abs,
        error: `Directory does not contain model.json: ${targetPath}`,
      };
    }
    return { ok: true, manifestPath, packageDir: abs };
  }
  return { ok: true, manifestPath: abs, packageDir: dirname(abs) };
}

/**
 * Validate a model package directory or `model.json` manifest file.
 *
 * @param {string} targetPath Path to model package directory or `model.json`
 * @param {{ requireReplay?: boolean, resolveTrustedBuild?: Function }} [options]
 */
export async function validateModelPackage(targetPath, options = {}) {
  const requireReplay = options.requireReplay === true;
  const resolveTrustedBuild = options.resolveTrustedBuild ?? createInstalledTrustedBuildResolver();

  const errors = [];
  const checks = [];

  const located = resolveManifestPath(targetPath);
  if (!located.ok) {
    pushError(errors, ERROR_CODES.INVALID_SCHEMA, "$", located.error);
    return {
      ok: false,
      manifestPath: located.manifestPath,
      packageDir: located.packageDir,
      modelId: null,
      errors,
      checks,
      variants: { guarded: null, teaching: null },
    };
  }

  const { manifestPath, packageDir } = located;

  // 1. Strict JSON parsing
  let manifest;
  try {
    const raw = readFileSync(manifestPath, "utf8");
    manifest = parseStrictJson(raw);
  } catch (err) {
    pushError(
      errors,
      ERROR_CODES.PARSE_ERROR,
      "$",
      `Failed strict JSON parsing of ${manifestPath}: ${err.message}`
    );
    return {
      ok: false,
      manifestPath,
      packageDir,
      modelId: null,
      errors,
      checks,
      variants: { guarded: null, teaching: null },
    };
  }

  if (!isPlainObject(manifest)) {
    pushError(errors, ERROR_CODES.INVALID_SCHEMA, "$", "Manifest root must be a JSON object.");
    return {
      ok: false,
      manifestPath,
      packageDir,
      modelId: null,
      errors,
      checks,
      variants: { guarded: null, teaching: null },
    };
  }

  // 2. Top-level metadata
  if (manifest.schema !== MODEL_PACKAGE_SCHEMA) {
    pushError(
      errors,
      ERROR_CODES.INVALID_SCHEMA,
      "$.schema",
      `Expected schema '${MODEL_PACKAGE_SCHEMA}', got '${String(manifest.schema)}'.`
    );
  }
  if (!isNonEmptyString(manifest.id)) {
    pushError(errors, ERROR_CODES.INVALID_SCHEMA, "$.id", "Manifest requires a non-empty string 'id'.");
  }
  if (!isNonEmptyString(manifest.name)) {
    pushError(errors, ERROR_CODES.INVALID_SCHEMA, "$.name", "Manifest requires a non-empty string 'name'.");
  }
  if (!isNonEmptyString(manifest.plainLanguageRule)) {
    pushError(
      errors,
      ERROR_CODES.INVALID_SCHEMA,
      "$.plainLanguageRule",
      "Manifest requires a non-empty string 'plainLanguageRule'."
    );
  }
  if (!isNonEmptyString(manifest.nonAuditDisclosure)) {
    pushError(
      errors,
      ERROR_CODES.INVALID_SCHEMA,
      "$.nonAuditDisclosure",
      "Manifest requires a non-empty string 'nonAuditDisclosure'."
    );
  }

  // 3. Assumptions & exclusions
  const validAssumptions =
    Array.isArray(manifest.assumptions) &&
    manifest.assumptions.length > 0 &&
    manifest.assumptions.every((item) => isNonEmptyString(item));
  if (!validAssumptions) {
    pushError(
      errors,
      ERROR_CODES.MISSING_ASSUMPTIONS_OR_EXCLUSIONS,
      "$.assumptions",
      "Manifest must declare a non-empty 'assumptions' array of non-empty strings."
    );
  }

  const validExclusions =
    Array.isArray(manifest.exclusions) &&
    manifest.exclusions.length > 0 &&
    manifest.exclusions.every((item) => isNonEmptyString(item));
  if (!validExclusions) {
    pushError(
      errors,
      ERROR_CODES.MISSING_ASSUMPTIONS_OR_EXCLUSIONS,
      "$.exclusions",
      "Manifest must declare a non-empty 'exclusions' array of non-empty strings."
    );
  }

  // 4. Explicit bounds
  if (!isPlainObject(manifest.bounds)) {
    pushError(
      errors,
      ERROR_CODES.MISSING_BOUNDS,
      "$.bounds",
      "Manifest must declare explicit 'bounds' ({ maxStates, maxEdges, maxDepth })."
    );
  } else {
    for (const field of ["maxStates", "maxEdges", "maxDepth"]) {
      if (!isPositiveSafeInt(manifest.bounds[field])) {
        pushError(
          errors,
          ERROR_CODES.MISSING_BOUNDS,
          `$.bounds.${field}`,
          `bounds.${field} must be a positive integer.`
        );
      }
    }
  }

  // 5. Non-empty invariants
  const declaredInvariantIds = new Set();
  if (!Array.isArray(manifest.invariants) || manifest.invariants.length === 0) {
    pushError(
      errors,
      ERROR_CODES.MISSING_INVARIANT,
      "$.invariants",
      "Manifest must declare at least one invariant in 'invariants'."
    );
  } else {
    for (let i = 0; i < manifest.invariants.length; i++) {
      const inv = manifest.invariants[i];
      if (!isPlainObject(inv) || !isNonEmptyString(inv.id) || !isNonEmptyString(inv.description)) {
        pushError(
          errors,
          ERROR_CODES.MISSING_INVARIANT,
          `$.invariants[${i}]`,
          "Each invariant must be an object with non-empty 'id' and 'description'."
        );
      } else {
        declaredInvariantIds.add(inv.id);
      }
    }
  }

  // 6. Variants structure & expected results
  const variantResults = { guarded: null, teaching: null };

  if (!isPlainObject(manifest.variants)) {
    pushError(
      errors,
      ERROR_CODES.MISSING_EXPECTED_RESULT,
      "$.variants",
      "Manifest must declare 'variants' with both 'guarded' and 'teaching' entries."
    );
  } else {
    const guarded = manifest.variants.guarded;
    const teaching = manifest.variants.teaching;

    if (!isPlainObject(guarded)) {
      pushError(
        errors,
        ERROR_CODES.MISSING_EXPECTED_RESULT,
        "$.variants.guarded",
        "Manifest must declare 'variants.guarded'."
      );
    } else {
      if (!isNonEmptyString(guarded.expectedVerdict)) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EXPECTED_RESULT,
          "$.variants.guarded.expectedVerdict",
          "Guarded variant must declare 'expectedVerdict' ('PASS')."
        );
      } else if (guarded.expectedVerdict !== VERDICTS.PASS) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EXPECTED_RESULT,
          "$.variants.guarded.expectedVerdict",
          `Guarded variant expectedVerdict must be 'PASS', got '${guarded.expectedVerdict}'.`
        );
      }
    }

    if (!isPlainObject(teaching)) {
      pushError(
        errors,
        ERROR_CODES.MISSING_EXPECTED_RESULT,
        "$.variants.teaching",
        "Manifest must declare 'variants.teaching'."
      );
    } else {
      if (!isNonEmptyString(teaching.expectedVerdict)) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EXPECTED_RESULT,
          "$.variants.teaching.expectedVerdict",
          "Teaching variant must declare 'expectedVerdict' ('FAIL')."
        );
      } else if (teaching.expectedVerdict !== VERDICTS.FAIL) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EXPECTED_RESULT,
          "$.variants.teaching.expectedVerdict",
          `Teaching variant expectedVerdict must be 'FAIL', got '${teaching.expectedVerdict}'.`
        );
      }

      if (!isNonEmptyString(teaching.expectedViolatedInvariantId)) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EXPECTED_RESULT,
          "$.variants.teaching.expectedViolatedInvariantId",
          "Teaching variant must declare non-empty 'expectedViolatedInvariantId'."
        );
      } else if (
        declaredInvariantIds.size > 0 &&
        !declaredInvariantIds.has(teaching.expectedViolatedInvariantId)
      ) {
        pushError(
          errors,
          ERROR_CODES.EVIDENCE_MISMATCH,
          "$.variants.teaching.expectedViolatedInvariantId",
          `expectedViolatedInvariantId '${teaching.expectedViolatedInvariantId}' is not listed in manifest.invariants.`
        );
      }

      const validExpectedWitnessActions =
        Array.isArray(teaching.expectedWitnessActions) &&
        teaching.expectedWitnessActions.length > 0 &&
        teaching.expectedWitnessActions.every((a) => isNonEmptyString(a));
      if (!validExpectedWitnessActions) {
        pushError(
          errors,
          ERROR_CODES.MISSING_WITNESS,
          "$.variants.teaching.expectedWitnessActions",
          "Teaching variant must declare a non-empty 'expectedWitnessActions' array."
        );
      }
    }

    // 7. Validate formal model files + linked evidence bundles + independent WASM replay
    for (const variantName of ["guarded", "teaching"]) {
      const spec = manifest.variants[variantName];
      if (!isPlainObject(spec)) continue;

      const prefix = `$.variants.${variantName}`;
      const modelAbs = resolveContainedPath(packageDir, spec.modelPath);
      if (!modelAbs || !existsSync(modelAbs) || !statSync(modelAbs).isFile()) {
        pushError(
          errors,
          ERROR_CODES.MISSING_MODEL_FILE,
          `${prefix}.modelPath`,
          `Formal model file not found or invalid relative path: '${String(spec.modelPath)}'.`
        );
      } else {
        const modelContent = readFileSync(modelAbs, "utf8");
        if (modelContent.trim().length === 0) {
          pushError(
            errors,
            ERROR_CODES.MISSING_MODEL_FILE,
            `${prefix}.modelPath`,
            `Formal model file is empty: '${spec.modelPath}'.`
          );
        } else {
          checks.push(`${variantName}: formal model file present (${spec.modelPath})`);
        }
      }

      const evidenceAbs = resolveContainedPath(packageDir, spec.evidenceBundlePath);
      if (!evidenceAbs || !existsSync(evidenceAbs) || !statSync(evidenceAbs).isFile()) {
        pushError(
          errors,
          ERROR_CODES.MISSING_EVIDENCE_FILE,
          `${prefix}.evidenceBundlePath`,
          `Evidence bundle file not found or invalid relative path: '${String(spec.evidenceBundlePath)}'.`
        );
        continue;
      }

      const rawBundle = readFileSync(evidenceAbs, "utf8");

      // Pre-check raw bundle for missing witness on teaching variant so we surface MISSING_WITNESS
      // deterministically even if parseAndValidateBundle rejects the FAIL bundle for missing witness.
      let rawParsedBundle = null;
      try {
        rawParsedBundle = parseStrictJson(rawBundle);
      } catch {
        // Handled by parseAndValidateBundle below
      }

      if (
        variantName === "teaching" &&
        isPlainObject(rawParsedBundle) &&
        rawParsedBundle.report?.verdict === VERDICTS.FAIL &&
        (!isPlainObject(rawParsedBundle.witness) ||
          !Array.isArray(rawParsedBundle.witness.actions) ||
          rawParsedBundle.witness.actions.length === 0)
      ) {
        pushError(
          errors,
          ERROR_CODES.MISSING_WITNESS,
          `${prefix}.evidenceBundlePath`,
          "Teaching FAIL evidence bundle is missing a non-empty witness."
        );
      }

      const validated = await parseAndValidateBundle(rawBundle);
      if (!validated.ok || !validated.bundle) {
        pushError(
          errors,
          ERROR_CODES.INVALID_EVIDENCE_BUNDLE,
          `${prefix}.evidenceBundlePath`,
          `Evidence bundle '${spec.evidenceBundlePath}' failed validation (${validated.code}): ${validated.message}`
        );
        continue;
      }

      const bundle = validated.bundle;
      checks.push(
        `${variantName}: evidence bundle valid (${bundle.schema}, digest=${bundle.digests.bundleDigest.slice(0, 12)}...)`
      );

      // Cross-check manifest expectations against validated evidence bundle
      if (isNonEmptyString(spec.expectedVerdict) && bundle.report.verdict !== spec.expectedVerdict) {
        pushError(
          errors,
          ERROR_CODES.EVIDENCE_MISMATCH,
          `${prefix}.expectedVerdict`,
          `Manifest expects verdict '${spec.expectedVerdict}', but evidence bundle '${spec.evidenceBundlePath}' records '${bundle.report.verdict}'.`
        );
      }

      if (isNonEmptyString(manifest.id) && bundle.model.id !== manifest.id) {
        pushError(
          errors,
          ERROR_CODES.EVIDENCE_MISMATCH,
          `${prefix}.evidenceBundlePath`,
          `Evidence bundle model.id '${bundle.model.id}' does not match manifest id '${manifest.id}'.`
        );
      }

      if (bundle.model.variant !== variantName) {
        pushError(
          errors,
          ERROR_CODES.EVIDENCE_MISMATCH,
          `${prefix}.evidenceBundlePath`,
          `Evidence bundle model.variant '${bundle.model.variant}' does not match variant '${variantName}'.`
        );
      }

      if (variantName === "guarded") {
        if (
          isPositiveSafeInt(spec.expectedDiscoveredStates) &&
          bundle.report.discoveredStates !== spec.expectedDiscoveredStates
        ) {
          pushError(
            errors,
            ERROR_CODES.EVIDENCE_MISMATCH,
            `${prefix}.expectedDiscoveredStates`,
            `Expected discoveredStates=${spec.expectedDiscoveredStates}, got ${bundle.report.discoveredStates}.`
          );
        }
        if (
          isNonNegativeSafeInt(spec.expectedExaminedEdges) &&
          bundle.report.examinedEdges !== spec.expectedExaminedEdges
        ) {
          pushError(
            errors,
            ERROR_CODES.EVIDENCE_MISMATCH,
            `${prefix}.expectedExaminedEdges`,
            `Expected examinedEdges=${spec.expectedExaminedEdges}, got ${bundle.report.examinedEdges}.`
          );
        }
        if (
          isNonNegativeSafeInt(spec.expectedMaxStateDepth) &&
          bundle.report.maxStateDepth !== spec.expectedMaxStateDepth
        ) {
          pushError(
            errors,
            ERROR_CODES.EVIDENCE_MISMATCH,
            `${prefix}.expectedMaxStateDepth`,
            `Expected maxStateDepth=${spec.expectedMaxStateDepth}, got ${bundle.report.maxStateDepth}.`
          );
        }
      }

      if (variantName === "teaching") {
        if (!bundle.witness || !Array.isArray(bundle.witness.actions) || bundle.witness.actions.length === 0) {
          pushError(
            errors,
            ERROR_CODES.MISSING_WITNESS,
            `${prefix}.evidenceBundlePath`,
            "Teaching evidence bundle must include a non-empty witness."
          );
        } else {
          if (
            isNonEmptyString(spec.expectedViolatedInvariantId) &&
            bundle.witness.violatedInvariantId !== spec.expectedViolatedInvariantId
          ) {
            pushError(
              errors,
              ERROR_CODES.EVIDENCE_MISMATCH,
              `${prefix}.expectedViolatedInvariantId`,
              `Manifest expects violatedInvariantId '${spec.expectedViolatedInvariantId}', but bundle witness records '${bundle.witness.violatedInvariantId}'.`
            );
          }

          if (Array.isArray(spec.expectedWitnessActions) && spec.expectedWitnessActions.length > 0) {
            const actualActions = bundle.witness.actions;
            const actionsMatch =
              actualActions.length === spec.expectedWitnessActions.length &&
              actualActions.every((a, idx) => a === spec.expectedWitnessActions[idx]);
            if (!actionsMatch) {
              pushError(
                errors,
                ERROR_CODES.EVIDENCE_MISMATCH,
                `${prefix}.expectedWitnessActions`,
                `Manifest expects witness actions [${spec.expectedWitnessActions.join(", ")}], but bundle records [${actualActions.join(", ")}].`
              );
            }
          }
        }
      }

      // 8. Independent WASM replay when a pinned curated build is installed
      let replaySummary = {
        executed: false,
        status: "SKIPPED_NO_PINNED_WASM",
        shortestPathStatus: SHORTEST_PATH_STATUS.NOT_CHECKED,
      };

      if (bundle.mode === MODES.CURATED_WASM) {
        const trustedEntry = await resolveTrustedBuild(bundle);
        if (trustedEntry) {
          const replayOpts =
            variantName === "teaching"
              ? { trustedBuilds: [trustedEntry], confirmShortestPath: true }
              : { trustedBuilds: [trustedEntry], recheckPass: true };

          const replayRes = await verifyModeABundle(rawBundle, replayOpts);
          replaySummary = {
            executed: true,
            status: replayRes.status,
            shortestPathStatus: replayRes.shortestPath?.status ?? SHORTEST_PATH_STATUS.NOT_CHECKED,
          };

          if (variantName === "teaching") {
            const replayOk =
              replayRes.ok === true &&
              replayRes.status === REPLAY_STATUS.REPLAY_VERIFIED &&
              replayRes.shortestPath?.status === SHORTEST_PATH_STATUS.SHORTEST_PATH_CONFIRMED;
            if (!replayOk) {
              pushError(
                errors,
                ERROR_CODES.REPLAY_REJECTED,
                `${prefix}.evidenceBundlePath`,
                `Teaching WASM replay failed: status=${replayRes.status}, shortestPath=${replayRes.shortestPath?.status ?? "UNKNOWN"} (${replayRes.message})`
              );
            } else {
              checks.push(
                `teaching: WASM replay=${replayRes.status}, shortestPath=${replayRes.shortestPath.status}`
              );
            }
          } else {
            const replayOk =
              replayRes.ok === true && replayRes.status === REPLAY_STATUS.PASS_RECHECKED;
            if (!replayOk) {
              pushError(
                errors,
                ERROR_CODES.REPLAY_REJECTED,
                `${prefix}.evidenceBundlePath`,
                `Guarded WASM recheck failed: status=${replayRes.status} (${replayRes.message})`
              );
            } else {
              checks.push(`guarded: WASM recheck=${replayRes.status}`);
            }
          }
        } else if (requireReplay) {
          pushError(
            errors,
            ERROR_CODES.REPLAY_REJECTED,
            `${prefix}.evidenceBundlePath`,
            `--require-replay set, but no pinned WASM build is installed for wasmSha256=${bundle.engine.wasmSha256}.`
          );
        } else {
          checks.push(`${variantName}: WASM replay skipped (no installed pinned WASM for ${bundle.engine.buildId})`);
        }
      }

      variantResults[variantName] = {
        verdict: bundle.report.verdict,
        bundleDigest: bundle.digests.bundleDigest,
        replay: replaySummary,
      };
    }
  }

  return {
    ok: errors.length === 0,
    manifestPath,
    packageDir,
    modelId: isNonEmptyString(manifest.id) ? manifest.id : null,
    errors,
    checks,
    variants: variantResults,
  };
}

function parseCliArgs(argv) {
  let target = DEFAULT_MODEL_DIR;
  let jsonOutput = false;
  let requireReplay = false;
  let showHelp = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--require-replay") {
      requireReplay = true;
    } else if (arg === "-h" || arg === "--help") {
      showHelp = true;
    } else if (!arg.startsWith("-")) {
      target = arg;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return { target, jsonOutput, requireReplay, showHelp };
}

async function main() {
  let parsed;
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (parsed.showHelp) {
    console.log(
      [
        "Usage: node tools/model-template/validate-model.mjs [model-dir-or-manifest] [--json] [--require-replay]",
        "",
        "Validates an al9.model-package.v1 reference model package, its formal models,",
        "reproducible al9.evidence-bundle.v1 evidence bundles, and independent WASM replay.",
        "",
        "Defaults to templates/model-template/example-m0 when no target path is given.",
      ].join("\n")
    );
    process.exit(0);
  }

  const result = await validateModelPackage(parsed.target, {
    requireReplay: parsed.requireReplay,
  });

  if (parsed.jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`=== Airlock Model Package Validation (${result.modelId ?? "unknown"}) ===`);
    console.log(`Manifest: ${result.manifestPath}`);
    for (const check of result.checks) {
      console.log(`  [PASS] ${check}`);
    }
    if (result.ok) {
      console.log("Result: PASS (0 errors)");
    } else {
      for (const err of result.errors) {
        console.error(`  [FAIL] [${err.code}] ${err.path}: ${err.message}`);
      }
      console.error(`Result: FAIL (${result.errors.length} error(s))`);
    }
  }

  process.exit(result.ok ? 0 : 1);
}

const isDirectEntry =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectEntry) {
  await main();
}
