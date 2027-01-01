/**
 * `airlock check [models...]` — Offline Mode A verification & canonical evidence export.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import {
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  DEFAULT_WALL_TIME_MS,
  runModelVerification,
} from "../../../engine/src/index.js";
import {
  MODEL_VS_CONTRACT_DISCLOSURE,
  TERMINATION_REASONS,
  VERDICTS,
} from "../../../evidence/src/index.js";
import { CliUsageError, parseArgs, parseIntFlag } from "../args.js";
import {
  CLI_RESULT_SCHEMA,
  EXIT_CODES,
  aggregateExitCodes,
  exitCodeForVerdict,
  normalizeTerminationReason,
} from "../constants.js";
import {
  buildCuratedEvidenceBundle,
  getModelDescriptor,
  listCuratedModelKeys,
  loadCuratedModelInstance,
} from "../model-registry.js";

export const CHECK_HELP = `Usage: airlock check [modelKey...] [options]

Run offline Mode A finite-state verification on curated models and optionally export
canonical al9.evidence-bundle.v1 JSON bundles.

Curated model keys:
  m0-guarded, m0-teaching, m1-guarded, m1-teaching,
  m2-guarded, m2-teaching, m3-guarded, m3-teaching

Options:
  --all                 Verify all curated Mode A models
  --model <key>         Curated model key to verify (repeatable)
  --config <path>       Load models and default limits from airlock.config.json
  --max-states <n>      Maximum discovered states bound (integer >= 1)
  --max-edges <n>       Maximum examined edges bound (integer >= 1)
  --max-depth <n>       Maximum BFS depth bound (integer >= 0)
  --timeout-ms <n>      Post-run wall-clock budget in milliseconds (integer >= 1; downgrades over-budget runs to INCONCLUSIVE)
  --out <path>          Export canonical al9.evidence-bundle.v1 JSON (file for 1 model, dir for multiple)
  --pretty              Pretty-print exported evidence bundle JSON (default: compact RFC 8785 JCS)
  --json                Emit machine-readable JSON output
  --ci                  CI mode (implies --json, strict exit codes)
  -h, --help            Show this help message
`;

function parseConfigIntLimit(fieldName, value, { min = 0, max = 0xffffffff } = {}) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new CliUsageError(
      `Invalid config value for limits.${fieldName}: expected an integer between ${min} and ${max}, got ${JSON.stringify(value)}.`
    );
  }
  return value;
}

function loadOptionalConfig(configPath, explicit) {
  if (!existsSync(configPath)) {
    if (explicit) {
      throw new CliUsageError(`Config file not found: ${configPath}`);
    }
    return null;
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (err) {
    throw new CliUsageError(`Failed to parse config file ${configPath}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new CliUsageError(`Invalid config file ${configPath}: root must be a JSON object.`);
  }
  if (
    parsed.limits !== undefined &&
    (parsed.limits === null || typeof parsed.limits !== "object" || Array.isArray(parsed.limits))
  ) {
    throw new CliUsageError(`Invalid config file ${configPath}: 'limits' must be a JSON object.`);
  }
  return parsed;
}

/**
 * Execute `airlock check`.
 *
 * @param {string[]} argv
 * @param {{ cwd: string, stdout: (s: string) => void, stderr: (s: string) => void }} io
 */
export async function runCheckCommand(argv, io) {
  const { flags, positionals } = parseArgs(argv, {
    booleans: ["all", "pretty", "json", "ci", "help"],
    strings: ["config", "max-states", "max-edges", "max-depth", "timeout-ms", "out"],
    repeatableStrings: ["model"],
    aliases: { "-h": "help" },
  });

  if (flags.help) {
    io.stdout(CHECK_HELP);
    return EXIT_CODES.PASS;
  }

  const jsonMode = Boolean(flags.json || flags.ci);

  const explicitConfig = Boolean(flags.config);
  const configPath = resolve(io.cwd, flags.config ?? "airlock.config.json");
  const config = loadOptionalConfig(configPath, explicitConfig);

  let modelKeys = [];
  if (flags.all) {
    modelKeys = listCuratedModelKeys();
  } else {
    const requested = [...flags.model, ...positionals];
    if (requested.length > 0) {
      modelKeys = requested;
    } else if (config && Array.isArray(config.models) && config.models.length > 0) {
      modelKeys = config.models;
    } else {
      throw new CliUsageError(
        `No model specified. Pass a model key (e.g. 'm3-guarded'), '--all', or run inside an initialized workspace. Available models: ${listCuratedModelKeys().join(", ")}`
      );
    }
  }

  // Deduplicate while preserving order
  modelKeys = Array.from(new Set(modelKeys));

  // Validate all requested model keys before running anything
  const descriptors = [];
  for (const key of modelKeys) {
    const desc = getModelDescriptor(key);
    if (!desc) {
      throw new CliUsageError(
        `Unknown curated model '${key}'. Available models: ${listCuratedModelKeys().join(", ")}`
      );
    }
    descriptors.push(desc);
  }

  const cfgLimits = config?.limits ?? {};
  const maxStates =
    flags["max-states"] !== undefined
      ? parseIntFlag("--max-states", flags["max-states"], { min: 1 })
      : cfgLimits.maxStates !== undefined
        ? parseConfigIntLimit("maxStates", cfgLimits.maxStates, { min: 1 })
        : DEFAULT_MAX_STATES;
  const maxEdges =
    flags["max-edges"] !== undefined
      ? parseIntFlag("--max-edges", flags["max-edges"], { min: 1 })
      : cfgLimits.maxEdges !== undefined
        ? parseConfigIntLimit("maxEdges", cfgLimits.maxEdges, { min: 1 })
        : DEFAULT_MAX_EDGES;
  const maxDepth =
    flags["max-depth"] !== undefined
      ? parseIntFlag("--max-depth", flags["max-depth"], { min: 0 })
      : cfgLimits.maxDepth !== undefined
        ? parseConfigIntLimit("maxDepth", cfgLimits.maxDepth, { min: 0 })
        : DEFAULT_MAX_DEPTH;
  const timeoutMs =
    flags["timeout-ms"] !== undefined
      ? parseIntFlag("--timeout-ms", flags["timeout-ms"], { min: 1, max: 3_600_000 })
      : cfgLimits.timeoutMs !== undefined
        ? parseConfigIntLimit("timeoutMs", cfgLimits.timeoutMs, { min: 1, max: 3_600_000 })
        : DEFAULT_WALL_TIME_MS;

  const outArg = flags.out ?? null;
  if (outArg && descriptors.length > 1 && outArg.endsWith(".json")) {
    throw new CliUsageError(
      `--out '${outArg}' looks like a single JSON file, but ${descriptors.length} models were selected. Pass a directory path for multi-model export.`
    );
  }

  const results = [];
  const exitCodes = [];

  for (const descriptor of descriptors) {
    const handle = await loadCuratedModelInstance(descriptor);
    const verification = await runModelVerification(handle, {
      maxStates,
      maxEdges,
      maxDepth,
    });

    // Post-run non-false-pass wall-clock guard (does not preempt an in-flight synchronous
    // WASM call; --max-states/--max-edges/--max-depth bound execution inside WASM).
    // If elapsed solveMs exceeded --timeout-ms, downgrade to INCONCLUSIVE / TIME_LIMIT
    // and NEVER report PASS.
    let effectiveVerification = verification;
    if (verification.volatile.solveMs > timeoutMs) {
      effectiveVerification = {
        ...verification,
        verdict: VERDICTS.INCONCLUSIVE,
        terminationReason: TERMINATION_REASONS.TIME_LIMIT,
        spaceExhausted: false,
        violatedInvariantId: null,
        witnessStepCount: null,
        witnessActions: null,
        witness: null,
      };
    }

    const bundleBuilt = await buildCuratedEvidenceBundle({
      descriptor,
      verification: effectiveVerification,
      limits: { maxStates, maxEdges, maxDepth, timeoutMs },
    });

    let exportedPath = null;
    if (outArg) {
      if (descriptors.length === 1) {
        exportedPath = resolve(io.cwd, outArg);
        mkdirSync(dirname(exportedPath), { recursive: true });
      } else {
        const outDir = resolve(io.cwd, outArg);
        mkdirSync(outDir, { recursive: true });
        exportedPath = resolve(outDir, `${descriptor.modelKey}.evidence.json`);
      }
      const serialized = flags.pretty
        ? bundleBuilt.prettyJson + "\n"
        : bundleBuilt.canonicalJson + "\n";
      writeFileSync(exportedPath, serialized, "utf8");
    }

    const code = exitCodeForVerdict(effectiveVerification.verdict);
    exitCodes.push(code);

    results.push({
      modelKey: descriptor.modelKey,
      modelId: descriptor.modelId,
      variant: descriptor.variant,
      verdict: effectiveVerification.verdict,
      terminationReason: normalizeTerminationReason(
        effectiveVerification.terminationReason,
        effectiveVerification.verdict
      ),
      exitCode: code,
      discoveredStates: effectiveVerification.discoveredStates,
      examinedEdges: effectiveVerification.examinedEdges,
      maxStateDepth: effectiveVerification.maxStateDepth,
      rawVerifyDepth: effectiveVerification.rawVerifyDepth,
      violatedInvariantId: effectiveVerification.violatedInvariantId ?? null,
      witnessStepCount: effectiveVerification.witnessStepCount ?? null,
      witnessActions: effectiveVerification.witnessActions ?? null,
      digests: bundleBuilt.digests,
      exportedBundlePath: exportedPath,
      nonDeterministicObservation: bundleBuilt.bundle.nonDeterministicObservation,
    });
  }

  const finalExitCode = aggregateExitCodes(exitCodes);
  const counts = {
    total: results.length,
    pass: results.filter((r) => r.verdict === VERDICTS.PASS).length,
    fail: results.filter((r) => r.verdict === VERDICTS.FAIL).length,
    inconclusive: results.filter(
      (r) => r.verdict === VERDICTS.INCONCLUSIVE || r.verdict === VERDICTS.CANCELLED
    ).length,
    error: results.filter(
      (r) => r.verdict === VERDICTS.ERROR || r.verdict === VERDICTS.COMPILE_ERROR
    ).length,
  };

  if (jsonMode) {
    io.stdout(
      JSON.stringify(
        {
          schema: CLI_RESULT_SCHEMA,
          command: "check",
          ok: finalExitCode === EXIT_CODES.PASS,
          exitCode: finalExitCode,
          limits: { maxStates, maxEdges, maxDepth, timeoutMs },
          summary: counts,
          results,
          disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
        },
        null,
        2
      ) + "\n"
    );
  } else {
    io.stdout("Airlock Core — Mode A Verification Results\n");
    for (const r of results) {
      const witnessPart =
        r.verdict === VERDICTS.FAIL && r.witnessActions
          ? ` invariant=${r.violatedInvariantId} witness=[${r.witnessActions.join(" -> ")}]`
          : "";
      const outPart = r.exportedBundlePath ? ` out=${r.exportedBundlePath}` : "";
      io.stdout(
        `  [${r.verdict}] ${r.modelKey.padEnd(12)} reason=${r.terminationReason} states=${r.discoveredStates} edges=${r.examinedEdges} depth=${r.maxStateDepth} bundleDigest=${r.digests.bundleDigest.slice(0, 16)}...${witnessPart}${outPart}\n`
      );
    }
    io.stdout(
      `\nSummary: ${counts.total} model(s) — PASS=${counts.pass}, FAIL=${counts.fail}, INCONCLUSIVE=${counts.inconclusive}, ERROR=${counts.error} (exitCode=${finalExitCode})\n`
    );
    io.stdout(`Note: ${MODEL_VS_CONTRACT_DISCLOSURE}\n`);
  }

  return finalExitCode;
}
