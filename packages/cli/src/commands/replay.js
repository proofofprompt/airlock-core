/**
 * `airlock replay <bundle.json>` — Independent offline evidence validation & replay.
 */

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  MODEL_VS_CONTRACT_DISCLOSURE,
  TrustedBuildRegistry,
  parseAndValidateBundle,
  verifyModeABundle,
} from "../../../evidence/src/index.js";
import { CliUsageError, parseArgs } from "../args.js";
import {
  CLI_RESULT_SCHEMA,
  EXIT_CODES,
  exitCodeForReplayResult,
} from "../constants.js";
import { createInstalledTrustedBuildResolver } from "../model-registry.js";

export const REPLAY_HELP = `Usage: airlock replay <bundle.json> [options]

Independently validate and replay an al9.evidence-bundle.v1 JSON bundle offline
using @al9/evidence and installed curated @al9/engine WASM modules.

Options:
  --check-shortest-path   Re-run BFS to confirm witness minimality (rejects NON_MINIMAL_WITNESS with exit 3)
  --no-recheck-pass       Skip full exhaustive exploration re-run on PASS bundles (yields PASS_UNRECHECKED, exit 2)
  --json                  Emit machine-readable JSON output
  --ci                    CI mode (implies --json, strict exit codes)
  -h, --help              Show this help message
`;

/**
 * Perform independent offline validation & replay of a raw JSON bundle string.
 * Shared by `airlock replay` and `airlock report --replay`.
 *
 * @param {string} rawJson
 * @param {{ confirmShortestPath?: boolean, recheckPass?: boolean }} [opts]
 */
export async function replayBundleJson(rawJson, opts = {}) {
  const confirmShortestPath = Boolean(opts.confirmShortestPath);
  const recheckPass = opts.recheckPass !== false;

  const parsed = await parseAndValidateBundle(rawJson);
  const registry = new TrustedBuildRegistry();

  if (parsed.ok && parsed.bundle) {
    const resolveBuild = createInstalledTrustedBuildResolver();
    const matched = await resolveBuild(parsed.bundle);
    if (matched) {
      registry.register(matched);
    }
  }

  return verifyModeABundle(rawJson, {
    trustedBuilds: registry,
    confirmShortestPath,
    recheckPass,
  });
}

/**
 * Execute `airlock replay <bundle.json>`.
 *
 * @param {string[]} argv
 * @param {{ cwd: string, stdout: (s: string) => void, stderr: (s: string) => void }} io
 */
export async function runReplayCommand(argv, io) {
  const { flags, positionals } = parseArgs(argv, {
    booleans: ["check-shortest-path", "no-recheck-pass", "json", "ci", "help"],
    aliases: { "-h": "help" },
  });

  if (flags.help) {
    io.stdout(REPLAY_HELP);
    return EXIT_CODES.PASS;
  }

  if (positionals.length !== 1) {
    throw new CliUsageError("Usage: airlock replay <bundle.json> [options]");
  }

  const jsonMode = Boolean(flags.json || flags.ci);
  const bundlePath = resolve(io.cwd, positionals[0]);

  if (!existsSync(bundlePath)) {
    const msg = `Bundle file not found: ${bundlePath}`;
    if (jsonMode) {
      io.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "replay",
            ok: false,
            exitCode: EXIT_CODES.ERROR,
            status: "ERROR",
            code: "FILE_NOT_FOUND",
            bundlePath,
            message: msg,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      io.stderr(`Error: ${msg}\n`);
    }
    return EXIT_CODES.ERROR;
  }

  let rawJson;
  try {
    rawJson = readFileSync(bundlePath, "utf8");
  } catch (err) {
    const msg = `Failed to read bundle file ${bundlePath}: ${err.message}`;
    if (jsonMode) {
      io.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "replay",
            ok: false,
            exitCode: EXIT_CODES.ERROR,
            status: "ERROR",
            code: "IO_ERROR",
            bundlePath,
            message: msg,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      io.stderr(`Error: ${msg}\n`);
    }
    return EXIT_CODES.ERROR;
  }

  const result = await replayBundleJson(rawJson, {
    confirmShortestPath: Boolean(flags["check-shortest-path"]),
    recheckPass: !flags["no-recheck-pass"],
  });

  const exitCode = exitCodeForReplayResult(result);
  const bundle = result.bundle;

  const payload = {
    schema: CLI_RESULT_SCHEMA,
    command: "replay",
    ok: exitCode === EXIT_CODES.PASS,
    exitCode,
    bundlePath,
    status: result.status,
    code: result.code,
    message: result.message,
    model: bundle
      ? {
          id: bundle.model.id,
          variant: bundle.model.variant,
          revision: bundle.model.revision,
          buildId: bundle.engine.buildId,
        }
      : null,
    modelVerdict: bundle?.report?.verdict ?? null,
    terminationReason: bundle?.report?.terminationReason ?? null,
    replayStatus: result.status,
    shortestPath: result.shortestPath,
    passRecheck: result.passRecheck,
    buildCompatibility: result.buildCompatibility,
    digests: result.recomputedDigests,
    errors: result.errors,
    disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
  };

  if (jsonMode) {
    io.stdout(JSON.stringify(payload, null, 2) + "\n");
  } else {
    io.stdout("Airlock Core — Independent Evidence Replay\n");
    io.stdout(`  Bundle:          ${bundlePath}\n`);
    if (bundle) {
      io.stdout(
        `  Model:           ${bundle.model.id} (${bundle.model.variant}, buildId=${bundle.engine.buildId})\n`
      );
      io.stdout(
        `  Model Verdict:   ${bundle.report.verdict} (${bundle.report.terminationReason})\n`
      );
    }
    io.stdout(`  Replay Status:   ${result.status}\n`);
    io.stdout(`  Shortest Path:   ${result.shortestPath?.status ?? "NOT_CHECKED"}\n`);
    if (result.passRecheck && result.passRecheck.status !== "NOT_APPLICABLE") {
      io.stdout(`  PASS Recheck:    ${result.passRecheck.status}\n`);
    }
    if (result.recomputedDigests?.bundleDigest) {
      io.stdout(`  Bundle Digest:   ${result.recomputedDigests.bundleDigest}\n`);
    }
    io.stdout(`  Detail:          ${result.message}\n`);
    io.stdout(`  Exit Code:       ${exitCode}\n`);
    io.stdout(`\nNote: ${MODEL_VS_CONTRACT_DISCLOSURE}\n`);
  }

  return exitCode;
}
