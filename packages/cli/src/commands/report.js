/**
 * `airlock report <bundle.json>` — Human-readable or JSON evidence bundle report.
 */

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  MODEL_VS_CONTRACT_DISCLOSURE,
  SHORTEST_PATH_STATUS,
  formatHumanSummary,
  parseAndValidateBundle,
} from "../../../evidence/src/index.js";
import { CliUsageError, parseArgs } from "../args.js";
import {
  CLI_RESULT_SCHEMA,
  EXIT_CODES,
  exitCodeForReplayResult,
} from "../constants.js";
import { replayBundleJson } from "./replay.js";

export const REPORT_HELP = `Usage: airlock report <bundle.json> [options]

Render a human-readable or JSON summary of an al9.evidence-bundle.v1 bundle,
clearly separating model verdict, replay status, shortest-path status, and
the finite-model non-audit boundary.

Options:
  --format <text|markdown>  Human-readable format (default: text)
  --replay                  Independently replay/recheck the bundle before reporting
  --check-shortest-path     Confirm witness minimality via BFS (implies --replay)
  --no-recheck-pass         Skip exhaustive PASS recheck when --replay is used
  --json                    Emit machine-readable JSON output
  --ci                      CI mode (implies --json, strict exit codes)
  -h, --help                Show this help message
`;

/**
 * Execute `airlock report <bundle.json>`.
 *
 * @param {string[]} argv
 * @param {{ cwd: string, stdout: (s: string) => void, stderr: (s: string) => void }} io
 */
export async function runReportCommand(argv, io) {
  const { flags, positionals } = parseArgs(argv, {
    booleans: ["replay", "check-shortest-path", "no-recheck-pass", "json", "ci", "help"],
    strings: ["format"],
    aliases: { "-h": "help" },
  });

  if (flags.help) {
    io.stdout(REPORT_HELP);
    return EXIT_CODES.PASS;
  }

  if (positionals.length !== 1) {
    throw new CliUsageError("Usage: airlock report <bundle.json> [options]");
  }

  const format = flags.format ?? "text";
  if (format !== "text" && format !== "markdown") {
    throw new CliUsageError(
      `Invalid value for --format: expected 'text' or 'markdown', got ${JSON.stringify(format)}.`
    );
  }

  const jsonMode = Boolean(flags.json || flags.ci);
  const doReplay = Boolean(flags.replay || flags["check-shortest-path"]);
  const bundlePath = resolve(io.cwd, positionals[0]);

  if (!existsSync(bundlePath)) {
    const msg = `Bundle file not found: ${bundlePath}`;
    if (jsonMode) {
      io.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "report",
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
            command: "report",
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

  const parsed = await parseAndValidateBundle(rawJson);
  if (!parsed.ok || !parsed.bundle) {
    const exitCode = EXIT_CODES.INTEGRITY_REJECTED;
    if (jsonMode) {
      io.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "report",
            ok: false,
            exitCode,
            bundlePath,
            status: parsed.status,
            code: parsed.code,
            message: parsed.message,
            errors: parsed.errors,
            disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      io.stderr(`Integrity Error (${parsed.status}): ${parsed.message}\n`);
    }
    return exitCode;
  }

  let verificationResult = null;
  let exitCode = EXIT_CODES.PASS;
  if (doReplay) {
    verificationResult = await replayBundleJson(rawJson, {
      confirmShortestPath: Boolean(flags["check-shortest-path"]),
      recheckPass: !flags["no-recheck-pass"],
    });
    exitCode = exitCodeForReplayResult(verificationResult);
  }

  const bundle = parsed.bundle;
  const replayStatus = verificationResult ? verificationResult.status : "NOT_RUN";
  const shortestPathStatus =
    verificationResult?.shortestPath?.status ?? SHORTEST_PATH_STATUS.NOT_CHECKED;

  if (jsonMode) {
    io.stdout(
      JSON.stringify(
        {
          schema: CLI_RESULT_SCHEMA,
          command: "report",
          ok: exitCode === EXIT_CODES.PASS,
          exitCode,
          bundlePath,
          bundleSchema: bundle.schema,
          mode: bundle.mode,
          model: {
            id: bundle.model.id,
            revision: bundle.model.revision,
            variant: bundle.model.variant,
            sourceSha256: bundle.model.sourceSha256,
            assumptions: bundle.model.assumptions,
            invariants: bundle.model.invariants,
          },
          engine: bundle.engine,
          limits: bundle.limits,
          report: bundle.report,
          witness: bundle.witness,
          digests: bundle.digests,
          replay: {
            executed: doReplay,
            status: replayStatus,
            message: verificationResult?.message ?? "Independent replay was not requested (pass --replay to verify against installed WASM).",
            passRecheck: verificationResult?.passRecheck ?? null,
          },
          shortestPath: verificationResult?.shortestPath ?? {
            status: shortestPathStatus,
            witnessStepCount: bundle.witness?.stepCount ?? null,
            bfsShortestStepCount: null,
            canonicalWitnessMatch: null,
          },
          nonDeterministicObservation: bundle.nonDeterministicObservation ?? null,
          nonAuditBoundary: {
            audited: false,
            disclosure: MODEL_VS_CONTRACT_DISCLOSURE,
          },
        },
        null,
        2
      ) + "\n"
    );
  } else {
    const summaryText = formatHumanSummary(bundle, {
      format,
      verificationResult: verificationResult ?? {
        status: "NOT_RUN",
        message: "Digests and schema validated; pass --replay to independently execute WASM replay.",
        shortestPath: { status: SHORTEST_PATH_STATUS.NOT_CHECKED },
      },
    });
    io.stdout(summaryText);
  }

  return exitCode;
}
