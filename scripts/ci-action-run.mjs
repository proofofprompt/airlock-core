#!/usr/bin/env node
/**
 * Airlock Core — GitHub Action Runner (`scripts/ci-action-run.mjs`).
 *
 * Executes `@al9/cli` (`check` + independent `replay` with `--ci --json`),
 * exports canonical `al9.evidence-bundle.v1` JSON bundles and `summary.json`
 * into `evidence-dir`, writes a Markdown Job Summary (`GITHUB_STEP_SUMMARY`),
 * and sets `GITHUB_OUTPUT` (`verdict`, `exit-code`, `evidence-dir`, `summary-json`).
 *
 * Zero third-party runtime dependencies; zero network calls.
 * All GitHub Action inputs are read strictly from `INPUT_*` environment variables.
 */

import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";

import { CLI_VERSION, EXIT_CODES, runCli } from "../packages/cli/src/index.js";
import { aggregateExitCodes } from "../packages/cli/src/constants.js";
import { MODEL_VS_CONTRACT_DISCLOSURE } from "../packages/evidence/src/index.js";

export const CI_ACTION_SUMMARY_SCHEMA = "al9.ci-action-summary.v1";

const DEFAULT_MODELS = "m0-guarded,m3-guarded";
const DEFAULT_EVIDENCE_DIR = "airlock-evidence";

class ActionInputError extends Error {
  constructor(message) {
    super(message);
    this.name = "ActionInputError";
    this.code = "ACTION_INPUT_ERROR";
  }
}

function getInput(env, name, defaultValue = "") {
  const key = `INPUT_${name.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}`;
  const raw = env[key];
  if (raw === undefined || raw === null) {
    return defaultValue;
  }
  const trimmed = String(raw).trim();
  return trimmed.length > 0 ? trimmed : defaultValue;
}

function parseBoolInput(env, name, defaultValue) {
  const raw = getInput(env, name, defaultValue ? "true" : "false").toLowerCase();
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new ActionInputError(
    `Invalid boolean input '${name}': expected 'true' or 'false', got ${JSON.stringify(raw)}.`
  );
}

function parseOptionalIntInput(env, name, { min = 0, max = 0xffffffff } = {}) {
  const raw = getInput(env, name, "");
  if (raw === "") return null;
  if (!/^\d+$/.test(raw)) {
    throw new ActionInputError(
      `Invalid integer input '${name}': expected a base-10 integer between ${min} and ${max}, got ${JSON.stringify(raw)}.`
    );
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new ActionInputError(
      `Invalid integer input '${name}': expected a value between ${min} and ${max}, got ${raw}.`
    );
  }
  return parsed;
}

function parseModelsInput(rawModels) {
  const tokens = rawModels
    .split(/[,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.length === 0) {
    throw new ActionInputError(
      "Input 'models' must specify at least one curated model key or 'all'."
    );
  }

  for (const token of tokens) {
    if (token.startsWith("-")) {
      throw new ActionInputError(
        `Invalid model token ${JSON.stringify(token)}: model keys must not start with '-'.`
      );
    }
    if (!/^[a-z0-9][a-z0-9-]*$/i.test(token)) {
      throw new ActionInputError(
        `Invalid model token ${JSON.stringify(token)}: only alphanumeric characters and hyphens are allowed.`
      );
    }
  }

  const deduped = Array.from(new Set(tokens));
  const useAll = deduped.length === 1 && deduped[0].toLowerCase() === "all";
  if (!useAll && deduped.some((t) => t.toLowerCase() === "all")) {
    throw new ActionInputError(
      "Input 'models' cannot combine 'all' with individual model keys."
    );
  }

  return { useAll, models: useAll ? ["all"] : deduped };
}

function verdictFromExitCode(exitCode) {
  switch (exitCode) {
    case EXIT_CODES.PASS:
      return "PASS";
    case EXIT_CODES.FAIL:
      return "FAIL";
    case EXIT_CODES.INCONCLUSIVE:
      return "INCONCLUSIVE";
    case EXIT_CODES.INTEGRITY_REJECTED:
      return "INTEGRITY_REJECTED";
    case EXIT_CODES.ERROR:
    default:
      return "ERROR";
  }
}

function escapeMarkdownCell(value) {
  return String(value ?? "—").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function writeGithubOutput(outputPath, entries) {
  if (!outputPath) return;
  const lines = [];
  for (const [key, rawVal] of Object.entries(entries)) {
    const val = String(rawVal ?? "");
    if (val.includes("\n") || val.includes("\r")) {
      const delimiter = `AIRLOCK_EOF_${key.toUpperCase()}`;
      lines.push(`${key}<<${delimiter}\n${val}\n${delimiter}\n`);
    } else {
      lines.push(`${key}=${val}\n`);
    }
  }
  appendFileSync(outputPath, lines.join(""), "utf8");
}

function renderJobSummaryMarkdown(summary) {
  const lines = [];
  const verdictLabels = {
    PASS: "PASS (All Checked Models Exhaustively Verified & Rechecked)",
    FAIL: "FAIL (Counterexample / Invariant Violation Detected)",
    INCONCLUSIVE: "INCONCLUSIVE (Bounded or Incomplete Exploration — Non-False-Pass)",
    INTEGRITY_REJECTED: "INTEGRITY_REJECTED (Evidence Replay or Minimality Check Failed)",
    ERROR: "ERROR (Configuration, CLI, or Runtime Failure)",
  };

  lines.push("## Airlock Core Verification Summary");
  lines.push("");
  lines.push(`- **Overall Verdict:** \`${summary.verdict}\` — ${verdictLabels[summary.verdict] ?? summary.verdict}`);
  lines.push(`- **Strict Exit Code:** \`${summary.exitCode}\` (process exit: \`${summary.processExitCode}\`)`);
  lines.push(`- **Models Checked:** ${summary.counts.total} (\`PASS=${summary.counts.pass}\`, \`FAIL=${summary.counts.fail}\`, \`INCONCLUSIVE=${summary.counts.inconclusive}\`, \`INTEGRITY_REJECTED=${summary.counts.integrityRejected}\`, \`ERROR=${summary.counts.error}\`)`);
  if (summary.limits) {
    lines.push(
      `- **Bounds:** \`max-states=${summary.limits.maxStates}\`, \`max-edges=${summary.limits.maxEdges}\`, \`max-depth=${summary.limits.maxDepth}\`, \`timeout-ms=${summary.limits.timeoutMs}\`, \`check-shortest-path=${summary.inputs.checkShortestPath}\``
    );
  }
  lines.push(`- **Evidence Directory:** \`${summary.inputs.evidenceDir}\``);
  lines.push("");

  if (summary.error) {
    lines.push("### Error Details");
    lines.push("");
    lines.push(`\`${summary.error.code}\`: ${summary.error.message}`);
    lines.push("");
  }

  if (summary.results.length > 0) {
    lines.push(
      "| Model | Verdict | Termination | States | Edges | Depth | Invariant | Witness Steps | Replay Status | Shortest Path | Bundle |"
    );
    lines.push(
      "| --- | --- | --- | ---: | ---: | ---: | --- | ---: | --- | --- | --- |"
    );
    for (const r of summary.results) {
      const invariant = r.violatedInvariantId ? `\`${escapeMarkdownCell(r.violatedInvariantId)}\`` : "—";
      const witnessSteps = r.witnessStepCount !== null && r.witnessStepCount !== undefined ? String(r.witnessStepCount) : "—";
      const bundleLabel = r.bundleFile ? `\`${escapeMarkdownCell(r.bundleFile)}\`` : "—";
      lines.push(
        `| \`${escapeMarkdownCell(r.modelKey)}\` | \`${escapeMarkdownCell(r.verdict)}\` | \`${escapeMarkdownCell(r.terminationReason)}\` | ${r.discoveredStates} | ${r.examinedEdges} | ${r.maxStateDepth} | ${invariant} | ${witnessSteps} | \`${escapeMarkdownCell(r.replayStatus)}\` | \`${escapeMarkdownCell(r.shortestPathStatus)}\` | ${bundleLabel} |`
      );
    }
    lines.push("");

    const failing = summary.results.filter((r) => r.verdict === "FAIL" && Array.isArray(r.witnessActions));
    if (failing.length > 0) {
      lines.push("### Replayable Counterexample Witnesses");
      lines.push("");
      for (const r of failing) {
        lines.push(
          `- **\`${r.modelKey}\`** violated \`${r.violatedInvariantId}\` in ${r.witnessStepCount} step(s) (\`${r.replayStatus}\`, \`${r.shortestPathStatus}\`): \`${r.witnessActions.join(" -> ")}\``
        );
      }
      lines.push("");
    }
  }

  lines.push(`> **Scope Disclosure:** ${summary.disclaimer}`);
  lines.push("");
  return lines.join("\n");
}

async function invokeCliJson(argv, cwd) {
  let stdoutBuf = "";
  let stderrBuf = "";
  const exitCode = await runCli(argv, {
    cwd,
    stdout: (chunk) => {
      stdoutBuf += chunk;
    },
    stderr: (chunk) => {
      stderrBuf += chunk;
    },
  });

  let payload = null;
  if (stdoutBuf.trim().length > 0) {
    payload = JSON.parse(stdoutBuf);
  }
  return { exitCode, payload, stdout: stdoutBuf, stderr: stderrBuf };
}

/**
 * Execute the Airlock Core GitHub Action workflow step.
 *
 * @param {{ env?: NodeJS.ProcessEnv, cwd?: string, stdout?: (s: string) => void, stderr?: (s: string) => void }} [opts]
 * @returns {Promise<{ processExitCode: number, summary: object }>}
 */
export async function runGitHubAction(opts = {}) {
  const env = opts.env ?? process.env;
  const cwd = opts.cwd ?? process.cwd();
  const stdout = opts.stdout ?? ((s) => process.stdout.write(s));
  const stderr = opts.stderr ?? ((s) => process.stderr.write(s));

  const githubOutputPath = env.GITHUB_OUTPUT ? String(env.GITHUB_OUTPUT).trim() : "";
  const githubSummaryPath = env.GITHUB_STEP_SUMMARY ? String(env.GITHUB_STEP_SUMMARY).trim() : "";

  const rawEvidenceDir = getInput(env, "evidence-dir", DEFAULT_EVIDENCE_DIR);
  const resolvedEvidenceDir = resolve(cwd, rawEvidenceDir);
  const summaryJsonPath = resolve(resolvedEvidenceDir, "summary.json");

  let summary;
  let processExitCode = EXIT_CODES.ERROR;

  try {
    const rawModels = getInput(env, "models", DEFAULT_MODELS);
    const { useAll, models } = parseModelsInput(rawModels);
    const maxStates = parseOptionalIntInput(env, "max-states", { min: 1 });
    const maxEdges = parseOptionalIntInput(env, "max-edges", { min: 1 });
    const maxDepth = parseOptionalIntInput(env, "max-depth", { min: 0 });
    const timeoutMs = parseOptionalIntInput(env, "timeout-ms", { min: 1, max: 3_600_000 });
    const checkShortestPath = parseBoolInput(env, "check-shortest-path", true);
    const failOnViolation = parseBoolInput(env, "fail-on-violation", true);
    const failOnInconclusive = parseBoolInput(env, "fail-on-inconclusive", true);

    mkdirSync(resolvedEvidenceDir, { recursive: true });

    const checkArgv = ["check", "--ci", "--json"];
    if (useAll) {
      checkArgv.push("--all");
    } else {
      checkArgv.push(...models);
    }
    if (maxStates !== null) checkArgv.push("--max-states", String(maxStates));
    if (maxEdges !== null) checkArgv.push("--max-edges", String(maxEdges));
    if (maxDepth !== null) checkArgv.push("--max-depth", String(maxDepth));
    if (timeoutMs !== null) checkArgv.push("--timeout-ms", String(timeoutMs));

    // When checking a single model, `airlock check --out` expects a file path;
    // when checking multiple models (or --all), it expects a directory path.
    const outTarget =
      !useAll && models.length === 1
        ? resolve(resolvedEvidenceDir, `${models[0]}.evidence.json`)
        : resolvedEvidenceDir;
    checkArgv.push("--out", outTarget);

    const checkRun = await invokeCliJson(checkArgv, cwd);

    if (!checkRun.payload || checkRun.payload.status === "ERROR") {
      const errCode = checkRun.payload?.code ?? "CLI_CHECK_ERROR";
      const errMsg =
        checkRun.payload?.message ??
        (checkRun.stderr.trim() || `airlock check failed with exit code ${checkRun.exitCode}`);

      summary = {
        schema: CI_ACTION_SUMMARY_SCHEMA,
        actionVersion: CLI_VERSION,
        verdict: "ERROR",
        exitCode: EXIT_CODES.ERROR,
        processExitCode: EXIT_CODES.ERROR,
        ok: false,
        inputs: {
          models,
          maxStates,
          maxEdges,
          maxDepth,
          timeoutMs,
          evidenceDir: resolvedEvidenceDir,
          checkShortestPath,
          failOnViolation,
          failOnInconclusive,
        },
        limits: null,
        counts: { total: 0, pass: 0, fail: 0, inconclusive: 0, integrityRejected: 0, error: 1 },
        results: [],
        error: { code: errCode, message: errMsg },
        disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
      };
      processExitCode = EXIT_CODES.ERROR;
    } else {
      const combinedResults = [];
      const effectiveCodes = [];

      for (const item of checkRun.payload.results) {
        const bundlePath = item.exportedBundlePath;
        const replayArgv = ["replay", bundlePath, "--ci", "--json"];
        if (checkShortestPath) {
          replayArgv.push("--check-shortest-path");
        }
        const replayRun = await invokeCliJson(replayArgv, cwd);
        const replayStatus = replayRun.payload?.replayStatus ?? replayRun.payload?.status ?? "ERROR";
        const shortestPathStatus = replayRun.payload?.shortestPath?.status ?? "NOT_CHECKED";
        const effectiveExitCode = aggregateExitCodes([item.exitCode, replayRun.exitCode]);
        effectiveCodes.push(effectiveExitCode);

        combinedResults.push({
          modelKey: item.modelKey,
          modelId: item.modelId,
          variant: item.variant,
          verdict: item.verdict,
          terminationReason: item.terminationReason,
          checkExitCode: item.exitCode,
          replayStatus,
          replayExitCode: replayRun.exitCode,
          shortestPathStatus,
          effectiveExitCode,
          discoveredStates: item.discoveredStates,
          examinedEdges: item.examinedEdges,
          maxStateDepth: item.maxStateDepth,
          violatedInvariantId: item.violatedInvariantId ?? null,
          witnessStepCount: item.witnessStepCount ?? null,
          witnessActions: item.witnessActions ?? null,
          bundleFile: bundlePath ? basename(bundlePath) : null,
          bundleDigest: item.digests?.bundleDigest ?? null,
        });
      }

      const strictExitCode = aggregateExitCodes(effectiveCodes);
      const overallVerdict = verdictFromExitCode(strictExitCode);

      if (strictExitCode === EXIT_CODES.FAIL && !failOnViolation) {
        processExitCode = EXIT_CODES.PASS;
      } else if (strictExitCode === EXIT_CODES.INCONCLUSIVE && !failOnInconclusive) {
        processExitCode = EXIT_CODES.PASS;
      } else {
        processExitCode = strictExitCode;
      }

      const counts = {
        total: combinedResults.length,
        pass: combinedResults.filter((r) => r.effectiveExitCode === EXIT_CODES.PASS).length,
        fail: combinedResults.filter((r) => r.effectiveExitCode === EXIT_CODES.FAIL).length,
        inconclusive: combinedResults.filter((r) => r.effectiveExitCode === EXIT_CODES.INCONCLUSIVE).length,
        integrityRejected: combinedResults.filter(
          (r) => r.effectiveExitCode === EXIT_CODES.INTEGRITY_REJECTED
        ).length,
        error: combinedResults.filter((r) => r.effectiveExitCode === EXIT_CODES.ERROR).length,
      };

      summary = {
        schema: CI_ACTION_SUMMARY_SCHEMA,
        actionVersion: CLI_VERSION,
        verdict: overallVerdict,
        exitCode: strictExitCode,
        processExitCode,
        ok: strictExitCode === EXIT_CODES.PASS,
        inputs: {
          models,
          maxStates,
          maxEdges,
          maxDepth,
          timeoutMs,
          evidenceDir: resolvedEvidenceDir,
          checkShortestPath,
          failOnViolation,
          failOnInconclusive,
        },
        limits: checkRun.payload.limits,
        counts,
        results: combinedResults,
        error: null,
        disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
      };
    }
  } catch (err) {
    const code = err?.code ?? "ACTION_ERROR";
    const message = err instanceof Error ? err.message : String(err);
    summary = {
      schema: CI_ACTION_SUMMARY_SCHEMA,
      actionVersion: CLI_VERSION,
      verdict: "ERROR",
      exitCode: EXIT_CODES.ERROR,
      processExitCode: EXIT_CODES.ERROR,
      ok: false,
      inputs: {
        models: [],
        maxStates: null,
        maxEdges: null,
        maxDepth: null,
        timeoutMs: null,
        evidenceDir: resolvedEvidenceDir,
        checkShortestPath: true,
        failOnViolation: true,
        failOnInconclusive: true,
      },
      limits: null,
      counts: { total: 0, pass: 0, fail: 0, inconclusive: 0, integrityRejected: 0, error: 1 },
      results: [],
      error: { code, message },
      disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
    };
    processExitCode = EXIT_CODES.ERROR;
  }

  mkdirSync(resolvedEvidenceDir, { recursive: true });
  writeFileSync(summaryJsonPath, JSON.stringify(summary, null, 2) + "\n", "utf8");

  if (githubOutputPath) {
    writeGithubOutput(githubOutputPath, {
      verdict: summary.verdict,
      "exit-code": String(summary.exitCode),
      "evidence-dir": resolvedEvidenceDir,
      "summary-json": summaryJsonPath,
    });
  }

  const markdownSummary = renderJobSummaryMarkdown(summary);
  if (githubSummaryPath) {
    appendFileSync(githubSummaryPath, markdownSummary, "utf8");
  }

  if (summary.error) {
    stderr(`Airlock Action ERROR (${summary.error.code}): ${summary.error.message}\n`);
  } else {
    stdout(
      `Airlock Action complete: verdict=${summary.verdict} exitCode=${summary.exitCode} processExitCode=${summary.processExitCode} models=${summary.counts.total} evidenceDir=${resolvedEvidenceDir}\n`
    );
  }

  return { processExitCode, summary };
}

// Execute when invoked directly as a script
const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
  const { processExitCode } = await runGitHubAction();
  process.exit(processExitCode);
}
