/**
 * Airlock Core CLI — Exit Code & JSON Schema Contract (`@al9/cli`).
 *
 * Non-overlapping exit codes (strictly enforced across all subcommands):
 *   0: PASS / REPLAY_VERIFIED / PASS_RECHECKED (clean verification or command success)
 *   1: FAIL (counterexample / invariant violation found — valid verification finding, NOT a tool crash)
 *   2: INCONCLUSIVE / CANCELLED / INCOMPLETE_UNVERIFIED / PASS_UNRECHECKED (incomplete run — NEVER exit 0)
 *   3: DIGEST_REJECTED / REPLAY_REJECTED / PARSE_REJECTED / SCHEMA_REJECTED / UNKNOWN_BUILD /
 *      MODE_MISMATCH / REPRODUCTION_*_MISMATCH / NON_MINIMAL_WITNESS / BFS_DISAGREEMENT (integrity rejection)
 *   4: ERROR / COMPILE_ERROR / invalid CLI arguments / I/O or tool error
 */

import {
  REPLAY_STATUS,
  SHORTEST_PATH_STATUS,
  TERMINATION_REASONS,
  VERDICTS,
} from "../../evidence/src/index.js";

export const CLI_VERSION = "0.1.0";
export const CLI_RESULT_SCHEMA = "al9.cli-result.v1";
export const WORKSPACE_CONFIG_SCHEMA = "al9.workspace-config.v1";

export const EXIT_CODES = Object.freeze({
  PASS: 0,
  FAIL: 1,
  INCONCLUSIVE: 2,
  INTEGRITY_REJECTED: 3,
  ERROR: 4,
});

export const INTEGRITY_REJECTION_STATUSES = new Set([
  REPLAY_STATUS.PARSE_REJECTED,
  REPLAY_STATUS.SCHEMA_REJECTED,
  REPLAY_STATUS.DIGEST_REJECTED,
  REPLAY_STATUS.MODE_MISMATCH,
  REPLAY_STATUS.UNKNOWN_BUILD,
  REPLAY_STATUS.UNKNOWN_COMPILER,
  REPLAY_STATUS.UNKNOWN_VFS,
  REPLAY_STATUS.REPLAY_REJECTED,
  REPLAY_STATUS.REPRODUCTION_VERDICT_MISMATCH,
  REPLAY_STATUS.REPRODUCTION_COUNTS_MISMATCH,
  REPLAY_STATUS.REPRODUCTION_WITNESS_MISMATCH,
  REPLAY_STATUS.REPRODUCTION_DIGEST_MISMATCH,
  SHORTEST_PATH_STATUS.NON_MINIMAL_WITNESS,
  SHORTEST_PATH_STATUS.BFS_DISAGREEMENT,
]);

/**
 * Map a Mode A verification verdict to its strict CLI exit code.
 *
 * @param {string} verdict
 * @returns {number}
 */
export function exitCodeForVerdict(verdict) {
  switch (verdict) {
    case VERDICTS.PASS:
      return EXIT_CODES.PASS;
    case VERDICTS.FAIL:
      return EXIT_CODES.FAIL;
    case VERDICTS.INCONCLUSIVE:
    case VERDICTS.CANCELLED:
      return EXIT_CODES.INCONCLUSIVE;
    case VERDICTS.ERROR:
    case VERDICTS.COMPILE_ERROR:
    default:
      return EXIT_CODES.ERROR;
  }
}

/**
 * Map an independent replay/recheck result to its strict CLI exit code.
 *
 * @param {{ status: string, shortestPath?: { status?: string } | null }} replayResult
 * @returns {number}
 */
export function exitCodeForReplayResult(replayResult) {
  if (!replayResult || typeof replayResult.status !== "string") {
    return EXIT_CODES.ERROR;
  }

  const spStatus = replayResult.shortestPath?.status ?? null;
  if (
    spStatus === SHORTEST_PATH_STATUS.NON_MINIMAL_WITNESS ||
    spStatus === SHORTEST_PATH_STATUS.BFS_DISAGREEMENT
  ) {
    return EXIT_CODES.INTEGRITY_REJECTED;
  }

  switch (replayResult.status) {
    case REPLAY_STATUS.REPLAY_VERIFIED:
    case REPLAY_STATUS.PASS_RECHECKED:
      return EXIT_CODES.PASS;
    case REPLAY_STATUS.INCOMPLETE_UNVERIFIED:
    case REPLAY_STATUS.PASS_UNRECHECKED:
      return EXIT_CODES.INCONCLUSIVE;
    case REPLAY_STATUS.ERROR:
    case REPLAY_STATUS.COMPILE_ERROR:
      return EXIT_CODES.ERROR;
    default:
      if (INTEGRITY_REJECTION_STATUSES.has(replayResult.status)) {
        return EXIT_CODES.INTEGRITY_REJECTED;
      }
      return EXIT_CODES.ERROR;
  }
}

/**
 * Aggregate multiple exit codes using strict severity precedence:
 *   4 (ERROR) > 3 (INTEGRITY_REJECTED) > 2 (INCONCLUSIVE) > 1 (FAIL) > 0 (PASS)
 *
 * @param {number[]} codes
 * @returns {number}
 */
export function aggregateExitCodes(codes) {
  if (!Array.isArray(codes) || codes.length === 0) {
    return EXIT_CODES.PASS;
  }
  let highest = EXIT_CODES.PASS;
  for (const code of codes) {
    if (code > highest) highest = code;
  }
  return highest;
}

/**
 * Normalize an `@al9/engine` terminationReason string into an `@al9/evidence`
 * `TERMINATION_REASONS` enum value.
 *
 * @param {string} engineReason
 * @param {string} verdict
 * @returns {string}
 */
export function normalizeTerminationReason(engineReason, verdict) {
  switch (engineReason) {
    case "EXHAUSTIVE":
    case "EXHAUSTED":
      return TERMINATION_REASONS.EXHAUSTED;
    case "VIOLATION":
    case "VIOLATION_FOUND":
      return TERMINATION_REASONS.VIOLATION_FOUND;
    case "MAX_STATES":
    case "STATE_LIMIT":
      return TERMINATION_REASONS.STATE_LIMIT;
    case "MAX_EDGES":
    case "EDGE_LIMIT":
      return TERMINATION_REASONS.EDGE_LIMIT;
    case "MAX_DEPTH":
    case "DEPTH_LIMIT":
      return TERMINATION_REASONS.DEPTH_LIMIT;
    case "STEP_LIMIT":
      return TERMINATION_REASONS.STEP_LIMIT;
    case "MEMORY_LIMIT":
      return TERMINATION_REASONS.MEMORY_LIMIT;
    case "ALLOC_LIMIT":
      return TERMINATION_REASONS.ALLOC_LIMIT;
    case "TIME_LIMIT":
      return TERMINATION_REASONS.TIME_LIMIT;
    case "CANCELLED":
      return TERMINATION_REASONS.CANCELLED;
    case "COMPILE_ERROR":
      return TERMINATION_REASONS.COMPILE_ERROR;
    case "TRAP":
      return TERMINATION_REASONS.TRAP;
    default:
      if (verdict === VERDICTS.PASS) return TERMINATION_REASONS.EXHAUSTED;
      if (verdict === VERDICTS.FAIL) return TERMINATION_REASONS.VIOLATION_FOUND;
      return TERMINATION_REASONS.ERROR;
  }
}
