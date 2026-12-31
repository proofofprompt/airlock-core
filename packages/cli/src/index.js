/**
 * Airlock Core Standalone Offline CLI (`@al9/cli`) — Main Dispatcher.
 *
 * Zero third-party runtime dependencies; zero network calls.
 */

import { CliUsageError } from "./args.js";
import { CLI_RESULT_SCHEMA, CLI_VERSION, EXIT_CODES } from "./constants.js";
import { runCheckCommand } from "./commands/check.js";
import { runInitCommand } from "./commands/init.js";
import { runReplayCommand } from "./commands/replay.js";
import { runReportCommand } from "./commands/report.js";

export { CLI_RESULT_SCHEMA, CLI_VERSION, EXIT_CODES } from "./constants.js";

export const ROOT_HELP = `airlock v${CLI_VERSION} — Airlock Core Standalone Offline Verification CLI

Usage:
  airlock <command> [options]

Commands:
  init [dir]                  Scaffold a starter offline verification workspace
  check [modelKey...]         Run Mode A verification on curated models and export evidence
  replay <bundle.json>        Independently validate and replay an evidence bundle offline
  report <bundle.json>        Render a human-readable or JSON summary of an evidence bundle

Global Options:
  --json                      Emit machine-readable JSON output (schema: ${CLI_RESULT_SCHEMA})
  --ci                        CI mode (implies --json, strict non-overlapping exit codes)
  -v, --version               Print CLI version
  -h, --help                  Show help (global or per-command)

Exit Codes:
  0  PASS / REPLAY_VERIFIED / PASS_RECHECKED (clean success)
  1  FAIL (counterexample / invariant violation found — valid finding, not a tool crash)
  2  INCONCLUSIVE / CANCELLED / INCOMPLETE_UNVERIFIED / PASS_UNRECHECKED (never exit 0)
  3  DIGEST_REJECTED / REPLAY_REJECTED / NON_MINIMAL_WITNESS / integrity rejection
  4  ERROR / COMPILE_ERROR / invalid CLI arguments / I/O or tool error
`;

/**
 * Run the Airlock CLI with explicit argv and I/O streams.
 *
 * @param {string[]} argv Arguments after `node bin/airlock.mjs`
 * @param {{ cwd?: string, stdout?: (s: string) => void, stderr?: (s: string) => void }} [io]
 * @returns {Promise<number>} Strict exit code (0..4)
 */
export async function runCli(argv, io = {}) {
  const ctx = {
    cwd: io.cwd ?? process.cwd(),
    stdout: io.stdout ?? ((s) => process.stdout.write(s)),
    stderr: io.stderr ?? ((s) => process.stderr.write(s)),
  };

  const jsonRequested = argv.includes("--json") || argv.includes("--ci");

  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help" || argv[0] === "help") {
    ctx.stdout(ROOT_HELP);
    return EXIT_CODES.PASS;
  }

  if (argv[0] === "-v" || argv[0] === "--version") {
    if (jsonRequested) {
      ctx.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "version",
            ok: true,
            exitCode: EXIT_CODES.PASS,
            version: CLI_VERSION,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      ctx.stdout(`@al9/cli ${CLI_VERSION}\n`);
    }
    return EXIT_CODES.PASS;
  }

  const [command, ...rest] = argv;

  try {
    switch (command) {
      case "init":
        return await runInitCommand(rest, ctx);
      case "check":
        return await runCheckCommand(rest, ctx);
      case "replay":
        return await runReplayCommand(rest, ctx);
      case "report":
        return await runReportCommand(rest, ctx);
      default:
        throw new CliUsageError(
          `Unknown command '${command}'. Run 'airlock --help' to see available commands.`
        );
    }
  } catch (err) {
    const code = err instanceof CliUsageError ? err.code : err?.code ?? "CLI_ERROR";
    const message = err instanceof Error ? err.message : String(err);

    if (jsonRequested) {
      ctx.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: command ?? "unknown",
            ok: false,
            exitCode: EXIT_CODES.ERROR,
            status: "ERROR",
            code,
            message,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      ctx.stderr(`Error: ${message}\n`);
    }
    return EXIT_CODES.ERROR;
  }
}
