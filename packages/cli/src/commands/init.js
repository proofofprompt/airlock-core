/**
 * `airlock init [dir]` — Offline workspace scaffolding subcommand.
 */

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  DEFAULT_MAX_EDGES,
  DEFAULT_MAX_STATES,
  DEFAULT_WALL_TIME_MS,
} from "../../../engine/src/index.js";
import { MODEL_VS_CONTRACT_DISCLOSURE } from "../../../evidence/src/index.js";
import { CliUsageError, parseArgs } from "../args.js";
import {
  CLI_RESULT_SCHEMA,
  CLI_VERSION,
  EXIT_CODES,
  WORKSPACE_CONFIG_SCHEMA,
} from "../constants.js";

export const INIT_HELP = `Usage: airlock init [dir] [options]

Scaffold a starter offline Airlock Core verification workspace without network calls.

Options:
  --dir <path>    Target workspace directory (default: current working directory)
  --force         Overwrite existing starter files if present
  --json          Emit machine-readable JSON output
  --ci            CI mode (implies --json, strict exit codes)
  -h, --help      Show this help message
`;

function buildStarterConfig() {
  return {
    schema: WORKSPACE_CONFIG_SCHEMA,
    cliVersion: CLI_VERSION,
    mode: "curated-wasm",
    models: ["m0-guarded", "m3-guarded"],
    limits: {
      maxStates: DEFAULT_MAX_STATES,
      maxEdges: DEFAULT_MAX_EDGES,
      maxDepth: 64,
      timeoutMs: DEFAULT_WALL_TIME_MS,
    },
    evidenceDir: "./evidence",
    replay: {
      confirmShortestPath: true,
      recheckPass: true,
    },
    nonAuditDisclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
  };
}

function buildStarterReadme() {
  return `# Airlock Core Verification Workspace

This workspace was scaffolded offline by \`airlock init\`.

## Quick Commands (Offline, Zero Network)

\`\`\`bash
# Run Mode A verification on the models configured in airlock.config.json
airlock check

# Verify a specific model and export a canonical al9.evidence-bundle.v1 JSON bundle
airlock check m3-teaching --out ./evidence/m3-teaching.evidence.json

# Independently replay & confirm shortest-path minimality on an exported bundle
airlock replay ./evidence/m3-teaching.evidence.json --check-shortest-path

# Render a human-readable or JSON report
airlock report ./evidence/m3-teaching.evidence.json
airlock report ./evidence/m3-teaching.evidence.json --json
\`\`\`

## Scope & Non-Audit Boundary

${MODEL_VS_CONTRACT_DISCLOSURE}
`;
}

/**
 * Execute `airlock init`.
 *
 * @param {string[]} argv
 * @param {{ cwd: string, stdout: (s: string) => void, stderr: (s: string) => void }} io
 */
export async function runInitCommand(argv, io) {
  const { flags, positionals } = parseArgs(argv, {
    booleans: ["force", "json", "ci", "help"],
    strings: ["dir"],
    aliases: { "-h": "help" },
  });

  if (flags.help) {
    io.stdout(INIT_HELP);
    return EXIT_CODES.PASS;
  }

  if (positionals.length > 1) {
    throw new CliUsageError(
      `Unexpected positional arguments for 'init': ${positionals.slice(1).join(", ")}`
    );
  }

  const jsonMode = Boolean(flags.json || flags.ci);
  const rawDir = flags.dir ?? positionals[0] ?? ".";
  const targetDir = resolve(io.cwd, rawDir);

  const configPath = resolve(targetDir, "airlock.config.json");
  const evidenceDir = resolve(targetDir, "evidence");
  const gitkeepPath = resolve(evidenceDir, ".gitkeep");
  const readmePath = resolve(targetDir, "README.md");

  if (existsSync(configPath) && !flags.force) {
    const errMsg = `Workspace config already exists at ${configPath}. Pass --force to overwrite.`;
    if (jsonMode) {
      io.stdout(
        JSON.stringify(
          {
            schema: CLI_RESULT_SCHEMA,
            command: "init",
            ok: false,
            exitCode: EXIT_CODES.ERROR,
            status: "ERROR",
            code: "ALREADY_INITIALIZED",
            message: errMsg,
            targetDir,
          },
          null,
          2
        ) + "\n"
      );
    } else {
      io.stderr(`Error: ${errMsg}\n`);
    }
    return EXIT_CODES.ERROR;
  }

  mkdirSync(evidenceDir, { recursive: true });

  const createdFiles = [];
  const skippedFiles = [];

  writeFileSync(configPath, JSON.stringify(buildStarterConfig(), null, 2) + "\n", "utf8");
  createdFiles.push(configPath);

  if (!existsSync(gitkeepPath) || flags.force) {
    writeFileSync(gitkeepPath, "", "utf8");
    createdFiles.push(gitkeepPath);
  } else {
    skippedFiles.push(gitkeepPath);
  }

  if (!existsSync(readmePath) || flags.force) {
    writeFileSync(readmePath, buildStarterReadme(), "utf8");
    createdFiles.push(readmePath);
  } else {
    skippedFiles.push(readmePath);
  }

  if (jsonMode) {
    io.stdout(
      JSON.stringify(
        {
          schema: CLI_RESULT_SCHEMA,
          command: "init",
          ok: true,
          exitCode: EXIT_CODES.PASS,
          status: "INITIALIZED",
          targetDir,
          configPath,
          evidenceDir,
          createdFiles,
          skippedFiles,
          disclaimer: MODEL_VS_CONTRACT_DISCLOSURE,
        },
        null,
        2
      ) + "\n"
    );
  } else {
    io.stdout(`Initialized Airlock Core workspace at ${targetDir}\n`);
    for (const file of createdFiles) {
      io.stdout(`  [created] ${file}\n`);
    }
    for (const file of skippedFiles) {
      io.stdout(`  [skipped] ${file}\n`);
    }
    io.stdout(`\nNext step: run 'airlock check' inside ${targetDir}\n`);
  }

  return EXIT_CODES.PASS;
}
