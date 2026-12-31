#!/usr/bin/env node
/**
 * Airlock Core Standalone Offline CLI entrypoint (`airlock`).
 */

import { runCli } from "../src/index.js";

const exitCode = await runCli(process.argv.slice(2));
process.exit(exitCode);
