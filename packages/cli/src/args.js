/**
 * Zero-dependency strict CLI argument parser for `@al9/cli`.
 *
 * Throws `CliUsageError` (mapped to exit code 4) on unknown flags, missing flag
 * values, or invalid numeric bounds.
 */

export class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "CliUsageError";
    this.code = "INVALID_CLI_ARGS";
  }
}

/**
 * Parse a non-negative or positive integer CLI flag value strictly.
 *
 * @param {string} flagName
 * @param {string} raw
 * @param {{ min?: number, max?: number }} [bounds]
 * @returns {number}
 */
export function parseIntFlag(flagName, raw, { min = 0, max = 0xffffffff } = {}) {
  if (typeof raw !== "string" || !/^\d+$/.test(raw)) {
    throw new CliUsageError(
      `Invalid value for ${flagName}: expected an integer, got ${JSON.stringify(raw)}.`
    );
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new CliUsageError(
      `Invalid value for ${flagName}: must be between ${min} and ${max}, got ${raw}.`
    );
  }
  return n;
}

/**
 * Parse an argv array against a declarative option schema.
 *
 * @param {string[]} argv
 * @param {{
 *   booleans?: string[],
 *   strings?: string[],
 *   repeatableStrings?: string[],
 *   aliases?: Record<string, string>
 * }} spec
 * @returns {{ flags: Record<string, any>, positionals: string[] }}
 */
export function parseArgs(argv, spec = {}) {
  const booleans = new Set(spec.booleans ?? []);
  const strings = new Set(spec.strings ?? []);
  const repeatableStrings = new Set(spec.repeatableStrings ?? []);
  const aliases = spec.aliases ?? {};

  const flags = {};
  for (const key of repeatableStrings) {
    flags[key] = [];
  }
  const positionals = [];

  let i = 0;
  let stopFlags = false;
  while (i < argv.length) {
    const token = argv[i];
    if (stopFlags) {
      positionals.push(token);
      i += 1;
      continue;
    }
    if (token === "--") {
      stopFlags = true;
      i += 1;
      continue;
    }
    if (token.startsWith("-") && token !== "-") {
      let rawName = token;
      let inlineVal = null;
      const eqIdx = token.indexOf("=");
      if (eqIdx !== -1 && token.startsWith("--")) {
        rawName = token.slice(0, eqIdx);
        inlineVal = token.slice(eqIdx + 1);
      }

      const canonical = aliases[rawName] ?? rawName.replace(/^--/, "");

      if (booleans.has(canonical)) {
        if (inlineVal !== null) {
          throw new CliUsageError(`Flag ${rawName} does not take a value.`);
        }
        flags[canonical] = true;
        i += 1;
        continue;
      }

      if (strings.has(canonical) || repeatableStrings.has(canonical)) {
        let val = inlineVal;
        if (val === null) {
          if (i + 1 >= argv.length) {
            throw new CliUsageError(`Flag ${rawName} requires a value.`);
          }
          val = argv[i + 1];
          i += 2;
        } else {
          i += 1;
        }
        if (repeatableStrings.has(canonical)) {
          flags[canonical].push(val);
        } else {
          flags[canonical] = val;
        }
        continue;
      }

      throw new CliUsageError(`Unknown flag: ${rawName}`);
    }

    positionals.push(token);
    i += 1;
  }

  return { flags, positionals };
}
