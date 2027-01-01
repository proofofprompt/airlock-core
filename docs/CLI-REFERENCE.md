# Airlock Core CLI Reference (`@al9/cli`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

`airlock` is the standalone, offline, zero-dependency command-line interface for Airlock Core. It runs Mode A finite-state verification (`@al9/engine`), exports canonical `al9.evidence-bundle.v1` JSON evidence bundles, independently validates and replays bundles offline (`@al9/evidence`), and renders human-readable or machine-readable reports.

- **Runtime:** Node.js `>= 22.0.0` (built-ins + workspace packages only)
- **Third-party runtime dependencies:** `0`
- **Network calls:** `0` (strictly local & offline)

---

## Invocation

From the repository root (without `npm install`):

```bash
node packages/cli/bin/airlock.mjs <command> [options]
```

Or via npm / linked `bin`:

```bash
airlock <command> [options]
```

---

## Exit Code Contract

Every subcommand enforces strict, non-overlapping exit codes so CI pipelines, GitHub Actions, editors, and automation can distinguish clean verification, counterexample findings, incomplete runs, integrity rejections, and tool errors without parsing prose.

| Exit Code | Class | Triggering Verdicts / Statuses | Meaning |
| --- | --- | --- | --- |
| **`0`** | Clean Success | `PASS`, `REPLAY_VERIFIED`, `PASS_RECHECKED`, `INITIALIZED`, valid `report` (without failing `--replay`), `--help`, `--version` | Exhaustive model safety confirmed, witness replay verified (and shortest-path confirmed if requested), or PASS independently rechecked. |
| **`1`** | Verification Finding (`FAIL`) | `FAIL` | Counterexample / invariant violation found. This is a **valid verification finding**, NOT a tool crash. |
| **`2`** | Incomplete / Unverified | `INCONCLUSIVE`, `CANCELLED`, `INCOMPLETE_UNVERIFIED`, `PASS_UNRECHECKED` | Exploration or recheck did not complete within bounds or was skipped. **Never exits `0`** (non-false-pass invariant). |
| **`3`** | Integrity / Replay Rejection | `DIGEST_REJECTED`, `REPLAY_REJECTED`, `PARSE_REJECTED`, `SCHEMA_REJECTED`, `MODE_MISMATCH`, `UNKNOWN_BUILD`, `UNKNOWN_COMPILER`, `UNKNOWN_VFS`, `REPRODUCTION_*_MISMATCH`, `NON_MINIMAL_WITNESS`, `BFS_DISAGREEMENT` | Bundle failed strict JSON parsing, schema validation, RFC 8785 digest verification, trusted build matching, WASM step replay, PASS recheck parity, or shortest-path minimality. |
| **`4`** | Tool / CLI / Runtime Error | `ERROR`, `COMPILE_ERROR`, invalid CLI flags/arguments, missing file, I/O error | Command invocation error, missing input file, or engine/compiler error. |

### Multi-Model Exit Code Precedence (`airlock check --all` or multiple models)

When `airlock check` verifies multiple models in a single invocation, the process exit code is the highest-severity code across all checked models:

```
4 (ERROR) > 3 (INTEGRITY_REJECTED) > 2 (INCONCLUSIVE) > 1 (FAIL) > 0 (PASS)
```

For example, `airlock check --all` verifies all 4 guarded models (`PASS`) and all 4 teaching models (`FAIL`), exiting `1`. Checking only guarded models (`airlock check m0-guarded m1-guarded m2-guarded m3-guarded`) exits `0`. Forcing a state bound (`--max-states 1`) produces `INCONCLUSIVE` and exits `2`.

---

## Subcommands

### 1. `airlock init [dir]`

Scaffolds a starter offline verification workspace without network calls.

```bash
airlock init [dir] [--dir <path>] [--force] [--json | --ci]
```

**Created files:**
- `airlock.config.json` (`schema: "al9.workspace-config.v1"`) — default curated models (`m0-guarded`, `m3-guarded`), default Mode A resource limits, evidence output directory, replay settings, and explicit non-audit disclaimer.
- `evidence/.gitkeep` — directory for exported `al9.evidence-bundle.v1` JSON files.
- `README.md` — offline quickstart commands and scope disclosure.

If `airlock.config.json` already exists, `airlock init` refuses to overwrite it and exits `4` unless `--force` is provided.

---

### 2. `airlock check [modelKey...]`

Runs Mode A finite-state verification on one or more curated models (`m0-guarded`, `m0-teaching`, `m1-guarded`, `m1-teaching`, `m2-guarded`, `m2-teaching`, `m3-guarded`, `m3-teaching`) or `--all`.

```bash
airlock check [modelKey...] [options]
```

**Options:**
- `--all` — verify all 8 curated Mode A models in manifest order.
- `--model <key>` — select a curated model key (repeatable).
- `--config <path>` — load default models and limits from an `airlock.config.json` file (auto-discovered in CWD when no models are passed).
- `--max-states <n>` — maximum discovered states (`integer >= 1`).
- `--max-edges <n>` — maximum examined edges (`integer >= 1`).
- `--max-depth <n>` — maximum BFS depth (`integer >= 0`).
- `--timeout-ms <n>` — wall-clock budget in milliseconds (`integer >= 1`). Enforced as a **synchronous post-run wall-clock guard**: if execution finishes after `timeoutMs`, the result is downgraded to `INCONCLUSIVE` (`TIME_LIMIT`, exit `2`) and never reported as `PASS`. It does **not** perform hard mid-execution preemption of an in-flight synchronous WASM call; use `--max-states`, `--max-edges`, and `--max-depth` to bound exploration directly inside WASM.
- `--out <path>` — export canonical `al9.evidence-bundle.v1` JSON (compact RFC 8785 JCS by default). Pass a file path for 1 model or a directory path for multiple models (writes `<dir>/<modelKey>.evidence.json`).
- `--pretty` — pretty-print exported evidence bundle JSON instead of compact JCS.
- `--json` / `--ci` — emit machine-readable JSON (`schema: "al9.cli-result.v1"`).

---

### 3. `airlock replay <bundle.json>`

Independently validates and replays an `al9.evidence-bundle.v1` bundle offline using `@al9/evidence` and the SHA-256-verified curated WASM modules from `@al9/engine`.

```bash
airlock replay <bundle.json> [options]
```

**Checks performed:**
1. Strict JSON parsing (duplicate-key rejection, size limit, trailing-byte rejection) and schema validation.
2. Re-computation of all 5 canonical RFC 8785 SHA-256 digests (`descriptorDigest`, `buildDigest`, `witnessDigest`, `reportDigest`, `bundleDigest`), strictly excluding volatile `nonDeterministicObservation`.
3. Trusted installed build verification (`wasmSha256`, `model.id`, `model.variant`, `engine.buildId`).
4. For `FAIL` bundles: step-by-step witness replay against WASM `model_step` and `model_check_state`, confirming every transition is enabled, produces the exact claimed state, and violates the claimed invariant only at the final step.
5. For `FAIL` bundles with `--check-shortest-path`: independent full BFS re-run confirming witness length equals the shortest counterexample (`SHORTEST_PATH_CONFIRMED` -> exit `0`; `NON_MINIMAL_WITNESS` or `BFS_DISAGREEMENT` -> exit `3`).
6. For `PASS` bundles: independent full exhaustive exploration re-run (`PASS_RECHECKED` -> exit `0`; mismatch -> `REPLAY_REJECTED` exit `3`). If `--no-recheck-pass` is passed, returns `PASS_UNRECHECKED` -> exit `2` (never `0`).
7. For `INCONCLUSIVE` / `CANCELLED` bundles: returns `INCOMPLETE_UNVERIFIED` -> exit `2` (never `0`).

**Options:**
- `--check-shortest-path` — run BFS shortest-path confirmation on `FAIL` witnesses.
- `--no-recheck-pass` — skip full exhaustive re-run on `PASS` bundles (exits `2`).
- `--json` / `--ci` — emit machine-readable JSON (`schema: "al9.cli-result.v1"`).

---

### 4. `airlock report <bundle.json>`

Validates an evidence bundle and renders a human-readable (`text` or `markdown`) or JSON summary that explicitly distinguishes:
- **Model Verdict** (`PASS`, `FAIL`, `INCONCLUSIVE`, etc.)
- **Replay Status** (`NOT_RUN` unless `--replay` is passed, or `REPLAY_VERIFIED`, `PASS_RECHECKED`, etc.)
- **Shortest-Path Status** (`NOT_CHECKED` unless `--check-shortest-path` is passed, or `SHORTEST_PATH_CONFIRMED`, `NON_MINIMAL_WITNESS`)
- **Deterministic Digests vs. Volatile Observations**
- **Non-Audit Boundary** (`audited: false` finite-model scope disclosure)

```bash
airlock report <bundle.json> [--format text|markdown] [--replay] [--check-shortest-path] [--no-recheck-pass] [--json | --ci]
```

If `<bundle.json>` fails strict JSON, schema, or digest validation, `airlock report` rejects it with exit `3`. Missing files or invalid flags exit `4`.

---

## Machine-Readable JSON Contract (`--json` / `--ci`)

When `--json` or `--ci` is passed, `stdout` emits a single JSON document conforming to `al9.cli-result.v1` with no ANSI escape sequences or prose banners.

### Common Envelope Fields

```json
{
  "schema": "al9.cli-result.v1",
  "command": "init | check | replay | report | version",
  "ok": true,
  "exitCode": 0
}
```

### `check` JSON Shape

```json
{
  "schema": "al9.cli-result.v1",
  "command": "check",
  "ok": false,
  "exitCode": 1,
  "limits": {
    "maxStates": 100000,
    "maxEdges": 1000000,
    "maxDepth": 4294967295,
    "timeoutMs": 5000
  },
  "summary": {
    "total": 1,
    "pass": 0,
    "fail": 1,
    "inconclusive": 0,
    "error": 0
  },
  "results": [
    {
      "modelKey": "m3-teaching",
      "modelId": "M3-multisig-2of3",
      "variant": "teaching",
      "verdict": "FAIL",
      "terminationReason": "VIOLATION_FOUND",
      "exitCode": 1,
      "discoveredStates": 229,
      "examinedEdges": 302,
      "maxStateDepth": 4,
      "rawVerifyDepth": 4,
      "violatedInvariantId": "M3_QUALIFYING_QUORUM",
      "witnessStepCount": 4,
      "witnessActions": ["approve_A", "approve_B", "rotate_replace_A", "execute"],
      "digests": {
        "descriptorDigest": "<sha256>",
        "buildDigest": "<sha256>",
        "witnessDigest": "<sha256>",
        "reportDigest": "<sha256>",
        "bundleDigest": "<sha256>"
      },
      "exportedBundlePath": "/path/to/bundle.json",
      "nonDeterministicObservation": {
        "solveMs": 2.5,
        "memoryAfterBytes": 1114112,
        "exportedAtUtc": "2026-01-01T00:00:00.000Z"
      }
    }
  ],
  "disclaimer": "Finite-model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only; it does NOT audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode or off-model runtime behavior."
}
```

### `replay` JSON Shape

```json
{
  "schema": "al9.cli-result.v1",
  "command": "replay",
  "ok": true,
  "exitCode": 0,
  "bundlePath": "/path/to/bundle.json",
  "status": "REPLAY_VERIFIED",
  "code": "REPLAY_VERIFIED",
  "message": "Witness transitions and final invariant violation 'M3_QUALIFYING_QUORUM' verified across 4 step(s).",
  "model": {
    "id": "M3-multisig-2of3",
    "variant": "teaching",
    "revision": "1.0.0",
    "buildId": "m3-teaching"
  },
  "modelVerdict": "FAIL",
  "terminationReason": "VIOLATION_FOUND",
  "replayStatus": "REPLAY_VERIFIED",
  "shortestPath": {
    "status": "SHORTEST_PATH_CONFIRMED",
    "witnessStepCount": 4,
    "bfsShortestStepCount": 4,
    "canonicalWitnessMatch": true
  },
  "passRecheck": {
    "status": "NOT_APPLICABLE",
    "recheckedCounts": null
  },
  "buildCompatibility": {
    "checked": true,
    "compatible": true,
    "message": "Matched installed trusted build (m3-teaching (M3-multisig-2of3)).",
    "matchedBuild": {
      "buildDigest": "<sha256>",
      "wasmSha256": "<sha256>",
      "label": "m3-teaching (M3-multisig-2of3)"
    }
  },
  "digests": {
    "descriptorDigest": "<sha256>",
    "buildDigest": "<sha256>",
    "witnessDigest": "<sha256>",
    "reportDigest": "<sha256>",
    "bundleDigest": "<sha256>"
  },
  "errors": [],
  "disclaimer": "Finite-model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only; it does NOT audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode or off-model runtime behavior."
}
```

### `report` JSON Shape

```json
{
  "schema": "al9.cli-result.v1",
  "command": "report",
  "ok": true,
  "exitCode": 0,
  "bundlePath": "/path/to/bundle.json",
  "bundleSchema": "al9.evidence-bundle.v1",
  "mode": "curated-wasm",
  "model": { "...": "..." },
  "engine": { "...": "..." },
  "limits": { "...": "..." },
  "report": { "...": "..." },
  "witness": { "...": "..." },
  "digests": { "...": "..." },
  "replay": {
    "executed": false,
    "status": "NOT_RUN",
    "message": "Independent replay was not requested (pass --replay to verify against installed WASM).",
    "passRecheck": null
  },
  "shortestPath": {
    "status": "NOT_CHECKED",
    "witnessStepCount": 4,
    "bfsShortestStepCount": null,
    "canonicalWitnessMatch": null
  },
  "nonDeterministicObservation": { "...": "..." },
  "nonAuditBoundary": {
    "audited": false,
    "disclosure": "Finite-model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only; it does NOT audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode or off-model runtime behavior."
  }
}
```

---

## Known Limitations

- **Synchronous post-run wall-clock guard (`--timeout-ms`):** `--timeout-ms` checks elapsed `solveMs` immediately after the synchronous `model_verify_run` WASM call returns and downgrades over-budget runs to `INCONCLUSIVE` (`TIME_LIMIT`, exit `2`) so an over-budget run can never exit `0` or report `PASS`. It does **not** preempt an in-flight synchronous WASM call mid-execution. Deterministic execution bounds inside WASM are enforced directly via `--max-states`, `--max-edges`, and `--max-depth`.
- **Mode A curated scope:** `airlock check` and `airlock replay` currently operate on the 8 precompiled Mode A (`curated-wasm`) models bundled in `@al9/engine` (`m0-*` through `m3-*`).

---

## Scope & Scientific Integrity Boundary

Finite-model verification checks the declared finite-state Blood model under its explicit bounds and assumptions only; it does **not** audit, prove, or guarantee deployed Solana Rust/BPF smart-contract bytecode or off-model runtime behavior.
