# Airlock Core GitHub Action

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

Airlock Core provides a zero-dependency composite GitHub Action ([`action.yml`](../action.yml)) backed by [`scripts/ci-action-run.mjs`](../scripts/ci-action-run.mjs) and `@al9/cli`. It runs offline Mode A finite-state verification (`airlock check --ci --json`) followed by independent evidence replay (`airlock replay --ci --json`), exports canonical `al9.evidence-bundle.v1` JSON bundles plus `summary.json`, writes a GitHub Actions Job Summary (`GITHUB_STEP_SUMMARY`), and enforces strict non-false-pass exit codes.

---

## Security & Hardening Posture

1. **Minimal Permissions:** Workflows using this action require only `permissions: { contents: read }`. No `write` scopes, secrets, or network access are required by the action itself.
2. **Zero Shell-Injection Surface:** All `${{ inputs.* }}` values in `action.yml` are passed exclusively through `env:` (`INPUT_*`) and parsed in Node.js — never interpolated directly into `run:` shell commands.
3. **Commit-SHA Pinning:** Always pin `proofofprompt/airlock-core@<40-char-commit-sha>` and all third-party workflow actions (`actions/checkout`, `actions/setup-node`, `actions/upload-artifact`) by full 40-character commit SHA rather than floating tags (`@main`, `@v4`). Verify every upstream commit SHA against its official release tag before adopting in production.
4. **Zero Third-Party Runtime Dependencies:** The action executes strictly on Node.js `>= 22.0.0` built-ins plus `@al9/cli`, `@al9/engine`, and `@al9/evidence` with zero outbound network calls.

---

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `models` | No | `m0-guarded,m3-guarded` | Comma- or whitespace-separated curated model keys (`m0-guarded`, `m0-teaching`, `m1-guarded`, `m1-teaching`, `m2-guarded`, `m2-teaching`, `m3-guarded`, `m3-teaching`) or `all`. |
| `max-states` | No | `""` (engine default) | Optional maximum discovered states bound (integer `>= 1`). |
| `max-edges` | No | `""` (engine default) | Optional maximum examined edges bound (integer `>= 1`). |
| `max-depth` | No | `""` (engine default) | Optional maximum BFS depth bound (integer `>= 0`). |
| `timeout-ms` | No | `""` (engine default) | Optional post-run wall-clock budget in milliseconds (integer `>= 1`). Over-budget runs downgrade to `INCONCLUSIVE`. |
| `evidence-dir` | No | `airlock-evidence` | Output directory for canonical `<modelKey>.evidence.json` bundles and `summary.json`. |
| `check-shortest-path` | No | `"true"` | Re-run BFS during independent replay to confirm counterexample witness minimality (`--check-shortest-path`). |
| `fail-on-violation` | No | `"true"` | Exit with code `1` when a counterexample / invariant violation (`FAIL`) is detected. |
| `fail-on-inconclusive` | No | `"true"` | Exit with code `2` when verification is `INCONCLUSIVE` or `CANCELLED`. Keep `"true"` to preserve non-false-pass CI. |

---

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | Overall verdict: `PASS`, `FAIL`, `INCONCLUSIVE`, `INTEGRITY_REJECTED`, or `ERROR`. |
| `exit-code` | Strict Airlock exit code (`0`, `1`, `2`, `3`, or `4`). |
| `evidence-dir` | Resolved path to the directory containing exported canonical `al9.evidence-bundle.v1` JSON bundles and `summary.json`. |
| `summary-json` | Resolved path to `<evidence-dir>/summary.json`. |

---

## Exit Code Semantics (Non-False-Pass)

The action preserves the strict non-overlapping exit code contract from `@al9/cli`:

| Exit Code | Verdict | Meaning |
| --- | --- | --- |
| **`0`** | `PASS` | Every checked model exhaustively passed AND passed independent offline `PASS_RECHECKED` replay. |
| **`1`** | `FAIL` | At least one model produced a counterexample / invariant violation whose witness was independently `REPLAY_VERIFIED` (and shortest-path confirmed when `check-shortest-path: "true"`). |
| **`2`** | `INCONCLUSIVE` | At least one model hit a state, edge, depth, or time bound (`INCONCLUSIVE` / `CANCELLED`). **Never exits `0`** under default settings. |
| **`3`** | `INTEGRITY_REJECTED` | Independent replay rejected an evidence bundle (digest mismatch, schema error, replay mismatch, or non-minimal witness). Never suppressed. |
| **`4`** | `ERROR` | Invalid action inputs, unknown model key, CLI error, or runtime/I/O error. Never suppressed. |

Severity precedence across multiple models is `4 > 3 > 2 > 1 > 0`.

---

## Sample Pull Request Workflow

See [`examples/github-action/verify-pr.yml`](../examples/github-action/verify-pr.yml) for a complete PR workflow with minimal permissions (`contents: read`), SHA-pinned actions, and 30-day downloadable evidence artifact upload (`if: always()`):

```yaml
name: Airlock Model Verification

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  airlock-verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2 (verify SHA before use)
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0 (verify SHA before use)
        with:
          node-version: "22"
      - id: airlock
        uses: proofofprompt/airlock-core@<verified-40-char-commit-sha>
        with:
          models: "m0-guarded,m3-guarded"
          evidence-dir: "airlock-evidence"
          check-shortest-path: "true"
          fail-on-violation: "true"
          fail-on-inconclusive: "true"
      - if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2 (verify SHA before use)
        with:
          name: airlock-evidence-${{ github.run_id }}-${{ github.run_attempt }}
          path: ${{ steps.airlock.outputs.evidence-dir }}
          retention-days: 30
```

---

## Offline Local Rehearsal

You can rehearse the exact GitHub Action runner locally without GitHub or network access:

```bash
# Run the automated offline action test suite (clean PR, failing teaching PR, bounded inconclusive, static security audit)
npm run test:action

# Or invoke the runner directly with simulated GitHub Actions environment variables
TMP_DIR="$(mktemp -d)"
INPUT_MODELS="m0-guarded,m3-guarded" \
INPUT_EVIDENCE_DIR="$TMP_DIR/evidence" \
GITHUB_OUTPUT="$TMP_DIR/github_output.txt" \
GITHUB_STEP_SUMMARY="$TMP_DIR/summary.md" \
node scripts/ci-action-run.mjs

cat "$TMP_DIR/github_output.txt"
cat "$TMP_DIR/summary.md"
ls -la "$TMP_DIR/evidence"
```

---

## Scope & Non-Audit Disclosure

> Airlock Core verifies abstract finite-state models (`al9.evidence-bundle.v1`). A `PASS` verdict confirms only that the finite-state model satisfied its declared invariants within the explored state space; it is **not** a security audit of deployed smart-contract bytecode, runtime environments, or production infrastructure.
