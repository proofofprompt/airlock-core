# Synthetic TypeScript Implementation Conformance (`CORE-016`)

> Licensed under [CC-BY-4.0](../LICENSE-DOCS).

This document describes Airlock Core's zero-dependency TypeScript implementation conformance runner (`tools/conformance/runner.mjs`), the canonical replayable mismatch artifact format (`al9.conformance-report.v1`), and the public synthetic TypeScript development examples (`M6` and `M7`).

- **Runtime:** Node.js `>= 22.0.0` (built-ins + `@al9/sdk` + `@al9/evidence` + `--experimental-strip-types`)
- **Third-party runtime dependencies:** `0`
- **Network calls:** `0` (strictly local & offline)

> [!IMPORTANT]
> **Non-Audit & Scope Disclosure:** Trace conformance checks only the executed finite sequence of actions under the adapter's state projection. A `CONFORMANT` outcome does **not** prove safety for untested paths, uncovered actions, concurrent interleavings, unmodeled runtime behavior, or deployed smart-contract bytecode. Every exported `al9.conformance-report.v1` artifact enforces `nonAuditBoundary: { audited: false, provesUntestedPaths: false }`.

---

## Five Separated Evidence Dimensions

To prevent conflating abstract model verification with runtime testing or integrity checks, `tools/conformance/runner.mjs` explicitly separates five independent dimensions:

1. **Model Expectation (`model.modelVerdict`):** The finite-state model's own verdict and expected state transition trace (`initialExpectedState` + `steps`).
2. **Observed Conformance (`conformance.status`):** Whether the concrete TypeScript subject agreed with the expected state at every step (`CONFORMANT`), diverged (`DIVERGENCE_DETECTED`), or threw an exception (`ADAPTER_ERROR`).
3. **Action & State Coverage (`coverage`):** `declaredActions`, `coveredActions`, `uncoveredActions`, `coverageRatio`, `distinctObservedStatesCount`, and an explicit `uncoveredBehaviorNote` warning that uncovered actions and untested transitions were not exercised.
4. **RFC 8785 JCS Artifact Integrity (`digests`):** Canonical SHA-256 digests (`traceDigest`, `reportDigest`, `conformanceDigest`) computed over the deterministic core of the report using `@al9/evidence`'s RFC 8785 JCS serializer.
5. **Independent Replay Verification (`replayStatus`):** Whether a fresh, independent session reloading only the exported `al9.conformance-report.v1` JSON file reproduces the exact recorded outcome, step observations, `firstDivergence`, and coverage (`REPLAY_VERIFIED` vs `REPLAY_MISMATCH`, or `DIGEST_REJECTED` / `SCHEMA_REJECTED` / `PARSE_REJECTED` on tampered or malformed inputs).

---

## Mapping Model Actions to TypeScript Operations

Use `createOperationAdapter` from `tools/conformance/runner.mjs` (or implement `@al9/sdk`'s `ConformanceAdapter<TState, TAction>` directly) to bind abstract model actions to concrete TypeScript operations:

```ts
import { createOperationAdapter, runConformanceCheck } from "../../tools/conformance/runner.mjs";

const adapter = createOperationAdapter({
  name: "GuardedRevisionDeployController",
  createSubject: () => new GuardedRevisionDeployController(),
  operations: {
    approve_current: (ctrl) => ctrl.approveCurrent(),
    bump_revision: (ctrl) => ctrl.bumpRevision(),
    deploy: (ctrl) => ctrl.deploy(),
    revoke_approval: (ctrl) => ctrl.revokeApproval(),
    rollback: (ctrl) => ctrl.rollback(),
  },
  projectState: (ctrl) => ctrl.snapshot(),
});
```

> [!NOTE]
> Use TypeScript `type` aliases (rather than `interface`) for projected state types so they satisfy `@al9/sdk`'s `JsonValue` constraint cleanly under host `tsc --noEmit` as well as Node 22 `--experimental-strip-types`.

At execution time, `runConformanceCheck(spec, adapter, options)`:

1. Calls `adapter.reset()` and compares `adapter.observeState()` against `spec.initialExpectedState` (`stepIndex: 0`).
2. Steps sequentially through `spec.steps`, calling `adapter.applyAction(action)` and comparing `adapter.observeState()` against `expectedState` via RFC 8785 canonical equality (or custom `adapter.compareState`).
3. Fails fast on the first mismatch or adapter exception, recording `firstDivergence` with per-field `diff` (`{ field, from, to }`).
4. Computes `coveredActions`, `uncoveredActions`, and `coverageRatio` relative to `spec.declaredActions`.
5. Computes RFC 8785 JCS SHA-256 `traceDigest` and `reportDigest` (`=== conformanceDigest`) over the deterministic core (excluding optional volatile `nonDeterministicObservation.exportedAtUtc`).

---

## Replayable Report Format (`al9.conformance-report.v1`)

```json
{
  "schema": "al9.conformance-report.v1",
  "model": {
    "modelId": "m6-revision-deploy",
    "traceId": "m6-revision-bound-approval-trace-v1",
    "modelVerdict": "PASS",
    "modelSummary": "...",
    "declaredActions": ["approve_current", "bump_revision", "deploy", "revoke_approval", "rollback"]
  },
  "trace": {
    "initialExpectedState": { "...": "..." },
    "steps": [{ "action": "approve_current", "expectedState": { "...": "..." } }]
  },
  "conformance": {
    "ok": false,
    "status": "DIVERGENCE_DETECTED",
    "adapterName": "BuggyRevisionDeployController",
    "subjectId": "m6-buggy-ts",
    "subjectVariant": "mismatch",
    "totalSteps": 5,
    "executedSteps": 2,
    "initialStateMatched": true,
    "initialObservedState": { "...": "..." },
    "steps": [ "..." ],
    "firstDivergence": {
      "stepIndex": 2,
      "action": "bump_revision",
      "expectedState": { "...": "..." },
      "observedState": { "...": "..." },
      "diff": [{ "field": "approvedRevision", "from": null, "to": "rev1" }],
      "error": null
    }
  },
  "coverage": {
    "declaredActions": ["approve_current", "bump_revision", "deploy", "revoke_approval", "rollback"],
    "coveredActions": ["approve_current", "bump_revision"],
    "uncoveredActions": ["deploy", "revoke_approval", "rollback"],
    "declaredActionCount": 5,
    "coveredActionCount": 2,
    "coverageRatio": 0.4,
    "distinctObservedStatesCount": 3,
    "distinctExpectedStatesCount": 6,
    "uncoveredBehaviorNote": "Uncovered declared actions in this trace: deploy, revoke_approval, rollback. No conformance claim is made for uncovered actions or untested state transitions."
  },
  "nonAuditBoundary": {
    "audited": false,
    "provesUntestedPaths": false,
    "disclosure": "..."
  },
  "digests": {
    "canonicalization": "RFC8785-JCS",
    "hashAlgorithm": "SHA-256",
    "traceDigest": "<64-char hex>",
    "reportDigest": "<64-char hex>",
    "conformanceDigest": "<64-char hex>"
  }
}
```

---

## Exporting & Independently Replaying Mismatches

Any reviewer can reload an exported `al9.conformance-report.v1` JSON file in a completely fresh Node.js process without the original author's session:

```ts
import { readFileSync } from "node:fs";
import { replayConformanceReport } from "../../tools/conformance/runner.mjs";
import { createM6Adapter } from "../../examples/conformance/m6-revision-deploy.ts";

const rawJson = readFileSync("./m6-mismatch.conformance.json", "utf8");
const replay = await replayConformanceReport(rawJson, (report) =>
  createM6Adapter(report.conformance.subjectVariant === "control" ? "control" : "mismatch")
);

// replay.ok === true
// replay.replayStatus === "REPLAY_VERIFIED"
// replay.conformanceStatus === "DIVERGENCE_DETECTED"
// replay.firstDivergence.action === "bump_revision"
```

`replayConformanceReport` enforces strict integrity gates before touching the adapter:

- Invalid JSON or duplicate keys -> `PARSE_REJECTED`
- Missing/invalid schema fields or `audited !== false` / `provesUntestedPaths !== false` -> `SCHEMA_REJECTED`
- Any byte-level tamper to the deterministic core or digests -> `DIGEST_REJECTED`
- Any disagreement between the fresh replay and recorded status, step states, `firstDivergence`, or coverage -> `REPLAY_MISMATCH`

---

## Included Synthetic TypeScript Subjects

1. **M6 — Revision-Bound Deployment Approval ([m6-revision-deploy.ts](../examples/conformance/m6-revision-deploy.ts)):**
   - `GuardedRevisionDeployController` (control): Approving `rev1`, then bumping to `rev2` invalidates `rev1`'s approval; `deploy` on `rev2` is rejected until `rev2` is approved. Outcome: `CONFORMANT`, with `revoke_approval` and `rollback` reported as uncovered.
   - `BuggyRevisionDeployController` (mismatch): Bumps `rev1 -> rev2` without clearing prior approval (`approvedRevision` remains `"rev1"`) and illegally deploys `rev2`. Outcome: `DIVERGENCE_DETECTED` at step 2 (`bump_revision`).
2. **M7 — Autonomous Agent Permissions ([m7-agent-permissions.ts](../examples/conformance/m7-agent-permissions.ts)):**
   - `GuardedAgentPermissionGate` (control): Enforces explicit scope allowlist and revokes cached write grants upon `narrow_to_read_only`. Outcome: `CONFORMANT`, with `revoke_all` and `grant_admin` reported as uncovered.
   - `BuggyAgentPermissionGate` (mismatch): Removes `"write"` from visible `allowedScopes` on `narrow_to_read_only` but fails to revoke its internal `cachedWriteGrant`, permitting an out-of-scope `invoke_write`. Outcome: `DIVERGENCE_DETECTED` at step 5 (`invoke_write`).

---

## Running the Conformance Suite

```bash
npm run test:conformance
```

Or run the synthetic TypeScript subjects directly on Node.js 22+:

```bash
node --experimental-strip-types --no-warnings examples/conformance/m6-revision-deploy.ts
node --experimental-strip-types --no-warnings examples/conformance/m7-agent-permissions.ts
```
