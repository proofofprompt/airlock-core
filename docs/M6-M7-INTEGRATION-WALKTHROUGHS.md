# M6 and M7 Developer Integration Walkthroughs

> Licensed under [CC-BY-4.0](../LICENSE-DOCS). Code snippets embedded in this document are licensed under [Apache-2.0](../LICENSE).

This guide walks through verifying and integrating two finite-state safety models shipped in `airlock-core`:

- **M6 · Revision-Bound Deployment Approval** ([model.json](../models/m6-revision-deployment-approval/model.json), [m6-revision-deploy.ts](../examples/conformance/m6-revision-deploy.ts))
- **M7 · Autonomous Agent Permissions** ([model.json](../models/m7-agent-permissions/model.json), [m7-agent-permissions.ts](../examples/conformance/m7-agent-permissions.ts))

Both walkthroughs pair **formal finite-state model verification & offline WASM replay** with **synthetic TypeScript implementation conformance** against concrete controller classes.

---

> [!IMPORTANT]
> **Availability & Assurance Boundary**
>
> - **Hosted vs. Local Availability:** All 16 curated variants (**`M0`–`M7`**), including **`M6`** (`?model=m6-teaching`) and **`M7`** (`?model=m7-teaching`), run directly in the hosted browser workbench (`https://docs.airlocknine.com/models/`). In a local repository checkout using **Node.js `22+`** (zero `npm install`, zero third-party runtime dependencies, zero network calls), **`M6` (Revision-Bound Deployment Approval)** and **`M7` (Autonomous Agent Permissions)** also run locally via `@al9/cli` (`node packages/cli/bin/airlock.mjs check m6-teaching m6-guarded m7-teaching m7-guarded --json`), `@al9/sdk` (`checkModel()` / `listCuratedModels()`), the `al9.model-package.v1` validator (`npm run validate:model`), `npm run test:models`, and the synthetic TypeScript conformance runner (`node --experimental-strip-types examples/conformance/*.ts` and `npm run test:conformance`; note `--experimental-strip-types` requires Node.js `>= 22.6.0`).
> - **Model vs. Implementation & Synthetic Conformance Disclosure:** Finite-state model verification proves properties **only** for the declared abstract model under its explicit finite domains, bounds, and assumptions. Synthetic TypeScript conformance checks **only** the executed finite trace under the adapter's state projection (`nonAuditBoundary: { audited: false, provesUntestedPaths: false }`). Neither certifies production CI/CD pipelines, live LLM/agent runtimes, host infrastructure, or deployed smart-contract bytecode.

---

## Prerequisites

From the root of an `airlock-core` checkout with Node.js `>= 22.0.0` (Node.js `>= 22.6.0` for running `.ts` conformance examples directly via `--experimental-strip-types`):

```bash
node --version   # v22.6.0 or newer recommended
```

No `npm install` or network access is required for any command in this guide.

---

## Walkthrough 1 — M6 · Revision-Bound Deployment Approval

### Plain-Language Engineering Rule

> An approval granted for `rev1` must **not** authorize deploying `rev2` after a revision bump. Production deployment of revision `R` requires an active approval bound specifically to revision `R`; editing or staging a new revision must invalidate prior approvals.

In the formal model ([models/m6-revision-deployment-approval/model.json](../models/m6-revision-deployment-approval/model.json)), this rule is expressed as the invariant `M6_REVISION_BOUND_APPROVAL`:

```text
!deployed || (approved && deployedRevision == approvedRevision)
```

---

### Step A — Formal Model & Evidence Replay

Validate the `M6` model package (`al9.model-package.v1`), its Blood formal models (`guarded.blood` and `teaching.blood`), its canonical RFC 8785 evidence bundles, and its offline WASM replay and shortest-path checks:

```bash
npm run validate:model -- models/m6-revision-deployment-approval
```

Expected output (exit code `0` on clean validation; non-zero if any schema, digest, WASM replay, or shortest-path check fails):

```text
=== Airlock Model Package Validation (M6-revision-deployment-approval) ===
Manifest: models/m6-revision-deployment-approval/model.json
  [PASS] guarded: formal model file present (models/guarded.blood)
  [PASS] guarded: evidence bundle valid (al9.evidence-bundle.v1, digest=725bb0bd599a...)
  [PASS] guarded: WASM recheck=PASS_RECHECKED
  [PASS] teaching: formal model file present (models/teaching.blood)
  [PASS] teaching: evidence bundle valid (al9.evidence-bundle.v1, digest=5e2a93e660b3...)
  [PASS] teaching: WASM replay=REPLAY_VERIFIED, shortestPath=SHORTEST_PATH_CONFIRMED
Result: PASS (0 errors)
```

To cross-check all `M4`–`M7` compiled WASM bundles against the reference explorer and verify bit-for-bit `bundleDigest` parity:

```bash
npm run test:models
```

#### Teaching vs. Guarded Evidence Comparison (`M6`)

| Variant | Verdict | Replay / Recheck Status | Shortest Path | Explored Space | `bundleDigest` (SHA-256, RFC 8785 JCS) |
| --- | --- | --- | --- | --- | --- |
| `teaching` | `FAIL` (`M6_REVISION_BOUND_APPROVAL`) | `REPLAY_VERIFIED` | `SHORTEST_PATH_CONFIRMED` | 8 states, 8 edges, depth 3 | `5e2a93e660b3944295fd40af3c395950e4dd1f729db50f065072199aaa4f92e0` |
| `guarded` | `PASS` (`EXHAUSTED`) | `PASS_RECHECKED` | N/A | 6 states, 6 edges, depth 3 | `725bb0bd599a4cac377e30e69ebadcc36291f4285a822ce5b886aab4fe181c91` |

#### Shortest Counterexample Witness (`teaching`)

The `teaching` variant fails to clear `approved` / `approvedRevision` when staging `rev2`, allowing a 3-step violation:

1. `approve_rev1` → `approved: true`, `approvedRevision: 1` (while `stagedRevision: 1`)
2. `edit_to_rev2` → `stagedRevision: 2` (stale `approved: true`, `approvedRevision: 1` retained)
3. `deploy` → `deployed: true`, `deployedRevision: 2` while `approvedRevision: 1` → violates `M6_REVISION_BOUND_APPROVAL`

---

### Step B — Synthetic TypeScript Implementation Conformance

Run the standalone TypeScript conformance example directly under Node.js 22+:

```bash
node --experimental-strip-types examples/conformance/m6-revision-deploy.ts
```

This runs a 5-step abstract trace (`approve_current` → `bump_revision` → `deploy` → `approve_current` → `deploy`) against both `GuardedRevisionDeployController` (control) and `BuggyRevisionDeployController` (deliberate stale-approval mismatch):

```json
{
  "modelId": "m6-revision-deploy",
  "control": {
    "status": "CONFORMANT",
    "reportDigest": "9830a7d392e40da38e7b9736f5aca6fe8b83463e605b48319e645ab43792996a",
    "uncoveredActions": [
      "revoke_approval",
      "rollback"
    ]
  },
  "mismatch": {
    "status": "DIVERGENCE_DETECTED",
    "reportDigest": "bfcc2e965de303c6972335a98ee0bf466d53d2dce1506a0399996da19987efed",
    "firstDivergence": {
      "stepIndex": 2,
      "action": "bump_revision",
      "expectedState": {
        "currentRevision": "rev2",
        "approvedRevision": null,
        "deployedRevision": null,
        "lastDeployRejected": false
      },
      "observedState": {
        "currentRevision": "rev2",
        "approvedRevision": "rev1",
        "deployedRevision": null,
        "lastDeployRejected": false
      },
      "diff": [
        {
          "field": "approvedRevision",
          "from": null,
          "to": "rev1"
        }
      ],
      "error": null
    },
    "uncoveredActions": [
      "deploy",
      "revoke_approval",
      "rollback"
    ]
  }
}
```

Key observations:

- **Control (`GuardedRevisionDeployController`):** `CONFORMANT` (`reportDigest: 9830a7d3...`), while explicitly disclosing `uncoveredActions: ["revoke_approval", "rollback"]` so untested operations are never hidden behind a passing result.
- **Mismatch (`BuggyRevisionDeployController`):** Fails fast with `DIVERGENCE_DETECTED` (`reportDigest: bfcc2e96...`) at step 2 (`bump_revision`), where `approvedRevision` was expected to be `null` but observed as `"rev1"`. Because execution stops at step 2, `deploy` is also reported in `uncoveredActions`.
- **Independent Fresh-Subprocess Replay:** Run the full conformance test suite to confirm that exported `al9.conformance-report.v1` JSON artifacts reload in a fresh Node.js subprocess with `REPLAY_VERIFIED`, and that tampered digests, tampered `nonAuditBoundary.audited` flags, cross-variant swaps, and duplicate JSON keys are rejected:

```bash
npm run test:conformance
```

Expected summary: `Conformance suite summary: 11/11 tests passed.` (exit code `0`).

---

### Step C — Adapting M6 to Your Own Deployment Service

Wrap your deployment controller with `createOperationAdapter` and execute it against a `ConformanceModelSpec` using `runConformanceCheck` from [tools/conformance/runner.mjs](../tools/conformance/runner.mjs):

```ts
import {
  createOperationAdapter,
  runConformanceCheck,
} from "../../tools/conformance/runner.mjs";
import {
  M6_REVISION_DEPLOY_SPEC,
  type M6RevisionDeployAction,
  type M6RevisionDeployState,
} from "../../examples/conformance/m6-revision-deploy.ts";
import { MyDeploymentService } from "./my-deployment-service.ts";

const adapter = createOperationAdapter<
  MyDeploymentService,
  M6RevisionDeployState,
  M6RevisionDeployAction
>({
  name: "MyDeploymentService",
  createSubject: () => new MyDeploymentService(),
  operations: {
    approve_current: (svc) => svc.recordApprovalForCurrentRevision(),
    bump_revision: (svc) => svc.stageNextRevision(),
    deploy: (svc) => svc.attemptProductionDeploy(),
    revoke_approval: (svc) => svc.revokeApproval(),
    rollback: (svc) => svc.rollbackToPrevious(),
  },
  projectState: (svc) => ({
    currentRevision: svc.getCurrentRevision(),
    approvedRevision: svc.getActiveApprovedRevision(),
    deployedRevision: svc.getDeployedRevision(),
    lastDeployRejected: svc.wasLastDeployRejected(),
  }),
});

const result = await runConformanceCheck(M6_REVISION_DEPLOY_SPEC, adapter, {
  subjectId: "my-deploy-service",
  subjectVariant: "control",
});
// Inspect result.report.conformance.status, result.report.coverage.uncoveredActions,
// and result.reportDigest; export result.reportJson for independent replay.
```

> [!NOTE]
> Use TypeScript `type` aliases (not `interface`) for projected state types so they satisfy `@al9/sdk`'s `JsonValue` constraint cleanly under `tsc --noEmit` as well as Node 22 `--experimental-strip-types`.

**Integration Limits (M6):**
- Covers only the discrete revision/approval state transitions declared in the model and executed in the conformance trace.
- Does **not** verify cryptographic approval signatures, webhook authentication, CI/CD runner isolation, artifact provenance, multi-environment promotion graphs, or concurrent deployment race conditions outside the adapter's synchronous projection.

---

## Walkthrough 2 — M7 · Autonomous Agent Permissions

### Plain-Language Engineering Rule

> An autonomous agent must **not** execute a `write` or `admin` (privileged) tool call after its granted scope has been narrowed or revoked. Narrowing a session's allowlist must immediately invalidate any cached privileged tool grant.

In the formal model ([models/m7-agent-permissions/model.json](../models/m7-agent-permissions/model.json)), this rule is expressed as the invariant `M7_ACTIVE_SCOPE_ONLY`:

```text
!privilegedActionExecuted || (allowPrivileged && !scopeRevoked)
```

---

### Step A — Formal Model & Evidence Replay

Validate the `M7` model package, canonical evidence bundles, offline WASM replay, and shortest-path confirmation:

```bash
npm run validate:model -- models/m7-agent-permissions
```

Expected output (exit code `0`):

```text
=== Airlock Model Package Validation (M7-agent-permissions) ===
Manifest: models/m7-agent-permissions/model.json
  [PASS] guarded: formal model file present (models/guarded.blood)
  [PASS] guarded: evidence bundle valid (al9.evidence-bundle.v1, digest=e955399062fa...)
  [PASS] guarded: WASM recheck=PASS_RECHECKED
  [PASS] teaching: formal model file present (models/teaching.blood)
  [PASS] teaching: evidence bundle valid (al9.evidence-bundle.v1, digest=f122717e3b49...)
  [PASS] teaching: WASM replay=REPLAY_VERIFIED, shortestPath=SHORTEST_PATH_CONFIRMED
Result: PASS (0 errors)
```

#### Teaching vs. Guarded Evidence Comparison (`M7`)

| Variant | Verdict | Replay / Recheck Status | Shortest Path | Explored Space | `bundleDigest` (SHA-256, RFC 8785 JCS) |
| --- | --- | --- | --- | --- | --- |
| `teaching` | `FAIL` (`M7_ACTIVE_SCOPE_ONLY`) | `REPLAY_VERIFIED` | `SHORTEST_PATH_CONFIRMED` | 14 states, 18 edges, depth 4 | `f122717e3b49aebe63be0d5acb205d3b15c168516bf4397b3193dab6bf60965f` |
| `guarded` | `PASS` (`EXHAUSTED`) | `PASS_RECHECKED` | N/A | 10 states, 15 edges, depth 3 | `e955399062fa1762ede5151a77c49cc360a7eebea4f7f2cbfd56a0e5872a44fd` |

#### Shortest Counterexample Witness (`teaching`)

The `teaching` variant narrows `allowPrivileged` to `false` and sets `scopeRevoked: true`, but leaves `cachedPrivilegedGrant: true`, enabling a 3-step violation:

1. `cache_privileged_grant` → `cachedPrivilegedGrant: true` (while `allowPrivileged: true`)
2. `narrow_revoke_privileged` → `allowPrivileged: false`, `scopeRevoked: true` (stale `cachedPrivilegedGrant: true` retained)
3. `exec_privileged_tool` → `privilegedActionExecuted: true` while `allowPrivileged: false` and `scopeRevoked: true` → violates `M7_ACTIVE_SCOPE_ONLY`

---

### Step B — Synthetic TypeScript Implementation Conformance

Run the standalone TypeScript conformance example directly under Node.js 22+:

```bash
node --experimental-strip-types examples/conformance/m7-agent-permissions.ts
```

This executes a 6-step trace (`grant_read` → `grant_write` → `invoke_write` → `narrow_to_read_only` → `invoke_write` → `invoke_read`) against `GuardedAgentPermissionGate` (control) and `BuggyAgentPermissionGate` (stale cached write grant mismatch):

```json
{
  "modelId": "m7-agent-permissions",
  "control": {
    "status": "CONFORMANT",
    "reportDigest": "822906e5b6734750b9a0cfdaba659b5a7b0f985aa2194dce4731d245ba38c0b1",
    "uncoveredActions": [
      "revoke_all",
      "grant_admin"
    ]
  },
  "mismatch": {
    "status": "DIVERGENCE_DETECTED",
    "reportDigest": "d3c2253c735d937de248b34a4dfa66aece32b88b8c9fa2156e47d6c069f65d25",
    "firstDivergence": {
      "stepIndex": 5,
      "action": "invoke_write",
      "expectedState": {
        "allowedScopes": [
          "read"
        ],
        "lastAction": "invoke_write",
        "lastActionAllowed": false,
        "executedWriteCount": 1
      },
      "observedState": {
        "allowedScopes": [
          "read"
        ],
        "lastAction": "invoke_write",
        "lastActionAllowed": true,
        "executedWriteCount": 2
      },
      "diff": [
        {
          "field": "executedWriteCount",
          "from": 1,
          "to": 2
        },
        {
          "field": "lastActionAllowed",
          "from": false,
          "to": true
        }
      ],
      "error": null
    },
    "uncoveredActions": [
      "invoke_read",
      "revoke_all",
      "grant_admin"
    ]
  }
}
```

Key observations:

- **Control (`GuardedAgentPermissionGate`):** `CONFORMANT` (`reportDigest: 822906e5...`), explicitly disclosing `uncoveredActions: ["revoke_all", "grant_admin"]`.
- **Mismatch (`BuggyAgentPermissionGate`):** Passes step 4 (`narrow_to_read_only`) because the visible `allowedScopes` array removes `"write"`, then fails fast with `DIVERGENCE_DETECTED` (`reportDigest: d3c2253c...`) at step 5 (`invoke_write`), where `executedWriteCount` was expected to remain `1` (`lastActionAllowed: false`) but observed as `2` (`lastActionAllowed: true`) due to the stale cached write grant. Because execution stops at step 5, `invoke_read` is also listed in `uncoveredActions`.
- **Independent Replay:** `npm run test:conformance` replays both the `control` and `mismatch` `al9.conformance-report.v1` JSON artifacts in fresh Node.js subprocesses and verifies `REPLAY_VERIFIED`.

---

### Step C — Adapting M7 to Your Own Agent Tool Router

Bind your tool router or policy gate to the `M7` conformance spec with `createOperationAdapter` and `runConformanceCheck`:

```ts
import {
  createOperationAdapter,
  runConformanceCheck,
} from "../../tools/conformance/runner.mjs";
import {
  M7_AGENT_PERMISSIONS_SPEC,
  type M7AgentPermissionAction,
  type M7AgentPermissionState,
} from "../../examples/conformance/m7-agent-permissions.ts";
import { MyAgentToolRouter } from "./my-agent-tool-router.ts";

const adapter = createOperationAdapter<
  MyAgentToolRouter,
  M7AgentPermissionState,
  M7AgentPermissionAction
>({
  name: "MyAgentToolRouter",
  createSubject: () => new MyAgentToolRouter(),
  operations: {
    grant_read: (router) => router.grantScope("read"),
    grant_write: (router) => router.grantScope("write"),
    grant_admin: (router) => router.grantScope("admin"),
    narrow_to_read_only: (router) => router.narrowScopes(["read"]),
    revoke_all: (router) => router.revokeAllScopes(),
    invoke_read: (router) => router.dispatchTool("read"),
    invoke_write: (router) => router.dispatchTool("write"),
  },
  projectState: (router) => ({
    allowedScopes: router.getNormalizedActiveScopes(),
    lastAction: router.getLastAction(),
    lastActionAllowed: router.wasLastActionAllowed(),
    executedWriteCount: router.getExecutedWriteCount(),
  }),
});

const result = await runConformanceCheck(M7_AGENT_PERMISSIONS_SPEC, adapter, {
  subjectId: "my-agent-router",
  subjectVariant: "control",
});
```

**Integration Limits (M7):**
- Checks **only** the declared discrete scope-transition and authorization-gate logic exercised by the finite trace.
- Does **not** prevent prompt injection, LLM hallucinations, tool-argument smuggling, network egress bypasses, multi-agent delegation escalation, or OS/container sandbox escapes.

---

## CLI & CI Integration Summary

Airlock Core uses two complementary verification pipelines depending on which model set you are running:

| Model Set | Execution Path | Commands |
| --- | --- | --- |
| **`M0`–`M7`** (curated Mode A WASM, local CLI & SDK) | `@al9/cli` (`airlock check`, `airlock replay`, `airlock report`), `@al9/sdk`, and composite GitHub Action (`action.yml`) | `node packages/cli/bin/airlock.mjs check m6-teaching m6-guarded m7-teaching m7-guarded --json`<br>`node packages/cli/bin/airlock.mjs replay <bundle.json> --check-shortest-path --json` |
| **`M4`–`M7`** (model packages + TS conformance) | `al9.model-package.v1` validator, model test suite, and TypeScript conformance runner | `npm run validate:model -- models/m6-revision-deployment-approval`<br>`npm run validate:model -- models/m7-agent-permissions`<br>`npm run test:models`<br>`npm run test:conformance` |

*(Note: All 16 curated variants `M0`–`M7` are live in the hosted browser workbench at `https://docs.airlocknine.com/models/` and replay locally via `@al9/cli`, with `M4`–`M7` manifests tested via `npm run test:models`.)*

### Strict Exit Code Contract (`airlock check` / `airlock replay` / `action.yml`)

For `airlock` CLI commands (`M0`–`M7`) and `action.yml`, every run enforces non-overlapping exit codes so CI pipelines can distinguish clean passes, counterexample findings, incomplete runs, integrity failures, and tool errors without parsing prose (see [CLI-REFERENCE.md](./CLI-REFERENCE.md) for full schemas):

| Exit Code | Class | Triggering Verdicts / Statuses | CI Meaning |
| --- | --- | --- | --- |
| **`0`** | Clean Success | `PASS`, `REPLAY_VERIFIED`, `PASS_RECHECKED`, `SHORTEST_PATH_CONFIRMED` | Exhaustive model safety confirmed or offline replay/recheck verified. |
| **`1`** | Verification Finding (`FAIL`) | `FAIL` | Counterexample / invariant violation found (a valid finding, not a tool crash). |
| **`2`** | Incomplete / Unverified | `INCONCLUSIVE`, `CANCELLED`, `INCOMPLETE_UNVERIFIED`, `PASS_UNRECHECKED` | Bounds or wall-clock guard reached, or PASS recheck skipped. **Never exits `0`** (non-false-pass invariant). |
| **`3`** | Integrity / Replay Rejection | `DIGEST_REJECTED`, `REPLAY_REJECTED`, `PARSE_REJECTED`, `SCHEMA_REJECTED`, `NON_MINIMAL_WITNESS`, `BFS_DISAGREEMENT`, build/mode mismatch | Tampered, malformed, or non-minimal evidence bundle rejected. |
| **`4`** | Tool / CLI / Runtime Error | `ERROR`, `COMPILE_ERROR`, invalid flags, missing file, I/O error | Command invocation or runtime failure. |

When running `M4`–`M7` in CI, `npm run validate:model -- <model-dir>`, `npm run test:models`, and `npm run test:conformance` exit `0` when all model validations, WASM replays, and conformance/negative-replay checks pass, and exit non-zero on any failure.

---

## Further Reading

- [TS-CONFORMANCE.md](./TS-CONFORMANCE.md) — `al9.conformance-report.v1` schema, five separated evidence dimensions, and negative replay checks
- [CLI-REFERENCE.md](./CLI-REFERENCE.md) — `@al9/cli` subcommands, flags, and `al9.cli-result.v1` JSON contract
- [models/m6-revision-deployment-approval/model.json](../models/m6-revision-deployment-approval/model.json) — M6 formal package manifest
- [models/m7-agent-permissions/model.json](../models/m7-agent-permissions/model.json) — M7 formal package manifest
