/**
 * Airlock Core — Synthetic TypeScript Conformance Subject: M6
 * Revision-Bound Deployment Approval (Public Development Example).
 *
 * Executable directly under Node.js 22+ via:
 *   node --experimental-strip-types examples/conformance/m6-revision-deploy.ts
 *
 * Demonstrates:
 *   1. Correct Control (`GuardedRevisionDeployController`):
 *      Approving `rev1`, then editing/bumping to `rev2` invalidates `rev1`'s
 *      approval; `deploy` on `rev2` is rejected until `rev2` itself is approved.
 *   2. Deliberate Mismatch (`BuggyRevisionDeployController`):
 *      Approves `rev1`, edits/bumps to `rev2` WITHOUT clearing prior approval
 *      (stale-revision approval bug), and illegally deploys `rev2`.
 *
 * Uses `type` aliases (not `interface`) for state shapes so they satisfy
 * `@al9/sdk`'s `JsonValue` constraint cleanly under `tsc --noEmit`.
 */

import { pathToFileURL } from "node:url";
import type { ConformanceAdapter } from "../../packages/sdk/types/index.d.ts";
import {
  createOperationAdapter,
  runConformanceCheck,
  type ConformanceModelSpec,
} from "../../tools/conformance/runner.mjs";

export type RevisionId = "rev1" | "rev2" | "rev3";

export type M6RevisionDeployState = {
  currentRevision: RevisionId;
  approvedRevision: RevisionId | null;
  deployedRevision: RevisionId | null;
  lastDeployRejected: boolean;
};

export type M6RevisionDeployAction =
  | "approve_current"
  | "bump_revision"
  | "deploy"
  | "revoke_approval"
  | "rollback";

export type M6SubjectVariant = "control" | "mismatch";

export type RevisionDeployController = {
  approveCurrent(): void;
  bumpRevision(): void;
  deploy(): void;
  revokeApproval(): void;
  rollback(): void;
  snapshot(): M6RevisionDeployState;
};

function nextRevision(rev: RevisionId): RevisionId {
  if (rev === "rev1") return "rev2";
  if (rev === "rev2") return "rev3";
  return "rev3";
}

/**
 * Correct Control: enforces revision-bound deployment approval.
 * Editing/bumping the revision clears any approval for prior revisions,
 * and `deploy()` rejects unless `approvedRevision === currentRevision`.
 */
export class GuardedRevisionDeployController implements RevisionDeployController {
  private currentRevision: RevisionId;
  private approvedRevision: RevisionId | null;
  private deployedRevision: RevisionId | null;
  private previousDeployedRevision: RevisionId | null;
  private lastDeployRejected: boolean;

  constructor() {
    this.currentRevision = "rev1";
    this.approvedRevision = null;
    this.deployedRevision = null;
    this.previousDeployedRevision = null;
    this.lastDeployRejected = false;
  }

  approveCurrent(): void {
    this.approvedRevision = this.currentRevision;
    this.lastDeployRejected = false;
  }

  bumpRevision(): void {
    this.currentRevision = nextRevision(this.currentRevision);
    // Invalidate prior revision's approval whenever the revision changes.
    this.approvedRevision = null;
    this.lastDeployRejected = false;
  }

  deploy(): void {
    if (this.approvedRevision !== null && this.approvedRevision === this.currentRevision) {
      this.previousDeployedRevision = this.deployedRevision;
      this.deployedRevision = this.currentRevision;
      this.lastDeployRejected = false;
    } else {
      this.lastDeployRejected = true;
    }
  }

  revokeApproval(): void {
    this.approvedRevision = null;
    this.lastDeployRejected = false;
  }

  rollback(): void {
    this.deployedRevision = this.previousDeployedRevision;
    this.previousDeployedRevision = null;
    this.lastDeployRejected = false;
  }

  snapshot(): M6RevisionDeployState {
    return {
      currentRevision: this.currentRevision,
      approvedRevision: this.approvedRevision,
      deployedRevision: this.deployedRevision,
      lastDeployRejected: this.lastDeployRejected,
    };
  }
}

/**
 * Deliberate Mismatch: stale-revision approval bug.
 * `bumpRevision()` advances to `rev2` WITHOUT clearing `approvedRevision`
 * (`rev1`), and `deploy()` only checks `approvedRevision !== null`,
 * illegally deploying unapproved `rev2`.
 */
export class BuggyRevisionDeployController implements RevisionDeployController {
  private currentRevision: RevisionId;
  private approvedRevision: RevisionId | null;
  private deployedRevision: RevisionId | null;
  private previousDeployedRevision: RevisionId | null;
  private lastDeployRejected: boolean;

  constructor() {
    this.currentRevision = "rev1";
    this.approvedRevision = null;
    this.deployedRevision = null;
    this.previousDeployedRevision = null;
    this.lastDeployRejected = false;
  }

  approveCurrent(): void {
    this.approvedRevision = this.currentRevision;
    this.lastDeployRejected = false;
  }

  bumpRevision(): void {
    this.currentRevision = nextRevision(this.currentRevision);
    // BUG: fails to invalidate prior revision's approval!
    this.lastDeployRejected = false;
  }

  deploy(): void {
    // BUG: checks only that *some* approval exists, not that it matches currentRevision!
    if (this.approvedRevision !== null) {
      this.previousDeployedRevision = this.deployedRevision;
      this.deployedRevision = this.currentRevision;
      this.lastDeployRejected = false;
    } else {
      this.lastDeployRejected = true;
    }
  }

  revokeApproval(): void {
    this.approvedRevision = null;
    this.lastDeployRejected = false;
  }

  rollback(): void {
    this.deployedRevision = this.previousDeployedRevision;
    this.previousDeployedRevision = null;
    this.lastDeployRejected = false;
  }

  snapshot(): M6RevisionDeployState {
    return {
      currentRevision: this.currentRevision,
      approvedRevision: this.approvedRevision,
      deployedRevision: this.deployedRevision,
      lastDeployRejected: this.lastDeployRejected,
    };
  }
}

export const M6_DECLARED_ACTIONS: readonly M6RevisionDeployAction[] = [
  "approve_current",
  "bump_revision",
  "deploy",
  "revoke_approval",
  "rollback",
];

/**
 * Abstract finite-state model trace for M6:
 *   1. approve_current (rev1 approved)
 *   2. bump_revision   (rev1 -> rev2; rev1 approval invalidated)
 *   3. deploy          (rejected because rev2 is unapproved)
 *   4. approve_current (rev2 approved)
 *   5. deploy          (rev2 deployed)
 *
 * Intentionally leaves `revoke_approval` and `rollback` uncovered so
 * uncovered-behavior reporting is explicitly exercised.
 */
export const M6_REVISION_DEPLOY_SPEC: ConformanceModelSpec<
  M6RevisionDeployState,
  M6RevisionDeployAction
> = {
  modelId: "m6-revision-deploy",
  traceId: "m6-revision-bound-approval-trace-v1",
  modelVerdict: "PASS",
  modelSummary:
    "Revision-bound deployment approval model: editing/bumping to rev2 invalidates rev1 approval and blocks deployment until rev2 is explicitly approved.",
  declaredActions: M6_DECLARED_ACTIONS,
  initialExpectedState: {
    currentRevision: "rev1",
    approvedRevision: null,
    deployedRevision: null,
    lastDeployRejected: false,
  },
  steps: [
    {
      action: "approve_current",
      expectedState: {
        currentRevision: "rev1",
        approvedRevision: "rev1",
        deployedRevision: null,
        lastDeployRejected: false,
      },
    },
    {
      action: "bump_revision",
      expectedState: {
        currentRevision: "rev2",
        approvedRevision: null,
        deployedRevision: null,
        lastDeployRejected: false,
      },
    },
    {
      action: "deploy",
      expectedState: {
        currentRevision: "rev2",
        approvedRevision: null,
        deployedRevision: null,
        lastDeployRejected: true,
      },
    },
    {
      action: "approve_current",
      expectedState: {
        currentRevision: "rev2",
        approvedRevision: "rev2",
        deployedRevision: null,
        lastDeployRejected: false,
      },
    },
    {
      action: "deploy",
      expectedState: {
        currentRevision: "rev2",
        approvedRevision: "rev2",
        deployedRevision: "rev2",
        lastDeployRejected: false,
      },
    },
  ],
};

export function createM6Adapter(
  variant: M6SubjectVariant
): ConformanceAdapter<M6RevisionDeployState, M6RevisionDeployAction> {
  const isControl = variant === "control";
  return createOperationAdapter<
    RevisionDeployController,
    M6RevisionDeployState,
    M6RevisionDeployAction
  >({
    name: isControl ? "GuardedRevisionDeployController" : "BuggyRevisionDeployController",
    createSubject: () =>
      isControl
        ? new GuardedRevisionDeployController()
        : new BuggyRevisionDeployController(),
    operations: {
      approve_current: (ctrl) => ctrl.approveCurrent(),
      bump_revision: (ctrl) => ctrl.bumpRevision(),
      deploy: (ctrl) => ctrl.deploy(),
      revoke_approval: (ctrl) => ctrl.revokeApproval(),
      rollback: (ctrl) => ctrl.rollback(),
    },
    projectState: (ctrl) => ctrl.snapshot(),
  });
}

async function main(): Promise<void> {
  const control = await runConformanceCheck(
    M6_REVISION_DEPLOY_SPEC,
    createM6Adapter("control"),
    { subjectId: "m6-guarded-ts", subjectVariant: "control" }
  );
  const mismatch = await runConformanceCheck(
    M6_REVISION_DEPLOY_SPEC,
    createM6Adapter("mismatch"),
    { subjectId: "m6-buggy-ts", subjectVariant: "mismatch" }
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        modelId: M6_REVISION_DEPLOY_SPEC.modelId,
        control: {
          status: control.report.conformance.status,
          reportDigest: control.reportDigest,
          uncoveredActions: control.report.coverage.uncoveredActions,
        },
        mismatch: {
          status: mismatch.report.conformance.status,
          reportDigest: mismatch.reportDigest,
          firstDivergence: mismatch.report.conformance.firstDivergence,
          uncoveredActions: mismatch.report.coverage.uncoveredActions,
        },
      },
      null,
      2
    )}\n`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
