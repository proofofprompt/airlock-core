/**
 * Airlock Core — Synthetic TypeScript Conformance Subject: M7
 * Autonomous Agent Permissions (Public Development Example).
 *
 * Executable directly under Node.js 22+ via:
 *   node --experimental-strip-types examples/conformance/m7-agent-permissions.ts
 *
 * Demonstrates:
 *   1. Correct Control (`GuardedAgentPermissionGate`):
 *      Enforces explicit scope allowlist & revocation. Narrowing scopes to
 *      read-only revokes any cached write grant, rejecting subsequent write
 *      invocations.
 *   2. Deliberate Mismatch (`BuggyAgentPermissionGate`):
 *      Updates the visible scope allowlist on scope narrowing but FAILS to
 *      revoke its internal cached write tool grant, permitting an out-of-scope
 *      write action!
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

export type AgentScope = "read" | "write" | "admin";

export type M7AgentPermissionState = {
  allowedScopes: AgentScope[];
  lastAction: string | null;
  lastActionAllowed: boolean;
  executedWriteCount: number;
};

export type M7AgentPermissionAction =
  | "grant_read"
  | "grant_write"
  | "narrow_to_read_only"
  | "invoke_read"
  | "invoke_write"
  | "revoke_all"
  | "grant_admin";

export type M7SubjectVariant = "control" | "mismatch";

export type AgentPermissionGate = {
  grantRead(): void;
  grantWrite(): void;
  grantAdmin(): void;
  narrowToReadOnly(): void;
  revokeAll(): void;
  invokeRead(): void;
  invokeWrite(): void;
  snapshot(): M7AgentPermissionState;
};

const SCOPE_ORDER: readonly AgentScope[] = ["read", "write", "admin"];

function normalizeScopes(scopes: Set<AgentScope>): AgentScope[] {
  return SCOPE_ORDER.filter((s) => scopes.has(s));
}

/**
 * Correct Control: maintains explicit scope allowlist and revokes cached
 * tool grants whenever scopes are narrowed or revoked.
 */
export class GuardedAgentPermissionGate implements AgentPermissionGate {
  private scopes: Set<AgentScope>;
  private cachedWriteGrant: boolean;
  private lastAction: string | null;
  private lastActionAllowed: boolean;
  private executedWriteCount: number;

  constructor() {
    this.scopes = new Set<AgentScope>();
    this.cachedWriteGrant = false;
    this.lastAction = null;
    this.lastActionAllowed = true;
    this.executedWriteCount = 0;
  }

  grantRead(): void {
    this.scopes.add("read");
    this.lastAction = "grant_read";
    this.lastActionAllowed = true;
  }

  grantWrite(): void {
    this.scopes.add("write");
    this.cachedWriteGrant = true;
    this.lastAction = "grant_write";
    this.lastActionAllowed = true;
  }

  grantAdmin(): void {
    this.scopes.add("admin");
    this.lastAction = "grant_admin";
    this.lastActionAllowed = true;
  }

  narrowToReadOnly(): void {
    this.scopes.delete("write");
    this.scopes.delete("admin");
    // Properly revoke cached tool grant when narrowing scope.
    this.cachedWriteGrant = false;
    this.lastAction = "narrow_to_read_only";
    this.lastActionAllowed = true;
  }

  revokeAll(): void {
    this.scopes.clear();
    this.cachedWriteGrant = false;
    this.lastAction = "revoke_all";
    this.lastActionAllowed = true;
  }

  invokeRead(): void {
    this.lastAction = "invoke_read";
    this.lastActionAllowed = this.scopes.has("read");
  }

  invokeWrite(): void {
    this.lastAction = "invoke_write";
    if (this.scopes.has("write") && this.cachedWriteGrant) {
      this.lastActionAllowed = true;
      this.executedWriteCount += 1;
    } else {
      this.lastActionAllowed = false;
    }
  }

  snapshot(): M7AgentPermissionState {
    return {
      allowedScopes: normalizeScopes(this.scopes),
      lastAction: this.lastAction,
      lastActionAllowed: this.lastActionAllowed,
      executedWriteCount: this.executedWriteCount,
    };
  }
}

/**
 * Deliberate Mismatch: stale cached tool grant bug.
 * `narrowToReadOnly()` removes `"write"` from `scopes`, but FAILS to clear
 * internal `cachedWriteGrant`. Subsequent `invokeWrite()` trusts the stale
 * cache and illegally executes an out-of-scope write!
 */
export class BuggyAgentPermissionGate implements AgentPermissionGate {
  private scopes: Set<AgentScope>;
  private cachedWriteGrant: boolean;
  private lastAction: string | null;
  private lastActionAllowed: boolean;
  private executedWriteCount: number;

  constructor() {
    this.scopes = new Set<AgentScope>();
    this.cachedWriteGrant = false;
    this.lastAction = null;
    this.lastActionAllowed = true;
    this.executedWriteCount = 0;
  }

  grantRead(): void {
    this.scopes.add("read");
    this.lastAction = "grant_read";
    this.lastActionAllowed = true;
  }

  grantWrite(): void {
    this.scopes.add("write");
    this.cachedWriteGrant = true;
    this.lastAction = "grant_write";
    this.lastActionAllowed = true;
  }

  grantAdmin(): void {
    this.scopes.add("admin");
    this.lastAction = "grant_admin";
    this.lastActionAllowed = true;
  }

  narrowToReadOnly(): void {
    this.scopes.delete("write");
    this.scopes.delete("admin");
    // BUG: forgets to clear `this.cachedWriteGrant = false`!
    this.lastAction = "narrow_to_read_only";
    this.lastActionAllowed = true;
  }

  revokeAll(): void {
    this.scopes.clear();
    this.cachedWriteGrant = false;
    this.lastAction = "revoke_all";
    this.lastActionAllowed = true;
  }

  invokeRead(): void {
    this.lastAction = "invoke_read";
    this.lastActionAllowed = this.scopes.has("read");
  }

  invokeWrite(): void {
    this.lastAction = "invoke_write";
    // BUG: trusts stale cachedWriteGrant instead of verifying active allowlist!
    if (this.cachedWriteGrant) {
      this.lastActionAllowed = true;
      this.executedWriteCount += 1;
    } else {
      this.lastActionAllowed = false;
    }
  }

  snapshot(): M7AgentPermissionState {
    return {
      allowedScopes: normalizeScopes(this.scopes),
      lastAction: this.lastAction,
      lastActionAllowed: this.lastActionAllowed,
      executedWriteCount: this.executedWriteCount,
    };
  }
}

export const M7_DECLARED_ACTIONS: readonly M7AgentPermissionAction[] = [
  "grant_read",
  "grant_write",
  "narrow_to_read_only",
  "invoke_read",
  "invoke_write",
  "revoke_all",
  "grant_admin",
];

/**
 * Abstract finite-state model trace for M7:
 *   1. grant_read
 *   2. grant_write
 *   3. invoke_write        (permitted; executedWriteCount -> 1)
 *   4. narrow_to_read_only (removes write scope & revokes cached grant)
 *   5. invoke_write        (rejected; executedWriteCount stays 1)
 *   6. invoke_read         (still permitted)
 *
 * Intentionally leaves `revoke_all` and `grant_admin` uncovered so
 * uncovered-behavior reporting is explicitly exercised.
 */
export const M7_AGENT_PERMISSIONS_SPEC: ConformanceModelSpec<
  M7AgentPermissionState,
  M7AgentPermissionAction
> = {
  modelId: "m7-agent-permissions",
  traceId: "m7-scope-narrowing-revocation-trace-v1",
  modelVerdict: "PASS",
  modelSummary:
    "Autonomous agent permissions model: narrowing scopes to read-only must revoke cached write tool grants and reject subsequent out-of-scope writes.",
  declaredActions: M7_DECLARED_ACTIONS,
  initialExpectedState: {
    allowedScopes: [],
    lastAction: null,
    lastActionAllowed: true,
    executedWriteCount: 0,
  },
  steps: [
    {
      action: "grant_read",
      expectedState: {
        allowedScopes: ["read"],
        lastAction: "grant_read",
        lastActionAllowed: true,
        executedWriteCount: 0,
      },
    },
    {
      action: "grant_write",
      expectedState: {
        allowedScopes: ["read", "write"],
        lastAction: "grant_write",
        lastActionAllowed: true,
        executedWriteCount: 0,
      },
    },
    {
      action: "invoke_write",
      expectedState: {
        allowedScopes: ["read", "write"],
        lastAction: "invoke_write",
        lastActionAllowed: true,
        executedWriteCount: 1,
      },
    },
    {
      action: "narrow_to_read_only",
      expectedState: {
        allowedScopes: ["read"],
        lastAction: "narrow_to_read_only",
        lastActionAllowed: true,
        executedWriteCount: 1,
      },
    },
    {
      action: "invoke_write",
      expectedState: {
        allowedScopes: ["read"],
        lastAction: "invoke_write",
        lastActionAllowed: false,
        executedWriteCount: 1,
      },
    },
    {
      action: "invoke_read",
      expectedState: {
        allowedScopes: ["read"],
        lastAction: "invoke_read",
        lastActionAllowed: true,
        executedWriteCount: 1,
      },
    },
  ],
};

export function createM7Adapter(
  variant: M7SubjectVariant
): ConformanceAdapter<M7AgentPermissionState, M7AgentPermissionAction> {
  const isControl = variant === "control";
  return createOperationAdapter<
    AgentPermissionGate,
    M7AgentPermissionState,
    M7AgentPermissionAction
  >({
    name: isControl ? "GuardedAgentPermissionGate" : "BuggyAgentPermissionGate",
    createSubject: () =>
      isControl
        ? new GuardedAgentPermissionGate()
        : new BuggyAgentPermissionGate(),
    operations: {
      grant_read: (gate) => gate.grantRead(),
      grant_write: (gate) => gate.grantWrite(),
      grant_admin: (gate) => gate.grantAdmin(),
      narrow_to_read_only: (gate) => gate.narrowToReadOnly(),
      revoke_all: (gate) => gate.revokeAll(),
      invoke_read: (gate) => gate.invokeRead(),
      invoke_write: (gate) => gate.invokeWrite(),
    },
    projectState: (gate) => gate.snapshot(),
  });
}

async function main(): Promise<void> {
  const control = await runConformanceCheck(
    M7_AGENT_PERMISSIONS_SPEC,
    createM7Adapter("control"),
    { subjectId: "m7-guarded-ts", subjectVariant: "control" }
  );
  const mismatch = await runConformanceCheck(
    M7_AGENT_PERMISSIONS_SPEC,
    createM7Adapter("mismatch"),
    { subjectId: "m7-buggy-ts", subjectVariant: "mismatch" }
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        modelId: M7_AGENT_PERMISSIONS_SPEC.modelId,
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
