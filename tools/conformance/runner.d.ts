/**
 * Airlock Core — Synthetic TypeScript Implementation Conformance Runner
 * Type Declarations (`tools/conformance/runner.mjs`).
 */

import type {
  ConformanceAdapter,
  ConformanceDivergence,
  ConformanceStepResult,
  ConformanceTraceResult,
  ConformanceTraceStep,
  JsonValue,
} from "../../packages/sdk/types/index.d.ts";

export declare const CONFORMANCE_REPORT_SCHEMA: "al9.conformance-report.v1";
export declare const CONFORMANCE_NON_AUDIT_DISCLOSURE: string;

export type ConformanceOutcome =
  | "CONFORMANT"
  | "DIVERGENCE_DETECTED"
  | "ADAPTER_ERROR";

export type ReplayVerificationStatus =
  | "REPLAY_VERIFIED"
  | "REPLAY_MISMATCH"
  | "DIGEST_REJECTED"
  | "PARSE_REJECTED"
  | "SCHEMA_REJECTED";

export declare const CONFORMANCE_OUTCOME: Readonly<{
  CONFORMANT: "CONFORMANT";
  DIVERGENCE_DETECTED: "DIVERGENCE_DETECTED";
  ADAPTER_ERROR: "ADAPTER_ERROR";
}>;

export declare const REPLAY_VERIFICATION_STATUS: Readonly<{
  REPLAY_VERIFIED: "REPLAY_VERIFIED";
  REPLAY_MISMATCH: "REPLAY_MISMATCH";
  DIGEST_REJECTED: "DIGEST_REJECTED";
  PARSE_REJECTED: "PARSE_REJECTED";
  SCHEMA_REJECTED: "SCHEMA_REJECTED";
}>;

export type ConformanceModelSpec<
  TState extends JsonValue,
  TAction extends string = string,
> = {
  readonly traceId: string;
  readonly modelId: string;
  readonly modelVerdict?: string;
  readonly modelSummary?: string;
  readonly declaredActions: readonly TAction[];
  readonly initialExpectedState: TState;
  readonly steps: readonly ConformanceTraceStep<TState, TAction>[];
};

export type OperationAdapterConfig<
  TSubject,
  TState extends JsonValue,
  TAction extends string = string,
> = {
  readonly name: string;
  readonly createSubject: () => TSubject;
  readonly operations: Readonly<Record<TAction, (subject: TSubject) => Promise<void> | void>>;
  readonly projectState: (subject: TSubject) => Promise<TState> | TState;
  readonly compareState?: (expected: TState, observed: TState) => boolean;
};

export type ConformanceCoverage<TAction extends string = string> = {
  readonly declaredActions: readonly TAction[];
  readonly coveredActions: readonly TAction[];
  readonly uncoveredActions: readonly TAction[];
  readonly declaredActionCount: number;
  readonly coveredActionCount: number;
  readonly coverageRatio: number;
  readonly distinctObservedStatesCount: number;
  readonly distinctExpectedStatesCount: number;
  readonly uncoveredBehaviorNote: string;
};

export type ConformanceReportV1<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
> = {
  readonly schema: "al9.conformance-report.v1";
  readonly model: {
    readonly modelId: string;
    readonly traceId: string;
    readonly modelVerdict: string;
    readonly modelSummary: string;
    readonly declaredActions: readonly TAction[];
  };
  readonly trace: {
    readonly initialExpectedState: TState;
    readonly steps: readonly ConformanceTraceStep<TState, TAction>[];
  };
  readonly conformance: {
    readonly ok: boolean;
    readonly status: ConformanceOutcome;
    readonly adapterName: string;
    readonly subjectId: string;
    readonly subjectVariant: string;
    readonly totalSteps: number;
    readonly executedSteps: number;
    readonly initialStateMatched: boolean;
    readonly initialObservedState: TState | null;
    readonly steps: readonly ConformanceStepResult<TState, TAction>[];
    readonly firstDivergence: ConformanceDivergence<TState, TAction> | null;
  };
  readonly coverage: ConformanceCoverage<TAction>;
  readonly nonAuditBoundary: {
    readonly audited: false;
    readonly provesUntestedPaths: false;
    readonly disclosure: string;
  };
  readonly digests: {
    readonly canonicalization: "RFC8785-JCS";
    readonly hashAlgorithm: "SHA-256";
    readonly traceDigest: string;
    readonly reportDigest: string;
    readonly conformanceDigest: string;
  };
  readonly nonDeterministicObservation?: {
    readonly exportedAtUtc?: string;
  };
};

export type RunConformanceOptions = {
  readonly subjectId?: string;
  readonly subjectVariant?: string;
  readonly exportedAtUtc?: string;
};

export type RunConformanceResult<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
> = {
  readonly report: ConformanceReportV1<TState, TAction>;
  readonly canonicalJson: string;
  readonly prettyJson: string;
  readonly reportDigest: string;
  readonly conformanceDigest: string;
  readonly traceDigest: string;
  readonly traceResult: ConformanceTraceResult<TState, TAction>;
};

export type IntegrityCheckResult<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
> = {
  readonly ok: boolean;
  readonly status: "INTEGRITY_VERIFIED" | "PARSE_REJECTED" | "SCHEMA_REJECTED" | "DIGEST_REJECTED";
  readonly errors: readonly string[];
  readonly report: ConformanceReportV1<TState, TAction> | null;
  readonly recomputedReportDigest: string | null;
  readonly recomputedTraceDigest: string | null;
};

export type ReplayConformanceResult<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
> = {
  readonly ok: boolean;
  readonly replayStatus: ReplayVerificationStatus;
  readonly conformanceStatus: ConformanceOutcome | null;
  readonly recordedConformanceStatus: ConformanceOutcome | null;
  readonly modelVerdict: string | null;
  readonly reportDigest: string | null;
  readonly recomputedReportDigest: string | null;
  readonly conformanceDigest: string | null;
  readonly firstDivergence: ConformanceDivergence<TState, TAction> | null;
  readonly coverage: ConformanceCoverage<TAction> | null;
  readonly differences: readonly string[];
  readonly nonAuditBoundary: {
    readonly audited: false;
    readonly provesUntestedPaths: false;
    readonly disclosure: string;
  };
};

export declare function createOperationAdapter<
  TSubject,
  TState extends JsonValue,
  TAction extends string = string,
>(
  config: OperationAdapterConfig<TSubject, TState, TAction>
): ConformanceAdapter<TState, TAction>;

export declare function runConformanceCheck<
  TState extends JsonValue,
  TAction extends string = string,
>(
  spec: ConformanceModelSpec<TState, TAction>,
  adapter: ConformanceAdapter<TState, TAction>,
  options?: RunConformanceOptions
): Promise<RunConformanceResult<TState, TAction>>;

export declare function exportConformanceReport<
  TState extends JsonValue,
  TAction extends string = string,
>(
  reportOrResult: ConformanceReportV1<TState, TAction> | RunConformanceResult<TState, TAction>
): {
  readonly canonicalJson: string;
  readonly prettyJson: string;
  readonly reportDigest: string | null;
  readonly conformanceDigest: string | null;
};

export declare function verifyConformanceReportIntegrity<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
>(
  reportJsonOrObject: string | ConformanceReportV1<TState, TAction>
): Promise<IntegrityCheckResult<TState, TAction>>;

export declare function replayConformanceReport<
  TState extends JsonValue = JsonValue,
  TAction extends string = string,
>(
  reportJsonOrObject: string | ConformanceReportV1<TState, TAction>,
  adapterFactory:
    | ((report: ConformanceReportV1<TState, TAction>) => ConformanceAdapter<TState, TAction> | Promise<ConformanceAdapter<TState, TAction>>)
    | ConformanceAdapter<TState, TAction>
): Promise<ReplayConformanceResult<TState, TAction>>;
