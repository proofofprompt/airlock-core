/**
 * Airlock Core Minimal TypeScript SDK (`@al9/sdk`) — Strict Type Declarations.
 *
 * Zero third-party runtime dependencies. Compatible with Node.js >= 22.0.0 ESM
 * and TypeScript strict mode (`strict: true`).
 *
 * Note: Full static typechecking (`tsc --noEmit`) requires a host TypeScript
 * compiler. Runtime TypeScript execution without a build step is supported on
 * Node.js 22+ via `node --experimental-strip-types`.
 */

export declare const SDK_VERSION: string;
export declare const MODEL_VS_CONTRACT_DISCLOSURE: string;
export declare const CONFORMANCE_SCOPE_DISCLOSURE: string;

export type ModelId =
  | "m0-guarded"
  | "m0-teaching"
  | "m1-guarded"
  | "m1-teaching"
  | "m2-guarded"
  | "m2-teaching"
  | "m3-guarded"
  | "m3-teaching";

export type ModelVariant = "guarded" | "teaching" | string;

export type Verdict =
  | "PASS"
  | "FAIL"
  | "INCONCLUSIVE"
  | "ERROR"
  | "CANCELLED"
  | "COMPILE_ERROR";

export type TerminationReason =
  | "EXHAUSTED"
  | "VIOLATION_FOUND"
  | "STATE_LIMIT"
  | "EDGE_LIMIT"
  | "DEPTH_LIMIT"
  | "STEP_LIMIT"
  | "MEMORY_LIMIT"
  | "ALLOC_LIMIT"
  | "TIME_LIMIT"
  | "CANCELLED"
  | "COMPILE_ERROR"
  | "TRAP"
  | "ERROR";

export type ReplayStatus =
  | "REPLAY_VERIFIED"
  | "PASS_RECHECKED"
  | "PASS_UNRECHECKED"
  | "INCOMPLETE_UNVERIFIED"
  | "ERROR"
  | "COMPILE_ERROR"
  | "PARSE_REJECTED"
  | "SCHEMA_REJECTED"
  | "DIGEST_REJECTED"
  | "MODE_MISMATCH"
  | "UNKNOWN_BUILD"
  | "UNKNOWN_COMPILER"
  | "UNKNOWN_VFS"
  | "REPLAY_REJECTED"
  | "REPRODUCTION_VERDICT_MISMATCH"
  | "REPRODUCTION_COUNTS_MISMATCH"
  | "REPRODUCTION_WITNESS_MISMATCH"
  | "REPRODUCTION_DIGEST_MISMATCH";

export type ShortestPathStatus =
  | "NOT_CHECKED"
  | "SHORTEST_PATH_CONFIRMED"
  | "NON_MINIMAL_WITNESS"
  | "BFS_DISAGREEMENT";

export type EvidenceMode = "curated-wasm" | "authored-bir";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonArray = JsonValue[];

export interface VerificationLimits {
  /** Maximum discovered states bound (integer >= 1). */
  maxStates?: number;
  /** Maximum examined edges bound (integer >= 1). */
  maxEdges?: number;
  /** Maximum BFS depth bound (integer >= 0). */
  maxDepth?: number;
  /**
   * Post-run wall-clock budget in milliseconds (integer >= 1, <= 3600000).
   * Runs whose elapsed solveMs exceeds timeoutMs are downgraded to INCONCLUSIVE / TIME_LIMIT.
   */
  timeoutMs?: number;
}

export interface ResolvedVerificationLimits {
  readonly maxStates: number;
  readonly maxEdges: number;
  readonly maxDepth: number;
  readonly timeoutMs: number;
}

export interface CuratedModelInfo {
  readonly modelKey: ModelId;
  readonly modelId: string;
  readonly shortId: string;
  readonly title: string;
  readonly variant: ModelVariant;
  readonly description: string;
  readonly wasmSha256: string;
  readonly sourceBundleSha256: string;
  readonly actions: readonly string[];
  readonly assumptions: readonly string[];
  readonly invariants: readonly EvidenceInvariant[];
}

export interface EvidenceInvariant {
  readonly id: string;
  readonly expression?: string;
  readonly description?: string;
}

export interface EvidenceFiniteDomain {
  readonly field: string;
  readonly type: string;
  readonly domain?: readonly JsonValue[];
  readonly initial?: JsonValue;
  readonly role?: string;
}

export interface StateFieldDiff {
  readonly field: string;
  readonly from: JsonValue;
  readonly to: JsonValue;
}

export interface EvidenceWitnessStep {
  readonly index: number;
  readonly action: string;
  readonly fromState?: JsonObject;
  readonly resultingState: JsonObject;
  readonly changedFields?: readonly StateFieldDiff[];
}

export interface EvidenceWitness {
  readonly violatedInvariantId: string;
  readonly stepCount: number;
  readonly initialState: JsonObject;
  readonly actions: readonly string[];
  readonly states: readonly JsonObject[];
  readonly steps: readonly EvidenceWitnessStep[];
}

export interface EvidenceDigests {
  readonly descriptorDigest: string;
  readonly buildDigest: string;
  readonly witnessDigest: string | null;
  readonly reportDigest: string;
  readonly bundleDigest: string;
}

export interface EvidenceBundleV1 {
  readonly schema: "al9.evidence-bundle.v1";
  readonly mode: EvidenceMode;
  readonly model: {
    readonly id: string;
    readonly revision: string;
    readonly variant: ModelVariant;
    readonly sourceSha256: string;
    readonly assumptions: readonly string[];
    readonly initialState: JsonObject | null;
    readonly finiteDomains: readonly EvidenceFiniteDomain[];
    readonly invariants: readonly EvidenceInvariant[];
    readonly actions: readonly string[];
  };
  readonly engine: {
    readonly engineId: string;
    readonly compilerVersion: string;
    readonly verifyVersion: string | null;
    readonly buildId: string;
    readonly wasmSha256: string;
    readonly vfsSha256: string | null;
    readonly abi: string;
    readonly hostImportsCount: number;
  };
  readonly limits: {
    readonly maxStates: number;
    readonly maxEdges: number;
    readonly maxDepth: number;
    readonly maxSteps: number | null;
    readonly maxBytes: number;
    readonly maxAllocs: number | null;
    readonly wallTimeMs: number;
  };
  readonly report: {
    readonly verdict: Verdict;
    readonly terminationReason: TerminationReason;
    readonly discoveredStates: number;
    readonly examinedEdges: number;
    readonly maxStateDepth: number;
    readonly rawVerifyDepth: number | null;
    readonly violatedInvariantId?: string;
    readonly witnessDigest?: string | null;
    readonly vmSteps?: number | null;
  };
  readonly witness: EvidenceWitness | null;
  readonly digests: EvidenceDigests;
  readonly nonDeterministicObservation?: {
    readonly solveMs?: number;
    readonly memoryAfterBytes?: number;
    readonly exportedAtUtc?: string;
    readonly [key: string]: unknown;
  };
}

export interface CheckOptions extends VerificationLimits {
  /** Optional ISO-8601 UTC timestamp placed in volatile nonDeterministicObservation. */
  exportedAtUtc?: string;
}

export interface CheckResult {
  readonly modelKey: ModelId;
  readonly modelId: string;
  readonly variant: ModelVariant;
  readonly verdict: Verdict;
  readonly terminationReason: TerminationReason;
  readonly discoveredStates: number;
  readonly examinedEdges: number;
  readonly maxStateDepth: number;
  readonly rawVerifyDepth: number | null;
  readonly violatedInvariantId: string | null;
  readonly witnessStepCount: number | null;
  readonly witnessActions: readonly string[] | null;
  readonly limits: ResolvedVerificationLimits;
  readonly digests: EvidenceDigests;
  readonly bundleDigest: string;
  readonly bundle: EvidenceBundleV1;
  readonly canonicalJson: string;
  readonly prettyJson: string;
  readonly disclaimer: string;
}

export interface ReplayOptions {
  /** Re-run BFS to confirm witness minimality (defaults to false). */
  checkShortestPath?: boolean;
  /**
   * Exhaustively re-run exploration on PASS bundles (defaults to true).
   * Setting false yields PASS_UNRECHECKED.
   */
  recheckPass?: boolean;
}

export interface ReplayErrorDetail {
  readonly code: string;
  readonly path: string;
  readonly message: string;
}

export interface ShortestPathResult {
  readonly status: ShortestPathStatus;
  readonly witnessStepCount: number | null;
  readonly bfsShortestStepCount: number | null;
  readonly canonicalWitnessMatch: boolean | null;
}

export interface PassRecheckResult {
  readonly status: string;
  readonly recheckedCounts: {
    readonly verdict: Verdict;
    readonly terminationReason: TerminationReason;
    readonly discoveredStates: number;
    readonly examinedEdges: number;
    readonly maxStateDepth: number;
  } | null;
}

export interface BuildCompatibilityResult {
  readonly checked: boolean;
  readonly compatible: boolean;
  readonly message: string;
  readonly matchedBuild: {
    readonly buildDigest: string;
    readonly wasmSha256: string;
    readonly label: string | null;
  } | null;
}

export interface ReplayResult {
  readonly ok: boolean;
  readonly status: ReplayStatus;
  readonly replayStatus: ReplayStatus;
  readonly code: string;
  readonly message: string;
  readonly modelVerdict: Verdict | null;
  readonly terminationReason: TerminationReason | null;
  readonly shortestPathStatus: ShortestPathStatus;
  readonly shortestPath: ShortestPathResult;
  readonly passRecheck: PassRecheckResult;
  readonly buildCompatibility: BuildCompatibilityResult;
  readonly replay: {
    readonly status: string;
    readonly steps: readonly JsonObject[];
  };
  readonly digests: EvidenceDigests | null;
  readonly bundleDigest: string | null;
  readonly bundle: EvidenceBundleV1 | null;
  readonly errors: readonly ReplayErrorDetail[];
  readonly disclaimer: string;
}

export interface SummarizeOptions {
  /** Rendered summary format (defaults to "markdown"). */
  format?: "markdown" | "text";
}

export interface EvidenceSummary {
  readonly schema: string;
  readonly mode: EvidenceMode;
  readonly model: {
    readonly id: string;
    readonly revision: string;
    readonly variant: ModelVariant;
    readonly sourceSha256: string;
    readonly assumptions: readonly string[];
    readonly invariants: readonly EvidenceInvariant[];
  };
  readonly verdict: Verdict;
  readonly terminationReason: TerminationReason;
  readonly counts: {
    readonly discoveredStates: number;
    readonly examinedEdges: number;
    readonly maxStateDepth: number;
    readonly rawVerifyDepth: number | null;
  };
  readonly witness: {
    readonly violatedInvariantId: string;
    readonly stepCount: number;
    readonly actions: readonly string[];
  } | null;
  readonly digests: EvidenceDigests;
  readonly replay: {
    readonly executed: boolean;
    readonly status: ReplayStatus | "NOT_RUN";
    readonly shortestPathStatus: ShortestPathStatus;
    readonly message: string;
  };
  readonly nonAuditBoundary: {
    readonly audited: false;
    readonly disclosure: string;
  };
  readonly text: string;
}

/**
 * Minimal typed conformance adapter interface for stepping a concrete
 * TypeScript implementation against a finite-state model trace (feeds CORE-016).
 */
export interface ConformanceAdapter<TState extends JsonValue, TAction extends string = string> {
  /** Optional human-readable identifier for the implementation under test. */
  readonly name?: string;
  /** Reset the implementation under test to its initial state. */
  reset(): Promise<void> | void;
  /** Apply a single abstract model action to the implementation under test. */
  applyAction(action: TAction): Promise<void> | void;
  /** Observe and project the implementation's current state into the model state domain. */
  observeState(): Promise<TState> | TState;
  /**
   * Optional custom state equality comparator.
   * Defaults to RFC 8785 canonical JSON equality.
   */
  compareState?(expected: TState, observed: TState): boolean;
}

export interface ConformanceTraceStep<TState extends JsonValue, TAction extends string = string> {
  readonly action: TAction;
  readonly expectedState: TState;
}

export interface ConformanceTraceSpec<TState extends JsonValue, TAction extends string = string> {
  readonly traceId?: string;
  readonly modelId?: ModelId | string;
  /** Full set of model actions, used to compute uncoveredActions. */
  readonly declaredActions?: readonly TAction[];
  readonly initialExpectedState: TState;
  readonly steps: readonly ConformanceTraceStep<TState, TAction>[];
}

export interface ConformanceStepResult<TState extends JsonValue, TAction extends string = string> {
  /** 1-indexed step number within the trace. */
  readonly stepIndex: number;
  readonly action: TAction;
  readonly matched: boolean;
  readonly expectedState: TState;
  readonly observedState: TState | null;
  readonly diff: readonly StateFieldDiff[];
  readonly error: string | null;
}

export interface ConformanceDivergence<TState extends JsonValue, TAction extends string = string> {
  /** 0 for initial-state mismatch; >= 1 for action step mismatch. */
  readonly stepIndex: number;
  readonly action: TAction | null;
  readonly expectedState: TState;
  readonly observedState: TState | null;
  readonly diff: readonly StateFieldDiff[];
  readonly error: string | null;
}

export type ConformanceStatus =
  | "TRACE_CONFORMANT"
  | "DIVERGENCE_DETECTED"
  | "ADAPTER_ERROR";

export interface ConformanceTraceResult<TState extends JsonValue, TAction extends string = string> {
  readonly ok: boolean;
  readonly status: ConformanceStatus;
  readonly adapterName: string;
  readonly traceId: string | null;
  readonly modelId: string | null;
  readonly totalSteps: number;
  readonly executedSteps: number;
  readonly initialStateMatched: boolean;
  readonly initialObservedState: TState | null;
  readonly steps: readonly ConformanceStepResult<TState, TAction>[];
  readonly firstDivergence: ConformanceDivergence<TState, TAction> | null;
  readonly coveredActions: readonly TAction[];
  readonly uncoveredActions: readonly TAction[];
  readonly nonAuditBoundary: {
    readonly audited: false;
    readonly provesUntestedPaths: false;
    readonly disclosure: string;
  };
}

export declare const VERDICTS: Readonly<{
  PASS: "PASS";
  FAIL: "FAIL";
  INCONCLUSIVE: "INCONCLUSIVE";
  ERROR: "ERROR";
  CANCELLED: "CANCELLED";
  COMPILE_ERROR: "COMPILE_ERROR";
}>;

export declare const TERMINATION_REASONS: Readonly<{
  EXHAUSTED: "EXHAUSTED";
  VIOLATION_FOUND: "VIOLATION_FOUND";
  STATE_LIMIT: "STATE_LIMIT";
  EDGE_LIMIT: "EDGE_LIMIT";
  DEPTH_LIMIT: "DEPTH_LIMIT";
  STEP_LIMIT: "STEP_LIMIT";
  MEMORY_LIMIT: "MEMORY_LIMIT";
  ALLOC_LIMIT: "ALLOC_LIMIT";
  TIME_LIMIT: "TIME_LIMIT";
  CANCELLED: "CANCELLED";
  COMPILE_ERROR: "COMPILE_ERROR";
  TRAP: "TRAP";
  ERROR: "ERROR";
}>;

export declare const REPLAY_STATUS: Readonly<{
  REPLAY_VERIFIED: "REPLAY_VERIFIED";
  PASS_RECHECKED: "PASS_RECHECKED";
  PASS_UNRECHECKED: "PASS_UNRECHECKED";
  INCOMPLETE_UNVERIFIED: "INCOMPLETE_UNVERIFIED";
  ERROR: "ERROR";
  COMPILE_ERROR: "COMPILE_ERROR";
  PARSE_REJECTED: "PARSE_REJECTED";
  SCHEMA_REJECTED: "SCHEMA_REJECTED";
  DIGEST_REJECTED: "DIGEST_REJECTED";
  MODE_MISMATCH: "MODE_MISMATCH";
  UNKNOWN_BUILD: "UNKNOWN_BUILD";
  UNKNOWN_COMPILER: "UNKNOWN_COMPILER";
  UNKNOWN_VFS: "UNKNOWN_VFS";
  REPLAY_REJECTED: "REPLAY_REJECTED";
  REPRODUCTION_VERDICT_MISMATCH: "REPRODUCTION_VERDICT_MISMATCH";
  REPRODUCTION_COUNTS_MISMATCH: "REPRODUCTION_COUNTS_MISMATCH";
  REPRODUCTION_WITNESS_MISMATCH: "REPRODUCTION_WITNESS_MISMATCH";
  REPRODUCTION_DIGEST_MISMATCH: "REPRODUCTION_DIGEST_MISMATCH";
}>;

export declare const SHORTEST_PATH_STATUS: Readonly<{
  NOT_CHECKED: "NOT_CHECKED";
  SHORTEST_PATH_CONFIRMED: "SHORTEST_PATH_CONFIRMED";
  NON_MINIMAL_WITNESS: "NON_MINIMAL_WITNESS";
  BFS_DISAGREEMENT: "BFS_DISAGREEMENT";
}>;

/**
 * List all curated Mode A models bundled with `@al9/engine`.
 */
export declare function listCuratedModels(): readonly CuratedModelInfo[];

/**
 * Run offline Mode A finite-state verification on a curated model, enforce
 * non-false-pass discipline, and return structured results plus a canonical
 * `al9.evidence-bundle.v1` bundle and RFC 8785 `bundleDigest`.
 */
export declare function checkModel(
  modelId: ModelId,
  options?: CheckOptions
): Promise<CheckResult>;

/**
 * Independently validate and replay an `al9.evidence-bundle.v1` object offline
 * against installed curated `@al9/engine` WASM binaries.
 */
export declare function replayBundle(
  bundle: EvidenceBundleV1,
  options?: ReplayOptions
): Promise<ReplayResult>;

/**
 * Independently validate and replay a raw `al9.evidence-bundle.v1` JSON string
 * offline against installed curated `@al9/engine` WASM binaries.
 */
export declare function replayBundleJson(
  rawJson: string,
  options?: ReplayOptions
): Promise<ReplayResult>;

/**
 * Produce a structured summary and rendered Markdown/text report for an
 * `al9.evidence-bundle.v1` bundle, with explicit non-audit boundary disclosure.
 */
export declare function summarizeBundle(
  bundle: EvidenceBundleV1,
  replayResult?: ReplayResult | null,
  options?: SummarizeOptions
): EvidenceSummary;

/**
 * Step a concrete TypeScript implementation adapter through a sequence of
 * model actions, comparing expected vs. observed state at each step and
 * reporting first divergence and uncovered actions without claiming safety
 * for untested paths or deployed bytecode.
 */
export declare function verifyConformanceTrace<
  TState extends JsonValue,
  TAction extends string = string,
>(
  spec: ConformanceTraceSpec<TState, TAction>,
  adapter: ConformanceAdapter<TState, TAction>
): Promise<ConformanceTraceResult<TState, TAction>>;
