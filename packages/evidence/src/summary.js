/**
 * Human-readable audit summary formatter for `al9.evidence-bundle.v1`.
 *
 * Clearly separates:
 * - Deterministic hashed verification artifacts vs. volatile non-deterministic observations
 * - Model verification scope vs. deployed Solana contract bytecode boundary
 * - On-chain digest commitment vs. mathematical/replay truth
 * - Legacy adapted research exports vs. native v1 exports
 */

import {
  MODES,
  MODEL_VS_CONTRACT_DISCLOSURE,
  ON_CHAIN_TRUTH_DISCLOSURE,
  computeStateDiff,
} from './constants.js';

function formatModeLabel(mode) {
  if (mode === MODES.CURATED_WASM) return 'Mode A — Curated Precompiled WASM (curated-wasm)';
  if (mode === MODES.AUTHORED_BIR) return 'Mode B — Developer-Authored BIR VM (authored-bir)';
  return String(mode);
}

function formatInvariantEntry(inv) {
  if (typeof inv === 'string') return inv;
  if (inv && typeof inv === 'object') {
    const expr = inv.expression ? ` :: ${inv.expression}` : '';
    const desc = inv.description ? ` (${inv.description})` : '';
    return `${inv.id}${expr}${desc}`;
  }
  return String(inv);
}

/**
 * Format an evidence bundle into a clean human-readable Markdown or plain-text audit summary.
 *
 * @param {object} bundle
 * @param {{
 *   format?: 'markdown' | 'text',
 *   verificationResult?: object | null,
 *   onChainCommitment?: object | null
 * }} [options]
 * @returns {string}
 */
export function formatHumanSummary(bundle, options = {}) {
  const format = options.format === 'text' ? 'text' : 'markdown';
  const h1 = (s) => (format === 'markdown' ? `# ${s}` : `${s}\n${'='.repeat(s.length)}`);
  const h2 = (s) => (format === 'markdown' ? `## ${s}` : `${s}\n${'-'.repeat(s.length)}`);
  const code = (s) => (format === 'markdown' ? `\`${s}\`` : String(s));
  const bullet = (s) => `- ${s}`;

  const lines = [];
  const { model, engine, limits, report, witness, digests, nonDeterministicObservation } = bundle;

  lines.push(h1('Airlock Nine Verification Evidence Summary'));
  lines.push('');

  // Legacy adaptation notice if applicable
  if (nonDeterministicObservation?.legacyImport?.adapted) {
    const leg = nonDeterministicObservation.legacyImport;
    lines.push(
      `> LEGACY ADAPTED BUNDLE: Imported from ${code(leg.originalSchema)} (original RFC 8785 digests verified prior to adaptation to ${code(bundle.schema)}).`
    );
    lines.push('');
  }

  // 1. Verdict & Identity
  lines.push(h2('1. Verdict & Model Identity (Deterministic)'));
  lines.push(bullet(`Schema: ${code(bundle.schema)}`));
  lines.push(bullet(`Execution Mode: ${formatModeLabel(bundle.mode)}`));
  lines.push(bullet(`Verdict: ${code(report.verdict)} (termination: ${code(report.terminationReason)})`));
  lines.push(bullet(`Model: ${code(model.id)} · revision ${code(model.revision)} · variant ${code(model.variant)}`));
  lines.push(bullet(`Engine: ${code(engine.engineId)} · compiler ${code(engine.compilerVersion)}${engine.verifyVersion ? ` · ${code(engine.verifyVersion)}` : ''}`));
  lines.push(bullet(`Build ID: ${code(engine.buildId)} · ABI ${code(engine.abi)}`));
  if (Array.isArray(model.assumptions) && model.assumptions.length > 0) {
    lines.push(bullet(`Declared Assumptions (${model.assumptions.length}):`));
    for (const a of model.assumptions) {
      lines.push(`  - ${a}`);
    }
  } else {
    lines.push(bullet('Declared Assumptions: (none declared)'));
  }
  if (Array.isArray(model.invariants) && model.invariants.length > 0) {
    lines.push(bullet(`Invariants: ${model.invariants.map(formatInvariantEntry).join('; ')}`));
  }
  lines.push('');

  // 2. Exploration Counts & Resource Bounds
  lines.push(h2('2. Exploration Counts & Configured Limits (Deterministic)'));
  lines.push(bullet(`Discovered States: ${report.discoveredStates}`));
  lines.push(bullet(`Examined Edges: ${report.examinedEdges}`));
  lines.push(bullet(`Max State Depth: ${report.maxStateDepth}${report.rawVerifyDepth !== null && report.rawVerifyDepth !== undefined ? ` (raw pkg/verify depth: ${report.rawVerifyDepth})` : ''}`));
  if (report.vmSteps !== null && report.vmSteps !== undefined) {
    lines.push(bullet(`VM Steps: ${report.vmSteps}`));
  }
  lines.push(
    bullet(
      `Limits: maxStates=${limits.maxStates}, maxEdges=${limits.maxEdges}, maxDepth=${limits.maxDepth}, maxBytes=${limits.maxBytes}, wallTimeMs=${limits.wallTimeMs}` +
        (limits.maxSteps !== null && limits.maxSteps !== undefined ? `, maxSteps=${limits.maxSteps}` : '') +
        (limits.maxAllocs !== null && limits.maxAllocs !== undefined ? `, maxAllocs=${limits.maxAllocs}` : '')
    )
  );
  lines.push('');

  // 3. Witness / Trace Summary
  lines.push(h2('3. Counterexample Witness'));
  if (report.verdict === 'FAIL' && witness) {
    lines.push(bullet(`Violated Invariant: ${code(witness.violatedInvariantId)}`));
    lines.push(bullet(`Step Count: ${witness.stepCount}`));
    lines.push(bullet(`Step 0 (Initial): ${code(JSON.stringify(witness.initialState))}`));
    for (let i = 0; i < witness.steps.length; i++) {
      const step = witness.steps[i];
      const prev = step.fromState ?? witness.states?.[i] ?? witness.initialState;
      const diffs = Array.isArray(step.changedFields) && step.changedFields.length > 0
        ? step.changedFields
        : computeStateDiff(prev, step.resultingState);
      const diffText = diffs.length > 0
        ? diffs.map((d) => `${d.field}: ${JSON.stringify(d.from)} -> ${JSON.stringify(d.to)}`).join(', ')
        : 'no state field changes';
      lines.push(
        bullet(`Step ${step.index} [${code(step.action)}]: ${diffText} => ${code(JSON.stringify(step.resultingState))}`)
      );
    }
  } else if (report.verdict === 'PASS') {
    lines.push(bullet('None (null). Exhaustive safe exploration completed within the declared finite bounds; no witness fabricated.'));
  } else {
    lines.push(
      bullet(
        `None (null). Verdict is ${code(report.verdict)} (${code(report.terminationReason)}); this is NOT a PASS and does not prove safety.`
      )
    );
  }
  lines.push('');

  // 4. Deterministic RFC 8785 Digests
  lines.push(h2('4. Deterministic RFC 8785 SHA-256 Digests'));
  lines.push(bullet(`sourceSha256:     ${code(model.sourceSha256)}`));
  lines.push(bullet(`wasmSha256:       ${code(engine.wasmSha256)}`));
  if (engine.vfsSha256) {
    lines.push(bullet(`vfsSha256:        ${code(engine.vfsSha256)}`));
  }
  lines.push(bullet(`descriptorDigest: ${code(digests.descriptorDigest)}`));
  lines.push(bullet(`buildDigest:      ${code(digests.buildDigest)}`));
  lines.push(bullet(`witnessDigest:    ${digests.witnessDigest ? code(digests.witnessDigest) : 'null'}`));
  lines.push(bullet(`reportDigest:     ${code(digests.reportDigest)}`));
  lines.push(bullet(`bundleDigest:     ${code(digests.bundleDigest)}`));
  lines.push('');

  // 5. Optional Independent Verification & On-Chain Status
  if (options.verificationResult || options.onChainCommitment) {
    lines.push(h2('5. Independent Verification & Commitment Status'));
    if (options.verificationResult) {
      const vr = options.verificationResult;
      lines.push(bullet(`Verification Status: ${code(vr.status)} (${vr.message ?? ''})`));
      if (vr.shortestPath && vr.shortestPath.status) {
        lines.push(bullet(`Shortest-Path BFS Status: ${code(vr.shortestPath.status)}`));
      }
      if (vr.reproductionStatus) {
        lines.push(bullet(`Mode B Independent Reproduction: ${code(vr.reproductionStatus)}`));
      }
    }
    if (options.onChainCommitment) {
      const oc = options.onChainCommitment;
      lines.push(bullet(`On-Chain Status: ${code(oc.status)}${oc.cluster ? ` (cluster: ${code(oc.cluster)})` : ''}`));
      lines.push(bullet(`On-Chain Disclosure: ${ON_CHAIN_TRUTH_DISCLOSURE}`));
    }
    lines.push('');
  }

  // 6. Volatile Non-Deterministic Observations
  const sectionNum = options.verificationResult || options.onChainCommitment ? 6 : 5;
  lines.push(h2(`${sectionNum}. Volatile Non-Deterministic Observations (Excluded from All Hashes)`));
  if (nonDeterministicObservation && Object.keys(nonDeterministicObservation).length > 0) {
    for (const [k, v] of Object.entries(nonDeterministicObservation)) {
      lines.push(bullet(`${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`));
    }
  } else {
    lines.push(bullet('(none recorded)'));
  }
  lines.push('');

  // 7. Mandatory Scope & Privacy Disclosures
  lines.push(h2(`${sectionNum + 1}. Scope, Boundary & Privacy Disclosures`));
  lines.push(bullet(`Model vs. Deployed Contract Boundary: ${MODEL_VS_CONTRACT_DISCLOSURE}`));
  lines.push(bullet('Deterministic vs. Volatile Boundary: All digests in Section 4 are computed strictly over RFC 8785 canonical deterministic fields; volatile timings, host JS heap measurements, and local timestamps in nonDeterministicObservation are excluded from every hash.'));
  lines.push(bullet('Local-Only Privacy: Evidence verification and formatting run strictly locally with zero automatic network upload of source code or bundles.'));

  return lines.join('\n') + '\n';
}
