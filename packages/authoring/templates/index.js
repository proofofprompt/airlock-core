/**
 * Starter Blood v0.0.24 + `pkg/verify 0.1.0` Model Templates Registry
 * for Airlock Nine Mode B Studio (`@al9/authoring`).
 */

export const STARTER_TEMPLATES = Object.freeze([
  {
    id: "airlock-safe",
    title: "Airlock Doors (Guarded)",
    category: "starter",
    variant: "safe",
    expectedVerdict: "PASS",
    entry: "airlock_model.run",
    file: "airlock-safe.blood",
    description:
      "Classic dual-door interlock using official Blood pkg/verify 0.1.0. Exhaustively proves !(inner && outer) across all reachable states.",
  },
  {
    id: "airlock-buggy",
    title: "Airlock Doors (Teaching Bug)",
    category: "starter",
    variant: "buggy",
    expectedVerdict: "FAIL",
    entry: "airlock_model.run",
    file: "airlock-buggy.blood",
    description:
      "Disables the opposite-door interlock guard so pkg/verify produces the shortest 2-step counterexample witness.",
  },
  {
    id: "escrow-safe",
    title: "Escrow Release (Guarded)",
    category: "starter",
    variant: "safe",
    expectedVerdict: "PASS",
    entry: "escrow_model.run",
    file: "escrow-safe.blood",
    description:
      "Two-unit escrow enforcing mutually exclusive release vs. refund paths and strict unit conservation.",
  },
  {
    id: "escrow-buggy",
    title: "Escrow Release (Teaching Bug)",
    category: "starter",
    variant: "buggy",
    expectedVerdict: "FAIL",
    entry: "escrow_model.run",
    file: "escrow-buggy.blood",
    description:
      "Permits refunding after a partial release (`allow_mixed: true`), violating exclusive_settlement with a shortest counterexample.",
  },
  {
    id: "timelock-safe",
    title: "Timelock Expiry (Guarded)",
    category: "starter",
    variant: "safe",
    expectedVerdict: "PASS",
    entry: "timelock_model.run",
    file: "timelock-safe.blood",
    description:
      "Authority-controlled timelock verifying unlock_slot enforcement and authority rotation across slots 0..4.",
  },
  {
    id: "timelock-buggy",
    title: "Timelock Expiry (Teaching Bug)",
    category: "starter",
    variant: "buggy",
    expectedVerdict: "FAIL",
    entry: "timelock_model.run",
    file: "timelock-buggy.blood",
    description:
      "Omits the `slot >= unlock_slot` withdrawal guard, triggering an immediate 1-step early-withdrawal counterexample.",
  },
  {
    id: "bounded-edge-template",
    title: "Custom Bounded-Edge Template (verify.Model)",
    category: "template",
    variant: "bounded-edge",
    expectedVerdict: "PASS",
    entry: "custom_bounded_model.run",
    file: "bounded-edge-template.blood",
    description:
      "Starter template combining `verify.Model<S, A>` with a native pre-admission bounded-edge BFS driver (`max_states`, `max_edges`, `max_depth`) sized for Mode B's 1,000–5,000 state envelope.",
  },
]);

/**
 * Resolve a template URL relative to this module (works in browser ESM and Node URLs).
 */
export function getTemplateUrl(templateId) {
  const tpl = STARTER_TEMPLATES.find((t) => t.id === templateId);
  if (!tpl) {
    throw new Error(`Unknown starter template id: ${templateId}`);
  }
  return new URL(`./${tpl.file}`, import.meta.url);
}
