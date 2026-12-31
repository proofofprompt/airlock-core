# M0 Reference Model Package Example (`M0-two-door-airlock`)

This directory is a complete, validated `al9.model-package.v1` reference example for **M0 · Two-Door Airlock**.

## Contents

- `model.json` — Canonical `al9.model-package.v1` manifest declaring the plain-language rule, assumptions, bounds, exclusions, `M0_MUTUAL_EXCLUSION` invariant, guarded/teaching expectations, and mandatory non-audit disclosure.
- `models/guarded.blood` — Formal Blood model enforcing the opposite-door interlock guard (`PASS`).
- `models/teaching.blood` — Formal Blood teaching model omitting the interlock guard (`FAIL`, shortest witness `open_inner -> open_outer`).
- `evidence/guarded.evidence.json` — Reproducible `al9.evidence-bundle.v1` generated from the pinned `@al9/engine` `m0-guarded.wasm` build (`PASS`, 3 states, 4 edges, depth 1).
- `evidence/teaching.evidence.json` — Reproducible `al9.evidence-bundle.v1` generated from the pinned `@al9/engine` `m0-teaching.wasm` build (`FAIL`, `M0_MUTUAL_EXCLUSION`, 2-step shortest witness).

## Validate

```bash
npm run validate:model -- templates/model-template/example-m0 --require-replay
```
