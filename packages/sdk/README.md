# `@al9/sdk` — Airlock Core Minimal TypeScript SDK

Minimal, zero-dependency TypeScript/ESM SDK for offline Mode A finite-state verification, canonical `al9.evidence-bundle.v1` replay, summarization, and trace conformance hooks.

- **Runtime:** Node.js `>= 22.0.0` (built-ins + workspace packages `@al9/engine`, `@al9/evidence`, `@al9/cli` only)
- **Third-party runtime dependencies:** `0`
- **Network calls:** `0` (strictly local & offline)
- **Type declarations:** `types/index.d.ts` (strict TypeScript declarations; note that full static `tsc --noEmit` checking requires a host TypeScript compiler, while Node.js 22+ executes `.ts` consumers directly via `node --experimental-strip-types`)

## Quick Start (TypeScript on Node 22+)

```ts
import {
  checkModel,
  listCuratedModels,
  replayBundle,
  summarizeBundle,
  verifyConformanceTrace,
  type CheckResult,
  type ConformanceAdapter,
  type ReplayResult,
} from "@al9/sdk";

const models = listCuratedModels();
console.log("Curated models:", models.map((m) => m.modelKey));

const check: CheckResult = await checkModel("m3-teaching");
const replay: ReplayResult = await replayBundle(check.bundle, {
  checkShortestPath: true,
});
const summary = summarizeBundle(check.bundle, replay);

console.log(check.verdict, check.bundleDigest, replay.replayStatus, replay.shortestPathStatus);
console.log(summary.nonAuditBoundary.disclosure);
```

## Documentation & Tests

- Full API reference: [docs/SDK-REFERENCE.md](../../docs/SDK-REFERENCE.md)
- Run SDK test suite (including isolated external `.ts` consumer & CLI parity checks):
  ```bash
  npm run test:sdk
  ```

## License

Code in this package is licensed under the [Apache License 2.0](../../LICENSE).
