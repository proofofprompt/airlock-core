# Standalone CLI Demo

A minimal, zero-dependency Node.js (`>= 22.0.0`) demonstration of Airlock Core's three core packages working together with zero network requests and zero wallet connections:

1. **Mode A Verification (`@al9/engine`):** Loads and verifies the pinned `m0-guarded` (`PASS`) and `m0-teaching` (`FAIL`) freestanding `wasm32` modules (`0` host imports).
2. **Evidence & Independent Replay (`@al9/evidence`):** Assembles canonical `al9.evidence-bundle.v1` bundles, verifies RFC 8785 JCS SHA-256 digests, replays the `m0-teaching` counterexample step-by-step against the WASM module, confirms shortest-path minimality via separate BFS, and verifies that mutating volatile telemetry (`nonDeterministicObservation`) leaves all 5 deterministic digests bit-for-bit unchanged.
3. **Synthetic Snapshot Verification (`@airlock-nine/snapshots`):** Loads and verifies `packages/snapshots/dist/season-1-synthetic.snapshot.json` (SHA-256 + raw 32-byte pubkey ordering + Merkle Format v1 root) and executes local in-memory lookups (`eligible`, `expired`, `absent`, `invalid`).

## Usage

From the repository root:

```bash
npm run demo
# or
node examples/cli-demo/demo.mjs
```
