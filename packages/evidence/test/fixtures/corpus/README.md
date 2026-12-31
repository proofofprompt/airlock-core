# Airlock Core Evidence v1 Fixture Corpus (`al9.evidence-bundle.v1`)

> Licensed under [Apache-2.0](../../../../../LICENSE).

This directory contains the publishable positive and negative conformance corpus for `al9.evidence-bundle.v1`, indexed by [`manifest.json`](./manifest.json).

## Layout

- `manifest.json` — Machine-readable index of all 22 fixtures (6 positive, 16 negative) and their expected outcomes across four orthogonal verification dimensions:
  1. **Integrity & Schema Negotiation** (`integrityStatus`, `integrityCode`, `negotiationCode`)
  2. **Independent Witness Replay** (`replayStatus`, `replayCode`)
  3. **Shortest-Path Minimality** (`shortestPathStatus`)
  4. **Exhaustive Recheck & Completeness** (`exhaustiveRecheckStatus`, `replayStatusWithoutRecheck`)
- `positive/` — Valid Mode A `FAIL` (`m0-teaching`, `m3-teaching`), `PASS` (`m0-guarded`, `m3-guarded`), `INCONCLUSIVE` (`m0-guarded` bounded run), and canonical RFC 8785 JCS UTF-8 byte vectors (`jcs-canonical-vectors.json`).
- `negative/` — Adversarial and malformed fixtures testing tampered digests, strict RFC 8259 JSON rejections (duplicate keys, `__proto__`, trailing bytes, lone surrogates), unsupported schema versions (`v2`, `v0`, `v1.1`), structural witness violations (fabricated `PASS` witness, missing `FAIL` witness), recomputed-digest attacks (forged `PASS` on `m0-teaching`, tampered witness step on `m0-teaching`), non-minimal witnesses, and unknown builds (`UNKNOWN_BUILD`).

## Running Corpus Conformance Tests

```bash
npm run test:evidence
```
