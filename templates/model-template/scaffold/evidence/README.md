# Evidence Bundles Directory

Place the two reproducible `al9.evidence-bundle.v1` JSON files generated for your model here:

1. `guarded.evidence.json` — Exhaustive `PASS` bundle (`terminationReason: "EXHAUSTED"`, `witness: null`).
2. `teaching.evidence.json` — Counterexample `FAIL` bundle (`terminationReason: "VIOLATION_FOUND"`, non-empty shortest-path `witness`).

Once your model is registered in `@al9/engine`, generate both bundles offline with `@al9/cli`:

```bash
node packages/cli/bin/airlock.mjs check <model-key>-guarded --out evidence/guarded.evidence.json --pretty
node packages/cli/bin/airlock.mjs check <model-key>-teaching --out evidence/teaching.evidence.json --pretty
```

Then validate the complete model package:

```bash
npm run validate:model -- <path-to-your-model-package> --require-replay
```
