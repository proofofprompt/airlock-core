# Reference Model Package Scaffold (`al9.model-package.v1`)

Copy this directory to author a new reference model entry (e.g., `M4`–`M7`):

```bash
cp -r templates/model-template/scaffold models/<your-model-id>
```

## Authoring Checklist

1. Edit `model.json`:
   - Set `id`, `name`, and `plainLanguageRule`.
   - Document explicit `assumptions`, finite `bounds` (`maxStates`, `maxEdges`, `maxDepth`), and `exclusions`.
   - Declare all formal `invariants` (`id`, `formula`, `description`).
   - Set `variants.guarded` (`expectedVerdict: "PASS"`) and `variants.teaching` (`expectedVerdict: "FAIL"`, `expectedViolatedInvariantId`, `expectedWitnessActions`).
   - Preserve the mandatory `nonAuditDisclosure`.
2. Implement `models/guarded.blood` and `models/teaching.blood`.
3. Generate reproducible `evidence/guarded.evidence.json` and `evidence/teaching.evidence.json` (`al9.evidence-bundle.v1`).
4. Run automated validation:
   ```bash
   npm run validate:model -- <path-to-your-model-package> --require-replay
   ```
5. Run the model regression test (`node <path-to-your-model-package>/test/regression.test.mjs`) and repository hygiene check (`npm run hygiene`).
