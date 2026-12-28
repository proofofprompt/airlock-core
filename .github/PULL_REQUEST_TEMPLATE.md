## Summary

<!-- Describe what this pull request changes and why. -->

## Verification Checklist

- [ ] `npm run validate:artifacts` passes locally (hygiene, all 4 `SHA256SUMS`, offline tests, `demo`, `demo:m3`)
- [ ] If `.blood` models, build scripts, or hashed package files changed, affected `SHA256SUMS` manifests were updated and verified
- [ ] No false-pass regressions (`INCONCLUSIVE`, `ERROR`, and `CANCELLED` remain distinct from `PASS`)
- [ ] Claims remain within declared finite-state model boundaries (no audit or mainnet claims)
- [ ] Commits include DCO sign-off (`Signed-off-by: ...`) per `CONTRIBUTING.md`
