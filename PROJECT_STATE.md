# LinkSentry — Project State

## Goal
URL-only phishing detection research (UCI PhiUSIIL, URL column + label only), built to
research-integrity standards. Target: Microsoft Security Research Internship interview.

## Non-negotiable rules
- The TEST split stays SEALED until one approved, final evaluation.
- Never visit, request or execute any URL. No network calls in feature code.
- Never modify the raw dataset or the frozen manifest; changes need a new version.
- Report only real, measured outputs. Never fabricate numbers or test results.
- Pre-registered hypotheses are never edited after results are seen.
- Never commit raw URLs, raw data, processed features, models or split CSVs.
- Choose thresholds on TRAIN data only.

## Completed
- Dataset audit, duplicate policy, provenance review, frozen domain-grouped split v2
  (manifest SHA-256 123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8)
- URL-only feature table (43 cols) and verification scripts
- 4A: HGB validation PR-AUC 0.998 (shortcut risk)
- 5A: all legitimate URLs are https + empty path + leading www; H1 inconclusive, H2 supported
- 5B: H3 supported (format-matched slice recall 0.41 LR / 0.65 HGB); H4 inconclusive
  (host-only N1 PR-AUC about 0.81 LR / 0.84 HGB; no-skill 0.425). 49 tests pass.
- Local-only Flask MVP with URL policy validation, factual indicators, candidate model
  prediction adapter, escaped templates, security headers, setup/run documentation,
  and route/policy tests. 63 tests pass.

## Verify commands
py -m scripts.verify_frozen_split
py -m scripts.verify_feature_table
py -m scripts.verify_neutralized_feature_table
py -m pytest -q -v

## Next
5C: independent second dataset, provenance audit (research only), then cross-dataset
evaluation. Then the one-time test evaluation and any approved production hardening.
