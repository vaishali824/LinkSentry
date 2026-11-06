# Domain-Grouped Split Design and Freeze Record — v2

**Status:** V1 is archived unchanged and superseded. V2 was frozen after human approval; freezing does not authorize model training. The original v2 candidate metadata remains marked `DRAFT — NOT APPROVED FOR TRAINING`; the frozen copy and freeze metadata are under `data/splits/frozen/`.  
**Dataset snapshot:** UCI PhiUSIIL ID 967; CSV SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.  
**V1 archive:** `data/splits/candidate_domain_split_manifest_v1.csv` and `candidate_domain_split_manifest_v1_metadata.json`.  
**V2 candidate:** `data/splits/candidate_domain_split_manifest_v2.csv` and `candidate_domain_split_manifest_v2_metadata.json`.  
**V2 generator:** `scripts/create_split_manifest_v2.py`; seed `20261104`.

## Why v1 was superseded

An independent measurement of the actual v1 CSV confirmed that validation and test contained only one-sample domain groups. Every multi-URL group, including all 106 mixed-label registrable domains, landed in train. The v1 global greedy assignment processed larger groups first and left singleton groups to fill holdout targets. V1 has zero group overlap and near-exact row/class ratios, but its holdout group-size distribution is not representative of the full dataset.

V1 group-size distribution, computed by grouping the manifest rows on its group hash:

| Split | Samples | Groups | Size 1 | Size 2 | Size 3–5 | Size 6–20 | Size 21+ | Largest group (samples) | Mixed-label groups |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Train | 164,759 | 127,098 | 119,608 | 4,450 | 2,087 | 754 | 199 | 3,079 | 106 |
| Validation | 35,305 | 35,305 | 35,305 | 0 | 0 | 0 | 0 | 1 | 0 |
| Test | 35,306 | 35,306 | 35,306 | 0 | 0 | 0 | 0 | 1 | 0 |

V1 artifacts are retained; do not overwrite them. The archived v1 CSV SHA-256 is `ad4f1b86bc0038c736c671742cadc6eb679afc0a6ce0c1138cdbec4e1ce1eb65`.

## V2 grouping, strata, and assignment

Each indivisible key is based on one of:

1. Registrable domain (eTLD+1) from `tldextract 5.3.0` and the pinned bundled Mozilla PSL snapshot `2025-04-07_15-51-09_UTC`, SHA-256 `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38`; private suffixes are included and remote fetching is disabled.
2. Canonical IP literal using Python `ipaddress`.
3. Exact lowercase hostname fallback when no eTLD+1 is recognized.

Missing or unparseable hosts are quarantined; this dataset snapshot produced zero such rows. Grouping does not resolve or request any hostname.

V2 stratifies groups by `(group-size bucket, contains-both-labels flag, majority original label)`. Size buckets are `1`, `2`, `3–5`, `6–20`, and `21+`. A mixed-label tie uses original label 0 as a deterministic majority-label tie-break. Within each stratum, group order is seeded and deterministic; integer group quotas follow 70/15/15 target-ratio deficits. A greedy class/row deficit objective assigns each whole group within its stratum. A deterministic within-stratum swap refinement performs up to 100 improving swaps to reduce class and row deviations while preserving group quotas. This is a heuristic, not a global optimum guarantee. The actual run reached the 100-swap cap; further improving swaps may remain.

### Large-group threshold

A group strictly larger than the smaller holdout target (floor of 15% of the retained sample count) is train-only because it cannot fit within a target validation/test partition. For this snapshot the threshold is **35,305 samples**. The largest observed group has 3,079 samples, so **0 groups and 0 samples** are restricted to train by this policy. The large-group policy is still explicit for future dataset versions.

## V2 acceptance measurements

All values below were generated from the v2 candidate and its source snapshot. Overall phishing share is 100,520 / 235,370 = **42.7072%**. Each split's sample share is within 1 percentage point of its target, and each split's phishing share is within 1 percentage point of the overall share.

| Split | Samples | Share of all samples | Original label 0: phishing | Original label 1: legitimate | Phishing share in split | Difference from overall phishing share | Groups | Mixed-label groups | Largest group |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Train | 165,090 | 70.1406% | 70,693 | 94,397 | 42.8209% | +0.1137 pp | 138,394 | 73 | 3,079 |
| Validation | 35,161 | 14.9386% | 14,935 | 20,226 | 42.4760% | −0.2312 pp | 29,658 | 16 | 559 |
| Test | 35,119 | 14.9208% | 14,892 | 20,227 | 42.4044% | −0.3028 pp | 29,657 | 17 | 928 |
| **Total** | **235,370** | **100%** | **100,520** | **134,850** | **42.7072%** | — | **197,709** | **106** | **3,079** |

Internal labels map original 0 to phishing 1 and original 1 to legitimate 0. Thus the internal phishing counts are 70,693 / 14,935 / 14,892 for train / validation / test.

### Group-size distribution: v1 compared with v2

Entries are counts of groups per bucket, not sample counts.

| Split | Version | Size 1 | Size 2 | Size 3–5 | Size 6–20 | Size 21+ |
|---|---|---:|---:|---:|---:|---:|
| Train | v1 | 119,608 | 4,450 | 2,087 | 754 | 199 |
| Train | v2 | 133,154 | 3,114 | 1,460 | 527 | 139 |
| Validation | v1 | 35,305 | 0 | 0 | 0 | 0 |
| Validation | v2 | 28,533 | 668 | 314 | 113 | 30 |
| Test | v1 | 35,306 | 0 | 0 | 0 | 0 |
| Test | v2 | 28,532 | 668 | 313 | 114 | 30 |

Unlike v1, both v2 holdouts contain multi-URL groups in every size bucket, and both contain mixed-label domains. All 106 mixed-label domains remain intact with their URL-level labels unchanged.

### Separation and integrity

| Check | V2 result |
|---|---:|
| Train/validation group intersection | 0 |
| Train/test group intersection | 0 |
| Validation/test group intersection | 0 |
| Source records after exact same-label duplicate removal | 235,370 |
| Conflicting exact URL groups quarantined | 0 |
| Unparseable/missing group rows quarantined | 0 |
| Train-only groups due to large-group threshold | 0 groups / 0 samples |

The v2 manifest uses `group_key_sha256`. It hashes registrable-domain, canonical IP, and fallback-hostname keys. These deterministic hashes are **pseudonymous, not anonymous**; common values may be guessed and records can be linked across copies.

V2 candidate CSV SHA-256: `123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8`. Candidate metadata remains `DRAFT — NOT APPROVED FOR TRAINING`; the frozen byte-identical copy is `data/splits/frozen/frozen_domain_split_manifest_v2.csv`, and its sidecar metadata has status `FROZEN`.

## Limitations and review gates

- Private-suffix handling can produce separate registrable-domain keys for campaigns on different shared-hosting tenants. Cross-domain campaign leakage is not controlled by this split.
- A zero group-key intersection does not detect aliases, redirectors, shared infrastructure, campaign templates, or related domains assigned to different groups.
- PSL snapshot changes can change grouping. Any refresh requires a new versioned candidate and review.
- The greedy assignment and capped swap refinement are deterministic heuristics; the swap cap may leave improving exchanges unexamined.
- Source labels have no verified per-row collection/verification timestamp; domain grouping does not remove source-frame bias or label noise.
- The 21+ bucket has a wide size range. Group-size composition is improved over v1, but the largest group remains much larger than typical holdout groups.
- Review whether the v2 balancing objective, threshold, group-size distributions, mixed-label placement, pseudonymous identifier handling, and source limitations are acceptable before approval.

**V2 is frozen; model training remains unauthorized pending the remaining dataset approval gates.** No model was trained, no performance metrics were calculated, and no URL was visited.

## Reproduction

```powershell
py -m scripts.create_split_manifest_v2 --csv data/raw/PhiUSIIL_Phishing_URL_Dataset.csv --manifest data/splits/candidate_domain_split_manifest_v2.csv --metadata data/splits/candidate_domain_split_manifest_v2_metadata.json --seed 20261104
py -m pytest -q
```

To regenerate independently, direct both output paths to a separate temporary directory. Compare the CSV bytes and SHA-256; the metadata timestamp is expected to differ.

## Verification run

Full project test suite, run after the v2 generator and tests were finalized:

```text
$ py -m pytest -q
.............                                                            [100%]
13 passed in 2.80s
```

Independent regeneration used the same dataset bytes and seed in a temporary directory. The regenerated v2 CSV matched the candidate byte-for-byte; both had SHA-256 `123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8` (59,218,675 bytes). The metadata checksum matches the actual candidate file bytes.
