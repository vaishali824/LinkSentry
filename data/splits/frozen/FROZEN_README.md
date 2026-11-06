# Frozen LinkSentry Domain Split Manifest v2

**Status: FROZEN**

- Freeze time (UTC): `2026-11-04T12:33:37.166627+00:00`
- Manifest SHA-256: `123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8`
- Source dataset SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`
- Dataset rows: 235,370
- Runtime versions: Python 3.14.2, pandas 3.0.3, tldextract 5.3.0, NumPy 2.4.4, pytest 9.1.1
- Script commit hash: unavailable because this workspace is not a Git repository.
- v1 status: superseded; see `../V1_SUPERSEDED.md`.

## What this is

This is the frozen, domain-grouped train/validation/test manifest for the approved LinkSentry URL-only research split. It contains sample IDs, URL hashes, labels, group-key hashes, split names, dataset version, and seed. It contains no raw URL strings or plaintext domains. `group_key_sha256` covers eTLD+1 registrable domains, canonical IP literals, and exact-lowercase hostname fallbacks. Hashes are pseudonymous identifiers, not anonymous data.

## Verify the frozen artifact

From the project root, run:
```powershell
py -m scripts.verify_frozen_split
```
The verifier checks the CSV byte SHA-256 against this metadata, required columns/status, quarantine absence, one split per group, and zero pairwise group overlap. Nonzero exit means verification failed.

## Change policy

Never edit or regenerate this frozen CSV in place. Any change to the source snapshot, preprocessing, grouping, seed, or assignments requires a new version (v3), a written justification, a new candidate review, successful integrity tests, and an explicit human approval before freezing. Preserve this v2 artifact and its hash as historical evidence.

## Measured concentration report

For each split, the following are the 10 largest groups by sample count. Group identifiers are SHA-256 pseudonyms. Label columns are counts only (original label 0 = phishing; original label 1 = legitimate). Any group above 2% of its split is flagged. No split assignments were changed for this report.

| Split | Rank | group_key_sha256 | Samples | Split share | Phishing (label 0) | Legitimate (label 1) | >2% flag |
|---|---:|---|---:|---:|---:|---:|---|
| train | 1 | `a8dcbbbd5c167f320ac22db4583af6cc57b7e4b6edbdc591066c232c56ba4c8d` | 3,079 | 1.865043% | 3,079 | 0 | No |
| train | 2 | `0037d037dcd30ec4c3ae5622658a4eca5e198c272fc1d7f7e64af5ba22fbc266` | 1,552 | 0.940093% | 1,552 | 0 | No |
| train | 3 | `a9b698e5606d7f44165993238c3ff084b2078e8d4d198c9076dfd424bd6ab18b` | 782 | 0.473681% | 782 | 0 | No |
| train | 4 | `a642f4da84e12b045b210a7db550a4729ac76d390cdf0a9636d6db0b84a120c8` | 770 | 0.466412% | 770 | 0 | No |
| train | 5 | `a1ecd055f815b58ff4dad4d6bfc8f25ca7a8df5a9ddae7a583fd8b8b412398a9` | 552 | 0.334363% | 552 | 0 | No |
| train | 6 | `b7e5c98e306c10364e8f74c33de71fd9860e6facf54b38419bf21a14dd88e47f` | 468 | 0.283482% | 468 | 0 | No |
| train | 7 | `3305e9fb19c62dd2dabb4811f9444948457813d8efa2f26fdaab926ec809a2f2` | 427 | 0.258647% | 427 | 0 | No |
| train | 8 | `f5376390e679ae012dc81e88af2a4a3a4e2b6a3fb9f44ee9350095e9ba6bcc68` | 393 | 0.238052% | 393 | 0 | No |
| train | 9 | `713971e0e0b0bc4fbb48c0ce8719ede5d4a858565b85f1523108ee884d013d17` | 327 | 0.198074% | 327 | 0 | No |
| train | 10 | `dee5adf3e03c71165c84bde540f963901759c6ef5de35728ce24b4b56f10b047` | 304 | 0.184142% | 304 | 0 | No |
| validation | 1 | `ab9a62a68a13a49595e76a845d5e02d9931b7372b0aeb4a0c63a4b32ed1e14eb` | 559 | 1.589830% | 559 | 0 | No |
| validation | 2 | `2d279b21c06a388467ddccc3903fd42bd9b921c8b0801c99083ec671a37f9e83` | 359 | 1.021018% | 359 | 0 | No |
| validation | 3 | `ce5a351317b346e11e183b8c5a1d3d046bb2c4d590a3171f554d5a85c6958bcc` | 198 | 0.563124% | 198 | 0 | No |
| validation | 4 | `11f2cb2bdc70377c02468cbd6e7d07999766ea62f0f29c79adfd6e56f900ddc3` | 190 | 0.540371% | 190 | 0 | No |
| validation | 5 | `20be6539891e37d68344a52698d642d27de3ee654e65d08046729788160facf9` | 176 | 0.500555% | 176 | 0 | No |
| validation | 6 | `396e10d3d47d6625df38e63dd17c6ecda8bbe4766962952c96776c22ec4cd0db` | 166 | 0.472114% | 166 | 0 | No |
| validation | 7 | `863824e1805d3e6ce7db809250fd4e1fe60d27399d52eebe1fd5416d06f952c6` | 146 | 0.415233% | 146 | 0 | No |
| validation | 8 | `29a4c4f28f8d2f9bf2f5f71808cd3fa74b401ec0599b74c83b19fe0007e67db5` | 127 | 0.361196% | 127 | 0 | No |
| validation | 9 | `05834864c4cb40d52fabbe62d7ab122b51a163c6abcfc24c4abc01b808177dad` | 126 | 0.358352% | 126 | 0 | No |
| validation | 10 | `9739361743d49e9882635c3c0266e93cbe30fce3d9668005e4f032bde73f35ad` | 108 | 0.307158% | 108 | 0 | No |
| test | 1 | `4bc3111e8ff7a29764d5467c4df071c0d409a0d35c40cff60feb8e1f7553e4e7` | 928 | 2.642444% | 928 | 0 | **YES** |
| test | 2 | `20ad0effc797af882eb3586d6f32e3bd46705376cb27a59cfcc7a5e4f638b75e` | 183 | 0.521085% | 183 | 0 | No |
| test | 3 | `8003f8bbae686e3967003dda604fdd43a36151efbb56d59de7254382845dc03b` | 172 | 0.489763% | 172 | 0 | No |
| test | 4 | `f6b8dbc9adefd3bba35718f37816e551c3898f746d1513b17a8c73d50a82c891` | 161 | 0.458441% | 161 | 0 | No |
| test | 5 | `c195bc5fabfed58bbfc693251e6bc792d8a02ba0129d265711fb0ca5eb44a4ca` | 139 | 0.395797% | 139 | 0 | No |
| test | 6 | `8a6e0b4b631ba18096d227620be04566458e07a62f77a9d79656cd0cadd52539` | 135 | 0.384407% | 135 | 0 | No |
| test | 7 | `acd5f6cc7e9048107211b8c5cc1060cfb0ef4961113f7877f92ef2c853b401e6` | 117 | 0.333153% | 117 | 0 | No |
| test | 8 | `71a53138f5cbd6cfaeb2f0e1e3f05cc56fa6a5e760a4d1da39886fe105455083` | 115 | 0.327458% | 115 | 0 | No |
| test | 9 | `b689bb35492f642d74c8968e089e1dc9a82aaa070b8b47a0c0b28bbc8cd8fc67` | 99 | 0.281899% | 99 | 0 | No |
| test | 10 | `314249730aa244fed8e6f9a1a69e31a22c9b16034c8bb1b4bfb29086b343b239` | 98 | 0.279051% | 98 | 0 | No |

**Flagged groups:** 1. The largest flagged group is in `test`: 928 samples (2.642444% of that split). The candidate was not changed.

## Split summary

| Split | Samples | Phishing (original 0) | Legitimate (original 1) | Domain groups | Mixed-label groups |
|---|---:|---:|---:|---:|---:|
| train | 165,090 | 70,693 | 94,397 | 138,394 | 73 |
| validation | 35,161 | 14,935 | 20,226 | 29,658 | 16 |
| test | 35,119 | 14,892 | 20,227 | 29,657 | 17 |

Pairwise group intersections are train/validation = 0, train/test = 0, validation/test = 0.

## Known limitations

- Private-suffix PSL handling can put tenants or campaigns on shared-hosting services into distinct groups; cross-domain campaign leakage is not controlled.
- Zero overlap by this group key does not detect aliases, redirectors, shared infrastructure, related domains, or campaign templates.
- The PSL snapshot is dated; changing it can change grouping and requires a new version and review.
- Split assignment is a deterministic heuristic with a capped 100-swap refinement; it is not a global optimum guarantee.
- The 21+ size bucket spans a wide range, and the largest group is much larger than typical holdout groups.
- Dataset labels lack verified per-row timestamps and may contain noise or source-frame bias. Hashes are pseudonymous and can be linked or guessed.

No model was trained, no model performance metric was computed, and no URL was visited.


## Post-freeze verification

The frozen verifier was run after creating the copy and reported matching SHA-256, zero quarantined rows, zero multi-split groups, and zero pairwise intersections. The complete test suite then passed: `17 passed in 2.62s` via `py -m pytest -q -v`; individual test names are available in the project test output for the freeze record.
