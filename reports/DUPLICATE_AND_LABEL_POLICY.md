# Duplicate Resolution and URL Label Policy

**Dataset:** UCI PhiUSIIL snapshot, SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.  
**Source file preserved:** `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv` (unchanged).  
**Analysis:** `scripts/create_split_manifest.py`; detail file `reports/duplicate_url_decisions.json` contains hashes and source row indices, not raw URLs.

## Exact URL duplicates (Level 1)

| Pattern | URL groups | Source rows beyond first / affected | Decision |
|---|---:|---:|---|
| Same exact URL, same source label | 425 | 425 duplicate rows | Retain first occurrence by source row order in the draft primary sample; document all duplicate groups and row indices by URL hash. All 425 groups have original label `0` (phishing). |
| Same exact URL, conflicting labels | 0 | 0 | No conflicting exact URL labels found. The policy remains: if present in a future snapshot, quarantine every row for that exact URL; never majority-vote or overwrite. |
| Other exact duplicate pattern | 0 | 0 | None observed. |

After removing one repeated row per same-label exact URL, the URL-label sample has **235,370** rows: **100,520 phishing (original label 0)** and **134,850 legitimate (original label 1)**. These counts are from direct inspection of the downloaded file; no external-paper count is used as evidence here.

## Conservative canonical equivalence (Level 2)

Level 2 lowercases the scheme and hostname, treats default `:80` for HTTP and `:443` for HTTPS as equivalent to an omitted port, and preserves path, query, fragment, non-default port, and userinfo text. It does not decode URL escapes or reorder query parameters.

| Result | Count |
|---|---:|
| Collision groups including Level 1 exact duplicates | 427 |
| Rows beyond one per group | 427 |
| Groups with distinct raw URL spellings beyond exact duplicates | 2 |
| Distinct raw URL variants beyond one in those groups | 2 |
| Mixed-label Level 2 collision groups | 0 |

The two distinct-raw groups are equivalent under default-port equivalence (port 80 for HTTP or 443 for HTTPS versus omitted port); no hostname-case or scheme-case collision groups were observed. Empty delimiters, explicit empty ports, whitespace, trailing-dot hostnames, paths, queries, and fragments are preserved at Level 2. The two groups remain in the audit and are **not** removed in the primary dataset; only exact URL + same-label duplicates are collapsed. This lets us inspect whether a later feature pipeline is invariant to those spelling variations.

## Aggressive diagnostic equivalence (Level 3)

Level 3 is diagnostic only. It additionally strips fragments, strips trailing path slashes (except root), sorts raw query components, and decodes percent-encoded unreserved characters while retaining reserved-character escapes. These changes can alter resource selection or application behavior; they are not safe general-purpose deduplication rules.

| Result | Count |
|---|---:|
| Collision groups | 1,797 |
| Rows beyond one per group | 1,832 |
| Distinct raw URL variants beyond one | 1,407 |
| Mixed-label collision groups | 1 |
| Groups with fragment variation | 188 |
| Groups differing only by trailing slash | 1,182 |
| Groups with query order variation only | 5 |
| Percent-unreserved-only groups | 0 |
| Default-port equivalence groups | 3 |
| Query-delimiter-presence groups | 8 |
| Combined or other cases requiring individual interpretation | 17 |

Level 3 candidates are retained as distinct URL samples. A fragment can drive client-side routing; query order or repeated parameters can be meaningful; a trailing slash can map to a different resource; percent-decoding behavior varies by server and application. Default-port and empty-query delimiter differences are also retained. No record is merged solely by Level 2/3 normalization. The 17 combined/other cases require manual interpretation if they are ever considered for a future data version.

The detailed collision records in `reports/duplicate_url_decisions.json` contain hashed keys and source row indices. They deliberately omit raw URLs and plaintext domains.

## Mixed-label registrable domains

The source has **106 eTLD+1 domains** represented under both labels (original label 0 phishing, 1 legitimate). Keep every URL-level label unchanged and assign all samples from a registrable domain to the same split. Do not majority-vote a domain label or delete every URL from a mixed-label domain. The domain conflict may represent a compromised path, hosted user content, differing URL-level labels, or source-label noise; this audit cannot decide which explanation applies to each case.

Exact URL conflicts were separately counted and none were observed. A mixed-label domain is therefore not treated as an exact URL conflict.

## Reproducible policy

1. Preserve raw archive/CSV unchanged.
2. Validate the original label is exactly 0 or 1; map only in a separate field: original 0 → internal phishing 1; original 1 → internal legitimate 0.
3. Group by exact raw URL. Keep the first row when labels agree; quarantine all rows if labels conflict.
4. Record exact-duplicate decisions by hashed URL and original row index.
5. Compute Level 2 and Level 3 keys only as diagnostics. Do not drop rows under either normalization level.
6. Preserve mixed-label URL rows and group by the eTLD+1 for splitting.

No raw URL was visited or requested. No model was trained and no model metric was calculated.
