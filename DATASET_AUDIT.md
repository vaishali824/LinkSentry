# LinkSentry Dataset Provenance and Security Research Audit

**Audit date:** 4 November 2026  
**Status:** source-level and local file-level audit completed 4 November 2026. The original audit did not train a model or visit URLs. Later, under explicit Milestones 4A and 5B, controlled TRAIN/VALIDATION-only model comparisons were run; the frozen TEST split remains sealed.  
**Decision at initial audit:** **CONDITIONALLY APPROVED — UCI PhiUSIIL, URL-only re-extraction track.** This history does not permit distributing raw data or using precomputed webpage-derived features.

## Executive summary

UCI's PhiUSIIL release is the best available starting candidate among those reviewed because its official record provides a citable publisher page, explicit CC BY 4.0 terms, raw `URL` values, labels, and 235,795 records (134,850 legitimate; 100,945 phishing). The inspected file matches those totals. It has no missing/blank URLs or labels and no unexpected labels. Exact URL deduplication found 425 repeated rows, all same-label; conservative Level 2 equivalence found 427 collision groups including exact repeats, with only two additional default-port-equivalent groups. Aggressive Level 3 analysis found 1,797 groups, retained as diagnostics only. There are 106 mixed-label registrable domains under the pinned PSL snapshot. UCI says records represent URLs and webpages and that features derive from URL and webpage source code. LinkSentry retains only URL and original label and independently re-extracts URL-only features.

PhishTank is valuable as a curated source of known phishing indicators but is positive-only and its current terms link to Cisco's EULA while the page's detailed legacy terms are explicitly archived. It is not approved as the project's primary training dataset or redistribution source without current written terms confirmation. OpenPhish is also not selected: community feed terms prohibit making service information available to third parties absent written permission, and the available page does not establish a citable, stable historical labeled benchmark. The older UCI Phishing Websites set has a clear CC BY 4.0 license and useful provenance description, but it contains 30 engineered features rather than raw URLs, so it cannot train the proposed URL-string MVP model.

## Candidate comparison

| Criteria | Dataset A: UCI PhiUSIIL Phishing URL (Website) | Dataset B: UCI Phishing Websites (ID 327) | Dataset C: PhishTank verified feed |
|---|---|---|---|
| Original source | Arvind Prasad and Shalini Chandra; hosted by UCI ML Repository. UCI record links introductory paper. | Rami Mohammad and Lee McCluskey; hosted by UCI ML Repository. | Community submissions and verification; currently operated by Cisco Talos. |
| Official source / download | [UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset), official downloadable CSV listed. | [UCI dataset 327](https://archive.ics.uci.edu/dataset/327/phishing), official ARFF and feature documentation listed. | [Developer information](https://www.phishtank.org/developer_info.php) links official feed formats; [FAQ](https://data.dev.phishtank.com/faq.php). |
| Sample count | 235,795: 134,850 legitimate; 100,945 phishing, per UCI. | 11,055 total; UCI page does not show class counts in the summary viewed. | Feed contains verified, online phishing entries; current total and stable snapshot size not verified in this audit. Positive class only. |
| Raw URL available? | Yes, a `URL` column is listed. | No raw URL column documented; 30 integer engineered features. | Yes, feed entries include URL field according to developer documentation. |
| Label quality | Publisher labels 1 legitimate, 0 phishing. Exact adjudication protocol and row-level label confidence not fully verified from the accessible summary. | Labels/features are encoded; collection includes multiple source types. Old labels do not provide current URL-level ground truth. | Community verification; useful evidence but not complete ground truth. PhishTank disclaims accuracy warranty in terms. |
| Collection methodology | UCI says features come from URL and webpage source. Introductory paper exists. Full row-level source, exact collection window and benign sampling protocol not verified here. | UCI says phishing data mainly from PhishTank archive, MillerSmiles archive, and Google search operators; the page describes website feature construction. | Community reported/verified phishes, with external feeds used to “prime the pump” per FAQ. This is a threat-feed collection process, not a balanced benchmark. |
| Duplicate / malformed / missing URLs | UCI states no missing values overall; whether this includes raw URL and whether URLs are valid/unique is unverified. Duplicate URL/domain counts unverified. | UCI reports no missing values for tabular features. No raw URL values to parse; duplicate-domain analysis unavailable from documented columns. | Current feed row-level missing, malformed, duplicate URL counts not inspected; unverified. |
| Staleness / update | Donated 3 March 2024. UCI-hosted research snapshot; ongoing feed updates are not stated. Collection recency within sample is not fully established by the summary. | Donated 25 March 2015; old snapshot with substantial concept-drift risk. | Developer page says downloadable feed is updated hourly; individual URLs can become stale/expire. |
| License / use | UCI explicitly lists CC BY 4.0 and states sharing/adaptation permitted with attribution. Verify attribution, indicate changes, retain notices. Third-party rights in embedded URL strings were not separately audited. | UCI explicitly lists CC BY 4.0 and states sharing/adaptation permitted with attribution. | Current page points to Cisco EULA; detailed page terms are marked archived. Legacy wording distinguishes “Data” from “Content,” but current permission for bulk research reuse/redistribution is not conclusively verified here. Do not rely on legacy terms. |
| Update frequency | Not live-updating; no routine frequency verified. | Static repository snapshot. | Hourly feed update described by official developer page. |
| Suitable for MVP? | **Conditionally yes**, only raw URL + label, local re-extraction, no page-derived features, pending file-level quality audit. | **No as primary URL-string training data**; useful as a historical feature benchmark only. | **No as standalone training set** (positive-only, licensing uncertainty, no benign comparison); possible later external validation source only after current terms review. |

Additional candidate assessed: [UCI Website Phishing, ID 379](https://archive.ics.uci.edu/dataset/379/website%2Bphishing), 1,353 records, 702 phishing, 548 legitimate, 103 suspicious; collected phishing examples from PhishTank and legitimate examples from Yahoo/directories. Its three-class semantics, old collection and engineered features make it unsuitable for the URL-only MVP. UCI lists CC BY 4.0. It is excluded from the main three-way table to keep that comparison focused.

## Source-by-source provenance and permissions

### A. UCI PhiUSIIL — recommended candidate, conditional

- **Publisher/download:** UCI ML Repository dataset ID 967 provides the dataset record, citation, CSV file, label mapping, and license. [Official UCI record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset).
- **Publication:** donated to UCI on 3 March 2024. Introductory paper is Prasad and Chandra, *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*, *Computers & Security* (2024), [publisher record](https://www.sciencedirect.com/science/article/pii/S0167404823004558), DOI 10.1016/j.cose.2023.103545. The publisher page was reachable in search metadata but its full content was not accessible during this audit; detailed methodology claims beyond UCI's record are therefore **unverified** here.
- **Counts and labels:** UCI reports 235,795 records, comprising 134,850 legitimate and 100,945 phishing. Label 1 is legitimate; label 0 is phishing. UCI says there are no missing values, but it does not establish from the summary whether every URL is syntactically valid or unique.
- **Feature compatibility:** raw `URL` is present. UCI says features are drawn from URL and page source. Do not use its precomputed 54-feature table for LinkSentry's URL-only runtime unless each included feature is proven to be derivable solely from URL text. MVP should recompute only URL-string features from the raw URL column.
- **Collection provenance:** publisher's description says the dataset contains URLs and corresponding webpages and that “most” URLs analyzed were latest, but exact sampling frames, date ranges, label adjudication details, source contributions and stale-link handling were not verified from the official summary. Record as unresolved audit items, not established facts.
- **License:** UCI explicitly lists [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) and says sharing/adaptation are permitted with attribution. We may use and modify the dataset under those terms, subject to attribution and marking modifications. Preserve source citations/license metadata. This is not a legal opinion about any third-party rights embedded in URL strings; raw URL redistribution remains disabled pending provenance and applicable-rights review.
- **Academic citation:** UCI provides a dataset citation and DOI; cite the dataset and introductory paper.

### B. UCI Phishing Websites (ID 327) — not suitable for MVP classifier

- **Publisher/download:** [official UCI record](https://archive.ics.uci.edu/dataset/327/phishing) lists an ARFF file and feature descriptions.
- **Publication/provenance:** donated 25 March 2015. UCI says data were collected mainly from PhishTank archive, MillerSmiles archive, and Google search operators. It has 11,055 instances and 30 integer features. The associated work is Mohammad, Thabtah and McCluskey (2012); repository citation is supplied by UCI.
- **Labels and limitations:** the published file is a feature table, not a documented collection of raw URL strings suitable for re-extracting this project's feature set. UCI's “no missing values” applies to the table. URLs/domains cannot be deduplicated or grouped from fields that are not present in the documented schema. Its age makes contemporary generalization claims inappropriate.
- **License:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) explicitly shown by UCI. Adaptation/sharing allowed with attribution. Cite the dataset record and paper.
- **Verdict:** acceptable only for reproducing historical engineered-feature experiments, not primary training or deployment evaluation for LinkSentry.

### C. PhishTank — valuable source, not approved as primary dataset

- **Publisher/download:** [official developer page](https://www.phishtank.org/developer_info.php) documents feed formats and update frequency; the [FAQ](https://data.dev.phishtank.com/faq.php) says the service is community-driven and receives external-feed contributions. Current feed rows are verified and online according to developer documentation.
- **Labels/methodology:** crowdsourced suspected phish, community verification, and external feeds. This supports “reported/verified phishing at a point in time,” not complete or permanent truth. False negatives are not represented; URLs can be removed or go offline.
- **Counts/duplicates/format quality:** current total, unique URL count, malformed values, duplicate domains, and exact snapshot reproducibility were not verified. Do not invent these counts.
- **Terms:** [current terms page](https://phishtank.org/terms.php) identifies Cisco Talos as operator and expressly points users to Cisco's current EULA; the detailed PhishTank terms displayed there are labeled **Archived Terms of Use**. The archived text contains differing conditions for API data and site content and cannot safely be treated as the current permission grant. Bulk modification/redistribution rights under the current applicable terms are therefore **unverified**. Obtain current written clarification or a clearly applicable current license before incorporating feed data into a shareable training corpus.
- **Verdict:** source may support a future time-bounded positive evaluation set if terms are resolved; alone it cannot train a binary phishing-versus-legitimate classifier.

### D. OpenPhish — rejected for current project use

- **Official feed page:** [feed tiers](https://openphish.com/phishing_feeds.html) describes a limited community text feed updated every 12 hours and states that use accepts terms; premium tiers update every five minutes. It does not provide a verified fixed corpus count on the reviewed page.
- **Official terms:** [Terms of Use](https://openphish.com/terms.html) permit academic, independent or personal research only under stated conditions and prohibit making any portion of service information available to third parties absent express written permission. It also restricts organization-related/business uses without prior written consent.
- **Verdict:** excluded from this student project's shareable dataset pending written permission clarifying research use, derived model/artifact distribution, and data redistribution. Feed update cadence alone does not establish historical reproducibility or ground truth.

### E. Tranco — benign-domain sampling frame, not a benign URL label set

- **Official source:** [Tranco](https://tranco-list.eu/) describes a research-oriented ranking, currently based on averaging four rankings over 30 days; a daily list is published, with permanent IDs intended to support reproducibility. This is a list of popular domains, not ground-truth URLs verified benign.
- **License/terms:** exact reuse/redistribution terms for the selected snapshot were not verified in this audit. Do not assume a ranking can be republished or that inclusion certifies a URL as safe.
- **Research use:** if later used for a benign sampling frame, record list ID/date and clearly label examples “sampled from ranked domains under this protocol,” not “confirmed safe.” Popularity-based selection biases the benign class toward large, stable, well-known domains and can make models learn popularity/domain identity.

## Quality risks and their effect on results

| Risk | How it distorts findings | Required handling |
|---|---|---|
| Class imbalance / artificial balance | Accuracy and precision depend on prevalence. A balanced research sample does not represent real incoming-link prevalence; reported precision may not transfer. | Report class counts and sampled prevalence; use PR-AUC, recall, precision, F1 and confusion matrix. Clearly call metrics conditional on this dataset. Do not claim deployment precision. |
| Exact duplicate URLs | Identical records in train and test make memorization look like generalization. | Canonicalize conservatively, deduplicate exact normalized URL strings before split; retain counts and a mapping/audit log. Do not erase meaningful path/query differences indiscriminately. |
| Duplicate domains / campaign clusters | URL variations from the same host/campaign leak domain or template patterns across partitions. | Group by registrable domain; optionally report campaign/template cluster sensitivity if reliable. Keep groups entirely within one split. |
| Shared hosting / cross-domain campaigns | PSL private-suffix rules can separate tenants into different registrable-domain keys, and related campaign infrastructure can span unrelated domains. Grouped splits therefore do not control cross-domain campaign leakage. | State this limitation; a separate validated campaign-clustering source/protocol would be needed to control it. |
| Data leakage | Source identifier, filename, row order, collection date, precomputed webpage features, duplicate domains, or target-derived features can encode labels. | Inspect schema and source; remove identifiers and non-runtime features; freeze split first; fit preprocessing only on train. Use only raw-URL-derived predictors in MVP. |
| Label noise / temporal semantics | A URL marked phishing can later be offline; a legitimate source domain can host compromised paths; feed absence is not proof of benignity. | Treat labels as source/time-bound observations. Preserve timestamp/source fields for audit only; adjudicate a sample where feasible; document disagreements and exclusions. |
| Domain overlap | Same brand/domain patterns cross train/test inflates scores and hides failure on unseen sites. | Primary split is domain-grouped, not random row split. Add random split only as a deliberately optimistic comparator, labeled as such. |
| Age and concept drift | URL conventions, hosting, TLDs, attacker strategies, and browser practices change; older data may be obsolete. | Use temporal holdout only when trustworthy sample timestamps exist. Otherwise state no temporal-generalization claim. Do not mix snapshots without source/time tracking. |
| Collection/source bias | Feed-detected phishing overrepresents reported/visible campaigns; Tranco benign sampling overrepresents popular domains. | Keep source labels, disclose sampling; report per-source metrics if sample counts permit; do not assert representative population performance. |
| Survivor / stale indicator bias | Dead links and historical labels may not represent current threat behavior; feed pruning may make the snapshot impossible to reconstruct. | Preserve snapshot date and permitted hashes/manifests; distinguish historical classification from live reputation. No live-safety claim. |

## Recommended data methodology (after approval to acquire)

1. **Acquire once and record provenance.** Download only the UCI official file through its listed route after confirming the terms at acquisition. Record retrieval timestamp, source URL, filename, byte size, SHA-256, UCI dataset ID/version if available, license notice, and citation. Do not auto-download during app use.
2. **Keep raw data private to the working environment.** Add raw/processed files to `.gitignore`; do not publish URL rows or transformed copies until dataset-level redistribution and third-party URL rights have been reviewed. Publish scripts, manifest, and aggregate metrics where allowed.
3. **Inspect schema before cleaning.** Confirm actual columns, target values, types, encoding, row count, missing URL/label counts, nulls, whitespace/control characters, malformed URLs, schemes, IP literals, IDNA cases, and length extremes. Compare against UCI's metadata; stop on unexpected schema drift.
4. **Validate label mapping and provenance.** Preserve source label encoding exactly in raw snapshot; map explicitly to `phishing=1` only in a derived table and record that mapping. Inspect counts, examples, and a modest stratified manual sample against the publisher's documented semantics; manual review does not replace publisher ground truth. Retain a quarantine list and reasons for excluded rows.
5. **Deduplicate before any split.** Count exact duplicate raw strings, exact duplicates after conservative canonicalization, and duplicate registrable domains. Avoid destructive canonicalization of paths/query strings; document each equivalence rule. Store a deterministic dedup manifest.
6. **Re-extract features from URL strings.** Run the same versioned feature extractor intended for runtime. Do not use webpage HTML, page title, DNS, WHOIS, status code, URLSimilarityIndex if dependent on external corpus, or any feature whose derivation cannot be reproduced from URL text alone. Keep features deterministic and testable.
7. **Freeze leakage-resistant partitions.** Group by registrable domain so every domain appears in one partition. Use a fixed group-aware train/validation/test split with seed and a manifest; test is sealed until model/threshold selection is complete. If acquisition timestamps are available and trustworthy, add a later-time test, preserving domain separation where feasible. Without trusted timestamps, mark temporal evaluation unavailable.
8. **Handle imbalance without contaminating evaluation.** Report original counts and group-level distribution. Prefer class weights first. If resampling is evaluated, perform it within training folds only; never resample validation/test. Threshold selection occurs on validation data based on an explicit false-negative/false-positive tradeoff.
9. **Compare modest baselines.** Logistic Regression and Random Forest are required. Add Gradient Boosting only if the chosen implementation is maintained and dependency cost is acceptable. Fit preprocessing within a scikit-learn pipeline. Keep feature selection and tuning inside training/validation.
10. **Report errors and uncertainty.** Report confusion matrix with explicit class orientation, precision, recall, F1, PR-AUC, ROC-AUC as secondary, and class prevalence. Inspect false negatives first, then false positives; summarize categories and examples safely without republishing sensitive URLs. Avoid confidence claims unsupported by sample size or calibration.
11. **Make experiments reproducible.** Save configuration, Python and package versions, code commit, random seeds, source citation, source snapshot hash, row counts at each cleaning stage, dedup/split manifest hashes, feature schema version, model artifact hash, threshold, metrics, and error-analysis notes. A new source snapshot is a new dataset version and experiment.

## Proposed evaluation plan

- **Research question:** how well do URL-text-only lightweight classifiers generalize to domains absent from training, and how do their false negatives differ from a random-row split?
- **Primary evaluation:** domain-grouped held-out test; train/validation grouped similarly. Random split can appear as a secondary leakage-sensitive baseline, never the headline result.
- **Models:** Logistic Regression, Random Forest; one justified gradient-boosting model if dependency and compute burden remain small.
- **Metrics:** precision, recall, F1, confusion matrix, PR-AUC (primary ranking metric under imbalance), class prevalence; ROC-AUC secondary. Report threshold and validation rule.
- **Error analysis:** inspect phishing false negatives by URL features, scheme, host form, IDNA/IP, URL length and source subgroup where available; inspect false positives by common legitimate URL patterns. Avoid treating a feature correlation as causal.
- **Robustness follow-up:** controlled, label-preserving URL string transformations only after a threat-informed protocol is documented; these results are separate from the naturally collected test set.
- **Claims:** describe measured performance on this snapshot/split only. No claim of current threat coverage, real-world base-rate precision, or safe classification.

## Actual file inspection (4 November 2026)

The archive was downloaded directly from the official UCI static URL and retained unchanged at `data/raw/phiusiil_source.zip`. The URL path basename is `phiusiil%2Bphishing%2Burl%2Bdataset.zip`; the HTTP Content-Disposition filename was not separately captured. Its member is the publisher-named `PhiUSIIL_Phishing_URL_Dataset.csv`, extracted without transformation to `data/raw/`. Archive SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`; extracted CSV SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`. The download date, exact source URL, dataset DOI and parser metadata are in `reports/dataset_quality_summary.json` and `data/raw/README.md`.

| Check | Measured result |
|---|---:|
| Total rows | 235,795 |
| Original label 0 (phishing) | 100,945 (42.81%) |
| Original label 1 (legitimate) | 134,850 (57.19%) |
| Missing / empty URLs | 0 / 0 |
| Missing labels / unexpected labels | 0 / 0 |
| Exact duplicate URL rows after first occurrence | 425 |
| Duplicate complete rows | 0 |
| Rows with non-trimmed whitespace in a normalized duplicate group | 0 |
| Level 2 collision groups / rows beyond one | 427 / 427 (425 exact groups; 2 default-port equivalences) |
| Level 3 diagnostic collision groups / rows beyond one | 1,797 / 1,832 (not removed) |
| Unique hostnames | 220,077 |
| Unique registrable domains | 197,538 |
| Registrable domains with both source labels | 106 |
| Parser failures / URLs without schemes | 0 / 0 |
| IP-literal rows / punycode-host rows | 608 / 151 |
| URLs with userinfo / fragments | 10 / 832 |

Domain grouping used `tldextract 5.3.0` with the bundled PSL snapshot `2025-04-07_15-51-09_UTC`, SHA-256 `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38`. Private suffixes were included; remote fetching was disabled. This is reproducible but the snapshot is dated and must be versioned if refreshed.

Parser acceptance is not semantic validation. The data includes 10 userinfo URLs, 608 IP literal hosts, 151 punycode hosts and 832 fragments. No missing schemes, malformed percent escapes, backslashes, embedded/control whitespace or unsupported schemes were found. URL-only feature extraction is feasible for lexical counts, syntactic query delimiter count, path/host lengths, scheme, IP and punycode markers, percent escapes and character entropy. It cannot supply current reputation, DNS, certificate validity, redirect behavior, page content or domain age without external data or visiting.

The initial v1 domain-grouped candidate is archived unchanged as `data/splits/candidate_domain_split_manifest_v1.csv`; direct inspection found its validation and test partitions contained only singleton groups, while all 106 mixed-label domains were in train. V2 superseded v1 as the current candidate because its stratified group assignment places multi-URL and mixed-label domains in both holdouts; following human review, v2 was frozen. V2 contains 235,370 rows: train 165,090 (70,693 phishing / 94,397 legitimate), validation 35,161 (14,935 / 20,226), and test 35,119 (14,892 / 20,227). Pairwise group intersections are zero. Sample shares are 70.1406% / 14.9386% / 14.9208%; phishing share per split differs from the overall 42.7072% by less than 0.31 percentage points. The v2 candidate SHA-256 is `123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8`. The frozen file is `data/splits/frozen/frozen_domain_split_manifest_v2.csv`, SHA-256 `123e1a3571d8463e0841bf0435db2e8f34c034aa592348fd17294ef8ee962dd8`; freeze timestamp: `2026-11-04T12:33:37.166627+00:00`. The freeze metadata records status `FROZEN`; pre-freeze checks and the concentration report are in `data/splits/frozen/FROZEN_README.md`. This split freeze does not authorize model training. See [v2 split design and measured comparison](reports/SPLIT_DESIGN.md).

### Reproduction (PowerShell)

```powershell
py -m pip install -r requirements.txt
if (Test-Path data/raw/phiusiil_source.zip) { throw 'Archive already exists; preserve it and choose a new audit snapshot path.' }
Invoke-WebRequest -Uri 'https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip' -OutFile data/raw/phiusiil_source.zip
Expand-Archive -LiteralPath data/raw/phiusiil_source.zip -DestinationPath data/raw/reproduction -Force
py -m scripts.audit_dataset --csv data/raw/reproduction/PhiUSIIL_Phishing_URL_Dataset.csv --archive data/raw/phiusiil_source.zip --download-date 2026-11-04
py -m pytest -q
```

The guarded download command avoids overwriting the preserved archive; extraction uses a separate `reproduction` directory. The audit writes a two-column `URL`, original `label` working CSV to ignored `data/processed/`. It does not modify the archive or extracted source CSV, visit URLs, train models, or generate performance metrics. Do not commit `data/raw/` or `data/processed/`.

## Approval gates

Conditional approval may convert to approved for model research only after all of these are complete:

1. ~~Official source acquired; checksum, schema, row/label counts, missing values, duplicates and domain groups recorded.~~ Completed for this snapshot.
2. ~~Working data contains only raw URL and original label.~~ Completed; all other source columns excluded.
3. UCI attribution and CC BY 4.0 obligations are recorded; raw-row redistribution stays disabled until separate rights review.
4. Full source-paper collection and label adjudication details still need review; unresolved provenance remains a limitation.
5. ~~V2 grouped split was reviewed and frozen with checksum verification and zero cross-split overlap.~~ Training still requires approval of unresolved dataset provenance and label limitations.
6. The 106 mixed-label registrable domains remain grouped intact with original URL labels. Review whether a sensitivity analysis is needed; do not silently relabel or remove them.

No model training, model-performance evaluation, or URL visit was performed for this audit.

## Official references

- [UCI PhiUSIIL dataset record and download](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset)
- [PhiUSIIL introductory paper, publisher page](https://www.sciencedirect.com/science/article/pii/S0167404823004558)
- [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/)
- [UCI Phishing Websites dataset 327](https://archive.ics.uci.edu/dataset/327/phishing)
- [PhishTank developer information](https://www.phishtank.org/developer_info.php)
- [PhishTank FAQ](https://data.dev.phishtank.com/faq.php)
- [PhishTank current terms page (notes current Cisco EULA; legacy terms archived)](https://phishtank.org/terms.php)
- [Cisco End User License Agreement](https://www.cisco.com/c/en/us/about/legal/cloud-and-software/end_user_license_agreement.html)
- [OpenPhish feed tiers](https://openphish.com/phishing_feeds.html)
- [OpenPhish Terms of Use](https://openphish.com/terms.html)
- [Tranco research ranking and retrieval](https://tranco-list.eu/)

## Final decision

**CONDITIONALLY APPROVED.** The UCI snapshot is suitable as the provisional URL-only research source under CC BY 4.0 attribution, with raw URL redistribution disabled pending rights review. Exact same-label repeats are resolved by retaining the first source occurrence; no conflicting exact URL labels were found. Broader canonical collisions remain diagnostic and are not merged. The v1 split is archived as superseded; v2 is frozen with zero group overlap. Freezing the split does not resolve the source-level label, collection-date, or methodology gaps and does not authorize model training. The source-level label correctness, collection dates, and detailed methodology remain unverified from accessible primary material. The audit and split tests pass; no model or performance results were generated. PhishTank and OpenPhish are not approved as primary shareable training data under currently verified terms; UCI ID 327 lacks raw URLs for this project's intended feature pipeline.
# Feature table provenance record (Milestone 3B)

The URL-only feature table `data/processed/features_123e1a35.csv` has SHA-256
`a4b991b0b2042a25e6867e9c0e54628698b55e93854a0512a781bf8023bb6a3d`.
The hash was computed from the actual file bytes and independently regenerated
output matched byte-for-byte. See
`data/processed/features_123e1a35.metadata.json` for size, schema, source and
manifest hashes, runtime versions, config hashes, timestamp, and regeneration
result. Verify it with `py -m scripts.verify_feature_table`.
# Milestone 5B — Format artifacts and host-only residual signal

The Milestone 5B analysis used TRAIN and VALIDATION only; no test features or test predictions were loaded. On the validation slice defined by HTTPS, empty path and empty query (leading `www.` could not be required because it is absent from the frozen feature schema), there were 403 phishing and 20,226 legitimate URLs. At threshold 0.5, 4A Logistic Regression recall was 0.409 on this slice versus 0.979 on full validation; HistGradientBoosting was 0.645 versus 0.990. Both satisfy the preregistered H3 support rule (recall gap at least 0.20), but this is a dataset-specific format association and not a causal or evasion claim.

The N1 neutralized table canonicalizes parseable URLs to `https://<lowercase-host-with-leading-www-removed>/`, removing scheme, userinfo, port, path, query and fragment. Its 200,251 rows comprise TRAIN and VALIDATION only; the CSV contains no URL column. The existing frozen 4A candidates were compared with newly grouped-CV N1 candidates. N1 validation PR-AUC was 0.809 for Logistic Regression, 0.834 for Random Forest, and 0.844 for HistGradientBoosting; validation phishing prevalence/no-skill PR-AUC was 0.424760. This is below the preregistered H4 support threshold (0.90) and above its refutation threshold (0.70), so H4 is **INCONCLUSIVE**. The residual discrimination may reflect domain popularity and dataset composition; it does not establish model validity outside this dataset.

The N1 CSV SHA-256 is `f17d439dc8900bdab84be8af8642ed3cdd17e845c1547bd5794eb98ee0064e4a`. Independent regeneration produced a byte-for-byte match. Provenance and row/schema verification are recorded in `data/processed/features_neutralized_N1_123e1a35.metadata.json`; full measured results, confidence intervals, grid scores, N1 slices and residual artifact summaries are in `reports/artifact_neutralized_validation.json` and `reports/ARTIFACT_NEUTRALIZED_VALIDATION.md`.

This remains a validation-only research analysis: the test split is sealed, no model was selected, and score thresholds were not tuned on validation. See `docs/RESEARCH_QUESTION.md` for the revised question and limitations.
