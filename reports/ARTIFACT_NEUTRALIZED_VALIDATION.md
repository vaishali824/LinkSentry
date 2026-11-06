# LinkSentry Format-Matched Slice and Artifact-Neutralized Evaluation

## Pre-registration — written before Milestone 5B analysis

**Status:** H3 and H4 criteria registered before any new Milestone 5B measurement. Do not edit these criteria after results; any later change must be a dated addendum.

### H3 — format-matched slice has lower phishing recall

The slice is defined using the existing URL-only features as: `scheme_is_https == true`, `path_length == 0`, `query_length == 0`; add a leading `www.` condition only if that feature exists in the frozen feature table. The current schema does **not** contain a leading-`www.` feature, so that condition is **not covered** and will not be inferred from post-hoc raw URL inspection for this slice.

- **SUPPORT H3** if slice recall at the 0.5 threshold is at least 0.20 lower than overall VALIDATION recall.
- **REFUTE H3** if the absolute recall difference is within 0.05.
- **INCONCLUSIVE** otherwise, or if the slice contains fewer than 100 phishing URLs.

Report per-model counts, recall, precision, false-positive rate, within-slice PR-AUC when both classes occur, and score deciles for slice phishing versus all phishing, with fixed-seed group-bootstrap 95% intervals.

### H4 — useful discrimination remains after N1 neutralization

N1 maps parseable inputs to canonical `https://<lowercase-host-with-leading-www-removed>/`, removing userinfo, port, original scheme, path, query and fragment. N1 model selection uses only grouped TRAIN cross-validation; validation labels are not used for tuning.

- **SUPPORT H4** if N1 VALIDATION PR-AUC is at least 0.90.
- **REFUTE H4** if N1 VALIDATION PR-AUC is below 0.70.
- **INCONCLUSIVE** otherwise.

The no-skill PR-AUC reference is approximately **0.425** (validation phishing prevalence from the prior 4A manifest-aligned data; approximately 43%). Report the measured N1 validation prevalence as well.

### Post-hoc addendum to Milestone 5A (not preregistered)

The prior 5A format audit found that every legitimate URL in both TRAIN and VALIDATION used HTTPS, an empty path and a leading `www.`. This is a post-hoc descriptive finding, not part of H3/H4 decision criteria. Do not alter the H1/H2 decisions in `SHORTCUT_ANALYSIS_VALIDATION.md`.

### Data boundary

Only TRAIN and VALIDATION feature rows and raw URLs may reach this analysis. The frozen TEST split remains sealed. Manifest reads used to attach train/validation group keys must filter to those two splits before constructing model or audit inputs. A raw-URL join must reject any input ID assigned to TEST and must emit aggregates only; raw URL samples remain in a separate gitignored local-only output and are not generated here.

TEST was sealed: only TRAIN/VALIDATION rows were modeled or joined. Results are exploratory research evidence, not a selected model or deployment estimate.

N1 feature table SHA-256: `f17d439dc8900bdab84be8af8642ed3cdd17e845c1547bd5794eb98ee0064e4a` (200251 train/validation rows).

## H3 format-matched slice (4A models, no refit)

The feature table has no leading-www indicator, so the measurable slice uses HTTPS, empty path, and empty query only. Leading www was not inferred for slice assignment.

| 4A model | N | Phishing | Legitimate | Recall | Precision | FPR | Slice PR-AUC | Full recall | Recall gap | H3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| logistic_regression | 20629 | 403 | 20226 | 0.4094292803970223 | 0.8776595744680851 | 0.001137150202709384 | 0.5313851465554802 | 0.9794442584532976 | 0.5700149780562753 | SUPPORTED |
| hist_gradient_boosting | 20629 | 403 | 20226 | 0.6451612903225806 | 0.966542750929368 | 0.0004449718184514981 | 0.7286688279953504 | 0.9904251757616337 | 0.34526388543905306 | SUPPORTED |

Internal label 1 is phishing and 0 is legitimate. Score decile boundaries are empirical 4A phishing-score cut points among all validation phishing URLs; ties at saturated scores can create repeated boundaries and empty bins. Slice and all-phishing bin shares have fixed-seed, group-bootstrap 95% intervals.

### Phishing score deciles

| Model | Decile | Score interval | Slice-phishing share (95% group CI) | All-phishing share (95% group CI) |
|---|---:|---|---:|---:|
| logistic_regression | 1 | [0.0027960835558832366, 0.9607733152600998] | 0.7320 ([0.6814592662238396, 0.776748482449195]) | 0.1000 ([0.06239539575584985, 0.16243295106661756]) |
| logistic_regression | 2 | [0.9607733152600998, 0.9992585271254587] | 0.0546 ([0.032370418098510885, 0.07787443407557977]) | 0.1030 ([0.09115526076383994, 0.11644693680148877]) |
| logistic_regression | 3 | [0.9992585271254587, 0.999890064836245] | 0.0174 ([0.0049993781094527364, 0.03326012342451897]) | 0.0970 ([0.07388057554066316, 0.12958437133265882]) |
| logistic_regression | 4 | [0.999890064836245, 0.9999468524420195] | 0.0025 ([0.0, 0.007614697562676793]) | 0.1000 ([0.08810033647680762, 0.11163112443774272]) |
| logistic_regression | 5 | [0.9999468524420195, 0.9999736574444066] | 0.0074 ([0.0, 0.017200076251800388]) | 0.1000 ([0.08824452566691515, 0.11146579864197684]) |
| logistic_regression | 6 | [0.9999736574444066, 0.9999959634463447] | 0.0099 ([0.0023308668076109937, 0.01990049751243781]) | 0.1000 ([0.08810583888002825, 0.11137208220730074]) |
| logistic_regression | 7 | [0.9999959634463447, 0.9999999988974916] | 0.0347 ([0.018500848176420694, 0.052362909892532374]) | 0.1000 ([0.08592324077955817, 0.11617683225725077]) |
| logistic_regression | 8 | [0.9999999988974916, 1.0] | 0.1414 ([0.1080370377065182, 0.1792290377951226]) | 0.3000 ([0.2489717291068013, 0.355089270786881]) |
| logistic_regression | 9 | [1.0, 1.0] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| logistic_regression | 10 | [1.0, 1.0] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 1 | [0.0003820630663065917, 0.9999751588002844] | 1.0000 ([1.0, 1.0]) | 0.4025 ([0.35351409452702026, 0.44803002009026205]) |
| hist_gradient_boosting | 2 | [0.9999751588002844, 0.9999751588002844] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 3 | [0.9999751588002844, 0.9999751588002844] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 4 | [0.9999751588002844, 0.9999751588002844] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 5 | [0.9999751588002844, 0.9999751588155606] | 0.0000 ([0.0, 0.0]) | 0.5954 ([0.5498752473684012, 0.6451760296747437]) |
| hist_gradient_boosting | 6 | [0.9999751588155606, 0.9999751588155606] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 7 | [0.9999751588155606, 0.9999751588155606] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 8 | [0.9999751588155606, 0.9999751588155606] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 9 | [0.9999751588155606, 0.9999751588155606] | 0.0000 ([0.0, 0.0]) | 0.0000 ([0.0, 0.0]) |
| hist_gradient_boosting | 10 | [0.9999751588155606, 0.9999994712965803] | 0.0000 ([0.0, 0.0]) | 0.0021 ([0.0010549915492640755, 0.0034755486823759628]) |

## N1 neutralization and provenance

N1 maps parseable URLs to `https://<lowercase-host-with-leading-www-removed>/`; it discards original scheme, userinfo, port, path, query and fragment. Parse failures become empty input and extractor defaults with `parse_failed=true`. The derived CSV contains TRAIN and VALIDATION only; it has no URL column. The audit intentionally removes URL signals that may be meaningful in actual attacks.

Retained features: url_length, hostname_length, dot_count, hyphen_count, digit_count, subdomain_count, host_is_ip, host_is_ipv4, host_has_punycode, host_shannon_entropy, url_shannon_entropy, tld_in_suspicious_snapshot, brand_token_in_subdomain_or_path, brand_token_in_registrable_domain, brand_token_off_domain_count, brand_token_registrable_domain_count.
Zero-variance features removed using TRAIN variance only: ['path_length', 'query_length', 'at_sign_count', 'double_slash_count', 'percent_sign_count', 'equals_count', 'ampersand_count', 'question_mark_count', 'underscore_count', 'host_is_ipv6', 'host_is_noncanonical_ip_like', 'host_ip_decimal_form', 'host_ip_hex_form', 'host_ip_octal_form', 'host_has_non_ascii', 'scheme_is_https', 'percent_escape_count', 'percent_encoding_ratio', 'malformed_percent_escape_count', 'query_parameter_count', 'non_default_port_present', 'userinfo_present', 'parse_failed'].
Reproduction: `py -m scripts.build_neutralized_feature_table`, `py -m scripts.verify_neutralized_feature_table`, `py -m scripts.milestone_5b_analysis`.

## N1 model comparison

Grouped 5-fold CV and grid selection use TRAIN only. Thresholds are derived from TRAIN OOF scores; validation is used for reporting only.

| Candidate | Configuration | TRAIN CV PR-AUC | VAL PR-AUC | ROC-AUC | P/R/F1 at 0.5 | FN/FP | TRAIN-OOF threshold | VAL P/R/F1 at threshold |
|---|---|---:|---:|---:|---|---|---:|---|
| majority_dummy | default | 0.428209 | 0.424760 | 0.500000 | 0.0000/0.0000/0.0000 | 14935/0 | 0.000000 | 0.4248/1.0000/0.5963 |
| prior_only | default | 0.428209 | 0.424760 | 0.500000 | 0.0000/0.0000/0.0000 | 14935/0 | 0.428209 | 0.4248/1.0000/0.5963 |
| logistic_regression | C=1.0 | 0.811986 | 0.809084 | 0.794138 | 0.8371/0.6081/0.7044 | 5853/1768 | 0.245951 | 0.4519/0.9511/0.6127 |
| random_forest | trees=150,max_features=sqrt | 0.842061 | 0.834316 | 0.815640 | 0.8286/0.6248/0.7124 | 5603/1931 | 0.129006 | 0.4589/0.9511/0.6190 |
| hist_gradient_boosting | max_iter=150,l2=1.0 | 0.849669 | 0.844341 | 0.828334 | 0.9103/0.5646/0.6970 | 6502/831 | 0.181372 | 0.4695/0.9433/0.6269 |

### Every grouped TRAIN grid point

| Candidate | Configuration | Fold PR-AUC | Mean |
|---|---|---|---:|
| majority_dummy | default | 0.433551, 0.421528, 0.424163, 0.429675, 0.432128 | 0.428209 |
| prior_only | default | 0.433551, 0.421528, 0.424163, 0.429675, 0.432128 | 0.428209 |
| logistic_regression | C=0.1 | 0.839731, 0.753491, 0.813487, 0.828650, 0.824390 | 0.811950 |
| logistic_regression | C=1.0 | 0.839742, 0.753702, 0.813498, 0.828620, 0.824367 | 0.811986 |
| random_forest | trees=150,max_features=sqrt | 0.859086, 0.812362, 0.842174, 0.853432, 0.843254 | 0.842061 |
| random_forest | trees=150,max_features=0.7 | 0.856271, 0.809557, 0.837314, 0.850260, 0.840740 | 0.838828 |
| hist_gradient_boosting | max_iter=100,l2=0.0 | 0.867949, 0.796655, 0.851487, 0.863824, 0.855145 | 0.847012 |
| hist_gradient_boosting | max_iter=150,l2=1.0 | 0.868074, 0.810685, 0.851296, 0.863713, 0.854576 | 0.849669 |

### N1 slices at 0.5

| Slice | N | Phishing | Legitimate | Recall | Precision | FPR | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| ip_host | 65 | 65 | 0 | 1.0 | 1.0 | 0.0 | None |
| punycode | 18 | 18 | 0 | 1.0 | 1.0 | 0.0 | None |
| mixed_label_domain | 43 | 27 | 16 | 0.7407407407407407 | 0.9090909090909091 | 0.125 | 0.9109430831569912 |
| singleton_domain | 28533 | 8812 | 19721 | 0.4691330004539265 | 0.8657591623036649 | 0.032503422747325185 | 0.7359301388985269 |
| multi_url_domain | 6628 | 6123 | 505 | 0.7021068103870651 | 0.9576743149922031 | 0.37623762376237624 | 0.978998125881102 |
| url_length_q1 | 9329 | 3015 | 6314 | 0.3044776119402985 | 0.7669172932330827 | 0.04418751979727589 | 0.6450547372222719 |
| url_length_q2 | 8893 | 2494 | 6399 | 0.25380914194065757 | 0.788293897882939 | 0.02656665103922488 | 0.5668704995495879 |
| url_length_q3 | 9794 | 3832 | 5962 | 0.45668058455114824 | 0.9157509157509157 | 0.027004360952700437 | 0.8008765800344384 |
| url_length_q4 | 7145 | 5594 | 1551 | 0.9174115123346442 | 0.9587147393984682 | 0.14248871695680207 | 0.9885065562414798 |

### Full feature protocol comparison

| Candidate | 4A PR-AUC | N1 PR-AUC | 4A ROC-AUC | N1 ROC-AUC | 4A recall @0.5 | N1 recall @0.5 |
|---|---:|---:|---:|---:|---:|---:|
| majority_dummy | 0.424760 | 0.424760 | 0.500000 | 0.500000 | 0.000000 | 0.000000 |
| prior_only | 0.424760 | 0.424760 | 0.500000 | 0.500000 | 0.000000 | 0.000000 |
| logistic_regression | 0.996386 | 0.809084 | 0.995338 | 0.794138 | 0.979444 | 0.608102 |
| random_forest | 0.997839 | 0.834316 | 0.997136 | 0.815640 | 0.990693 | 0.624841 |
| hist_gradient_boosting | 0.997831 | 0.844341 | 0.997193 | 0.828334 | 0.990425 | 0.564647 |

N1 validation prevalence (and no-skill PR-AUC): 0.424760. H4: **INCONCLUSIVE** under the preregistered PR-AUC thresholds.

## N1 residual artifact audit

Any single feature above 95% TRAIN threshold-screen agreement: **False**. See JSON for per-feature screen, depth-2 tree rules and validation permutation importance.

Per-label domain/TLD and host aggregates are summarized in the JSON. Shorter hosts or narrower TLD sets, if present, may reflect a domain-popularity confound; these aggregates cannot establish a cause.

## Exploratory, not preregistered

N1 removes URL-format artifacts by construction; retained discrimination therefore reflects remaining host-derived features and dataset composition, not guaranteed phishing safety or real-world generalization.
The 5A post-hoc addendum remains: prior descriptive analysis found every legitimate TRAIN/VALIDATION URL HTTPS, empty-path and leading-www. This does not alter the 5A H1/H2 verdicts.

## Limits and stop

H3 lacks a leading-www feature and therefore is only a partial match to the requested format conditions. N1 deliberately removes legitimate signals and can alter distinctions among distinct URLs on one host. Results remain subject to dataset collection/label bias, temporal drift, cross-domain campaign leakage, shared-hosting grouping limits and residual host popularity confounding. No TEST rows were used. No final model or threshold policy is selected.
