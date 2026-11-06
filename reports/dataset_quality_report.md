# PhiUSIIL Dataset Quality Report

**Generated (UTC):** 2026-11-04T10:27:57.541860+00:00  
**Input file:** `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`  
**SHA-256:** `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`  
**Archive URL basename:** `phiusiil%2Bphishing%2Burl%2Bdataset.zip`; stored as `phiusiil_source.zip`; SHA-256 `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`; downloaded 2026-11-04  
**Publisher CSV member filename:** `PhiUSIIL_Phishing_URL_Dataset.csv`  
**Source:** [UCI PhiUSIIL](<https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset>)  
**DOI:** `10.1016/j.cose.2023.103545`  
**Network activity:** none for URL values; the audit is offline.

## File and labels

- Records: **235,795** (source labels 0/phishing: 100,945; 1/legitimate: 134,850).
- Columns: FILENAME, URL, URLLength, Domain, DomainLength, IsDomainIP, TLD, URLSimilarityIndex, CharContinuationRate, TLDLegitimateProb, URLCharProb, TLDLength, NoOfSubDomain, HasObfuscation, NoOfObfuscatedChar, ObfuscationRatio, NoOfLettersInURL, LetterRatioInURL, NoOfDegitsInURL, DegitRatioInURL, NoOfEqualsInURL, NoOfQMarkInURL, NoOfAmpersandInURL, NoOfOtherSpecialCharsInURL, SpacialCharRatioInURL, IsHTTPS, LineOfCode, LargestLineLength, HasTitle, Title, DomainTitleMatchScore, URLTitleMatchScore, HasFavicon, Robots, IsResponsive, NoOfURLRedirect, NoOfSelfRedirect, HasDescription, NoOfPopup, NoOfiFrame, HasExternalFormSubmit, HasSocialNet, HasSubmitButton, HasHiddenFields, HasPasswordField, Bank, Pay, Crypto, HasCopyrightInfo, NoOfImage, NoOfCSS, NoOfJS, NoOfSelfRef, NoOfEmptyRef, NoOfExternalRef, label.
- Experimental working data is limited to `URL` and original `label`; all other columns are excluded.
- Internal convention (explicit only): UCI 0 → phishing (1); UCI 1 → legitimate (0). Original label is preserved.

## Row quality

| Check | Count |
|---|---:|
| missing urls | 0 |
| empty or whitespace urls | 0 |
| missing labels | 0 |
| unexpected label rows | 0 |
| exact duplicate url rows after first | 425 |
| distinct urls in duplicate groups | 425 |
| duplicate complete record rows after first | 0 |
| whitespace trim duplicate incremental rows | 0 |
| potential normalized url duplicate rows after first | 900 |
| unique hostnames | 220,077 |
| unique registrable domains | 197,538 |
| registrable domains with both labels | 106 |
| url parse failures | 0 |
| ip literal url rows | 608 |
| punycode hostname rows | 151 |
| missing scheme rows | 0 |

## URL format anomalies

| Type | Rows |
|---|---:|
| fragment_present | 832 |
| ip_literal_host | 608 |
| punycode_host | 151 |
| userinfo | 10 |

## Registrable-domain conflicts

Mixed-label registrable domains: **106**. The complete domain is assigned to one split; rows retain their original labels. Full values are in the JSON report and may contain sensitive URLs/domains, so treat local reports as sensitive.

## Grouped split feasibility (not model evaluation)

Deterministic greedy 70/15/15 assignment by whole registrable-domain group; IP literals are grouped by exact IP and hosts without a recognized registrable domain are grouped by exact hostname. Groups sorted by descending row count then stable key; global class/group-count deviation cost; not model training or performance evaluation.

Unassigned rows: 0.

| Split | Rows | Domain groups | Registrable domains | Phishing (label 0) | Legitimate (label 1) |
|---|---:|---:|---:|---:|---:|
| train | 166,812 | 128,726 | 128,555 | 71,292 | 95,520 |
| validation | 34,492 | 34,492 | 34,492 | 14,827 | 19,665 |
| test | 34,491 | 34,491 | 34,491 | 14,826 | 19,665 |

## URL-only feature feasibility

Available: url_length, hostname_length, subdomain_count (after PSL extraction), dot_count, hyphen_count, IP-literal host, scheme/HTTPS, suspicious character counts, path length, query parameter count (syntactic '&' count), percent-encoding indicators, punycode marker, character entropy.

Aggregate feature means (parseable URLs):

| Feature | Mean |
|---|---:|
| url_length | 35.366954 |
| hostname_length | 21.468899 |
| dot_count | 2.257143 |
| hyphen_count | 0.350249 |
| https_rows | 0.780534 |
| path_length | 3.737391 |
| query_parameter_count | 0.060531 |
| percent_escape_count | 0.025056 |
| suspicious_character_count | 0.032380 |
| subdomain_count | 0.944626 |

Not reliably available without external lookup or visiting: domain age/reputation, page title/content/HTML, redirect behavior, certificate validity, DNS/WHOIS/hosting data, whether a URL is currently live or benign.

Mean lexical entropy: 3.96089615664649 bits/character. This is descriptive only.

## Limitations and disposition

This inspection establishes file-level properties only. It does not validate ground-truth labels, establish current threat status, or measure model performance. Malformed and unusual rows are counted, not silently removed. See `DATASET_AUDIT.md` for provenance, license, methodology, and approval gates.
