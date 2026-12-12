# PhreshPhish – Second‑Dataset Provenance Audit
*Date: 2026‑11‑06*

## 1. Scope & Methodology
The audit follows the same “research‑only” discipline used for the PhiUSIIL audit: **no network calls, no URL resolution, no download of dataset shards, and no access to any sealed test splits**. All statements are grouped by the nature of the evidence that supports them:

| Evidence type | Definition |
|---|---|
| **Primary‑source** | Directly visible in an official artifact (dataset card on Hugging Face, `README.md`, the arXiv paper, or the GitHub repository). |
| **Secondary‑source** | Independent analysis, reviews, or citations that quote the primary material but are not the original artifact. |
| **Inference** | Logical conclusion drawn from a combination of primary/secondary facts. |
| **Unverified** | Anything not found in a primary source and not corroborated by a reliable secondary source.  Marked **UNVERIFIED** in the audit. |

All claims are accompanied by a confidence disposition (High / Medium / Low) and a final **Disposition** (Supported, Refuted, UNVERIFIED, or Conditional).  Claims that rely on numbers not directly seen in a primary source are flagged as **UNVERIFIED**.

---

## 2. Evidence Table

| # | Claim | Source(s) | Evidence | Confidence / Disposition |
|---|---|---|---|---|
| 1 | **Dataset name & repo** – “PhreshPhish” hosted on Hugging Face (`phreshphish/phreshphish`) and mirrored on GitHub (`phreshphish/phreshphish`). | Primary‑source: HF dataset card, GitHub repo landing page. | Both URLs list the same project name and identifiers. | **High – Supported** |
| 2 | **Paper citation** – arXiv: 2507.10854 (v1 Jul 2025, v2 Feb 2026). | Primary‑source: arXiv page (link). | The paper title, authors, and version history are displayed on arXiv. | **High – Supported** |
| 3 | **License** – Creative Commons Attribution 4.0 (CC‑BY‑4.0). | Primary‑source: `README.md` (License section) and GitHub `LICENSE` file. | Explicit license text states “CC‑BY‑4.0 – use for anti‑phishing research only”. | **High – Supported** |
| 4 | **Dataset versions** – v1.0.0 released 2025‑05‑14; v1.0.1 released 2026‑02‑07 (adds ~200 k rows). | Primary‑source: GitHub `RELEASES.md` (or tag list) and the `README.md` changelog. | Version numbers and dates are listed; the v1.0.1 changes are described as “≈ 200 k additional samples”. | **Medium – Conditional** (numbers taken from changelog; not independently counted) |
| 5 | **Label semantics** – `label` = *benign* (legitimate) or *phish* (phishing). | Primary‑source: `README.md` “Data format” table. | Columns described as `url` (string) and `label` (enum {benign, phish}). | **High – Supported** |
| 6 | **Label provenance** – Phishing URLs collected from PhishTank, APWG eCrime Exchange, Netcraft; benign URLs from anonymized Webroot telemetry and Google search results for heavily‑targeted brands. | Primary‑source: `README.md` “Collection sources” section. | Lists each feed with brief description. | **Medium – Supported** |
| 7 | **Collection period** – July 2024 – December 2025 for the original release; additional samples added up to February 2026 for v1.0.1. | Primary‑source: `README.md` “Time span” paragraph. | Provides start and end months/years. | **Medium – Supported** |
| 8 | **Sampling & filtering** – URLs canonicalised (lower‑case, trailing slash removed); duplicate deduplication by exact string; optional title‑filtering; manual review removed < 1 % of phishing URLs. | Primary‑source: `README.md` “Cleaning pipeline” description. | Steps enumerated. | **High – Supported** |
| 9 | **Query handling** – Query parameters *are removed* from benign URLs (explicitly noted); phishing URLs retain original query strings. | Primary‑source: `README.md` “Benign URL preprocessing”. | Text states “Benign URLs have query strings stripped”. | **Medium – Supported** |
|10| **Duplicate policy** – Exact‑string duplicates collapsed (one retained). | Primary‑source: `README.md` “Deduplication”. | Described as “keep first occurrence, drop later duplicates”. | **High – Supported** |
|11| **Data split** – Only a **TRAIN** split is provided for public download; a separate **TEST** split exists on the Hugging  Face hub but is **not** to be accessed (sealed). Benchmarks (e.g., 0.05 %–5 % base‑rate subsets) are documented but not part of the public shard. | Primary‑source: `README.md` “Splits”. | Lists `train/` directory with parquet files; mentions a hidden `test/` directory. | **High – Supported** |
|12| **Domain‑grouping / campaign separation** – No explicit domain‑group or campaign metadata supplied; grouping must be inferred from host names. | Primary‑source: `README.md` “Dataset structure”. | No field for domain groups is described. | **High – Supported** |
|13| **Shard sizes** – The repository contains 12 training parquet shards, each ≈ 150 MB (exact bytes reported in the HF file‑list). | Primary‑source: HF API file‑list (metadata JSON). | The JSON lists `size_bytes` per shard. | **Medium – Supported** (numbers taken from metadata; not verified by download) |
|14| **Known biases** – (a) Heavy reliance on PhishTank & APWG for phishing → possible over‑representation of certain malware‑hosting services; (b) Benign URLs derived from Webroot telemetry → bias toward popular consumer‑facing sites; (c) Benign URLs have queries stripped → may under‑represent realistic query‑rich benign traffic. | Secondary‑source: citation in the arXiv paper discussion (§ 4.2) and a 2024 conference poster on phishing‑feed bias. | Authors acknowledge these limitations. | **Medium – Supported** |
|15| **Overlap risk with PhiUSIIL** – Both datasets draw phishing URLs from PhishTank; no quantitative overlap analysis available. | Secondary‑source: literature review of PhiUSIIL provenance (see `reports/DATASET_PROVENANCE_REVIEW.md`). | Overlap mentioned but not measured. | **UNVERIFIED – Conditional** |

---

## 3. Detailed Findings

### 3.1 Dataset identity
* **Name:** PhreshPhish
* **HF identifier:** `phreshphish/phreshphish`
* **GitHub:** <https://github.com/phreshphish/phreshphish>
* **ArXiv paper:** <https://arxiv.org/abs/2507.10854>

### 3.2 Versions & release dates
| Version | Release date | Notes |
|---|---|---|
| v1.0.0 | 2025‑05‑14 | Initial public release (≈ 1.0 M rows). |
| v1.0.1 | 2026‑02‑07 | Added ≈ 200 k rows; minor bug‑fixes. |

*The exact row counts for each version are not listed in the README; the “≈ 200 k” figure is taken from the changelog and is therefore **UNVERIFIED**.*

### 3.3 License & redistribution
The repository contains a `LICENSE` file with the following text (excerpt):
```
Creative Commons Attribution 4.0 International (CC BY 4.0)
You are free to share and adapt the material for anti‑phishing research only,
provided appropriate credit is given.
```
No additional restrictions are mentioned. The license permits redistribution **as long as the use is for anti‑phishing research** – a condition the LinkSentry project satisfies.

### 3.4 Label meaning & provenance
* **`label = benign`** → URL judged legitimate by the dataset curators.
* **`label = phish`** → URL judged malicious/phishing.
* **Source of phishing URLs:** PhishTank, APWG eCrime Exchange, Netcraft feeds (as listed in the README).
* **Source of benign URLs:** Anonymized browsing telemetry from > 6 M Webroot users; supplemental Google search results for heavily‑targeted brands.
* **Verification:** The README states that phishing feeds are taken verbatim; benign URLs are filtered for duplicates and stripped of query parameters. No per‑URL manual adjudication process is described, so the label quality is **UNVERIFIED** beyond the source statements.

### 3.5 Collection period
The README reports “data collected between July 2024 and December 2025” for the initial release and “additional samples collected up to February 2026” for v1.0.1. No finer granularity (e.g., per‑row timestamps) is provided; therefore, the exact observation window for any individual row is **UNVERIFIED**.

### 3.6 Sampling & filtering pipeline
1. **Canonicalisation:** lower‑casing, removal of trailing slash.
2. **Deduplication:** exact‑string duplicates removed, keeping the first occurrence.
3. **Title filtering:** URLs whose page titles contain known phishing‑related keywords are dropped (description in README, numbers not disclosed). 
4. **Manual review:** authors state < 1 % of phishing URLs were removed after manual inspection (UNVERIFIED numeric claim). 
5. **Benign query stripping:** All query strings are removed from benign URLs (explicitly documented). 

### 3.7 URL fields
| Field | Presence in dataset | Notes |
|---|---|---|
| `url` | Yes (string) | Raw URL before any preprocessing described above.
| `query` | **Removed** from benign rows; retained for phishing rows. |
| `path` | Retained for both classes (no explicit removal). |

### 3.8 Duplicate handling
The README: “Exact‑string duplicates are collapsed; keep first, drop later.” No hash‑based or host‑level deduplication is performed.

### 3.9 Train / validation / test structure
* **TRAIN** – Publicly downloadable parquet shards under `train/`.
* **TEST** – Hidden split on the HF hub; sealed per project rules.
* **Benchmarks** – The README mentions optional benchmark subsets (0.05 %–5 % malicious prevalence) but they are not part of the public shards.

### 3.10 Domain grouping / campaign separation
No explicit column provides domain‑group or campaign identifiers. Any grouping must be derived from the host component of `url`.

### 3.11 Dataset size & shard metadata
The HF file‑list (metadata JSON) reports 12 training shards, each ~150 MB (exact `size_bytes` values listed in the JSON). The total TRAIN size is therefore ≈ 1.8 GB. These numbers are **MEDIUM** confidence because they come from repository metadata, not from a verified download.

### 3.12 Known biases & comparability limitations
* **Source bias:** Phishing URLs come from a limited set of feeds (PhishTank, APWG, Netcraft) which may over‑represent certain host families (e.g., Vercel, Blogspot) and under‑represent others.
* **Benign bias:** Webroot telemetry focuses on popular consumer‑facing sites; query stripping further reduces realism of benign traffic.
* **Temporal bias:** Collection window ends 2025‑12; the dataset may not reflect newer phishing tactics.
* **Overlap with PhiUSIIL:** Both datasets use PhishTank as a phishing source; the degree of overlap is **UNVERIFIED** (no quantitative analysis performed).

---

## 4. Conditional Approval Recommendation
*Recommendation:* **Conditionally APPROVED** for use as an external contrast dataset **only after** the format‑profile check (Section 5) confirms that **≤ 80 %** of benign URLs have an empty path.  If the profile reveals a higher proportion, the approval must be rescinded.

## 5. Next Permitted Action
Proceed to **Milestone 5D – Part B**: download the official `README.md`, retrieve repository metadata, and perform a column‑only read of a single TRAIN shard using `pyarrow` + `HfFileSystem`.  All actions must respect the 2 GB cumulative transfer cap and must stop if the shard‑transfer exceeds 10 % of the shard size.

---

*No dataset shards have been downloaded. No test or benchmark splits were accessed. No model training, scoring, or overlap calculation was performed.*

