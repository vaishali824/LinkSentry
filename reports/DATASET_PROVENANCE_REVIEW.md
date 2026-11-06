# PhiUSIIL Provenance and Label Integrity Review

**Review date:** 4 November 2026  
**Dataset snapshot:** official UCI PhiUSIIL ID 967; CSV SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.  
**Scope:** provenance and labeling review only; no URL requests, model training, or performance evaluation.

## Evidence table

| Claim | Source | Evidence | Confidence / disposition |
|---|---|---|---|
| Dataset authors are Arvind Prasad and Shalini Chandra; UCI hosts a citable release. | [Official UCI record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset); [Mendeley Data v2](https://data.mendeley.com/datasets/shwpxscxy2/2) | UCI lists both creators, dataset citation and the paper DOI. Mendeley lists the same authors and version 2. | **High**, directly documented. |
| Dataset release timing. | [UCI record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset); [Mendeley Data v2](https://data.mendeley.com/datasets/shwpxscxy2/2) | UCI says donated 3 March 2024. Mendeley says v2 published 15 November 2023. The article is listed as January 2024. These are release/publication dates, not observation dates for each URL. | **High** for release dates; **not evidence** of per-URL collection dates. |
| Record count and published classes. | [UCI record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset) | 235,795 total: 134,850 legitimate and 100,945 phishing. UCI label 1 is legitimate; label 0 is phishing. Our downloaded file matches those counts. | **High**, official record and independently counted file. |
| URL and webpage data contribute to the published feature set. | [UCI record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset); [Mendeley record](https://data.mendeley.com/datasets/shwpxscxy2/2) | Both records state that features were extracted from the URL and webpage source; UCI describes the instances as URLs and corresponding webpages. | **High**, publisher metadata. The LinkSentry experiment excludes all precomputed features. |
| The paper's authors performed data collection and analysis. | [Original article record](https://doi.org/10.1016/j.cose.2023.103545) | The publisher search record identifies the research article and author contribution statement including data collection. The full article text was not accessible through the publisher in this review. | **High** for the contribution statement visible in the publisher record; methods details remain unavailable. |
| Phishing URLs came from PhishTank, OpenPhish, and MalwareWorld; legitimate URLs came from Open PageRank Initiative. | The original article is paywalled/unavailable here. These source names are repeated in a [research thesis hosted by Unitec](https://www.researchbank.ac.nz/server/api/core/bitstreams/72b3d7a5-764c-49df-8ca9-ba50b9ba6005/content) and a [secondary dataset review](https://www.mdpi.com/2079-9292/13/16/3344). | Secondary sources attribute those source pools to Prasad and Chandra. The UCI/Mendeley summary and accessible publisher article record do not expose the collection subsection needed to verify this claim directly. | **Medium / secondary corroboration only.** Do not present as independently verified primary-source detail. |
| Exact collection period. | UCI and Mendeley publisher dataset records; original publisher paper page. | Official dataset summaries say “most” analyzed URLs were latest but provide no per-record timestamps or exact collection interval. Secondary sources give inconsistent periods; they are not used as definitive evidence here. | **Unverified.** We cannot establish the collection window or date represented by a given row. |
| Method used to assign labels and whether each URL was independently checked. | UCI/Mendeley metadata and accessible original article record. | The publisher states the binary label meanings. It does not, in the accessible text, document URL-by-URL adjudication, evidence retention, reviewer count, false-positive review, or label confidence. Source-feed membership is not equivalent to independent ground-truth verification. | **Unverified.** Do not assume labels are perfectly accurate or independently confirmed. |
| Whether labels represent a specific point in time. | UCI/Mendeley metadata and dataset schema. | The available record lists no per-row label timestamp field in the 54-feature CSV; the schema has `URL` and `label` but no observation/verification date. | **High** that the reviewed CSV has no timestamp column; **unknown** when each label was assigned. |
| Duplicate treatment corroboration. | Our direct file inspection; [2026 Frontiers study](https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1834407/full) | We found 425 exact URL duplicates, all label 0. Removing one duplicate per URL yields 100,520 phishing rows, matching the independent paper's reported post-deduplication count. The independent paper's own cleaning choices are not a substitute for this audit. | **High** for our measured duplicate pattern; corroborated by a separate study. |

## Provenance limitations and research implications

1. **Source-frame bias:** if source attribution in secondary records is correct, positive rows are drawn from threat feeds while negative rows are drawn from an Open PageRank-oriented source. A classifier can learn source/popularity/collection artifacts as well as phishing URL patterns. The accessible primary material does not provide source-by-source counts or sampling weights.
2. **Unclear label semantics over time:** the dataset gives a binary label but no per-row observation date or label confidence. Phishing URLs expire, get repurposed, or lose malicious content; the static label is a historical dataset annotation, not current reputation.
3. **URL versus domain distinction:** 106 registrable domains appear under both labels in our inspection. This is not automatically corruption: a legitimate site can host a malicious path, user content, or compromised resource. Keep labels per URL and hold the whole domain in one evaluation partition.
4. **Mixed feature provenance:** the official set includes HTML/page-derived fields. LinkSentry will use only the raw URL and source label and re-extract its own lexical features. This makes our task narrower than the dataset's original multimodal/feature-engineered study.
5. **Label audit ceiling:** this project can verify structural consistency, duplicates, and source-label patterns. It cannot establish ground truth for all 235k URLs without independent contemporaneous evidence. Manual spot checks, if later approved, must never visit URLs directly; they would require a separate safe evidence source and protocol.

## Primary-source access record

- UCI dataset page and file were accessible; the page gives counts, label encoding, feature provenance, citation, and CC BY 4.0.
- Mendeley Data v2 page was accessible; it confirms release metadata and repeats the short dataset description.
- The publisher DOI/article record was searchable and confirms the article identity/date, but full text was not accessible from the publisher in this review. Therefore exact source-feed dates, per-source sampling, verification criteria, and URL labeling procedures remain explicitly unverified.

## References

- [UCI PhiUSIIL dataset record](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset)
- [Mendeley Data, PhiUSIIL v2](https://data.mendeley.com/datasets/shwpxscxy2/2)
- [Prasad & Chandra, original article DOI](https://doi.org/10.1016/j.cose.2023.103545)
- [Independent 2026 evaluation paper (deduplicated dataset count corroboration)](https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1834407/full)
- [Secondary thesis source summary](https://www.researchbank.ac.nz/server/api/core/bitstreams/72b3d7a5-764c-49df-8ca9-ba50b9ba6005/content)
