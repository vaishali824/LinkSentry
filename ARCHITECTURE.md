# LinkSentry — Security-Reviewed Architecture

**Status:** proposed design; not an implementation or a security certification.  
**Review date:** 4 November 2026.  
**Scope:** single-user, local-first Flask MVP that analyzes URL text offline. No URL fetching, DNS, redirects, browser automation, external reputation calls, accounts, or default history.

## 1. Strict review: findings and corrections

The first draft had the right local-only direction, but several important controls were stated as intentions rather than implementable requirements.

| Finding | Why it matters and real-world impact | Correction in this revision |
|---|---|---|
| Parsing policy was vague and implied Python's standard parser might validate input. | `urllib.parse` splits components but explicitly does not validate URLs. Ambiguous userinfo, backslashes, control characters, malformed ports, IPv6, encoded delimiters, or Unicode hostnames can be interpreted differently by parsers. If any later code trusts the parsed host, displays it as a link, or makes a request, this mismatch can become a security issue or misleading assessment. | Define a constrained accepted-input policy, reject ambiguous forms, parse once, validate each component, use IP address parsing and explicit IDNA handling, and retain raw text only for visible escaped display. Parser acceptance is not a claim of standards compliance. [Python URL parsing security](https://docs.python.org/3/library/urllib.parse.html) |
| No explicit URL size, encoding, scheme, authority, or unusual-form policy. | Very large input can waste resources; control characters and whitespace can mask what the user submitted; unsupported schemes can produce nonsensical model results. | Enforce a conservative length limit; reject control characters, embedded whitespace, unsupported schemes, missing authority/host, malformed brackets/ports, and credentials/userinfo. Accept only `http` and `https`; document whether a bare hostname is rejected or explicitly prefixed by the UI (MVP should reject and ask for a full URL). |
| SSRF protection relied on the promise “do not fetch,” without an architectural boundary. | A later convenience feature such as preview, redirect checking, or reputation lookup can turn attacker-controlled input into requests to loopback, private networks, cloud metadata, or internal services. SSRF could expose secrets or reach internal control planes. [OWASP SSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | Runtime has no HTTP client or resolver dependency and no fetch/preview route. Make offline analysis testable by asserting zero network calls in the analysis path. Any future network integration requires a separate design review, explicit opt-in, strict destination controls, timeouts, redirect policy, and privacy disclosure. |
| “Escape displayed content” did not specify output contexts or safe link behavior. | An attacker can submit markup or `javascript:`-like strings that execute if inserted into HTML/JS or an `href`; this can steal browser data or alter results. Generic input sanitization does not prevent contextual XSS. [OWASP XSS guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | Use Jinja autoescaping; never mark submitted values safe; render as plain text in fixed contexts; never put input in inline scripts, CSS, event handlers, or active `href`/`src`. Frontend uses `textContent`, not `innerHTML`. Add a restrictive CSP as defense in depth, not as the primary fix. |
| Injection and sensitive-data protections lacked specifics. | Shell, SQL, template, and log injection or accidental retention can expose URLs containing personal tokens, reset links, or private query parameters. | No shell execution or dynamic SQL in MVP; parameterized queries if persistence is later added. Do not log request bodies, raw URLs, query strings, or exception traces containing user data. No default persistence/history. Limit request body; safe generic error messages; local-only bind by default. |
| Initial dataset plan paired phishing URLs with benign domains without a sufficiently concrete labeling protocol. | Popular domains are not equivalent to verified benign URL samples; sources collected at different times produce temporal/source leakage and label noise. Same domain or near-duplicate paths across splits inflate performance. | File-level audit completed. UCI PhiUSIIL raw URL + original label only; exact duplicates handled, broader canonical collisions remain diagnostic, mixed-label domains stay intact. The v2 grouped split is frozen after human approval; it is immutable and any change requires a new v3 with written justification. No webpage-derived features. See [DATASET_AUDIT.md](DATASET_AUDIT.md), [provenance review](reports/DATASET_PROVENANCE_REVIEW.md), [duplicate policy](reports/DUPLICATE_AND_LABEL_POLICY.md), and [split design](reports/SPLIT_DESIGN.md). |
| Leakage plan did not specify split discipline for model selection. | Repeated domains, duplicate campaigns, or source artifacts in train/test can make results look strong while unseen-domain performance is poor. | Create one frozen grouped holdout before feature/model selection. Use domain-grouped train/validation for tuning; reserve holdout for one final evaluation. Temporal holdout is supplemental only if reliable timestamps and label semantics exist. Split code records dataset and split hashes. Grouping uses a maintained Public Suffix List-aware library only if justified; otherwise document the limitation of a simpler grouping rule. |
| Class imbalance was mentioned, but threshold and metric practice was under-specified. | Accuracy may hide missed phishing. An arbitrary threshold can cause costly false positives or dangerous false negatives. | Report class counts/prevalence, precision, recall, F1, confusion matrix, PR-AUC, and ROC-AUC as secondary context. Inspect false negatives and false positives. Choose a threshold on validation data according to an explicit use-case tradeoff; never tune on final holdout. Compare LR, RF, and one tree-boosting baseline only if dependency cost is justified. |
| “Score” and “explanation” risked overstating model meaning. | An uncalibrated score is not a probability; feature importance is not a causal explanation for an individual URL. Users could trust a false sense of safety. | Label raw model output as a score/estimate. Call it probability only if calibration is evaluated and documented. Show deterministic observed indicators separately from model contribution explanations; include model/data version, uncertainty, unknown threats, and “no URL is guaranteed safe.” Never infer reasons absent from actual features. |
| Original structure included optional history, exports, dashboards, plotting dependencies, and multiple visualization routes too early. | More persistence and dependencies expand privacy and security surface without improving the core offline assessment. | MVP removes history, accounts, export, charts, database, and JavaScript framework. Add only when a concrete user need and retention/security design exist. Keep Flask, scikit-learn, pandas/NumPy only where training needs them, and pytest for requested implementation validation. |
| Windows setup was not concrete. | Native ML wheels, paths, shell syntax, and dataset handling can frustrate a student and reduce reproducibility. | Target a supported Python release with pinned compatible dependencies, `.venv`, `py -m pip`, and `py -m` commands; use `pathlib`; avoid shell-specific scripts and platform-specific dependencies. Keep raw datasets out of Git and document PowerShell commands. |

## 2. Revised architecture

The MVP is a small local web application backed by pure Python analysis functions and an offline model artifact. Training and evaluation are command-line workflows that do not import or start Flask. The Flask layer orchestrates parsing, features, prediction, and rendering; it does not contain training logic.

### Updated architecture diagram

```mermaid
flowchart LR
  Browser[Local browser] -->|POST URL text| Route[Flask route: limits and input policy]
  Route --> Parser[URL policy parser and normalizer]
  Parser --> Features[Pure lexical feature extractor]
  Features --> Indicators[Deterministic indicator rules]
  Features --> Predictor[Prediction adapter]
  Artifact[(Trusted local model artifact + metadata)] --> Predictor
  Indicators --> Assessor[Risk assessment composer]
  Predictor --> Assessor
  Assessor -->|structured result| Template[Jinja autoescaped template]
  Template --> Browser

  Source[(Audited labeled source files)] --> Ingest[Offline dataset audit and preprocessing]
  Ingest --> Splits[Deduplication + domain/time split manifest]
  Splits --> Train[Offline model comparison and evaluation]
  Train -->|selected artifact + report| Artifact
  Train --> Results[(Local experiment results; no user submissions)]
```

No arrow from the parser, route, or predictor reaches the network. Deployment is local-only by default; if bound to a non-loopback interface, authentication, access control, transport security, and operational logging need a separate deployment review.

## 3. Component responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Flask route | Enforce method/content-type/body-size policy; read one submitted string; call pure service functions; return safe validation errors. | Train models, fetch URLs, log submitted values, accept arbitrary batch uploads in MVP. |
| URL policy parser | Enforce accepted syntax; reject ambiguity; parse scheme, authority, host, port, path, query and fragment; normalize host for features while preserving a safe display representation. | Resolve DNS, visit URLs, silently repair malformed input, treat parser output alone as validation. |
| Feature extractor | Return deterministic, typed lexical features only from parsed string/components. Define handling of percent escapes and Unicode consistently. | Use page contents, DNS, WHOIS, external data, or implicit network access. |
| Indicator rules | Emit factual observations with feature name/value and human-readable wording (e.g. “host is an IP literal”). | Claim intent, brand impersonation, maliciousness, or generate unsupported explanations. |
| Prediction adapter | Load a trusted artifact once; validate feature schema/model metadata; return score, model identifier, or explicit unavailable status. | Deserialize user-supplied artifacts, retrain on requests, label output a probability without calibration evidence. |
| Risk composer | Present indicators and model estimate separately; apply a documented validation-selected threshold/category; include uncertainty and next-step text. | Promise safety or hide model failure behind a guessed assessment. |
| Jinja presentation | Render structured result with autoescaping, accessible form/result, and static assets. Display submitted URL as inert text. | Use unsafe HTML, user-controlled template fragments, `href`/`src` built from input, inline script interpolation. |
| Dataset audit / preprocessing CLI | Verify source metadata/terms; normalize labels; deduplicate; generate leakage-aware splits and manifests. | Run as part of web startup or silently download data. |
| Training/evaluation CLI | Fit candidate models, tune using validation data, report metrics/errors, select and package artifact. | Touch the final holdout during selection or emit unsupported claims. |

## 4. URL handling policy and flow

1. Accept one text field over POST. Enforce a small documented byte/character limit before parsing. Reject NUL/control characters, embedded whitespace, and leading/trailing whitespace rather than silently trimming into a different URL.
2. Require an explicit `http://` or `https://` scheme and nonempty authority/host. Reject credentials (`user:pass@host`) and unsupported schemes (`file:`, `javascript:`, `data:`, etc.). No implicit `www.` or scheme addition.
3. Use `urllib.parse.urlsplit` only as a component splitter, not as a validator. Validate host and port separately; malformed brackets/ports are errors. Distinguish IPv4/IPv6 literals using `ipaddress`; do not treat a numeric-looking hostname as a validated IP by string heuristics.
4. Define an IDNA policy: retain raw hostname text for inert display, derive an ASCII IDNA representation for analysis using one explicitly selected and documented IDNA behavior, reject conversion failures, and flag `xn--` labels/punycode. Avoid pretending Unicode confusables are fully detected.
5. Reject or explicitly normalize backslashes, percent-encoded control bytes, and parser-ambiguous authority forms; tests must cover userinfo, IPv6, trailing dots, mixed case, unusual ports, fragments, empty hosts, encoded delimiters, and malformed percent escapes. Keep original and normalized forms distinct in the result.
6. Extract features from the URL string without decoding reserved delimiters into structural characters. Feature definitions specify whether counting is on raw or normalized components.
7. Do not turn the URL into a clickable link. Render it as escaped, inert text.

Python's parser behavior may vary by Python version and is not a browser-equivalent URL parser. The accepted grammar is intentionally narrow and should be tested on the pinned Python version. This reduces ambiguity; it does not prove all downstream consumers would interpret the value identically.

## 5. Data flow from submission to assessment

```mermaid
sequenceDiagram
  participant U as User
  participant W as Flask route
  participant P as URL policy parser
  participant F as Feature and indicator services
  participant M as Local model artifact
  participant R as Risk composer
  participant T as Jinja template
  U->>W: Submit URL text
  W->>W: Enforce POST, content type, size limit
  W->>P: Validate and parse; no network call
  P-->>W: Parsed representation or safe validation error
  W->>F: Extract deterministic lexical features
  F-->>W: Feature vector + factual indicators
  W->>M: Predict using versioned local artifact
  M-->>W: Estimate + model metadata or unavailable
  W->>R: Combine separate evidence and estimate
  R-->>T: Structured result with uncertainty
  T-->>U: Escaped, inert result page
```

Invalid input stops before prediction. If the model cannot load, deterministic indicators may still be shown only if the UI clearly says model assessment is unavailable; it must not manufacture a risk category. No URL or query parameter is persisted by default.

## 6. Security boundaries and trust assumptions

### Boundaries

- **Untrusted input:** submitted URL is attacker-controlled. Validate structure, bound length, keep it inert, and escape at output.
- **Web/runtime boundary:** local Flask process receives browser input. Bind to `127.0.0.1` by default. Do not expose the development server to a LAN or public network.
- **Model artifact boundary:** artifact is generated locally by the trusted training process. Treat pickle/joblib artifacts as executable trusted content; never download/load an arbitrary artifact. Store model version, feature schema, training data fingerprint, and code version alongside it.
- **Dataset boundary:** raw datasets and derived files are untrusted and potentially license-restricted. Audit before ingest; keep out of Git by default; parse defensively; record hashes and provenance.
- **Browser boundary:** server output is untrusted until context-escaped. No active links to submissions; no unsafe DOM sinks.
- **Future network integrations:** explicitly out of MVP. A later reputation service means disclosure of submitted URLs to a third party and must be opt-in, documented, and separately threat-modeled.

### Assumptions and residual risks

- Local-first reduces transmission but does not protect against malware on the user's machine, browser extensions, backups, screenshots, or a user manually sharing the URL.
- A user can deliberately expose the development server by changing bind settings; the MVP is not hardened for multi-user or Internet deployment.
- URL-only ML misses page content, redirects, account context, domain age, and newly emerging tactics. False negatives remain possible; benign-looking output never means safe.
- Dataset source labels can be delayed, noisy, imbalanced, or biased by collection and sampling. Evaluation only supports claims about the defined dataset/split. PSL private-suffix handling may create separate groups for shared-hosting tenants; cross-domain campaign leakage is not controlled by eTLD+1 grouping.
- A bug in parser, template, dependency, or future feature can invalidate these controls. Security review must be repeated after changes that introduce network, persistence, export, or deployment behavior.

## 7. Dataset and ML evaluation plan

Dataset choice is **conditionally approved** for URL-only research, subject to attribution and outstanding human provenance review. The official UCI PhiUSIIL snapshot contains 235,795 rows, including 100,945 original label-0 phishing and 134,850 original label-1 legitimate rows. Exact deduplication removed 425 repeated URL rows, all same-label; broader Level 2/3 equivalences remain diagnostic. V1 is archived because its validation/test groups were all singletons and all 106 mixed-label domains fell in train. V2 was frozen after human approval: 235,370 rows, target-ratio shares within one percentage point, phishing shares within one point of overall prevalence, and zero group overlap. Its CSV is immutable; any change requires a new v3 with written justification. No training was authorized by the freeze action. It uses the renamed `group_key_sha256` for registrable domains, IPs, and hostname fallbacks. See [DATASET_AUDIT.md](DATASET_AUDIT.md), [provenance review](reports/DATASET_PROVENANCE_REVIEW.md), [duplicate policy](reports/DUPLICATE_AND_LABEL_POLICY.md), and [v1/v2 split measurements](reports/SPLIT_DESIGN.md). [UCI PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bwebsite%2Bdataset).

PhishTank remains a possible future positive-only external reference, not the primary dataset: the current terms page points to Cisco's EULA while the detailed legacy terms are archived. Tranco provides ranked domains, not verified-benign URLs, so do not combine it into the primary training set without a separate labeling protocol and terms audit. [PhishTank developer information](https://www.phishtank.org/developer_info.php), [current terms](https://phishtank.org/terms.php), [Tranco](https://tranco-list.eu/).

Required protocol:

- Persist label definitions, source, retrieved date, source terms, sampling method, class counts, and raw/processed hashes.
- Remove exact duplicate URLs before splitting; inspect normalized duplicates and repeated registrable domains. Avoid target leakage from source names, row order, timestamps, or labels encoded in filenames.
- Hold out registrable domains as groups for the primary test. Prefer `StratifiedGroupKFold` or equivalent where feasible; ensure all records from a group stay in one partition. Temporal test is additional and only valid when timestamps are trustworthy. [scikit-learn grouped cross-validation](https://scikit-learn.org/stable/modules/cross_validation.html)
- Do not use holdout for model or threshold selection. Report the split algorithm, random seed, group key, and sample counts.
- The frozen v2 manifest is never edited. Any change to the dataset snapshot, preprocessing, grouping, or assignments requires a new version (v3) with written justification, separate review, and a new freeze record.
- Compare LR and Random Forest first; add gradient boosting only if its dependency and performance value justify it. Use a single reproducible pipeline for preprocessing and estimator.
- Report precision, recall, F1, confusion matrix, PR-AUC, class prevalence, and false-negative/false-positive examples or categories (redacted safely). ROC-AUC may be reported as secondary context. State threshold selection logic.
- Investigate class imbalance through class counts, stratified/group-aware splitting, and validation-only threshold choice. Do not casually oversample before splitting; any resampling occurs only inside training folds.
- Explanations: show feature observations; if using attribution such as permutation importance, label global versus per-example interpretation correctly and test stability. Do not imply causal explanations.

## 8. Revised project folder structure

```text
LinkSentry/
├── app/
│   ├── __init__.py              # app factory; load configuration/model
│   ├── routes.py                # request boundary only
│   ├── services/
│   │   ├── url_policy.py        # validation, parsing, normalization
│   │   ├── features.py          # pure URL-text features
│   │   ├── indicators.py        # factual rule indicators
│   │   ├── predictor.py         # artifact adapter, no training
│   │   └── assessment.py        # score + evidence + caveats
│   ├── templates/
│   │   ├── base.html
│   │   ├── index.html
│   │   └── result.html
│   └── static/
│       └── style.css
├── linksentry_ml/
│   ├── dataset.py               # offline ingestion/audit
│   ├── splits.py                # dedup and grouped/time split manifests
│   ├── training.py              # candidate model pipeline
│   └── evaluation.py            # metrics and error analysis
├── scripts/
│   ├── audit_dataset.py
│   ├── create_split_manifest.py # v1 draft generator, retained for reproducibility
│   ├── create_split_manifest_v2.py # stratified size-aware v2 draft generator
│   ├── verify_frozen_split.py   # checksum and group-separation verifier
│   ├── prepare_data.py
│   ├── train_model.py
│   └── evaluate_model.py
├── data/
│   ├── raw/                     # ignored; manually acquired audited files
│   ├── processed/               # ignored; generated working data
│   └── splits/                  # candidate/frozen manifests with review status
│       └── frozen/              # immutable v2 artifact; new work uses a new version
├── models/                      # ignored generated trusted artifacts
├── reports/                     # generated local experiment reports
│   ├── DATASET_PROVENANCE_REVIEW.md
│   ├── DUPLICATE_AND_LABEL_POLICY.md
│   ├── SPLIT_DESIGN.md
│   └── FINAL_SPLIT_VERIFICATION.md
├── tests/
│   ├── test_url_policy.py
│   ├── test_features.py
│   ├── test_predictor.py
│   ├── test_routes.py
│   ├── test_split_manifest.py
│   ├── test_split_manifest_v2.py
│   └── test_frozen_split.py
├── docs/
│   └── research-protocol.md
├── ARCHITECTURE.md
├── README.md
├── requirements.txt             # pinned, minimal; one install path
└── .gitignore
```

No database, frontend framework, charting library, authentication, history, export, Docker, or API layer in MVP. Add only when deployment or user requirements justify the added surface.

## 9. Implementation milestones

1. **Windows environment and repository:** inspect installed Python/Git, create `.venv`, pinned minimal requirements, `.gitignore`, and PowerShell setup/run instructions.
2. **URL policy and deterministic features:** implement narrow input grammar and pure feature extraction; build edge-case tests for malformed URLs, IP literals, IPv6, punycode/IDNA, userinfo, control characters, ports, and encoding.
3. **Dataset audit (no training yet):** compare accessible candidates, inspect terms/provenance/labels/date fields; decide whether a defensible URL-only dataset can be assembled. Record go/no-go rationale.
4. **Reproducible preprocessing and splits:** label mapping, deduplication, domain grouping, frozen holdout, class counts, manifests and hashes.
5. **Baseline research:** LR/RF (then justified booster), grouped validation, class-imbalance analysis, threshold rationale, PR-AUC and false-negative review.
6. **Prediction/explanation service:** trusted artifact loading, feature schema check, score semantics, evidence mapping, safe unavailable state.
7. **Minimal Flask UI:** local-only form and result page, validation, Jinja escaping, safe headers/CSP, no history or network access.
8. **MVP review:** execute tests and manual review when requested, confirm no outbound URL requests, inspect logs/output handling, document empirical results and limits, then decide whether history/export is warranted.

## 10. MVP success criteria

The MVP is not complete until a reproducible run demonstrates: URL submission yields an offline result; malformed input is safely rejected; analysis makes no network request; rendered input is inert and escaped; there is no default raw-URL logging or storage; features and indicators map to documented evidence; a trusted model artifact is reproducible from audited data; grouped evaluation and required metrics/false-negative analysis are actually reported; score and uncertainty are clearly described; and Windows setup works from a clean environment.

This architecture lowers specific risks under the assumptions above. It does not establish that the application is secure against all attacks or that its predictions are reliable in real-world deployment.
## Artifact hash gate rule

Any project gate that requires a file hash must point to an artifact or metadata
file that stores the expected hash. A path or hash-derived filename alone is not
an expected checksum. Verification must recompute the hash from actual bytes and
compare it with the recorded value before downstream work proceeds.
