# LinkSentry Research Question — Draft

## Reframed question

How much do URL-only lexical features distinguish phishing from legitimate URLs in the PhiUSIIL-derived dataset when domains are separated between training and validation, and how much of the observed discrimination remains when URL formatting signals are removed and only normalized host-derived signals remain?

## Claims supported by the current evidence

- In this dataset's validation split, the predeclared HTTPS/empty-path/empty-query slice contains 403 phishing URLs and 20,226 legitimate URLs. The 4A Logistic Regression recall at 0.5 was 0.409, versus 0.979 overall; HistGradientBoosting recall was 0.645, versus 0.990 overall. Under the preregistered 0.20 recall-gap criterion, H3 is **SUPPORTED** for both fixed 4A candidates. The slice omits a leading-`www.` constraint because no such feature is present in the frozen feature schema.
- N1 retains moderate validation discrimination after removing scheme, userinfo, port, path, query and fragment: PR-AUC 0.809 (Logistic Regression), 0.834 (Random Forest), and 0.844 (HistGradientBoosting), against a no-skill PR-AUC of 0.425. These results show that host-derived properties and dataset composition continue to distinguish the labels in this split.
- At the 0.5 threshold, N1 default recall ranged from 0.565 to 0.625 for those three fitted models. The TRAIN-OOF thresholds targeting recall near 0.95 raised validation recall to approximately 0.94–0.95, with validation precision about 0.452–0.470. These are threshold-transfer observations, not validation-selected operating points.

## Claims not supported

- The experiment does not show that a URL is safe or malicious with certainty, or that the measured scores generalize to live traffic, another collection source, or a later time period.
- N1 does not show that remaining host features are causal phishing indicators. Host popularity, source collection procedures, label definitions, dataset time period and class composition can explain part of the observed separation.
- Format perturbations and the format-matched slice are not real-world evasion tests. Rewriting a URL can change the resource or server behavior.
- The current slice analysis does not enforce leading `www.` because the frozen feature table lacks that feature. It is therefore only a partial match to the requested format conditions.

## Limitations and next research steps

The frozen test set has not been accessed in this milestone. The validation evidence is exploratory and does not choose a final model. Dataset labels and collection methodology may introduce bias; concept drift is not measured. Domain grouping does not prevent cross-domain campaign leakage, while private-suffix and shared-hosting boundaries may split related campaigns or combine unrelated sites. N1 intentionally collapses distinct URLs on one host and drops URL components that can carry legitimate or malicious signals. Future work should use independently sourced and temporally separated data, adjudicate label quality, retain strict domain/campaign separation where feasible, and pre-register a new evaluation before opening the sealed test split.
