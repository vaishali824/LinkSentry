# LinkSentry Shortcut and Surface-Format Dependence Analysis

## Pre-registration — written before Milestone 5A analyses

**Status:** hypotheses and decision criteria registered before new analysis. Do not revise these criteria after seeing results; any later change must be a separately dated amendment, not a replacement.

### H1 — reliance on path/query/scheme format features

Hypothesis: a large share of validation performance comes from path/query/scheme format features rather than host-based signals.

- **Support H1** if, for both frozen 4A configurations (HistGradientBoosting and LogisticRegression), a path/query-only or scheme/port/userinfo-only model achieves PR-AUC within 0.05 of the full-feature model, **and** the host-structure-only model is at least 0.10 PR-AUC below the full model. This pattern would show that format families can largely reproduce performance while host structure alone cannot.
- **Refute H1** if, for both configurations, host-structure-only PR-AUC is within 0.05 of full-feature PR-AUC, while both path/query-only and scheme/port/userinfo-only are at least 0.10 below full.
- **Otherwise:** inconclusive. These criteria describe dependence patterns, not causes or real-world generalization.

Family-ablation comparisons are fixed to the exact best 4A hyperparameters, without re-tuning. Grouped bootstrap confidence intervals use validation domain groups and the registered fixed seed.

### H2 — legitimate URL predictions flip under path-related format changes

Hypothesis: predictions on legitimate URLs flip toward phishing under T3–T5 path-related format perturbations.

- **Support H2** if at least two of T3, T4 and T5 increase the legitimate-label phishing-prediction rate at threshold 0.5 by at least 5 percentage points, and the group-bootstrap 95% interval for each qualifying rate change excludes zero in the positive direction.
- **Refute H2** if all three changes are within ±1 percentage point, every absolute mean score shift is below 0.01, and the bootstrap intervals include zero.
- **Otherwise:** inconclusive.

These are format perturbations that can change the real-world meaning of a URL. They measure sensitivity to surface form; they are not real-world evasion tests.

## Data boundary and fixed model protocol

Only the frozen TRAIN and VALIDATION feature rows are eligible for this analysis. Use the 4A sealed loader and the exact selected configurations recorded in `reports/model_results_validation.json`; do not tune or select thresholds using validation labels. The test feature rows remain sealed. Test split concentration, if repeated, may use only group sizes and original-label counts from the frozen manifest as previously authorized.

Feature families, metrics, transformations, and aggregation rules must be fixed before their results are calculated. Any raw-URL join must limit retained records and model inputs to validation sample IDs, reject any input ID assigned to test, and write no raw URL into committed reports or tables.





## Milestone 5A measured results

All model evaluations below use TRAIN/VALIDATION only; the TEST feature rows remain sealed. The concentration table is copied from the 4A manifest-only summary.

### Feature-family ablations

Each ablation uses the 4A selected LR and HGB settings without retuning. CIs use 200 group-bootstrap replicates with fixed seed 20261104 on validation groups.

| Model | Family / variant | PR-AUC (95% CI) | ROC-AUC (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 (95% CI) |
|---|---|---|---|---|---|---|
| hist_gradient_boosting | length:family_only | 0.982067 (0.976265, 0.985646) | 0.978442 (0.971413, 0.983336) | 0.991530 (0.989773, 0.993181) | 0.932775 (0.918928, 0.943658) | 0.961256 (0.953728, 0.967409) |
| hist_gradient_boosting | length:all_except_family | 0.997851 (0.997135, 0.998440) | 0.997294 (0.996511, 0.998036) | 0.999527 (0.999084, 0.999867) | 0.989622 (0.987224, 0.992150) | 0.994549 (0.993270, 0.995752) |
| hist_gradient_boosting | host_structure:family_only | 0.710049 (0.679601, 0.745433) | 0.745306 (0.718305, 0.772665) | 0.928711 (0.905410, 0.949012) | 0.507667 (0.455196, 0.560050) | 0.656479 (0.610307, 0.700370) |
| hist_gradient_boosting | host_structure:all_except_family | 0.997744 (0.997026, 0.998374) | 0.997043 (0.996144, 0.997894) | 0.999189 (0.998672, 0.999583) | 0.989421 (0.987037, 0.992004) | 0.994281 (0.992987, 0.995522) |
| hist_gradient_boosting | path_query:family_only | 0.767285 (0.733461, 0.800442) | 0.797723 (0.777332, 0.818030) | 1.000000 (1.000000, 1.000000) | 0.595447 (0.554664, 0.636060) | 0.746433 (0.713548, 0.777551) |
| hist_gradient_boosting | path_query:all_except_family | 0.997891 (0.997238, 0.998423) | 0.997376 (0.996614, 0.998070) | 0.997973 (0.997232, 0.998710) | 0.989086 (0.986764, 0.991331) | 0.993510 (0.992345, 0.994711) |
| hist_gradient_boosting | scheme_port_userinfo:family_only | 0.725379 (0.705893, 0.745906) | 0.761299 (0.737842, 0.781885) | 1.000000 (1.000000, 1.000000) | 0.522598 (0.475684, 0.563769) | 0.686456 (0.644696, 0.721038) |
| hist_gradient_boosting | scheme_port_userinfo:all_except_family | 0.997898 (0.997239, 0.998491) | 0.997349 (0.996611, 0.998087) | 0.997437 (0.996654, 0.998301) | 0.990090 (0.987569, 0.992456) | 0.993750 (0.992412, 0.995047) |
| hist_gradient_boosting | character_counts:family_only | 0.798873 (0.775739, 0.823257) | 0.808928 (0.794922, 0.824645) | 0.928463 (0.916969, 0.939839) | 0.572682 (0.540561, 0.611476) | 0.708411 (0.680625, 0.740808) |
| hist_gradient_boosting | character_counts:all_except_family | 0.997360 (0.996608, 0.998063) | 0.996551 (0.995590, 0.997422) | 0.999120 (0.998610, 0.999573) | 0.988751 (0.986044, 0.991157) | 0.993909 (0.992518, 0.995184) |
| hist_gradient_boosting | entropy:family_only | 0.827186 (0.800293, 0.856586) | 0.840677 (0.801445, 0.865398) | 0.844889 (0.829600, 0.863623) | 0.523000 (0.474080, 0.566696) | 0.646071 (0.604338, 0.684329) |
| hist_gradient_boosting | entropy:all_except_family | 0.997856 (0.997151, 0.998469) | 0.997309 (0.996519, 0.998100) | 0.999257 (0.998729, 0.999632) | 0.990760 (0.988489, 0.993018) | 0.994990 (0.993696, 0.996134) |
| hist_gradient_boosting | ip_punycode:family_only | 0.427957 (0.404086, 0.452798) | 0.502779 (0.500967, 0.505687) | 1.000000 (1.000000, 1.000000) | 0.005557 (0.001935, 0.011373) | 0.011053 (0.003862, 0.022491) |
| hist_gradient_boosting | ip_punycode:all_except_family | 0.997831 (0.997165, 0.998410) | 0.997193 (0.996335, 0.997950) | 0.999392 (0.998961, 0.999730) | 0.990425 (0.988218, 0.992772) | 0.994888 (0.993660, 0.996035) |
| hist_gradient_boosting | brand_tld:family_only | 0.471724 (0.434175, 0.512840) | 0.573050 (0.548825, 0.602455) | 0.986207 (0.969106, 1.000000) | 0.009575 (0.007374, 0.012132) | 0.018966 (0.014639, 0.023967) |
| hist_gradient_boosting | brand_tld:all_except_family | 0.997771 (0.997118, 0.998358) | 0.997137 (0.996318, 0.997888) | 0.999459 (0.998989, 0.999787) | 0.990291 (0.988102, 0.992510) | 0.994854 (0.993634, 0.996045) |
| logistic_regression | length:family_only | 0.747770 (0.719533, 0.777759) | 0.699290 (0.677816, 0.723594) | 0.731648 (0.707186, 0.762323) | 0.527218 (0.471872, 0.572178) | 0.612834 (0.570042, 0.651609) |
| logistic_regression | length:all_except_family | 0.996444 (0.995134, 0.997237) | 0.995496 (0.994047, 0.996540) | 0.998700 (0.997986, 0.999213) | 0.977569 (0.972191, 0.982260) | 0.988022 (0.985084, 0.990289) |
| logistic_regression | host_structure:family_only | 0.635438 (0.606538, 0.675866) | 0.643135 (0.613542, 0.681695) | 0.998453 (0.997150, 0.999356) | 0.388885 (0.346246, 0.452887) | 0.559753 (0.514148, 0.623066) |
| logistic_regression | host_structure:all_except_family | 0.996328 (0.995165, 0.997090) | 0.995582 (0.994429, 0.996413) | 0.998163 (0.997452, 0.998823) | 0.982056 (0.978353, 0.984801) | 0.990044 (0.987980, 0.991514) |
| logistic_regression | path_query:family_only | 0.767285 (0.733461, 0.800442) | 0.797723 (0.777332, 0.818030) | 1.000000 (1.000000, 1.000000) | 0.595447 (0.554664, 0.636060) | 0.746433 (0.713548, 0.777551) |
| logistic_regression | path_query:all_except_family | 0.993080 (0.989915, 0.995463) | 0.991887 (0.988777, 0.994311) | 0.992257 (0.990633, 0.993558) | 0.935253 (0.882510, 0.967357) | 0.962912 (0.933947, 0.979710) |
| logistic_regression | scheme_port_userinfo:family_only | 0.725379 (0.705893, 0.745906) | 0.761287 (0.737842, 0.781885) | 1.000000 (1.000000, 1.000000) | 0.522598 (0.475684, 0.563769) | 0.686456 (0.644696, 0.721038) |
| logistic_regression | scheme_port_userinfo:all_except_family | 0.946462 (0.936994, 0.956555) | 0.951472 (0.946436, 0.957314) | 0.955858 (0.948674, 0.962483) | 0.720589 (0.686468, 0.753255) | 0.821715 (0.797588, 0.844596) |
| logistic_regression | character_counts:family_only | 0.760518 (0.734172, 0.789623) | 0.765447 (0.747527, 0.783431) | 0.815227 (0.792873, 0.837194) | 0.592903 (0.559408, 0.631074) | 0.686514 (0.660181, 0.720150) |
| logistic_regression | character_counts:all_except_family | 0.995412 (0.993755, 0.996467) | 0.993978 (0.991982, 0.995358) | 1.000000 (1.000000, 1.000000) | 0.980248 (0.976415, 0.983495) | 0.990025 (0.988067, 0.991679) |
| logistic_regression | entropy:family_only | 0.704548 (0.671386, 0.738698) | 0.682496 (0.660455, 0.706894) | 0.589345 (0.559402, 0.619911) | 0.566656 (0.529946, 0.603558) | 0.577778 (0.550091, 0.608419) |
| logistic_regression | entropy:all_except_family | 0.996224 (0.994729, 0.997152) | 0.995009 (0.993171, 0.996336) | 0.998638 (0.997959, 0.999196) | 0.981721 (0.978135, 0.984455) | 0.990107 (0.988224, 0.991551) |
| logistic_regression | ip_punycode:family_only | 0.427957 (0.404086, 0.452798) | 0.502779 (0.500967, 0.505687) | 1.000000 (1.000000, 1.000000) | 0.005557 (0.001935, 0.011373) | 0.011053 (0.003862, 0.022491) |
| logistic_regression | ip_punycode:all_except_family | 0.996388 (0.994981, 0.997207) | 0.995355 (0.993781, 0.996487) | 0.998499 (0.997710, 0.999056) | 0.980047 (0.976194, 0.983941) | 0.989187 (0.987090, 0.991198) |
| logistic_regression | brand_tld:family_only | 0.471761 (0.434221, 0.512856) | 0.573050 (0.548825, 0.602456) | 0.515198 (0.464873, 0.564659) | 0.468698 (0.419010, 0.529016) | 0.490849 (0.442996, 0.546372) |
| logistic_regression | brand_tld:all_except_family | 0.996403 (0.995009, 0.997228) | 0.995395 (0.993876, 0.996505) | 0.998503 (0.997725, 0.999057) | 0.982591 (0.979250, 0.985299) | 0.990483 (0.988554, 0.991917) |

### Simple-rule baselines

Boolean rule polarity is selected on TRAIN only by choosing the Boolean value with greater phishing prevalence; validation labels do not choose the direction.

- `has_empty_path`: TRAIN-selected positive condition `False`; VALIDATION precision 1.000000, recall 0.595380, F1 0.746380.
- `scheme_is_https`: TRAIN-selected positive condition `False`; VALIDATION precision 1.000000, recall 0.522598, F1 0.686456.
- Depth-2 decision tree: VALIDATION precision 1.000000, recall 0.972949, F1 0.986289.

Tree rules (fit on TRAIN):

```text
|--- path_length <= 0.50
|   |--- scheme_is_https <= 0.50
|   |   |--- class: 1
|   |--- scheme_is_https >  0.50
|   |   |--- class: 0
|--- path_length >  0.50
|   |--- class: 1
```

### Format-artifact counts

Shares and median URL length are computed per split and internal label (1 = phishing, 0 = legitimate). `trailing_slash_only` means parsed path exactly `/`; `empty_path` means path exactly empty.

| Split | Label | N | Empty path | Slash-only path | Leading www | HTTPS | Query | Non-default port | Uppercase | Median URL length |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| train | phishing | 70693 | 0.383631 | 0.336582 | 0.396956 | 0.504336 | 0.066004 | 0.000198 | 0.000000 | 35.0 |
| train | legitimate | 94397 | 1.000000 | 0.000000 | 1.000000 | 1.000000 | 0.000000 | 0.000000 | 0.000000 | 27.0 |
| validation | phishing | 14935 | 0.404620 | 0.331905 | 0.410981 | 0.477402 | 0.052762 | 0.000067 | 0.000000 | 33.0 |
| validation | legitimate | 20226 | 1.000000 | 0.000000 | 1.000000 | 1.000000 | 0.000000 | 0.000000 | 0.000000 | 27.0 |

### Perturbation stress tests

FORMAT perturbations can change real-world URL meaning; these measure reliance on surface format, not real-world evasion.
Perturbations were scored with the fixed 4A LR and HGB artifacts, no refit. Rates are paired changes from baseline predictions at 0.5; intervals resample validation domain groups.

#### hist_gradient_boosting

| T | Label | Eligible N | Δ phishing rate (95% CI) | Mean score shift (95% CI) | Flip to phishing | Flip to legitimate |
|---|---|---:|---|---|---:|---:|
| T1 | phishing | 14935 | -0.330432 (-0.3723139166719114, -0.29008396534911707) | -0.328643 (-0.3698610573893018, -0.2896273893215573) | 143 | 5078 |
| T1 | legitimate | 20226 | 0.999555 (0.9992570734112636, 0.9998017827021816) | 0.993988 (0.993592713798049, 0.9943088842077309) | 20217 | 0 |
| T2 | phishing | 14870 | -0.001076 (-0.002965246270806009, 0.0007525746088980721) | -0.000693 (-0.0025723395496147676, 0.001022940900610268) | 84 | 100 |
| T2 | legitimate | 20226 | 0.946851 (0.9367001841054565, 0.9560848163080332) | 0.919810 (0.9105726661388953, 0.9283524020119834) | 19153 | 2 |
| T3 | phishing | 11000 | -0.077545 (-0.1826422358421315, -0.014551602392414103) | -0.081535 (-0.18463226817438108, -0.019493295471684543) | 143 | 996 |
| T3 | legitimate | 20226 | 0.999555 (0.9993056235826852, 0.9998507850563897) | 0.993988 (0.9936770483615461, 0.9943103337883881) | 20217 | 0 |
| T4 | phishing | 6043 | 0.023664 (0.0192854482582385, 0.030001651025373652) | 0.023800 (0.019409773748635725, 0.029566068803364157) | 143 | 0 |
| T4 | legitimate | 20226 | 0.999555 (0.9992575911129402, 0.9998020499956076) | 0.993988 (0.9936410662652755, 0.9942889733142714) | 20217 | 0 |
| T5 | phishing | 8893 | -0.188913 (-0.28152928368764535, -0.10323780610349954) | -0.195784 (-0.2876765473820173, -0.11289024293739573) | 0 | 1680 |
| T5 | legitimate | 0 | 0.000000 (None, None) | 0.000000 (None, None) | 0 | 0 |
| T6 | phishing | 14935 | 0.003415 (0.002244721713063039, 0.004642773121523346) | 0.003617 (0.0026518972774042947, 0.004666845822410039) | 51 | 0 |
| T6 | legitimate | 20226 | 0.075744 (0.07193215640393757, 0.0793047239699738) | 0.135151 (0.13216190723754032, 0.1380188659395222) | 1533 | 1 |

#### logistic_regression

| T | Label | Eligible N | Δ phishing rate (95% CI) | Mean score shift (95% CI) | Flip to phishing | Flip to legitimate |
|---|---|---:|---|---|---:|---:|
| T1 | phishing | 14935 | -0.343020 (-0.38902698598161467, -0.30029216881193593) | -0.326707 (-0.3755470473371865, -0.2755510809806188) | 307 | 5430 |
| T1 | legitimate | 20226 | 0.998863 (0.9983587510553571, 0.9992601479876526) | 0.976230 (0.9756246314173305, 0.9768077895253163) | 20203 | 0 |
| T2 | phishing | 14870 | -0.017956 (-0.03993715423494058, -0.004200653329042377) | -0.015275 (-0.02614889524363297, -0.007704112433417544) | 14 | 281 |
| T2 | legitimate | 20226 | 0.003313 (0.002591123429008934, 0.004232898077919996) | 0.035607 (0.03508107453647631, 0.036183189404326445) | 67 | 0 |
| T3 | phishing | 11000 | -0.139727 (-0.2253859083290574, -0.08961077277430686) | -0.122422 (-0.1882930798414051, -0.08275400623091554) | 203 | 1740 |
| T3 | legitimate | 20226 | 0.743845 (0.7361253483071044, 0.7518714579981552) | 0.594663 (0.5914109640720745, 0.5982330205301507) | 15045 | 0 |
| T4 | phishing | 6043 | 0.039384 (0.03368195237298555, 0.04702465498544869) | 0.038413 (0.03288578960236262, 0.04579301647544116) | 238 | 0 |
| T4 | legitimate | 20226 | 0.998863 (0.9984586889072399, 0.9993030204863351) | 0.976291 (0.9757300329817064, 0.9768455039661867) | 20203 | 0 |
| T5 | phishing | 8893 | -0.455977 (-0.5447032274028212, -0.37750459584195994) | -0.415221 (-0.4841381837644445, -0.3537935534320194) | 0 | 4055 |
| T5 | legitimate | 0 | 0.000000 (None, None) | 0.000000 (None, None) | 0 | 0 |
| T6 | phishing | 14935 | 0.020556 (0.016364490261402846, 0.025877519332298583) | 0.032815 (0.022978126583243944, 0.048922907257525954) | 307 | 0 |
| T6 | legitimate | 20226 | 0.998863 (0.9983684931163621, 0.9993035404373481) | 0.976246 (0.975764323591343, 0.9767287609598705) | 20203 | 0 |

### Errors at threshold 0.5

HGB false negatives (phishing, predicted legitimate) are compared with correctly classified phishing; false positives (legitimate, predicted phishing) are compared with correctly classified legitimate. The following are aggregate feature means; JSON also stores medians and hashed sample IDs. No raw URLs are included.

| Feature | FN phishing mean | Correct phishing mean | FP legitimate mean | Correct legitimate mean |
|---|---:|---:|---:|---:|
| url_length | 31.1608 | 43.9939 | 37 | 27.262 |
| hostname_length | 23.1608 | 23.6065 | 29 | 19.262 |
| subdomain_count | 1.06993 | 0.777042 | 1.11111 | 1.03032 |
| path_length | 0 | 8.58167 | 0 | 0 |
| query_length | 0 | 4.13467 | 0 | 0 |
| percent_escape_count | 0 | 0.0471877 | 0 | 0 |
| percent_encoding_ratio | 0 | 0.000173158 | 0 | 0 |
| malformed_percent_escape_count | 0 | 0 | 0 | 0 |
| query_parameter_count | 0 | 0.105124 | 0 | 0 |
| scheme_is_https | 1 | 0.47235 | 1 | 1 |
| non_default_port_present | 0 | 6.76041e-05 | 0 | 0 |
| userinfo_present | 0 | 0 | 0 | 0 |
| parse_failed | 0 | 0 | 0 | 0 |
| dot_count | 2.32867 | 2.34708 | 2.55556 | 2.16471 |
| hyphen_count | 0.335664 | 0.677664 | 0.222222 | 0.0838403 |
| digit_count | 0.41958 | 3.86019 | 1.33333 | 0.0482762 |
| at_sign_count | 0 | 0.0313007 | 0 | 0 |
| double_slash_count | 1 | 1.0096 | 1 | 1 |
| percent_sign_count | 0 | 0.0471877 | 0 | 0 |
| equals_count | 0 | 0.124932 | 0 | 0 |
| ampersand_count | 0 | 0.0563818 | 0 | 0 |
| question_mark_count | 0 | 0.0590184 | 0 | 0 |
| underscore_count | 0 | 0.0601001 | 0 | 0 |
| host_shannon_entropy | 3.55398 | 3.55689 | 3.712 | 3.37885 |
| url_shannon_entropy | 3.94357 | 4.07146 | 4.05789 | 3.85471 |
| host_is_ip | 0 | 0.00439427 | 0 | 0 |
| host_is_ipv4 | 0 | 0.00439427 | 0 | 0 |
| host_is_ipv6 | 0 | 0 | 0 | 0 |
| host_is_noncanonical_ip_like | 0 | 0 | 0 | 0 |
| host_ip_decimal_form | 0 | 0 | 0 | 0 |
| host_ip_hex_form | 0 | 0 | 0 | 0 |
| host_ip_octal_form | 0 | 0 | 0 | 0 |
| host_has_punycode | 0.00699301 | 0.00114927 | 0 | 0 |
| host_has_non_ascii | 0 | 0 | 0 | 0 |
| tld_in_suspicious_snapshot | 0.622378 | 0.535019 | 0.444444 | 0.674531 |
| brand_token_in_subdomain_or_path | 0 | 0.00540833 | 0 | 0 |
| brand_token_in_registrable_domain | 0.00699301 | 0.00419145 | 0 | 9.89266e-05 |
| brand_token_off_domain_count | 0 | 0.00540833 | 0 | 0 |
| brand_token_registrable_domain_count | 0.00699301 | 0.00419145 | 0 | 9.89266e-05 |

At 0.5: 143 false negatives and 9 false positives. Optional local URL sample command: `py -m scripts.sample_local_validation_errors`; it was not run and writes only under gitignored `data/local_only/`.

HGB VALIDATION score fraction >0.999: 41.605756%.

| Decile (low to high) | N | Mean score | Observed phishing share |
|---:|---:|---:|---:|
| 1 | 3517 | 0.000919 | 0.004265 |
| 2 | 3516 | 0.001981 | 0.002844 |
| 3 | 3516 | 0.002558 | 0.004835 |
| 4 | 3516 | 0.003027 | 0.002560 |
| 5 | 3516 | 0.004439 | 0.006542 |
| 6 | 3516 | 0.228180 | 0.226678 |
| 7 | 3516 | 0.999975 | 1.000000 |
| 8 | 3516 | 0.999975 | 1.000000 |
| 9 | 3516 | 0.999975 | 1.000000 |
| 10 | 3516 | 0.999975 | 1.000000 |

Scores are not calibrated probabilities. Deciles are stable rank-based bins; equal scores can straddle bins, so they describe validation ranking rather than distinct calibration intervals.
**Threshold policy:** use a threshold selected on grouped TRAIN out-of-fold scores against a stated recall/cost target; do not tune it on validation. The 4A HGB candidate's measured TRAIN-OOF recall-target threshold was 0.999975. Validate calibration and operating costs on a future independent, temporally appropriate set before operational use.

### 4A validation slices (re-included)

Metrics below are for the 4A best-by-grouped-CV HGB candidate. Counts and default/OOF-threshold precision and recall are preserved from the 4A JSON.

| Slice | N | Phishing | Legitimate | P/R at 0.5 | P/R at TRAIN OOF threshold |
|---|---:|---:|---:|---|---|
| singleton_domain | 28533 | 8812 | 19721 | 0.999204/0.996596 | 1.000000/0.978212 |
| multi_url_domain | 6628 | 6123 | 505 | 0.999667/0.981545 | 1.000000/0.960804 |
| mixed_label_domain_url | 43 | 27 | 16 | 1.000000/1.000000 | 1.000000/1.000000 |
| ip_host_url | 65 | 65 | 0 | 1.000000/1.000000 | 1.000000/1.000000 |
| punycode_url | 18 | 18 | 0 | 1.000000/0.944444 | 1.000000/0.944444 |
| url_length_q1 | 9012 | 2698 | 6314 | 0.999253/0.991846 | 1.000000/0.977391 |
| url_length_q2 | 11235 | 3461 | 7774 | 0.999707/0.985842 | 1.000000/0.982086 |
| url_length_q3 | 7150 | 2163 | 4987 | 0.999531/0.984281 | 1.000000/0.973185 |
| url_length_q4 | 7764 | 6613 | 1151 | 0.999240/0.994254 | 1.000000/0.962044 |

### Concentration (manifest only)

| Split | Rank | Hashed group ID | Samples | Split share | Phishing label 0 | Legitimate label 1 | >2% |
|---|---:|---|---:|---:|---:|---:|---|
| train | 1 | `a8dcbbbd5c167f320ac22db4583af6cc57b7e4b6edbdc591066c232c56ba4c8d` | 3079 | 1.8650% | 3079 | 0 | No |
| train | 2 | `0037d037dcd30ec4c3ae5622658a4eca5e198c272fc1d7f7e64af5ba22fbc266` | 1552 | 0.9401% | 1552 | 0 | No |
| train | 3 | `a9b698e5606d7f44165993238c3ff084b2078e8d4d198c9076dfd424bd6ab18b` | 782 | 0.4737% | 782 | 0 | No |
| train | 4 | `a642f4da84e12b045b210a7db550a4729ac76d390cdf0a9636d6db0b84a120c8` | 770 | 0.4664% | 770 | 0 | No |
| train | 5 | `a1ecd055f815b58ff4dad4d6bfc8f25ca7a8df5a9ddae7a583fd8b8b412398a9` | 552 | 0.3344% | 552 | 0 | No |
| train | 6 | `b7e5c98e306c10364e8f74c33de71fd9860e6facf54b38419bf21a14dd88e47f` | 468 | 0.2835% | 468 | 0 | No |
| train | 7 | `3305e9fb19c62dd2dabb4811f9444948457813d8efa2f26fdaab926ec809a2f2` | 427 | 0.2586% | 427 | 0 | No |
| train | 8 | `f5376390e679ae012dc81e88af2a4a3a4e2b6a3fb9f44ee9350095e9ba6bcc68` | 393 | 0.2381% | 393 | 0 | No |
| train | 9 | `713971e0e0b0bc4fbb48c0ce8719ede5d4a858565b85f1523108ee884d013d17` | 327 | 0.1981% | 327 | 0 | No |
| train | 10 | `dee5adf3e03c71165c84bde540f963901759c6ef5de35728ce24b4b56f10b047` | 304 | 0.1841% | 304 | 0 | No |
| validation | 1 | `ab9a62a68a13a49595e76a845d5e02d9931b7372b0aeb4a0c63a4b32ed1e14eb` | 559 | 1.5898% | 559 | 0 | No |
| validation | 2 | `2d279b21c06a388467ddccc3903fd42bd9b921c8b0801c99083ec671a37f9e83` | 359 | 1.0210% | 359 | 0 | No |
| validation | 3 | `ce5a351317b346e11e183b8c5a1d3d046bb2c4d590a3171f554d5a85c6958bcc` | 198 | 0.5631% | 198 | 0 | No |
| validation | 4 | `11f2cb2bdc70377c02468cbd6e7d07999766ea62f0f29c79adfd6e56f900ddc3` | 190 | 0.5404% | 190 | 0 | No |
| validation | 5 | `20be6539891e37d68344a52698d642d27de3ee654e65d08046729788160facf9` | 176 | 0.5006% | 176 | 0 | No |
| validation | 6 | `396e10d3d47d6625df38e63dd17c6ecda8bbe4766962952c96776c22ec4cd0db` | 166 | 0.4721% | 166 | 0 | No |
| validation | 7 | `863824e1805d3e6ce7db809250fd4e1fe60d27399d52eebe1fd5416d06f952c6` | 146 | 0.4152% | 146 | 0 | No |
| validation | 8 | `29a4c4f28f8d2f9bf2f5f71808cd3fa74b401ec0599b74c83b19fe0007e67db5` | 127 | 0.3612% | 127 | 0 | No |
| validation | 9 | `05834864c4cb40d52fabbe62d7ab122b51a163c6abcfc24c4abc01b808177dad` | 126 | 0.3584% | 126 | 0 | No |
| validation | 10 | `9739361743d49e9882635c3c0266e93cbe30fce3d9668005e4f032bde73f35ad` | 108 | 0.3072% | 108 | 0 | No |
| test | 1 | `4bc3111e8ff7a29764d5467c4df071c0d409a0d35c40cff60feb8e1f7553e4e7` | 928 | 2.6424% | 928 | 0 | YES |
| test | 2 | `20ad0effc797af882eb3586d6f32e3bd46705376cb27a59cfcc7a5e4f638b75e` | 183 | 0.5211% | 183 | 0 | No |
| test | 3 | `8003f8bbae686e3967003dda604fdd43a36151efbb56d59de7254382845dc03b` | 172 | 0.4898% | 172 | 0 | No |
| test | 4 | `f6b8dbc9adefd3bba35718f37816e551c3898f746d1513b17a8c73d50a82c891` | 161 | 0.4584% | 161 | 0 | No |
| test | 5 | `c195bc5fabfed58bbfc693251e6bc792d8a02ba0129d265711fb0ca5eb44a4ca` | 139 | 0.3958% | 139 | 0 | No |
| test | 6 | `8a6e0b4b631ba18096d227620be04566458e07a62f77a9d79656cd0cadd52539` | 135 | 0.3844% | 135 | 0 | No |
| test | 7 | `acd5f6cc7e9048107211b8c5cc1060cfb0ef4961113f7877f92ef2c853b401e6` | 117 | 0.3332% | 117 | 0 | No |
| test | 8 | `71a53138f5cbd6cfaeb2f0e1e3f05cc56fa6a5e760a4d1da39886fe105455083` | 115 | 0.3275% | 115 | 0 | No |
| test | 9 | `b689bb35492f642d74c8968e089e1dc9a82aaa070b8b47a0c0b28bbc8cd8fc67` | 99 | 0.2819% | 99 | 0 | No |
| test | 10 | `314249730aa244fed8e6f9a1a69e31a22c9b16034c8bb1b4bfb29086b343b239` | 98 | 0.2791% | 98 | 0 | No |

## Hypothesis interpretation against registered criteria

The support/refute/inconclusive criteria at the start of this report were written before these analyses and were not changed afterward.

**H1 — INCONCLUSIVE.** Full-feature VALIDATION PR-AUC was 0.997831 (HGB) and 0.996386 (LR). The registered support rule is not met: path/query-only PR-AUC is 0.767285 (HGB) and 0.767285 (LR), while scheme-only is 0.725379 and 0.725379; none is within 0.05 of its full-feature result. The refutation rule is also not met because host-structure-only PR-AUC is 0.710049 (HGB) and 0.635438 (LR), both more than 0.05 below full. Removing families mostly preserves performance, but that alone meets neither registered criterion. Descriptively, however, the depth-2 tree using path length and HTTPS achieved validation precision 1.000000 and recall 0.972949; the format audit found all legitimate URLs in both splits had empty paths, HTTPS, and leading `www.`. Those are strong format associations in this dataset; they do not change the preregistered H1 classification or establish their cause.
**H2 — SUPPORTED for both fixed 4A candidates.** For eligible legitimate-label validation URLs, HGB T3 increased the phishing-prediction rate by 0.999555 (95% group-bootstrap CI [0.9993056235826852, 0.9998507850563897]) and T4 by 0.999555 (CI [0.9992575911129402, 0.9998020499956076]); both exceed +0.05 with positive intervals. LR also met the criterion: T3 change 0.743845, T4 change 0.998863, with positive 95% intervals. T5 had no eligible legitimate-label rows because these validation URLs already consisted of scheme+host, so it provides no H2 evidence. These transformations can change URL meaning and do not demonstrate real-world evasion.
The experiments establish sensitivity to these tested surface forms on this dataset. They do not establish the cause of the source patterns, current URL safety, or expected future-traffic performance.
## Environment and reproduction

Pinned versions are recorded in `requirements.lock`. Imports and model execution were verified with Python 3.14.2. A fresh isolated venv install could not reach PyPI because DNS/network access was unavailable; a fresh venv using system site packages imported the exact pins. `pip check` reported three unrelated global OpenTelemetry conflicts: exporter-otlp-proto-grpc 1.44.0 requires exporter-otlp-proto-common 1.44.0, opentelemetry-proto 1.44.0, and opentelemetry-sdk ~=1.44.0; the environment has those at 1.45.0. These OpenTelemetry packages are not in the project lock.
```powershell
py -m scripts.verify_frozen_split
py -m scripts.verify_feature_table
py -m scripts.shortcut_surface_analysis
py -m pytest -q -v
```
