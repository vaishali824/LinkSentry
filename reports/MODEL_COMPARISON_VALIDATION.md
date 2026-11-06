# Baseline Model Comparison — TRAIN/VALIDATION only

The TEST feature rows were not loaded or scored. Test concentration below is derived only from the frozen manifest (group sizes and original-label counts). No final model is selected.

Feature table SHA-256: `a4b991b0b2042a25e6867e9c0e54628698b55e93854a0512a781bf8023bb6a3d`

## Runtime and sample counts

Python 3.14.2; scikit-learn 1.8.0; pandas 3.0.3; NumPy 2.4.4.
TRAIN: 165090 samples / 138394 groups. VALIDATION: 35161 samples / 29658 groups.

## Grouped TRAIN cross-validation and VALIDATION results

PR-AUC is average precision. Hyperparameter choice uses five-fold GroupKFold on TRAIN only. Validation thresholds were not tuned on validation.

| Candidate | Selected configuration | TRAIN grouped CV PR-AUC | Validation PR-AUC | ROC-AUC | Default 0.5 P/R/F1 | Default FN/FP | TRAIN-OOF threshold (OOF recall) | Validation P/R/F1 | FN/FP |
|---|---|---:|---:|---:|---|---|---:|---|---|
| majority_dummy | default | 0.428209 | 0.424760 | 0.500000 | 0.0000/0.0000/0.0000 | 14935/0 | 0.000000 (1.0000) | 0.4248/1.0000/0.5963 | 0/20226 |
| prior_only | default | 0.428209 | 0.424760 | 0.500000 | 0.0000/0.0000/0.0000 | 14935/0 | 0.428209 (1.0000) | 0.4248/1.0000/0.5963 | 0/20226 |
| logistic_regression | C=1.0 | 0.997349 | 0.996386 | 0.995338 | 0.9984/0.9794/0.9888 | 307/23 | 0.872347 (0.9500) | 0.9999/0.9326/0.9650 | 1007/2 |
| random_forest | trees=150,max_features=sqrt | 0.998534 | 0.997839 | 0.997136 | 0.9988/0.9907/0.9947 | 139/18 | 0.929596 (0.9505) | 1.0000/0.9112/0.9535 | 1326/0 |
| hist_gradient_boosting | max_iter=100,l2=0.0 | 0.998596 | 0.997831 | 0.997193 | 0.9994/0.9904/0.9949 | 143/9 | 0.999975 (0.9782) | 1.0000/0.9711/0.9853 | 432/0 |

### Validation confusion matrices

Matrix layout is `[[TN, FP], [FN, TP]]`; positive class is phishing.

| Candidate | Default threshold 0.5 | TRAIN-OOF threshold |
|---|---|---|
| majority_dummy | `[[20226, 0], [14935, 0]]` | `[[0, 20226], [0, 14935]]` |
| prior_only | `[[20226, 0], [14935, 0]]` | `[[0, 20226], [0, 14935]]` |
| logistic_regression | `[[20203, 23], [307, 14628]]` | `[[20224, 2], [1007, 13928]]` |
| random_forest | `[[20208, 18], [139, 14796]]` | `[[20226, 0], [1326, 13609]]` |
| hist_gradient_boosting | `[[20217, 9], [143, 14792]]` | `[[20226, 0], [432, 14503]]` |

## Investigation of unusually high scores

TRAIN grouped-CV PR-AUC exceeds 0.99 for the tuned LR, RF, and HGB candidates; best-candidate VALIDATION PR-AUC is 0.997831. This is unusually high and is flagged as a dataset-shortcut/provenance risk, not accepted as evidence of real-world performance.
The feature matrix is built only from URL-derived columns; sample IDs, URL hashes, group hashes, split names and labels are excluded. GroupKFold keeps each frozen domain group within one fold, and the frozen manifest verifier establishes zero train/validation group overlap. These checks reduce direct row/domain leakage but cannot rule out cross-domain campaigns, collection-frame artifacts or label-protocol shortcuts.
On validation, the two largest permutation drops were `path_length` (0.386757) and `scheme_is_https` (0.159158). Leave-one-feature-out refits changed PR-AUC by +0.000060 and +0.000067, respectively. Large permutation drops with near-zero omission changes indicate correlated/redundant signals; the configured single-feature carry flag is False. The earlier TRAIN-only threshold screen also showed `path_length` agreement 83.5726% and `scheme_is_https` agreement 78.4039%, below near-separation but consistent with strong dataset structure.
No leakage was confirmed in the implemented feature/ID/split boundary. Remaining source and campaign leakage risks prevent treating these unusually high scores as a trustworthy deployment estimate; human review is required before any model choice.


Every grid point

### majority_dummy

| Configuration | Fold PR-AUC | Mean |
|---|---|---:|
| default | 0.433551, 0.421528, 0.424163, 0.429675, 0.432128 | 0.428209 |

### prior_only

| Configuration | Fold PR-AUC | Mean |
|---|---|---:|
| default | 0.433551, 0.421528, 0.424163, 0.429675, 0.432128 | 0.428209 |

### logistic_regression

| Configuration | Fold PR-AUC | Mean |
|---|---|---:|
| C=0.1 | 0.996009, 0.995676, 0.996214, 0.994467, 0.981593 | 0.992792 |
| C=1.0 | 0.997684, 0.997311, 0.997539, 0.997402, 0.996810 | 0.997349 |

### random_forest

| Configuration | Fold PR-AUC | Mean |
|---|---|---:|
| trees=150,max_features=sqrt | 0.998762, 0.998476, 0.998300, 0.998430, 0.998701 | 0.998534 |
| trees=150,max_features=0.7 | 0.998143, 0.998080, 0.998124, 0.997849, 0.998260 | 0.998091 |

### hist_gradient_boosting

| Configuration | Fold PR-AUC | Mean |
|---|---|---:|
| max_iter=100,l2=0.0 | 0.998847, 0.998598, 0.998309, 0.998487, 0.998737 | 0.998596 |
| max_iter=150,l2=1.0 | 0.998805, 0.998698, 0.998339, 0.998487, 0.998645 | 0.998595 |

## Group-bootstrap uncertainty

| Candidate | Validation PR-AUC 95% CI | Recall 95% CI | Valid replicates |
|---|---|---|---:|
| majority_dummy | — | — | — |
| prior_only | — | — | — |
| logistic_regression | — | — | — |
| random_forest | — | — | — |
| hist_gradient_boosting | [0.9971859136778201, 0.9983874901036733] | [0.966185572696436, 0.9753257251330215] | 1000 |

Group-bootstrap intervals are computed for the candidate with the highest TRAIN grouped-CV PR-AUC only, matching the requested best-model slice and uncertainty reporting scope.

## Validation slices (best by grouped TRAIN CV)

Counts and precision/recall are shown at both 0.5 and the TRAIN-OOF recall-target threshold.

| Slice | N | Phishing | Legitimate | P/R at 0.5 | P/R at TRAIN threshold |
|---|---:|---:|---:|---|---|
| singleton_domain | 28533 | 8812 | 19721 | 0.9992035498919103/0.9965955515206536 | 1.0/0.9782115297321834 |
| multi_url_domain | 6628 | 6123 | 505 | 0.9996673320026613/0.9815449942838478 | 1.0/0.9608035276825085 |
| mixed_label_domain_url | 43 | 27 | 16 | 1.0/1.0 | 1.0/1.0 |
| ip_host_url | 65 | 65 | 0 | 1.0/1.0 | 1.0/1.0 |
| punycode_url | 18 | 18 | 0 | 1.0/0.9444444444444444 | 1.0/0.9444444444444444 |
| url_length_q1 | 9012 | 2698 | 6314 | 0.9992531740104555/0.9918458117123795 | 1.0/0.9773906597479615 |
| url_length_q2 | 11235 | 3461 | 7774 | 0.9997070026369763/0.985842242126553 | 1.0/0.9820861022825773 |
| url_length_q3 | 7150 | 2163 | 4987 | 0.9995305164319249/0.9842810910772076 | 1.0/0.9731853906611189 |
| url_length_q4 | 7764 | 6613 | 1151 | 0.9992401215805471/0.9942537426281567 | 1.0/0.9620444578859821 |

## Shortcut check

Permutation importance is validation PR-AUC drop under feature permutation (5 repeats). Leave-one-feature-out models refit on TRAIN and are evaluated on VALIDATION. These are diagnostics, not causal explanations.

| Feature | Permutation PR-AUC drop | Leave-one-out PR-AUC | Change vs full |
|---|---:|---:|---:|
| path_length | 0.386757 | 0.997891 | 0.000060 |
| scheme_is_https | 0.159158 | 0.997898 | 0.000067 |
| subdomain_count | 0.001725 | 0.997744 | -0.000087 |
| url_length | 0.000980 | 0.997855 | 0.000024 |
| digit_count | 0.000978 | 0.997466 | -0.000365 |
| dot_count | 0.000460 | — | — |
| host_shannon_entropy | 0.000347 | — | — |
| url_shannon_entropy | 0.000173 | — | — |
| hyphen_count | 0.000131 | — | — |
| tld_in_suspicious_snapshot | 0.000089 | — | — |

Single-feature carry flag (top feature omission loses at least 0.05 PR-AUC): **False**.

## Concentration (manifest only)

Group identifiers are SHA-256 pseudonyms. No test feature rows or predictions were used.

### train

| Rank | Hashed group ID | Samples | Split share | Phishing (label 0) | Legitimate (label 1) | >2% |
|---:|---|---:|---:|---:|---:|---|
| 1 | `a8dcbbbd5c167f320ac22db4583af6cc57b7e4b6edbdc591066c232c56ba4c8d` | 3079 | 1.8650% | 3079 | 0 | No |
| 2 | `0037d037dcd30ec4c3ae5622658a4eca5e198c272fc1d7f7e64af5ba22fbc266` | 1552 | 0.9401% | 1552 | 0 | No |
| 3 | `a9b698e5606d7f44165993238c3ff084b2078e8d4d198c9076dfd424bd6ab18b` | 782 | 0.4737% | 782 | 0 | No |
| 4 | `a642f4da84e12b045b210a7db550a4729ac76d390cdf0a9636d6db0b84a120c8` | 770 | 0.4664% | 770 | 0 | No |
| 5 | `a1ecd055f815b58ff4dad4d6bfc8f25ca7a8df5a9ddae7a583fd8b8b412398a9` | 552 | 0.3344% | 552 | 0 | No |
| 6 | `b7e5c98e306c10364e8f74c33de71fd9860e6facf54b38419bf21a14dd88e47f` | 468 | 0.2835% | 468 | 0 | No |
| 7 | `3305e9fb19c62dd2dabb4811f9444948457813d8efa2f26fdaab926ec809a2f2` | 427 | 0.2586% | 427 | 0 | No |
| 8 | `f5376390e679ae012dc81e88af2a4a3a4e2b6a3fb9f44ee9350095e9ba6bcc68` | 393 | 0.2381% | 393 | 0 | No |
| 9 | `713971e0e0b0bc4fbb48c0ce8719ede5d4a858565b85f1523108ee884d013d17` | 327 | 0.1981% | 327 | 0 | No |
| 10 | `dee5adf3e03c71165c84bde540f963901759c6ef5de35728ce24b4b56f10b047` | 304 | 0.1841% | 304 | 0 | No |

### validation

| Rank | Hashed group ID | Samples | Split share | Phishing (label 0) | Legitimate (label 1) | >2% |
|---:|---|---:|---:|---:|---:|---|
| 1 | `ab9a62a68a13a49595e76a845d5e02d9931b7372b0aeb4a0c63a4b32ed1e14eb` | 559 | 1.5898% | 559 | 0 | No |
| 2 | `2d279b21c06a388467ddccc3903fd42bd9b921c8b0801c99083ec671a37f9e83` | 359 | 1.0210% | 359 | 0 | No |
| 3 | `ce5a351317b346e11e183b8c5a1d3d046bb2c4d590a3171f554d5a85c6958bcc` | 198 | 0.5631% | 198 | 0 | No |
| 4 | `11f2cb2bdc70377c02468cbd6e7d07999766ea62f0f29c79adfd6e56f900ddc3` | 190 | 0.5404% | 190 | 0 | No |
| 5 | `20be6539891e37d68344a52698d642d27de3ee654e65d08046729788160facf9` | 176 | 0.5006% | 176 | 0 | No |
| 6 | `396e10d3d47d6625df38e63dd17c6ecda8bbe4766962952c96776c22ec4cd0db` | 166 | 0.4721% | 166 | 0 | No |
| 7 | `863824e1805d3e6ce7db809250fd4e1fe60d27399d52eebe1fd5416d06f952c6` | 146 | 0.4152% | 146 | 0 | No |
| 8 | `29a4c4f28f8d2f9bf2f5f71808cd3fa74b401ec0599b74c83b19fe0007e67db5` | 127 | 0.3612% | 127 | 0 | No |
| 9 | `05834864c4cb40d52fabbe62d7ab122b51a163c6abcfc24c4abc01b808177dad` | 126 | 0.3584% | 126 | 0 | No |
| 10 | `9739361743d49e9882635c3c0266e93cbe30fce3d9668005e4f032bde73f35ad` | 108 | 0.3072% | 108 | 0 | No |

### test

| Rank | Hashed group ID | Samples | Split share | Phishing (label 0) | Legitimate (label 1) | >2% |
|---:|---|---:|---:|---:|---:|---|
| 1 | `4bc3111e8ff7a29764d5467c4df071c0d409a0d35c40cff60feb8e1f7553e4e7` | 928 | 2.6424% | 928 | 0 | YES |
| 2 | `20ad0effc797af882eb3586d6f32e3bd46705376cb27a59cfcc7a5e4f638b75e` | 183 | 0.5211% | 183 | 0 | No |
| 3 | `8003f8bbae686e3967003dda604fdd43a36151efbb56d59de7254382845dc03b` | 172 | 0.4898% | 172 | 0 | No |
| 4 | `f6b8dbc9adefd3bba35718f37816e551c3898f746d1513b17a8c73d50a82c891` | 161 | 0.4584% | 161 | 0 | No |
| 5 | `c195bc5fabfed58bbfc693251e6bc792d8a02ba0129d265711fb0ca5eb44a4ca` | 139 | 0.3958% | 139 | 0 | No |
| 6 | `8a6e0b4b631ba18096d227620be04566458e07a62f77a9d79656cd0cadd52539` | 135 | 0.3844% | 135 | 0 | No |
| 7 | `acd5f6cc7e9048107211b8c5cc1060cfb0ef4961113f7877f92ef2c853b401e6` | 117 | 0.3332% | 117 | 0 | No |
| 8 | `71a53138f5cbd6cfaeb2f0e1e3f05cc56fa6a5e760a4d1da39886fe105455083` | 115 | 0.3275% | 115 | 0 | No |
| 9 | `b689bb35492f642d74c8968e089e1dc9a82aaa070b8b47a0c0b28bbc8cd8fc67` | 99 | 0.2819% | 99 | 0 | No |
| 10 | `314249730aa244fed8e6f9a1a69e31a22c9b16034c8bb1b4bfb29086b343b239` | 98 | 0.2791% | 98 | 0 | No |

## Reproduction

```powershell
py -m scripts.verify_frozen_split
py -m scripts.verify_feature_table
py -m scripts.baseline_model_comparison
py -m scripts.save_candidate_models
py -m pytest -q -v
```

The JSON sibling stores all measured values, per-fold grid scores, thresholds, sample IDs for validation errors, bootstrap intervals, and manifest-only concentration results.
