# Feature Table Descriptive and Shortcut Risk Report

Descriptive statistics only; this is not model evaluation. No model was trained. The single-feature diagnostic is selected and measured only on TRAIN: for each numeric feature, it finds one cut and assigns each side its majority label, then reports the fraction of training rows agreeing with those two majority labels. This is a dataset shortcut screen, not a validated classifier or generalization estimate.

Feature table: `data/processed/features_123e1a35.csv`
Feature table SHA-256: `a4b991b0b2042a25e6867e9c0e54628698b55e93854a0512a781bf8023bb6a3d` (recorded and verified against actual bytes; provenance in `data/processed/features_123e1a35.metadata.json`)
Rows: 235370

Internal label mapping: 1 = phishing, 0 = legitimate.

## Per-split missingness and label means

Boolean features are summarized as fractions (means); integer/float features as arithmetic means. Missing counts include pandas NaN values.

| Feature | Split | Missing/NaN | Mean phishing (label 1) | Mean legitimate (label 0) |
|---|---:|---:|---:|---:|
| `url_length` | train | 0 | 47.3887 | 27.2276 |
| `url_length` | validation | 0 | 43.871 | 27.2663 |
| `url_length` | test | 0 | 43.0377 | 27.1955 |
| `hostname_length` | train | 0 | 24.5834 | 19.2276 |
| `hostname_length` | validation | 0 | 23.6023 | 19.2663 |
| `hostname_length` | test | 0 | 24.6039 | 19.1955 |
| `path_length` | train | 0 | 9.07081 | 0 |
| `path_length` | validation | 0 | 8.4995 | 0 |
| `path_length` | test | 0 | 7.23019 | 0 |
| `query_length` | train | 0 | 5.75395 | 0 |
| `query_length` | validation | 0 | 4.09508 | 0 |
| `query_length` | test | 0 | 3.60569 | 0 |
| `dot_count` | train | 0 | 2.38083 | 2.16104 |
| `dot_count` | validation | 0 | 2.3469 | 2.16489 |
| `dot_count` | test | 0 | 2.44225 | 2.16132 |
| `hyphen_count` | train | 0 | 0.720114 | 0.0837633 |
| `hyphen_count` | validation | 0 | 0.674389 | 0.0839019 |
| `hyphen_count` | test | 0 | 0.668547 | 0.0798932 |
| `digit_count` | train | 0 | 4.46538 | 0.0514953 |
| `digit_count` | validation | 0 | 3.82725 | 0.048848 |
| `digit_count` | test | 0 | 4.23402 | 0.0481535 |
| `subdomain_count` | train | 0 | 0.820435 | 1.02942 |
| `subdomain_count` | validation | 0 | 0.779846 | 1.03036 |
| `subdomain_count` | test | 0 | 0.945407 | 1.02887 |
| `at_sign_count` | train | 0 | 0.0157441 | 0 |
| `at_sign_count` | validation | 0 | 0.031001 | 0 |
| `at_sign_count` | test | 0 | 0.0100725 | 0 |
| `double_slash_count` | train | 0 | 1.01494 | 1 |
| `double_slash_count` | validation | 0 | 1.00951 | 1 |
| `double_slash_count` | test | 0 | 1.0045 | 1 |
| `percent_sign_count` | train | 0 | 0.0596664 | 0 |
| `percent_sign_count` | validation | 0 | 0.0467359 | 0 |
| `percent_sign_count` | test | 0 | 0.0662772 | 0 |
| `equals_count` | train | 0 | 0.162859 | 0 |
| `equals_count` | validation | 0 | 0.123736 | 0 |
| `equals_count` | test | 0 | 0.10462 | 0 |
| `ampersand_count` | train | 0 | 0.10083 | 0 |
| `ampersand_count` | validation | 0 | 0.055842 | 0 |
| `ampersand_count` | test | 0 | 0.0370669 | 0 |
| `question_mark_count` | train | 0 | 0.07633 | 0 |
| `question_mark_count` | validation | 0 | 0.0584533 | 0 |
| `question_mark_count` | test | 0 | 0.0448563 | 0 |
| `underscore_count` | train | 0 | 0.0885378 | 0 |
| `underscore_count` | validation | 0 | 0.0595246 | 0 |
| `underscore_count` | test | 0 | 0.0720521 | 0 |
| `host_is_ip` | train | 0 | 0.00705869 | 0 |
| `host_is_ip` | validation | 0 | 0.00435219 | 0 |
| `host_is_ip` | test | 0 | 0.00282031 | 0 |
| `host_is_ipv4` | train | 0 | 0.00705869 | 0 |
| `host_is_ipv4` | validation | 0 | 0.00435219 | 0 |
| `host_is_ipv4` | test | 0 | 0.00282031 | 0 |
| `host_is_ipv6` | train | 0 | 0 | 0 |
| `host_is_ipv6` | validation | 0 | 0 | 0 |
| `host_is_ipv6` | test | 0 | 0 | 0 |
| `host_is_noncanonical_ip_like` | train | 0 | 0 | 0 |
| `host_is_noncanonical_ip_like` | validation | 0 | 0 | 0 |
| `host_is_noncanonical_ip_like` | test | 0 | 0 | 0 |
| `host_ip_decimal_form` | train | 0 | 0 | 0 |
| `host_ip_decimal_form` | validation | 0 | 0 | 0 |
| `host_ip_decimal_form` | test | 0 | 0 | 0 |
| `host_ip_hex_form` | train | 0 | 0 | 0 |
| `host_ip_hex_form` | validation | 0 | 0 | 0 |
| `host_ip_hex_form` | test | 0 | 0 | 0 |
| `host_ip_octal_form` | train | 0 | 0 | 0 |
| `host_ip_octal_form` | validation | 0 | 0 | 0 |
| `host_ip_octal_form` | test | 0 | 0 | 0 |
| `host_has_punycode` | train | 0 | 0.00154188 | 0 |
| `host_has_punycode` | validation | 0 | 0.00120522 | 0 |
| `host_has_punycode` | test | 0 | 0.0016116 | 0 |
| `host_has_non_ascii` | train | 0 | 0 | 0 |
| `host_has_non_ascii` | validation | 0 | 0 | 0 |
| `host_has_non_ascii` | test | 0 | 0 | 0 |
| `scheme_is_https` | train | 0 | 0.504336 | 1 |
| `scheme_is_https` | validation | 0 | 0.477402 | 1 |
| `scheme_is_https` | test | 0 | 0.40975 | 1 |
| `percent_escape_count` | train | 0 | 0.0596664 | 0 |
| `percent_escape_count` | validation | 0 | 0.0467359 | 0 |
| `percent_escape_count` | test | 0 | 0.0662772 | 0 |
| `percent_encoding_ratio` | train | 0 | 0.000278704 | 0 |
| `percent_encoding_ratio` | validation | 0 | 0.000171501 | 0 |
| `percent_encoding_ratio` | test | 0 | 0.000203309 | 0 |
| `malformed_percent_escape_count` | train | 0 | 0 | 0 |
| `malformed_percent_escape_count` | validation | 0 | 0 | 0 |
| `malformed_percent_escape_count` | test | 0 | 0 | 0 |
| `query_parameter_count` | train | 0 | 0.163722 | 0 |
| `query_parameter_count` | validation | 0 | 0.104118 | 0 |
| `query_parameter_count` | test | 0 | 0.0762826 | 0 |
| `host_shannon_entropy` | train | 0 | 3.60436 | 3.37526 |
| `host_shannon_entropy` | validation | 0 | 3.55687 | 3.379 |
| `host_shannon_entropy` | test | 0 | 3.61789 | 3.3739 |
| `url_shannon_entropy` | train | 0 | 4.12145 | 3.8522 |
| `url_shannon_entropy` | validation | 0 | 4.07024 | 3.8548 |
| `url_shannon_entropy` | test | 0 | 4.06237 | 3.85198 |
| `non_default_port_present` | train | 0 | 0.000198039 | 0 |
| `non_default_port_present` | validation | 0 | 6.69568e-05 | 0 |
| `non_default_port_present` | test | 0 | 6.71501e-05 | 0 |
| `userinfo_present` | train | 0 | 9.90197e-05 | 0 |
| `userinfo_present` | validation | 0 | 0 | 0 |
| `userinfo_present` | test | 0 | 0.00020145 | 0 |
| `tld_in_suspicious_snapshot` | train | 0 | 0.598885 | 0.677723 |
| `tld_in_suspicious_snapshot` | validation | 0 | 0.535855 | 0.674429 |
| `tld_in_suspicious_snapshot` | test | 0 | 0.632622 | 0.67845 |
| `brand_token_in_subdomain_or_path` | train | 0 | 0.00810547 | 0 |
| `brand_token_in_subdomain_or_path` | validation | 0 | 0.00535655 | 0 |
| `brand_token_in_subdomain_or_path` | test | 0 | 0.00470051 | 4.94389e-05 |
| `brand_token_in_registrable_domain` | train | 0 | 0.0139618 | 0.000127123 |
| `brand_token_in_registrable_domain` | validation | 0 | 0.00421828 | 9.88826e-05 |
| `brand_token_in_registrable_domain` | test | 0 | 0.00329036 | 0 |
| `brand_token_off_domain_count` | train | 0 | 0.00814791 | 0 |
| `brand_token_off_domain_count` | validation | 0 | 0.00535655 | 0 |
| `brand_token_off_domain_count` | test | 0 | 0.00483481 | 4.94389e-05 |
| `brand_token_registrable_domain_count` | train | 0 | 0.0140042 | 0.000127123 |
| `brand_token_registrable_domain_count` | validation | 0 | 0.00421828 | 9.88826e-05 |
| `brand_token_registrable_domain_count` | test | 0 | 0.00329036 | 0 |
| `parse_failed` | train | 0 | 0 | 0 |
| `parse_failed` | validation | 0 | 0 | 0 |
| `parse_failed` | test | 0 | 0 | 0 |

## TRAIN-only single-feature threshold screen

Near-separation flag threshold: at least 99% training agreement under the two-bin majority-label diagnostic. A flag may indicate a dataset shortcut or collection artifact; it is not evidence of useful held-out performance.

| Feature | Cut (left side x ≤ cut) | Diagnostic | TRAIN agreement | Shortcut risk |
|---|---:|---|---:|---|
| `url_length` | 35 | left_and_right_majority | 74.7604% | — |
| `hostname_length` | 26 | left_and_right_majority | 67.1731% | — |
| `path_length` | 0 | left_and_right_majority | 83.5726% | — |
| `query_length` | 0 | left_and_right_majority | 60.0055% | — |
| `dot_count` | 1 | left_and_right_majority | 61.3641% | — |
| `hyphen_count` | 0 | left_and_right_majority | 68.8473% | — |
| `digit_count` | 0 | left_and_right_majority | 76.4547% | — |
| `subdomain_count` | 0 | left_and_right_majority | 72.6071% | — |
| `at_sign_count` | 0 | left_and_right_majority | 57.8351% | — |
| `double_slash_count` | 1 | left_and_right_majority | 57.6455% | — |
| `percent_sign_count` | 0 | left_and_right_majority | 57.6055% | — |
| `equals_count` | 0 | left_and_right_majority | 59.7577% | — |
| `ampersand_count` | 0 | left_and_right_majority | 58.5596% | — |
| `question_mark_count` | 0 | left_and_right_majority | 60.0309% | — |
| `underscore_count` | 0 | left_and_right_majority | 58.8624% | — |
| `host_is_ip` | 0 | left_and_right_majority | 57.4814% | — |
| `host_is_ipv4` | 0 | left_and_right_majority | 57.4814% | — |
| `host_is_ipv6` | — | constant_or_missing | — | — |
| `host_is_noncanonical_ip_like` | — | constant_or_missing | — | — |
| `host_ip_decimal_form` | — | constant_or_missing | — | — |
| `host_ip_hex_form` | — | constant_or_missing | — | — |
| `host_ip_octal_form` | — | constant_or_missing | — | — |
| `host_has_punycode` | 0 | left_and_right_majority | 57.2451% | — |
| `host_has_non_ascii` | — | constant_or_missing | — | — |
| `scheme_is_https` | 0 | left_and_right_majority | 78.4039% | — |
| `percent_escape_count` | 0 | left_and_right_majority | 57.6055% | — |
| `percent_encoding_ratio` | 0 | left_and_right_majority | 57.6055% | — |
| `malformed_percent_escape_count` | — | constant_or_missing | — | — |
| `query_parameter_count` | 0 | left_and_right_majority | 60.0055% | — |
| `host_shannon_entropy` | 3.7962176 | left_and_right_majority | 68.6232% | — |
| `url_shannon_entropy` | 4.1422952 | left_and_right_majority | 72.9087% | — |
| `non_default_port_present` | 0 | left_and_right_majority | 57.1876% | — |
| `userinfo_present` | 0 | left_and_right_majority | 57.1834% | — |
| `tld_in_suspicious_snapshot` | 0 | left_and_right_majority | 57.1791% | — |
| `brand_token_in_subdomain_or_path` | 0 | left_and_right_majority | 57.5262% | — |
| `brand_token_in_registrable_domain` | 0 | left_and_right_majority | 57.7697% | — |
| `brand_token_off_domain_count` | 0 | left_and_right_majority | 57.5262% | — |
| `brand_token_registrable_domain_count` | 0 | left_and_right_majority | 57.7697% | — |
| `parse_failed` | — | constant_or_missing | — | — |

## Interpretation limits

The threshold scan uses labels and feature values from TRAIN solely to identify suspiciously strong individual signals. It does not estimate model quality, does not use validation/test labels to choose a cut, and must not be reported as accuracy or predictive performance. Potential causes include label encoding, source-specific formatting, collection-time differences, duplicate/near-duplicate artifacts, or a genuinely strong lexical correlation. Review any flagged feature and dataset provenance before deciding whether to retain it.
