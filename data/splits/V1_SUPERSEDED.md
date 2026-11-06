# V1 Split Supersession Record

V1 (`candidate_domain_split_manifest_v1.csv`) is **SUPERSEDED** by the frozen v2 manifest. Its CSV bytes were preserved unchanged; SHA-256 remains `ad4f1b86bc0038c736c671742cadc6eb679afc0a6ce0c1138cdbec4e1ce1eb65`.

The supersession follows the measured v1 finding documented in `reports/SPLIT_DESIGN.md`: validation and test contained only singleton groups, and all 106 mixed-label domains were assigned to train. V1 is retained for reproducibility and historical comparison. Do not use it for future experiments when the v2 frozen split is intended.
