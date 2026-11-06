import pandas as pd
import pytest
import tempfile
from pathlib import Path

from scripts.audit_dataset import audit_dataframe, run_audit


def test_counts_duplicates_labels_and_mixed_domain():
    frame = pd.DataFrame({
        "URL": [
            "https://shop.example.com/a",
            "https://shop.example.com/a",
            " https://shop.example.com/a ",
            "https://xn--e1afmkfd.example.net/path",
            "http://192.0.2.1/login",
            "not a url",
            "",
            None,
        ],
        "label": [1, 1, 0, 0, 0, 1, 1, None],
        "ignored_feature": [7, 7, 7, 7, 7, 7, 7, 7],
    })
    result = audit_dataframe(frame)
    counts = result["counts"]
    assert counts["total_records"] == 8
    assert counts["original_phishing_label_0"] == 3
    assert counts["original_legitimate_label_1"] == 4
    assert counts["missing_urls"] == 1
    assert counts["empty_or_whitespace_urls"] == 1
    assert counts["missing_labels"] == 1
    assert counts["exact_duplicate_url_rows_after_first"] >= 1
    assert counts["unique_registrable_domains"] >= 2
    assert counts["registrable_domains_with_both_labels"] == 1
    assert result["audit_metadata"]["network_requests_made_for_url_values"] == 0
    assert result["cleaning_policy"]["invalid_rows_deleted_during_audit"] == 0
    assert set(result["domain_grouped_split_feasibility"]["split_counts"]) == {"train", "validation", "test"}


def test_unexpected_labels_and_required_column_validation():
    frame = pd.DataFrame({"URL": ["https://example.org"], "label": [2]})
    result = audit_dataframe(frame)
    assert result["counts"]["unexpected_label_rows"] == 1
    assert result["counts"]["original_phishing_label_0"] == 0
    assert result["counts"]["original_legitimate_label_1"] == 0
    with pytest.raises(ValueError, match="Missing required columns"):
        audit_dataframe(pd.DataFrame({"link": ["https://example.org"], "label": [1]}))


def test_parser_anomalies_are_counted_without_fetching():
    frame = pd.DataFrame({
        "URL": ["ftp://example.org/a", "https://user:pass@example.org", "https://exa mple.org", "https://example.org/%GG"],
        "label": [0, 0, 1, 1],
    })
    result = audit_dataframe(frame)
    anomalies = result["format_anomalies"]
    assert anomalies["unsupported_scheme"] == 1
    assert anomalies["userinfo"] == 1
    assert anomalies["embedded_whitespace"] == 1
    assert anomalies["malformed_percent_escape"] == 1
    assert result["audit_metadata"]["network_requests_made_for_url_values"] == 0


def test_run_audit_refuses_to_overwrite_input():
    with tempfile.TemporaryDirectory(prefix="linksentry-audit-test-", dir=Path.cwd()) as temp_dir:
        tmp_path = Path(temp_dir)
        source = tmp_path / "source.csv"
        source.write_text("URL,label\nhttps://example.com,1\n", encoding="utf-8")
        original = source.read_bytes()
        with pytest.raises(ValueError, match="Refusing to overwrite source"):
            run_audit(source, tmp_path / "report.md", tmp_path / "audit.json", source)
        assert source.read_bytes() == original
