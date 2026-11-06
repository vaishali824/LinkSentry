"""Offline, reproducible quality audit for the UCI PhiUSIIL CSV.

This script never makes network requests and never opens submitted URLs.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.resources
import ipaddress
import json
import math
import platform
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

import pandas as pd
import tldextract

UCI_SOURCE_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip"
UCI_DATASET_URL = "https://archive.ics.uci.edu/dataset/967/phiusiil%2Bphishing%2Burl%2Bdataset"
UCI_DOI = "10.1016/j.cose.2023.103545"
EXPECTED_FILE = "PhiUSIIL_Phishing_URL_Dataset.csv"
LABEL_MAP = {0: "phishing", 1: "legitimate"}

# Disable tldextract's HTTP fetch. It uses the versioned PSL data bundled with
# this pinned package. The package version plus this offline policy are recorded.
_PSL_SNAPSHOT = importlib.resources.files("tldextract").joinpath(".tld_set_snapshot").read_bytes()
_PSL_SNAPSHOT_SHA256 = hashlib.sha256(_PSL_SNAPSHOT).hexdigest()
_PSL_VERSION = next((line.split(":", 1)[1].strip() for line in _PSL_SNAPSHOT.decode("utf-8").splitlines() if line.startswith("// VERSION:")), "unavailable")
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _split_url(raw: str) -> tuple[SplitResult | None, str | None, str | None]:
    """Parse a URL without network access; supports detecting missing schemes."""
    candidate = raw.strip()
    parse_input = candidate if "://" in candidate else f"//{candidate}"
    try:
        parts = urlsplit(parse_input)
        host = parts.hostname
        # Accessing .port performs validation and can raise ValueError.
        _ = parts.port
        return parts, host, None
    except (ValueError, UnicodeError) as exc:
        return None, None, type(exc).__name__


def _registrable_domain(host: str | None) -> str | None:
    if not host:
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    result = _EXTRACT(host.rstrip(".").lower())
    if not result.domain or not result.suffix:
        return None
    return f"{result.domain}.{result.suffix}"


def _normalized_url(raw: str, parts: SplitResult | None, host: str | None) -> str | None:
    """Conservative key for duplicate inspection; never used to rewrite source."""
    if parts is None or not host:
        return None
    scheme = parts.scheme.lower()
    if not scheme and "://" not in raw:
        scheme = "(missing)"
    normalized_host = host.lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        return None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = f"{normalized_host}:{port}" if port and not default_port else normalized_host
    path = parts.path or "/"
    # Preserve query ordering and fragment, because they may alter destination behavior.
    return f"{scheme}://{netloc}{path}" + (f"?{parts.query}" if parts.query else "") + (f"#{parts.fragment}" if parts.fragment else "")


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def _stratified_group_assignment(domain_counts: dict[str, Counter[int]]) -> dict[str, str]:
    """Deterministic greedy 70/15/15 assignment by whole registrable domain."""
    splits = ("train", "validation", "test")
    ratios = {"train": 0.70, "validation": 0.15, "test": 0.15}
    totals = Counter()
    for counts in domain_counts.values():
        totals.update(counts)
    goals = {s: {label: totals[label] * ratios[s] for label in (0, 1)} for s in splits}
    assigned = {s: Counter() for s in splits}
    group_samples = {s: 0 for s in splits}
    group_goals = {s: len(domain_counts) * ratios[s] for s in splits}
    output: dict[str, str] = {}
    # Larger groups first; tie-break by stable domain text.
    ordered = sorted(domain_counts, key=lambda d: (-sum(domain_counts[d].values()), d))
    for domain in ordered:
        counts = domain_counts[domain]
        def global_cost(candidate: str) -> tuple[float, str]:
            cost = 0.0
            for split in splits:
                for label in (0, 1):
                    value = assigned[split][label] + (counts[label] if split == candidate else 0)
                    cost += ((value - goals[split][label]) / max(totals[label], 1)) ** 2
                groups = group_samples[split] + (1 if split == candidate else 0)
                cost += 0.25 * ((groups - group_goals[split]) / max(len(domain_counts), 1)) ** 2
            return cost, split
        chosen = min(splits, key=global_cost)
        output[domain] = chosen
        assigned[chosen].update(counts)
        group_samples[chosen] += 1
    return output


def audit_dataframe(
    frame: pd.DataFrame,
    *,
    file_sha256: str = "synthetic",
    archive_sha256: str | None = None,
    download_date: str | None = None,
) -> dict[str, Any]:
    """Return audit data from a full source frame without mutating it."""
    required = {"URL", "label"}
    missing_columns = sorted(required - set(frame.columns))
    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    urls = frame["URL"]
    labels = frame["label"]
    url_missing = urls.isna()
    label_missing = labels.isna()
    url_text = urls.map(lambda value: "" if pd.isna(value) else str(value))
    label_numeric = pd.to_numeric(labels, errors="coerce")
    unexpected = label_numeric.notna() & ~label_numeric.isin([0, 1])
    blank = ~url_missing & url_text.str.strip().eq("")
    exact_duplicate_rows = int(url_text.duplicated(keep="first").sum())
    duplicate_groups = int(url_text[url_text.duplicated(keep=False)].nunique())
    complete_duplicate_rows = int(frame.duplicated(keep="first").sum())
    trimmed = url_text.str.strip()
    whitespace_only_duplicate_rows = 0
    for _, indices in trimmed.groupby(trimmed, dropna=False).groups.items():
        raw_values = url_text.loc[indices]
        if raw_values.nunique(dropna=False) > 1:
            whitespace_only_duplicate_rows += int((raw_values != raw_values.str.strip()).sum())

    details: list[dict[str, Any]] = []
    host_counts: Counter[str] = Counter()
    domain_label_counts: dict[str, Counter[int]] = defaultdict(Counter)
    grouped_label_counts: dict[str, Counter[int]] = defaultdict(Counter)
    hostname_by_row: list[str | None] = []
    domain_by_row: list[str | None] = []
    group_by_row: list[str | None] = []
    group_is_registrable: dict[str, bool] = {}
    normalized_values: list[str | None] = []
    schemes: Counter[str] = Counter()
    parsing_failures = 0
    ip_rows = punycode_rows = missing_scheme_rows = unusual_rows = 0
    format_counts: Counter[str] = Counter()
    for idx, raw in enumerate(url_text.tolist()):
        parts, host, parse_error = _split_url(raw) if raw.strip() else (None, None, "empty")
        label = label_numeric.iloc[idx]
        label_int = int(label) if pd.notna(label) and label in (0, 1) else None
        if parse_error:
            parsing_failures += 1
            format_counts[f"parse_error:{parse_error}"] += 1
        if not raw.strip():
            format_counts["empty_or_whitespace"] += 1
        if _CONTROL_RE.search(raw):
            format_counts["control_characters"] += 1
        if raw != raw.strip():
            format_counts["leading_or_trailing_whitespace"] += 1
        if any(ch.isspace() for ch in raw.strip()):
            format_counts["embedded_whitespace"] += 1
        if "\\" in raw:
            format_counts["backslash"] += 1
        if _PERCENT_RE.search(raw):
            format_counts["malformed_percent_escape"] += 1
        if parts is not None:
            scheme = parts.scheme.lower() or "(missing)"
            schemes[scheme] += 1
            if not parts.scheme:
                missing_scheme_rows += 1
                format_counts["missing_scheme"] += 1
            if parts.username is not None or parts.password is not None:
                format_counts["userinfo"] += 1
            if parts.fragment:
                format_counts["fragment_present"] += 1
            if scheme not in ("http", "https", "(missing)"):
                format_counts["unsupported_scheme"] += 1
        if not host:
            format_counts["missing_hostname"] += 1
        if host:
            host_l = host.lower().rstrip(".")
            host_counts[host_l] += 1
            try:
                ipaddress.ip_address(host_l.strip("[]"))
                ip_rows += 1
                format_counts["ip_literal_host"] += 1
            except ValueError:
                pass
            if any(label_part.startswith("xn--") for label_part in host_l.split(".")):
                punycode_rows += 1
                format_counts["punycode_host"] += 1
        domain = _registrable_domain(host)
        if domain:
            group_key = f"reg:{domain}"
            group_is_registrable[group_key] = True
        elif host:
            try:
                ipaddress.ip_address(host.strip("[]"))
                group_key = f"ip:{host.lower()}"
            except ValueError:
                group_key = f"host:{host.lower().rstrip('.')}"
            group_is_registrable[group_key] = False
        else:
            group_key = f"unparsed-row:{idx}"
            group_is_registrable[group_key] = False
        if domain:
            if label_int is not None:
                domain_label_counts[domain][label_int] += 1
        if label_int is not None:
            grouped_label_counts[group_key][label_int] += 1
        hostname_by_row.append(host.lower().rstrip(".") if host else None)
        domain_by_row.append(domain)
        group_by_row.append(group_key)
        normalized_values.append(_normalized_url(raw, parts, host))
        if parts is not None:
            try:
                parts.port
            except ValueError:
                format_counts["invalid_port"] += 1

        # Count URL-only feasibility stats without resolving or requesting anything.
        row_features = {
            "row": idx,
            "hostname": host.lower().rstrip(".") if host else None,
            "registrable_domain": domain,
            "normalized_url": normalized_values[-1],
            "parse_error": parse_error,
        }
        details.append(row_features)

    norm_series = pd.Series(normalized_values, dtype="string")
    normalized_duplicate_rows = int(norm_series.dropna().duplicated(keep="first").sum())
    # Distinct hostnames and registrable domains count only parseable DNS names.
    valid_domains = {domain for domain in domain_by_row if domain}
    mixed = {d: dict(domain_label_counts[d]) for d in domain_label_counts if len(domain_label_counts[d]) > 1}
    split_assignment = _stratified_group_assignment(grouped_label_counts)
    split_counts = {split: {"rows": 0, "domain_groups": 0, "registrable_domains": 0, "phishing": 0, "legitimate": 0} for split in ("train", "validation", "test")}
    for domain, split in split_assignment.items():
        split_counts[split]["domain_groups"] += 1
        split_counts[split]["registrable_domains"] += int(group_is_registrable[domain])
        split_counts[split]["phishing"] += grouped_label_counts[domain][0]
        split_counts[split]["legitimate"] += grouped_label_counts[domain][1]
        split_counts[split]["rows"] += sum(grouped_label_counts[domain].values())

    # Feature feasibility summary based on URL text only.
    feature_totals: Counter[str] = Counter()
    feature_row_counts: Counter[str] = Counter()
    entropy_values: list[float] = []
    for raw in url_text.tolist():
        parts, host, _ = _split_url(raw) if raw.strip() else (None, None, None)
        if parts is None:
            continue
        feature_totals["url_length"] += len(raw)
        feature_totals["hostname_length"] += len(host or "")
        feature_totals["dot_count"] += raw.count(".")
        feature_totals["hyphen_count"] += raw.count("-")
        feature_totals["https_rows"] += int(parts.scheme.lower() == "https")
        feature_totals["path_length"] += len(parts.path)
        feature_totals["query_parameter_count"] += len([p for p in parts.query.split("&") if p]) if parts.query else 0
        feature_totals["percent_escape_count"] += len(re.findall(r"%[0-9A-Fa-f]{2}", raw))
        feature_totals["suspicious_character_count"] += sum(raw.count(c) for c in "@%\\")
        for feature in ("url_length", "hostname_length", "dot_count", "hyphen_count", "https_rows", "path_length", "query_parameter_count", "percent_escape_count", "suspicious_character_count"):
            feature_row_counts[feature] += 1
        if host:
            ext = _EXTRACT(host.rstrip(".").lower())
            feature_totals["subdomain_count"] += len([part for part in ext.subdomain.split(".") if part])
            feature_row_counts["subdomain_count"] += 1
        else:
            feature_row_counts["subdomain_count"] += 1
        entropy_values.append(_entropy(raw))
    n_parsed = max(sum(1 for d in details if d["parse_error"] is None), 1)
    feature_feasibility = {
        "available_from_url_text": ["url_length", "hostname_length", "subdomain_count (after PSL extraction)", "dot_count", "hyphen_count", "IP-literal host", "scheme/HTTPS", "suspicious character counts", "path length", "query parameter count (syntactic '&' count)", "percent-encoding indicators", "punycode marker", "character entropy"],
        "not_reliably_available_from_url_text": ["domain age/reputation", "page title/content/HTML", "redirect behavior", "certificate validity", "DNS/WHOIS/hosting data", "whether a URL is currently live or benign"],
        "aggregate_means": {key: value / max(feature_row_counts[key], 1) for key, value in feature_totals.items()},
        "mean_url_entropy_bits_per_character": sum(entropy_values) / len(entropy_values) if entropy_values else None,
        "entropy_definition": "Shannon entropy of observed characters in the raw URL string; purely lexical and not a maliciousness probability.",
    }
    return {
        "audit_metadata": {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "pandas_version": pd.__version__,
            "tldextract_version": tldextract.__version__,
            "input_sha256": file_sha256,
            "archive_filename": "phiusiil_source.zip",
            "source_archive_url_basename": "phiusiil%2Bphishing%2Burl%2Bdataset.zip",
            "source_csv_member_filename": EXPECTED_FILE,
            "archive_sha256": archive_sha256,
            "download_date": download_date,
            "source_dataset": UCI_DATASET_URL,
            "source_download_url": UCI_SOURCE_URL,
            "dataset_doi": UCI_DOI,
            "public_suffix_parser": f"tldextract {tldextract.__version__}; bundled PSL snapshot { _PSL_VERSION }; SHA-256 {_PSL_SNAPSHOT_SHA256}; network fetching disabled; private suffixes included",
            "label_mapping": {"original_0": "phishing (internal 1)", "original_1": "legitimate (internal 0)"},
            "network_requests_made_for_url_values": 0,
        },
        "schema": {"row_count": int(len(frame)), "columns": list(frame.columns), "url_column": "URL", "label_column": "label", "required_columns_present": True},
        "counts": {
            "total_records": int(len(frame)),
            "original_phishing_label_0": int((label_numeric == 0).sum()),
            "original_legitimate_label_1": int((label_numeric == 1).sum()),
            "missing_urls": int(url_missing.sum()),
            "empty_or_whitespace_urls": int(blank.sum()),
            "missing_labels": int(label_missing.sum()),
            "unexpected_label_rows": int(unexpected.sum()),
            "exact_duplicate_url_rows_after_first": exact_duplicate_rows,
            "distinct_urls_in_duplicate_groups": duplicate_groups,
            "duplicate_complete_record_rows_after_first": complete_duplicate_rows,
            "whitespace_trim_duplicate_incremental_rows": whitespace_only_duplicate_rows,
            "potential_normalized_url_duplicate_rows_after_first": normalized_duplicate_rows,
            "unique_hostnames": len(set(h for h in hostname_by_row if h)),
            "unique_registrable_domains": len(valid_domains),
            "registrable_domains_with_both_labels": len(mixed),
            "url_parse_failures": parsing_failures,
            "ip_literal_url_rows": ip_rows,
            "punycode_hostname_rows": punycode_rows,
            "missing_scheme_rows": missing_scheme_rows,
        },
        "format_anomalies": dict(sorted(format_counts.items())),
        "scheme_counts": dict(sorted(schemes.items())),
        "mixed_label_domains": mixed,
        "domain_grouped_split_feasibility": {
            "method": "Deterministic greedy 70/15/15 assignment by whole registrable-domain group; IP literals are grouped by exact IP and hosts without a recognized registrable domain are grouped by exact hostname. Groups sorted by descending row count then stable key; global class/group-count deviation cost; not model training or performance evaluation.",
            "split_counts": split_counts,
            "group_overlap": False,
            "unassigned_rows": int(len(frame) - sum(values["rows"] for values in split_counts.values())),
            "mixed_label_domain_policy": "Keep the full registrable domain in one split; retain mixed-label rows and report conflicts; do not silently relabel or drop. IP/no-PSL host groups stay intact. Conduct sensitivity analysis later.",
        },
        "url_feature_feasibility": feature_feasibility,
        "cleaning_policy": {
            "raw_source_mutated": False,
            "working_columns": ["URL", "label"],
            "preserve_original_label": True,
            "internal_mapping": {"0": "phishing (1)", "1": "legitimate (0)"},
            "invalid_rows_deleted_during_audit": 0,
            "note": "Audit reports anomalies; it does not silently drop or relabel records. Any later analysis filtering requires a row-level reason manifest.",
        },
    }


def _markdown_report(audit: dict[str, Any], source_path: Path) -> str:
    c = audit["counts"]
    lines = [
        "# PhiUSIIL Dataset Quality Report", "",
        f"**Generated (UTC):** {audit['audit_metadata']['generated_utc']}  ",
        f"**Input file:** `{source_path.as_posix()}`  ",
        f"**SHA-256:** `{audit['audit_metadata']['input_sha256']}`  ",
        f"**Archive URL basename:** `{audit['audit_metadata']['source_archive_url_basename']}`; stored as `{audit['audit_metadata']['archive_filename']}`; SHA-256 `{audit['audit_metadata']['archive_sha256']}`; downloaded {audit['audit_metadata']['download_date']}  ",
        f"**Publisher CSV member filename:** `{audit['audit_metadata']['source_csv_member_filename']}`  ",
        f"**Source:** [UCI PhiUSIIL](<{UCI_DATASET_URL}>)  ",
        f"**DOI:** `{UCI_DOI}`  ",
        "**Network activity:** none for URL values; the audit is offline.", "",
        "## File and labels", "",
        f"- Records: **{c['total_records']:,}** (source labels 0/phishing: {c['original_phishing_label_0']:,}; 1/legitimate: {c['original_legitimate_label_1']:,}).",
        f"- Columns: {', '.join(audit['schema']['columns'])}.",
        "- Experimental working data is limited to `URL` and original `label`; all other columns are excluded.",
        "- Internal convention (explicit only): UCI 0 → phishing (1); UCI 1 → legitimate (0). Original label is preserved.", "",
        "## Row quality", "",
        "| Check | Count |", "|---|---:|",
    ]
    for key in ("missing_urls", "empty_or_whitespace_urls", "missing_labels", "unexpected_label_rows", "exact_duplicate_url_rows_after_first", "distinct_urls_in_duplicate_groups", "duplicate_complete_record_rows_after_first", "whitespace_trim_duplicate_incremental_rows", "potential_normalized_url_duplicate_rows_after_first", "unique_hostnames", "unique_registrable_domains", "registrable_domains_with_both_labels", "url_parse_failures", "ip_literal_url_rows", "punycode_hostname_rows", "missing_scheme_rows"):
        lines.append(f"| {key.replace('_', ' ')} | {c[key]:,} |")
    lines += ["", "## URL format anomalies", "", "| Type | Rows |", "|---|---:|"]
    for name, count in audit["format_anomalies"].items():
        lines.append(f"| {name} | {count:,} |")
    lines += ["", "## Registrable-domain conflicts", "", f"Mixed-label registrable domains: **{c['registrable_domains_with_both_labels']:,}**. The complete domain is assigned to one split; rows retain their original labels. Full values are in the JSON report and may contain sensitive URLs/domains, so treat local reports as sensitive.", "", "## Grouped split feasibility (not model evaluation)", "", audit["domain_grouped_split_feasibility"]["method"], "", f"Unassigned rows: {audit['domain_grouped_split_feasibility']['unassigned_rows']:,}.", "", "| Split | Rows | Domain groups | Registrable domains | Phishing (label 0) | Legitimate (label 1) |", "|---|---:|---:|---:|---:|---:|"]
    for split, values in audit["domain_grouped_split_feasibility"]["split_counts"].items():
        lines.append(f"| {split} | {values['rows']:,} | {values['domain_groups']:,} | {values['registrable_domains']:,} | {values['phishing']:,} | {values['legitimate']:,} |")
    lines += ["", "## URL-only feature feasibility", "", "Available: " + ", ".join(audit["url_feature_feasibility"]["available_from_url_text"]) + ".", "", "Aggregate feature means (parseable URLs):", "", "| Feature | Mean |", "|---|---:|"]
    for feature, value in audit["url_feature_feasibility"]["aggregate_means"].items():
        lines.append(f"| {feature} | {value:.6f} |")
    lines += ["", "Not reliably available without external lookup or visiting: " + ", ".join(audit["url_feature_feasibility"]["not_reliably_available_from_url_text"]) + ".", "", f"Mean lexical entropy: {audit['url_feature_feasibility']['mean_url_entropy_bits_per_character']!r} bits/character. This is descriptive only.", "", "## Limitations and disposition", "", "This inspection establishes file-level properties only. It does not validate ground-truth labels, establish current threat status, or measure model performance. Malformed and unusual rows are counted, not silently removed. See `DATASET_AUDIT.md` for provenance, license, methodology, and approval gates.", ""]
    return "\n".join(lines)


def run_audit(
    csv_path: Path,
    report_path: Path,
    json_path: Path,
    working_csv: Path | None = None,
    archive_path: Path | None = None,
    download_date: str | None = None,
) -> dict[str, Any]:
    if not csv_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {csv_path}")
    protected_inputs = {csv_path.resolve()}
    if archive_path and archive_path.is_file():
        protected_inputs.add(archive_path.resolve())
    for output_path in (report_path, json_path, working_csv):
        if output_path is not None and output_path.resolve() in protected_inputs:
            raise ValueError(f"Refusing to overwrite source dataset/archive: {output_path}")
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    frame = pd.read_csv(csv_path, low_memory=False)
    archive_digest = hashlib.sha256(archive_path.read_bytes()).hexdigest() if archive_path and archive_path.is_file() else None
    audit = audit_dataframe(frame, file_sha256=digest, archive_sha256=archive_digest, download_date=download_date)
    if working_csv is not None:
        working_csv.parent.mkdir(parents=True, exist_ok=True)
        frame.loc[:, ["URL", "label"]].to_csv(working_csv, index=False, encoding="utf-8")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(_markdown_report(audit, csv_path), encoding="utf-8")
    json_path.write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return audit


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=Path("data/raw") / EXPECTED_FILE)
    parser.add_argument("--report", type=Path, default=Path("reports/dataset_quality_report.md"))
    parser.add_argument("--json", type=Path, default=Path("reports/dataset_quality_summary.json"))
    parser.add_argument("--working-csv", type=Path, default=Path("data/processed/phiusiil_url_label.csv"))
    parser.add_argument("--archive", type=Path, default=Path("data/raw/phiusiil_source.zip"))
    parser.add_argument("--download-date", default="2026-11-04", help="Original acquisition date (ISO 8601 date).")
    args = parser.parse_args()
    try:
        audit = run_audit(args.csv, args.report, args.json, args.working_csv, args.archive, args.download_date)
    except Exception as exc:  # fail closed with concise diagnostic
        print(f"Dataset audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(audit["counts"], indent=2))
    print(f"Markdown report: {args.report}\nJSON summary: {args.json}\nTwo-column working data: {args.working_csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
