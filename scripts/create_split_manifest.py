"""Create a hashed, URL-free draft domain split manifest.

This utility never visits URLs. It preserves the source CSV and writes only
hashes, labels, and split metadata to the candidate manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.resources
import ipaddress
import json
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import SplitResult, unquote_to_bytes, urlsplit

import pandas as pd
import tldextract

from scripts.audit_dataset import UCI_DATASET_URL, UCI_DOI, _EXTRACT

DEFAULT_SEED = 20261104
DATASET_VERSION = "uci-phiusiil-967-2026-11-04"
PREPROCESSING_VERSION = "url-only-dedup-domain-split-v1"
PSL_BYTES = importlib.resources.files("tldextract").joinpath(".tld_set_snapshot").read_bytes()
PSL_SHA256 = hashlib.sha256(PSL_BYTES).hexdigest()
PSL_VERSION = next((line.split(":", 1)[1].strip() for line in PSL_BYTES.decode().splitlines() if line.startswith("// VERSION:")), "unknown")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
PERCENT_RE = re.compile(r"%([0-9a-fA-F]{2})")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def parse_host(raw: str) -> tuple[SplitResult | None, str | None, str | None]:
    if raw != raw.strip() or any(ch.isspace() for ch in raw):
        return None, None, "whitespace"
    candidate = raw
    parsed_input = candidate if "://" in candidate else f"//{candidate}"
    try:
        parts = urlsplit(parsed_input)
        host = parts.hostname
        _ = parts.port
        return parts, host, None
    except (ValueError, UnicodeError) as exc:
        return None, None, type(exc).__name__


def group_for_url(raw: str) -> tuple[str | None, str, str | None]:
    parts, host, error = parse_host(raw)
    if error or not host:
        return None, "unparseable", error or "missing-host"
    normalized_host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(normalized_host.strip("[]"))
        return f"ip:{ip.compressed}", "ip-literal", None
    except ValueError:
        extracted = _EXTRACT(normalized_host)
        if extracted.domain and extracted.suffix:
            return f"reg:{extracted.domain}.{extracted.suffix}", "registrable-domain", None
        return f"host:{normalized_host}", "hostname-fallback-no-psl", None


def _authority(parts: SplitResult, host: str, scheme: str) -> str | None:
    try:
        port = parts.port
    except ValueError:
        return None
    # Preserve trailing-dot distinctions in URL canonical diagnostics; the
    # split grouping function separately applies a host-root normalization.
    host_text = host.lower()
    if ":" in host_text and not host_text.startswith("["):
        host_text = f"[{host_text}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default:
        return f"{host_text}:{port}"
    # An explicit empty port delimiter is not the same lexical form as an
    # omitted port; preserve it rather than broadening canonical equivalence.
    raw_authority = parts.netloc.rsplit("@", 1)[-1]
    explicit_empty_port = raw_authority.endswith(":") and port is None
    return f"{host_text}:" if explicit_empty_port else host_text


def level2_key(raw: str) -> str | None:
    """Scheme/hostname case and default-port equivalence only; preserve path/query/fragment."""
    parts, host, error = parse_host(raw)
    if error or parts is None or not host:
        return None
    scheme = parts.scheme.lower()
    authority = _authority(parts, host, scheme)
    if authority is None:
        return None
    # Preserve userinfo exactly; it is not part of the host comparison.
    if parts.username is not None:
        userinfo = parts.netloc.rsplit("@", 1)[0]
        authority = f"{userinfo}@{authority}"
    before_fragment, fragment_sep, _ = raw.partition("#")
    has_query_delimiter = "?" in before_fragment
    result = f"{scheme}://{authority}{parts.path}"
    if has_query_delimiter:
        result += f"?{parts.query}"
    if fragment_sep:
        result += f"#{parts.fragment}"
    return result


def _normalize_unreserved(path_or_query: str) -> str:
    def replace(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in UNRESERVED else f"%{match.group(1).upper()}"
    return PERCENT_RE.sub(replace, path_or_query)


def level3_key(raw: str) -> str | None:
    """Aggressive diagnostic key; never used for automatic deduplication."""
    parts, host, error = parse_host(raw)
    if error or parts is None or not host:
        return None
    scheme = parts.scheme.lower()
    authority = _authority(parts, host, scheme)
    if authority is None:
        return None
    path = _normalize_unreserved(parts.path)
    if path != "/":
        path = path.rstrip("/") or "/"
    query_items = parts.query.split("&") if parts.query else []
    query = "&".join(sorted(_normalize_unreserved(item) for item in query_items))
    # Diagnostic transformation drops fragments, sorts query components,
    # strips trailing slashes, and decodes percent-encoded unreserved chars.
    return f"{scheme}://{authority}{path}?{query}"


def duplicate_analysis(frame: pd.DataFrame) -> dict:
    work = frame.loc[:, ["URL", "label"]].copy()
    work["URL"] = work["URL"].astype("string")
    work["label_num"] = pd.to_numeric(work["label"], errors="coerce")
    if work["URL"].isna().any() or work["label_num"].isna().any() or not work["label_num"].isin([0, 1]).all():
        raise ValueError("Missing URL/label or unexpected label; resolve source integrity before manifest generation.")

    exact_groups = work.groupby("URL", sort=False, dropna=False)
    exact_group_records = []
    exact_counts = Counter()
    for raw, group in exact_groups:
        labels = sorted(set(int(v) for v in group["label_num"]))
        if len(group) > 1:
            action = "retain_first_same_label" if len(labels) == 1 else "quarantine_conflicting_labels"
            exact_counts[action + "_groups"] += 1
            exact_counts[action + "_rows"] += len(group) if action.startswith("quarantine") else len(group) - 1
            exact_group_records.append({
                "url_sha256": sha256_text(str(raw)),
                "row_indices": [int(i) for i in group.index],
                "row_count": int(len(group)),
                "original_labels": labels,
                "action": action,
            })

    normalized_results = {}
    for name, key_fn in (("level2", level2_key), ("level3", level3_key)):
        keys = work["URL"].map(key_fn)
        grouped: dict[str, list[int]] = defaultdict(list)
        for idx, key in keys.items():
            if key is not None:
                grouped[key].append(int(idx))
        candidate_groups = []
        conflict_groups = 0
        candidate_rows = 0
        raw_variants = 0
        for key, indices in grouped.items():
            if len(indices) <= 1:
                continue
            labels = sorted(set(int(v) for v in work.loc[indices, "label_num"]))
            distinct_raw = int(work.loc[indices, "URL"].nunique(dropna=False))
            candidate_rows += len(indices) - 1
            raw_variants += max(0, distinct_raw - 1)
            conflict_groups += int(len(labels) > 1)
            candidate_groups.append({
                "normalized_key_sha256": sha256_text(key),
                "url_sha256s": sorted({sha256_text(str(v)) for v in work.loc[indices, "URL"]}),
                "row_indices": indices,
                "row_count": len(indices),
                "distinct_raw_url_count": distinct_raw,
                "labels": labels,
            })
        normalized_results[name] = {
            "collision_groups": len(candidate_groups),
            "rows_beyond_one_per_group": candidate_rows,
            "distinct_raw_url_variants_beyond_one": raw_variants,
            "mixed_label_collision_groups": conflict_groups,
            "groups": candidate_groups,
        }

    exact_url_label_groups = work.groupby("URL")["label_num"].nunique()
    exact_conflict_urls = set(exact_url_label_groups[exact_url_label_groups > 1].index.astype(str))
    same_label_urls = set(exact_url_label_groups[exact_url_label_groups == 1].index.astype(str))
    # Stable policy: retain first source row for same-label exact URL duplicates;
    # exclude every row for exact URL conflicts. No normalized deduplication.
    first_rows = work.reset_index(names="source_row_index").drop_duplicates("URL", keep="first")
    retained = first_rows[~first_rows["URL"].isin(exact_conflict_urls)].copy()
    return {
        "exact": {
            "duplicate_groups": int(sum(v > 1 for v in work.groupby("URL", sort=False).size())),
            "duplicate_rows_beyond_first": int(work["URL"].duplicated(keep="first").sum()),
            "same_label_duplicate_groups": exact_counts["retain_first_same_label_groups"],
            "same_label_duplicate_rows_removed": exact_counts["retain_first_same_label_rows"],
            "conflicting_duplicate_groups": exact_counts["quarantine_conflicting_labels_groups"],
            "conflicting_duplicate_rows_quarantined": exact_counts["quarantine_conflicting_labels_rows"],
            "details": exact_group_records,
        },
        "normalized": normalized_results,
        "retained": retained,
        "exact_conflict_urls": exact_conflict_urls,
        "same_label_urls": same_label_urls,
    }


def _normalization_breakdown(frame: pd.DataFrame, normalized: dict) -> dict:
    """Summarize which URL components differ inside diagnostic collision groups."""
    breakdown = {
        "level2_distinct_raw_groups": 0,
        "level2_scheme_case_groups": 0,
        "level2_hostname_case_groups": 0,
        "level2_default_port_groups": 0,
        "level2_empty_query_delimiter_groups": 0,
        "level2_empty_fragment_delimiter_groups": 0,
        "level2_other_groups": 0,
        "level3_distinct_raw_groups": 0,
        "level3_fragment_variation_groups": 0,
        "level3_path_variation_groups": 0,
        "level3_trailing_slash_only_groups": 0,
        "level3_query_variation_groups": 0,
        "level3_query_order_only_groups": 0,
        "level3_percent_unreserved_equivalence_groups": 0,
        "level3_scheme_case_groups": 0,
        "level3_hostname_case_groups": 0,
        "level3_default_port_groups": 0,
        "level3_query_delimiter_presence_groups": 0,
        "level3_combined_or_other_groups": 0,
    }
    source_urls = frame["URL"].astype(str)
    for entry in normalized["level2"]["groups"]:
        raw_values = list(dict.fromkeys(source_urls.iloc[entry["row_indices"]].tolist()))
        if len(raw_values) <= 1:
            continue
        breakdown["level2_distinct_raw_groups"] += 1
        parsed = [parse_host(v) for v in raw_values]
        parts = [p for p, _, err in parsed if p is not None and err is None]
        flags = []
        raw_schemes = {v.split("://", 1)[0] for v in raw_values if "://" in v}
        raw_hosts = set()
        for p in parts:
            authority = p.netloc.rsplit("@", 1)[-1]
            if authority.startswith("[") and "]" in authority:
                raw_host = authority[: authority.index("]") + 1]
            else:
                raw_host = authority.rsplit(":", 1)[0] if p.port is not None else authority
            raw_hosts.add(raw_host)
        if len(raw_schemes) > 1:
            breakdown["level2_scheme_case_groups"] += 1
            flags.append("scheme_case")
        if len(raw_hosts) > 1:
            breakdown["level2_hostname_case_groups"] += 1
            flags.append("hostname_case")
        if len({p.port for p in parts}) > 1:
            breakdown["level2_default_port_groups"] += 1
            flags.append("default_port")
        before_fragment = [v.partition("#")[0] for v in raw_values]
        if len({"?" in v for v in before_fragment}) > 1:
            breakdown["level2_empty_query_delimiter_groups"] += 1
            flags.append("empty_query_delimiter")
        if len({"#" in v for v in raw_values}) > 1:
            breakdown["level2_empty_fragment_delimiter_groups"] += 1
            flags.append("empty_fragment_delimiter")
        if not flags:
            breakdown["level2_other_groups"] += 1

    for entry in normalized["level3"]["groups"]:
        raw_values = list(dict.fromkeys(source_urls.iloc[entry["row_indices"]].tolist()))
        if len(raw_values) <= 1:
            continue
        breakdown["level3_distinct_raw_groups"] += 1
        parsed = [parse_host(v) for v in raw_values]
        parts = [p for p, _, err in parsed if p is not None and err is None]
        if len(parts) != len(raw_values):
            breakdown["level3_combined_or_other_groups"] += 1
            continue
        flags = []
        raw_schemes = {v.split("://", 1)[0] for v in raw_values if "://" in v}
        raw_hosts = set()
        for p in parts:
            authority = p.netloc.rsplit("@", 1)[-1]
            if authority.startswith("[") and "]" in authority:
                raw_hosts.add(authority[: authority.index("]") + 1])
            else:
                raw_hosts.add(authority.rsplit(":", 1)[0] if p.port is not None else authority)
        if len(raw_schemes) > 1:
            breakdown["level3_scheme_case_groups"] += 1
            flags.append("scheme_case")
        if len(raw_hosts) > 1:
            breakdown["level3_hostname_case_groups"] += 1
            flags.append("hostname_case")
        if len({p.port for p in parts}) > 1:
            breakdown["level3_default_port_groups"] += 1
            flags.append("default_port")
        paths = {p.path for p in parts}
        queries = {p.query for p in parts}
        before_fragments = [v.partition("#")[0] for v in raw_values]
        if len({"?" in v for v in before_fragments}) > 1:
            breakdown["level3_query_delimiter_presence_groups"] += 1
            flags.append("query_delimiter_presence")
        if len({p.fragment for p in parts}) > 1:
            breakdown["level3_fragment_variation_groups"] += 1
            flags.append("fragment")
        if len(paths) > 1:
            breakdown["level3_path_variation_groups"] += 1
            trimmed_paths = {path.rstrip("/") or "/" for path in paths}
            if len(trimmed_paths) == 1:
                breakdown["level3_trailing_slash_only_groups"] += 1
                flags.append("trailing_slash")
        if len(queries) > 1:
            breakdown["level3_query_variation_groups"] += 1
            sorted_queries = {"&".join(sorted(query.split("&"))) for query in queries}
            if len(sorted_queries) == 1:
                breakdown["level3_query_order_only_groups"] += 1
                flags.append("query_order")
        percent_forms = {
            (_normalize_unreserved(p.path), _normalize_unreserved(p.query))
            for p in parts
        }
        raw_path_query = {(p.path, p.query) for p in parts}
        if len(raw_path_query) > 1 and len(percent_forms) == 1:
            breakdown["level3_percent_unreserved_equivalence_groups"] += 1
            flags.append("percent_unreserved")
        if not flags or len(flags) > 1:
            breakdown["level3_combined_or_other_groups"] += 1
    return breakdown


def _group_split(group_counts: dict[str, Counter[int]], seed: int) -> dict[str, str]:
    ratios = {"train": 0.70, "validation": 0.15, "test": 0.15}
    names = tuple(ratios)
    totals = Counter()
    for counts in group_counts.values():
        totals.update(counts)
    total_rows = sum(totals.values())
    goals = {s: {label: totals[label] * ratios[s] for label in (0, 1)} for s in names}
    row_goals = {s: total_rows * ratios[s] for s in names}
    assigned = {s: Counter() for s in names}
    row_count = Counter()
    rng = random.Random(seed)
    tie = {group: rng.random() for group in sorted(group_counts)}
    ordered = sorted(group_counts, key=lambda g: (-sum(group_counts[g].values()), tie[g], g))
    assignment: dict[str, str] = {}
    for group in ordered:
        counts = group_counts[group]
        def cost(candidate: str) -> tuple[float, str]:
            score = 0.0
            for split in names:
                for label in (0, 1):
                    current = assigned[split][label] + (counts[label] if split == candidate else 0)
                    score += ((current - goals[split][label]) / max(totals[label], 1)) ** 2
                current_rows = row_count[split] + (sum(counts.values()) if split == candidate else 0)
                score += 0.35 * ((current_rows - row_goals[split]) / max(total_rows, 1)) ** 2
            return score, candidate
        split = min(names, key=cost)
        assignment[group] = split
        assigned[split].update(counts)
        row_count[split] += sum(counts.values())
    return assignment


def create_manifest(csv_path: Path, manifest_path: Path, metadata_path: Path, seed: int = DEFAULT_SEED) -> dict:
    dataset_hash = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    frame = pd.read_csv(csv_path, usecols=["URL", "label"], low_memory=False)
    duplicate = duplicate_analysis(frame)
    normalization_breakdown = _normalization_breakdown(frame, duplicate["normalized"])
    retained = duplicate["retained"]
    retained["label"] = retained["label_num"].astype(int)
    retained["internal_phishing_label"] = retained["label"].map({0: 1, 1: 0}).astype(int)

    group_keys, group_types, parse_errors = [], [], []
    for raw in retained["URL"].astype(str):
        group, group_type, error = group_for_url(raw)
        group_keys.append(group)
        group_types.append(group_type)
        parse_errors.append(error)
    retained["group_key"] = group_keys
    retained["group_type"] = group_types
    retained["group_error"] = parse_errors
    group_type_by_hash = {sha256_text(str(group)): str(group_type) for group, group_type in zip(group_keys, group_types) if pd.notna(group)}

    # Any missing/unparseable group is explicitly quarantined rather than assigned.
    grouped: dict[str, Counter[int]] = defaultdict(Counter)
    for row in retained.itertuples(index=False):
        if pd.notna(row.group_key):
            grouped[str(row.group_key)][int(row.label)] += 1
    assignment = _group_split(grouped, seed)

    manifest_rows = []
    quarantine_rows = []
    for row in retained.itertuples(index=False):
        raw = str(row.URL)
        url_hash = sha256_text(raw)
        sample_id = sha256_text(f"{dataset_hash}:{int(row.source_row_index)}:{url_hash}")
        group_key = str(row.group_key) if pd.notna(row.group_key) else None
        split = assignment.get(group_key) if group_key else None
        record = {
            "sample_id": sample_id,
            "url_sha256": url_hash,
            "original_label": int(row.label),
            "internal_phishing_label": int(row.internal_phishing_label),
            "registrable_domain_group_sha256": sha256_text(group_key) if group_key else "",
            "assigned_split": split or "quarantined_unparseable_group",
            "dataset_version": DATASET_VERSION,
            "split_seed": seed,
        }
        if split is None:
            quarantine_rows.append(record)
        else:
            manifest_rows.append(record)

    manifest_columns = ["sample_id", "url_sha256", "original_label", "internal_phishing_label", "registrable_domain_group_sha256", "assigned_split", "dataset_version", "split_seed"]
    manifest = pd.DataFrame(manifest_rows, columns=manifest_columns).sort_values("sample_id", kind="stable")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    manifest.to_csv(manifest_path, index=False, lineterminator="\n", encoding="utf-8")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    split_stats = {}
    split_group_sets = {}
    for split in ("train", "validation", "test"):
        subset = manifest[manifest["assigned_split"] == split]
        group_hashes = set(subset["registrable_domain_group_sha256"])
        split_stats[split] = {
            "samples": int(len(subset)),
            "domain_groups": len(group_hashes),
            "registrable_domain_groups": int(sum(group_type_by_hash.get(str(g)) == "registrable-domain" for g in group_hashes)),
            "ip_groups": int(sum(group_type_by_hash.get(str(g)) == "ip-literal" for g in group_hashes)),
            "hostname_fallback_groups": int(sum(group_type_by_hash.get(str(g)) == "hostname-fallback-no-psl" for g in group_hashes)),
            "original_label_0_phishing": int((subset["original_label"] == 0).sum()),
            "original_label_1_legitimate": int((subset["original_label"] == 1).sum()),
        }
        split_group_sets[split] = set(subset["registrable_domain_group_sha256"])
    overlaps = {
        "train_validation": len(split_group_sets["train"] & split_group_sets["validation"]),
        "train_test": len(split_group_sets["train"] & split_group_sets["test"]),
        "validation_test": len(split_group_sets["validation"] & split_group_sets["test"]),
    }
    duplicate_summary = {k: v for k, v in duplicate["exact"].items() if k != "details"}
    duplicate_summary["level2"] = {k: v for k, v in duplicate["normalized"]["level2"].items() if k != "groups"}
    duplicate_summary["level3_diagnostic_only"] = {k: v for k, v in duplicate["normalized"]["level3"].items() if k != "groups"}
    mixed_label_group_count = 0
    for group, counts in grouped.items():
        if counts[0] and counts[1]:
            mixed_label_group_count += 1
    metadata = {
        "status": "DRAFT — NOT APPROVED FOR TRAINING",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_version": DATASET_VERSION,
        "source": UCI_DATASET_URL,
        "dataset_doi": UCI_DOI,
        "dataset_sha256": dataset_hash,
        "candidate_manifest_sha256": manifest_hash,
        "manifest_filename": manifest_path.name,
        "preprocessing_version": PREPROCESSING_VERSION,
        "python_version": __import__("platform").python_version(),
        "pandas_version": pd.__version__,
        "tldextract_version": tldextract.__version__,
        "public_suffix_snapshot": {"source": "tldextract bundled Mozilla PSL snapshot", "version": PSL_VERSION, "sha256": PSL_SHA256, "private_suffixes_included": True, "network_fetching": False},
        "grouping_method": "eTLD+1 using bundled PSL; IP literals grouped by canonical IP; non-IP hosts without a recognized suffix grouped by exact lowercase hostname; unparseable hosts quarantined.",
        "split_method": "Seeded deterministic greedy group assignment minimizing global class-count and sample-count deviation from 70/15/15 targets; all URLs from each group remain together. Candidate only, not final frozen split.",
        "split_seed": seed,
        "target_ratios": {"train": 0.70, "validation": 0.15, "test": 0.15},
        "duplicate_treatment": "Exact URL + same label: retain first source occurrence. Exact URL + conflicting labels: quarantine all conflicting rows. Level-2 and level-3 canonical collisions are diagnostic only and are not deduplicated.",
        "exact_duplicate_summary": duplicate_summary,
        "normalization_breakdown": normalization_breakdown,
        "mixed_label_domain_groups_retained": mixed_label_group_count,
        "quarantined_conflicting_sample_count": int(duplicate["exact"]["conflicting_duplicate_rows_quarantined"]),
        "quarantined_unparseable_sample_count": len(quarantine_rows),
        "retained_candidate_samples": len(manifest),
        "split_statistics": split_stats,
        "pairwise_group_intersections": overlaps,
        "all_pairwise_group_intersections_zero": all(value == 0 for value in overlaps.values()),
        "raw_url_in_manifest": False,
        "plaintext_domain_in_manifest": False,
        "network_requests_for_submitted_urls": 0,
        "warning": "Draft candidate manifest for human review only. Do not use for model training until approved and frozen.",
    }
    metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"metadata": metadata, "exact_details": duplicate["exact"]["details"], "normalized": duplicate["normalized"], "quarantine_rows": quarantine_rows}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"))
    parser.add_argument("--manifest", type=Path, default=Path("data/splits/candidate_domain_split_manifest.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("data/splits/split_manifest_metadata.json"))
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--duplicate-details", type=Path, default=Path("reports/duplicate_url_decisions.json"))
    args = parser.parse_args()
    try:
        result = create_manifest(args.csv, args.manifest, args.metadata, args.seed)
        args.duplicate_details.parent.mkdir(parents=True, exist_ok=True)
        detail_payload = {
            "exact_duplicate_groups": result["exact_details"],
            "level2_groups": result["normalized"]["level2"]["groups"],
            "level3_groups": result["normalized"]["level3"]["groups"],
            "quarantined_unparseable_samples": result["quarantine_rows"],
        }
        args.duplicate_details.write_text(json.dumps(detail_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except Exception as exc:
        print(f"Split manifest creation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result["metadata"], indent=2))
    print(f"DRAFT manifest written: {args.manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
