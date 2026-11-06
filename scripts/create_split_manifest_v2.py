"""Create a draft, size-aware domain-grouped split manifest (v2).

This script reads the local labeled URL CSV only. It never resolves or visits
URLs, and it writes no raw URL or plaintext domain into the manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import tldextract

from scripts.audit_dataset import UCI_DATASET_URL, UCI_DOI
from scripts.create_split_manifest import (
    DEFAULT_SEED,
    PSL_SHA256,
    PSL_VERSION,
    duplicate_analysis,
    group_for_url,
    sha256_text,
)

DATASET_VERSION_V2 = "uci-phiusiil-967-2026-11-04-split-v2"
PREPROCESSING_VERSION_V2 = "url-only-dedup-domain-split-v2-size-aware"
SPLITS = ("train", "validation", "test")
RATIOS = {"train": 0.70, "validation": 0.15, "test": 0.15}
GROUP_SIZE_BUCKETS = ((1, 1, "1"), (2, 2, "2"), (3, 5, "3-5"), (6, 20, "6-20"), (21, None, "21+"))


def size_bucket(size: int) -> str:
    for low, high, name in GROUP_SIZE_BUCKETS:
        if size >= low and (high is None or size <= high):
            return name
    raise ValueError(f"Invalid group size: {size}")


def stratum_key(counts: Counter[int]) -> tuple[str, bool, int]:
    total = counts[0] + counts[1]
    mixed = bool(counts[0] and counts[1])
    # Stable tie rule for equally sized mixed-label domains: original label 0.
    majority_label = 0 if counts[0] >= counts[1] else 1
    return size_bucket(total), mixed, majority_label


def _improve_assignments_by_swaps(
    group_counts: dict[str, Counter[int]],
    assignment: dict[str, str],
    eligible: dict[tuple[str, bool, int], list[str]],
) -> int:
    """Improve the global class/row objective by within-stratum swaps.

    Swaps preserve group indivisibility, stratum quotas, and zero-overlap.
    Candidate groups are collapsed by their label-count signature to keep the
    search bounded even in the large singleton stratum.
    """
    totals = Counter()
    for counts in group_counts.values():
        totals.update(counts)
    total_rows = sum(totals.values())
    goals = {s: {label: totals[label] * RATIOS[s] for label in (0, 1)} for s in SPLITS}
    row_goals = {s: total_rows * RATIOS[s] for s in SPLITS}
    strata_totals = {}
    for key, groups in eligible.items():
        local = Counter()
        for group in groups:
            local.update(group_counts[group])
        strata_totals[key] = local
    eligible_sets = {key: set(groups) for key, groups in eligible.items()}
    variable_groups = {}
    for key, groups in eligible.items():
        signatures = {(group_counts[group][0], group_counts[group][1]) for group in groups}
        if len(signatures) > 1:
            variable_groups[key] = groups

    assigned_class = {s: Counter() for s in SPLITS}
    assigned_rows = Counter()
    local_class = {key: {s: Counter() for s in SPLITS} for key in eligible}
    local_rows = {key: Counter() for key in eligible}
    for group, split in assignment.items():
        counts = group_counts[group]
        assigned_class[split].update(counts)
        assigned_rows[split] += sum(counts.values())
        key = stratum_key(counts)
        if group in eligible_sets.get(key, set()):
            local_class[key][split].update(counts)
            local_rows[key][split] += sum(counts.values())

    swaps = 0
    max_swaps = 100
    while swaps < max_swaps:
        best = None
        for key in sorted(variable_groups, key=lambda k: (k[0], k[1], k[2])):
            by_signature = {s: defaultdict(list) for s in SPLITS}
            for group in variable_groups[key]:
                by_signature[assignment[group]][(group_counts[group][0], group_counts[group][1])].append(group)
            local_total = strata_totals[key]
            local_rows_total = sum(local_total.values())
            signatures_by_split = {s: sorted(by_signature[s]) for s in SPLITS}
            for left_i, left_split in enumerate(SPLITS):
                for right_split in SPLITS[left_i + 1:]:
                    for left_sig in signatures_by_split[left_split]:
                        left_counts = Counter({0: left_sig[0], 1: left_sig[1]})
                        left_size = sum(left_sig)
                        for right_sig in signatures_by_split[right_split]:
                            if left_sig == right_sig:
                                continue
                            right_counts = Counter({0: right_sig[0], 1: right_sig[1]})
                            right_size = sum(right_sig)
                            delta = 0.0
                            for label in (0, 1):
                                change = right_counts[label] - left_counts[label]
                                for split, signed in ((left_split, change), (right_split, -change)):
                                    before = assigned_class[split][label] - goals[split][label]
                                    after = before + signed
                                    delta += (after * after - before * before) / max(totals[label] ** 2, 1)
                                    local_before = local_class[key][split][label] - local_total[label] * RATIOS[split]
                                    local_after = local_before + signed
                                    delta += (local_after * local_after - local_before * local_before) / max(local_total[label] ** 2, 1)
                            row_change = right_size - left_size
                            for split, signed in ((left_split, row_change), (right_split, -row_change)):
                                before = assigned_rows[split] - row_goals[split]
                                after = before + signed
                                delta += 0.35 * (after * after - before * before) / max(total_rows ** 2, 1)
                                local_before = local_rows[key][split] - local_rows_total * RATIOS[split]
                                local_after = local_before + signed
                                delta += 0.35 * (local_after * local_after - local_before * local_before) / max(local_rows_total ** 2, 1)
                            if delta < -1e-15:
                                left_group = min(by_signature[left_split][left_sig])
                                right_group = min(by_signature[right_split][right_sig])
                                candidate = (delta, key, left_split, right_split, left_group, right_group)
                                if best is None or candidate < best:
                                    best = candidate
        if best is None:
            break
        _, key, left_split, right_split, left_group, right_group = best
        left_counts = group_counts[left_group]
        right_counts = group_counts[right_group]
        left_size = sum(left_counts.values())
        right_size = sum(right_counts.values())
        assigned_class[left_split].subtract(left_counts)
        assigned_class[left_split].update(right_counts)
        assigned_class[right_split].subtract(right_counts)
        assigned_class[right_split].update(left_counts)
        assigned_rows[left_split] += right_size - left_size
        assigned_rows[right_split] += left_size - right_size
        local_class[key][left_split].subtract(left_counts)
        local_class[key][left_split].update(right_counts)
        local_class[key][right_split].subtract(right_counts)
        local_class[key][right_split].update(left_counts)
        local_rows[key][left_split] += right_size - left_size
        local_rows[key][right_split] += left_size - right_size
        assignment[left_group], assignment[right_group] = right_split, left_split
        swaps += 1
    return swaps


def assign_groups_v2(
    group_counts: dict[str, Counter[int]],
    seed: int,
    train_only_threshold: int,
) -> tuple[dict[str, str], dict]:
    """Stratified seeded assignment, prioritizing split and stratum deficits.

    Group-count quotas within each size/mixed/majority stratum prevent the
    singleton-only holdouts observed in v1. Global class and row deficits
    guide the greedy choice. Groups above the explicit size threshold are
    assigned to train only.
    """
    if train_only_threshold < 1:
        raise ValueError("train_only_threshold must be at least 1")
    rng = random.Random(seed)
    totals = Counter()
    for counts in group_counts.values():
        totals.update(counts)
    total_rows = sum(totals.values())
    class_goals = {s: {label: totals[label] * RATIOS[s] for label in (0, 1)} for s in SPLITS}
    row_goals = {s: total_rows * RATIOS[s] for s in SPLITS}

    eligible: dict[tuple[str, bool, int], list[str]] = defaultdict(list)
    assignment: dict[str, str] = {}
    large_groups = []
    for group, counts in group_counts.items():
        group_size = sum(counts.values())
        if group_size > train_only_threshold:
            assignment[group] = "train"
            large_groups.append(group)
        else:
            eligible[stratum_key(counts)].append(group)

    # Stable stratum ordering and a seeded shuffle inside each stratum.
    strata = sorted(eligible, key=lambda k: (k[0], k[1], k[2]))
    ordered_by_stratum: dict[tuple[str, bool, int], list[str]] = {}
    stratum_quotas: dict[tuple[str, bool, int], Counter[str]] = {}
    stratum_totals: dict[tuple[str, bool, int], Counter[int]] = {}
    for key in strata:
        groups = eligible[key]
        rng.shuffle(groups)
        # Keep large groups early for row-deficit balancing; seeded shuffle
        # supplies stable randomized tie ordering inside each size bucket.
        groups.sort(key=lambda group: -sum(group_counts[group].values()))
        ordered_by_stratum[key] = groups
        stratum_total = Counter()
        for group in groups:
            stratum_total.update(group_counts[group])
        stratum_totals[key] = stratum_total
        quotas = Counter({split: 0 for split in SPLITS})
        if len(groups) == 1:
            quotas["train"] = 1
        elif len(groups) == 2:
            quotas["train"] = 1
            quotas[rng.choice(("validation", "test"))] = 1
        else:
            # Seed every split when the stratum can support it, then allocate
            # remaining indivisible groups to the largest target-ratio deficit.
            for split in SPLITS:
                quotas[split] = 1
            while sum(quotas.values()) < len(groups):
                target_split = max(
                    SPLITS,
                    key=lambda split: (len(groups) * RATIOS[split] - quotas[split], -SPLITS.index(split)),
                )
                quotas[target_split] += 1
        stratum_quotas[key] = quotas

    assigned_class = {s: Counter() for s in SPLITS}
    assigned_rows = Counter()
    assigned_stratum_groups = {key: Counter({split: 0 for split in SPLITS}) for key in strata}
    assigned_stratum_class = {key: {split: Counter() for split in SPLITS} for key in strata}
    assigned_stratum_rows = {key: Counter() for key in strata}
    for group in large_groups:
        assigned_class["train"].update(group_counts[group])
        assigned_rows["train"] += sum(group_counts[group].values())

    def objective(candidate_key: tuple[str, bool, int], candidate_group: str, target: str) -> float:
        counts = group_counts[candidate_group]
        size = sum(counts.values())
        score = 0.0
        # Global class and row-size fit against full-population target ratios.
        for split in SPLITS:
            for label in (0, 1):
                current = assigned_class[split][label] + (counts[label] if split == target else 0)
                score += ((current - class_goals[split][label]) / max(totals[label], 1)) ** 2
            current_rows = assigned_rows[split] + (size if split == target else 0)
            score += 0.35 * ((current_rows - row_goals[split]) / max(total_rows, 1)) ** 2
        # Balance class and sample totals within each (size, mixed, majority)
        # stratum as well. This counters a greedy preference to send the
        # largest within-bucket domains to train and leave holdouts tiny.
        local_totals = stratum_totals[candidate_key]
        local_total_rows = sum(local_totals.values())
        for split in SPLITS:
            for label in (0, 1):
                current = assigned_stratum_class[candidate_key][split][label] + (counts[label] if split == target else 0)
                local_goal = local_totals[label] * RATIOS[split]
                score += ((current - local_goal) / max(local_totals[label], 1)) ** 2
            current_rows = assigned_stratum_rows[candidate_key][split] + (size if split == target else 0)
            local_row_goal = local_total_rows * RATIOS[split]
            score += 0.35 * ((current_rows - local_row_goal) / max(local_total_rows, 1)) ** 2
        return score

    for key in strata:
        for group in ordered_by_stratum[key]:
            available = [split for split in SPLITS if assigned_stratum_groups[key][split] < stratum_quotas[key][split]]
            target = min(available, key=lambda split: (objective(key, group, split), SPLITS.index(split)))
            assignment[group] = target
            counts = group_counts[group]
            assigned_class[target].update(counts)
            assigned_rows[target] += sum(counts.values())
            assigned_stratum_groups[key][target] += 1
            assigned_stratum_class[key][target].update(counts)
            assigned_stratum_rows[key][target] += sum(counts.values())

    swap_count = _improve_assignments_by_swaps(dict(group_counts), assignment, eligible)
    details = {
        "train_only_threshold_samples": train_only_threshold,
        "train_only_threshold_basis": "Strictly greater than the smaller 15% holdout target, rounded down. A group larger than an entire target holdout cannot fit there without exceeding the target; it is kept in train.",
        "train_only_group_count": len(large_groups),
        "train_only_sample_count": int(sum(sum(group_counts[g].values()) for g in large_groups)),
        "train_only_groups_by_bucket": dict(Counter(size_bucket(sum(group_counts[g].values())) for g in large_groups)),
        "eligible_group_count": sum(len(groups) for groups in ordered_by_stratum.values()),
        "within_stratum_improving_swaps": swap_count,
        "stratum_definition": "(group size bucket, contains both original labels, majority original label); equal mixed-label ties use original label 0.",
        "within_stratum_order": "Seeded random shuffle with descending group-size processing and randomized ties; each stratum receives integer group quotas from 70/15/15 target-ratio deficits, then global class/row deficits choose among splits with remaining quota.",
    }
    return assignment, details


def _group_summary(grouped: dict[str, Counter[int]], assignment: dict[str, str], kinds: dict[str, str]) -> tuple[dict, dict]:
    stats = {}
    overlaps = {}
    group_sets = {}
    for split in SPLITS:
        selected = [g for g, assigned in assignment.items() if assigned == split]
        counts = Counter()
        bucket_counts = Counter()
        mixed_count = 0
        max_size = 0
        kind_counts = Counter()
        for group in selected:
            labels = grouped[group]
            group_size = sum(labels.values())
            counts.update(labels)
            bucket_counts[size_bucket(group_size)] += 1
            mixed_count += int(bool(labels[0] and labels[1]))
            max_size = max(max_size, group_size)
            kind_counts[kinds[group]] += 1
        stats[split] = {
            "samples": int(sum(counts.values())),
            "domain_groups": len(selected),
            "group_size_distribution": {name: int(bucket_counts[name]) for _, _, name in GROUP_SIZE_BUCKETS},
            "largest_group_samples": max_size,
            "mixed_label_domain_groups": mixed_count,
            "original_label_0_phishing": int(counts[0]),
            "original_label_1_legitimate": int(counts[1]),
            "internal_phishing_label_1": int(counts[0]),
            "internal_legitimate_label_0": int(counts[1]),
            "registrable_domain_groups": int(kind_counts["registrable-domain"]),
            "ip_groups": int(kind_counts["ip-literal"]),
            "hostname_fallback_groups": int(kind_counts["hostname-fallback-no-psl"]),
        }
        group_sets[split] = set(selected)
    overlaps["train_validation"] = len(group_sets["train"] & group_sets["validation"])
    overlaps["train_test"] = len(group_sets["train"] & group_sets["test"])
    overlaps["validation_test"] = len(group_sets["validation"] & group_sets["test"])
    return stats, overlaps


def create_manifest_v2(csv_path: Path, manifest_path: Path, metadata_path: Path, seed: int = DEFAULT_SEED) -> dict:
    dataset_hash = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    frame = pd.read_csv(csv_path, usecols=["URL", "label"], low_memory=False)
    duplicate = duplicate_analysis(frame)
    retained = duplicate["retained"].copy()
    retained["label"] = retained["label_num"].astype(int)
    retained["internal_phishing_label"] = retained["label"].map({0: 1, 1: 0}).astype(int)

    raw_group_keys = []
    group_types = []
    for raw in retained["URL"].astype(str):
        key, kind, _ = group_for_url(raw)
        raw_group_keys.append(key)
        group_types.append(kind)
    retained["raw_group_key"] = raw_group_keys
    retained["group_type"] = group_types
    group_kind = {str(key): str(kind) for key, kind in zip(raw_group_keys, group_types) if key is not None}
    grouped: dict[str, Counter[int]] = defaultdict(Counter)
    quarantine_rows = []
    for row in retained.itertuples(index=False):
        if pd.notna(row.raw_group_key):
            grouped[str(row.raw_group_key)][int(row.label)] += 1
        else:
            quarantine_rows.append(int(row.source_row_index))

    total_rows = sum(sum(counts.values()) for counts in grouped.values())
    train_only_threshold = int(min(total_rows * RATIOS["validation"], total_rows * RATIOS["test"]))
    train_only_threshold = max(train_only_threshold, 1)
    assignment, large_group_details = assign_groups_v2(dict(grouped), seed, train_only_threshold)

    rows = []
    for row in retained.itertuples(index=False):
        raw = str(row.URL)
        raw_key = str(row.raw_group_key) if pd.notna(row.raw_group_key) else None
        split = assignment.get(raw_key) if raw_key else None
        url_hash = sha256_text(raw)
        rows.append({
            "sample_id": sha256_text(f"{dataset_hash}:{int(row.source_row_index)}:{url_hash}"),
            "url_sha256": url_hash,
            "original_label": int(row.label),
            "internal_phishing_label": int(row.internal_phishing_label),
            "group_key_sha256": sha256_text(raw_key) if raw_key else "",
            "assigned_split": split or "quarantined_unparseable_group",
            "dataset_version": DATASET_VERSION_V2,
            "split_seed": seed,
        })
    columns = ["sample_id", "url_sha256", "original_label", "internal_phishing_label", "group_key_sha256", "assigned_split", "dataset_version", "split_seed"]
    manifest = pd.DataFrame(rows, columns=columns)
    manifest = manifest[manifest["assigned_split"].isin(SPLITS)].sort_values("sample_id", kind="stable")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    manifest.to_csv(manifest_path, index=False, lineterminator="\n", encoding="utf-8")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    split_stats, overlaps = _group_summary(dict(grouped), assignment, group_kind)
    mixed_groups = sum(1 for counts in grouped.values() if counts[0] and counts[1])
    metadata = {
        "status": "DRAFT — NOT APPROVED FOR TRAINING",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_version": DATASET_VERSION_V2,
        "source": UCI_DATASET_URL,
        "dataset_doi": UCI_DOI,
        "dataset_sha256": dataset_hash,
        "candidate_manifest_sha256": manifest_hash,
        "manifest_filename": manifest_path.name,
        "preprocessing_version": PREPROCESSING_VERSION_V2,
        "python_version": __import__("platform").python_version(),
        "pandas_version": pd.__version__,
        "tldextract_version": tldextract.__version__,
        "public_suffix_snapshot": {"source": "tldextract bundled Mozilla PSL snapshot", "version": PSL_VERSION, "sha256": PSL_SHA256, "private_suffixes_included": True, "network_fetching": False},
        "grouping_method": "group_key_sha256 hashes the grouping key for an eTLD+1 from the bundled PSL (including private suffixes), canonical IP literal, or exact lowercase hostname fallback for hosts without a recognized suffix; unparseable hosts are quarantined.",
        "group_key_sha256_semantics": "Covers registrable-domain, IP-literal, and hostname-fallback keys; values are deterministic pseudonymous identifiers, not anonymous identifiers.",
        "split_method": "Seeded stratified greedy assignment by (group-size bucket, mixed-label flag, majority original label), with seeded shuffling inside each bucket and target-ratio group-count deficits plus global class/row deficits; groups remain indivisible.",
        "split_seed": seed,
        "target_ratios": RATIOS,
        "group_size_buckets": ["1", "2", "3-5", "6-20", "21+"],
        "large_group_policy": large_group_details,
        "duplicate_treatment": "Exact URL + same label: retain first source occurrence. Exact URL + conflicting labels: quarantine all conflicting rows. Level-2 and level-3 canonical collisions are diagnostic only and are not deduplicated.",
        "exact_duplicate_summary": {k: v for k, v in duplicate["exact"].items() if k != "details"},
        "mixed_label_domain_groups_retained": mixed_groups,
        "quarantined_conflicting_sample_count": int(duplicate["exact"]["conflicting_duplicate_rows_quarantined"]),
        "quarantined_unparseable_sample_count": len(quarantine_rows),
        "retained_candidate_samples": len(manifest),
        "split_statistics": split_stats,
        "pairwise_group_intersections": overlaps,
        "all_pairwise_group_intersections_zero": all(value == 0 for value in overlaps.values()),
        "raw_url_in_manifest": False,
        "plaintext_domain_in_manifest": False,
        "network_requests_for_submitted_urls": 0,
        "warning": "Draft v2 candidate for human review only. Do not use for model training until approved and frozen.",
    }
    metadata_path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"metadata": metadata, "assignment": assignment, "grouped": dict(grouped)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"))
    parser.add_argument("--manifest", type=Path, default=Path("data/splits/candidate_domain_split_manifest_v2.csv"))
    parser.add_argument("--metadata", type=Path, default=Path("data/splits/candidate_domain_split_manifest_v2_metadata.json"))
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    result = create_manifest_v2(args.csv, args.manifest, args.metadata, args.seed)
    print(json.dumps(result["metadata"], indent=2))
    print(f"DRAFT v2 manifest written: {args.manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
