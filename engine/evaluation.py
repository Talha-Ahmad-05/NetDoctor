import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Leakage-free session splitting and binary evaluation metrics.

Owner: Wahid
"""

from collections.abc import Sequence
from typing import Any, Optional
import numpy as np
import pandas as pd

EXPECTED_EVENT_CATEGORIES: dict[str, Optional[tuple[str, ...]]] = {
    "portscan": ("PORT_SCAN",),
    "arp_spoof": ("ARP_SPOOF",),
    "loss_light": ("FAULT", "ANOMALY"),
    "loss_heavy": ("FAULT", "ANOMALY"),
    "delay": ("FAULT", "ANOMALY"),
    "dns_slow": ("FAULT", "ANOMALY"),
    "flood_burst": None,         # ANOMALY or any overlapping finding
    "small_packet_storm": None,  # ANOMALY or any overlapping finding
    "combined": None,            # any overlapping finding
}


def evaluate(y_true: Sequence[int], y_pred: Sequence[int]) -> dict[str, Any]:
    """Compute binary anomaly classification metrics ignoring `-1` (ambiguous) labels.

    Positive class = `1` (anomaly), Negative class = `0` (normal).
    Zero-division safe for degenerate slices.
    """
    if len(y_true) != len(y_pred):
        raise ValueError(f"y_true ({len(y_true)}) and y_pred ({len(y_pred)}) must have equal length")

    tp = 0
    fp = 0
    tn = 0
    fn = 0

    for yt_raw, yp_raw in zip(y_true, y_pred):
        yt = int(yt_raw)
        if yt == -1:
            continue
        yp = 1 if int(yp_raw) == 1 else 0
        if yt == 1:
            if yp == 1:
                tp += 1
            else:
                fn += 1
        else:
            if yp == 1:
                fp += 1
            else:
                tn += 1

    support = tp + fn
    total = tp + fp + tn + fn

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = ((tp + tn) / total) if total > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "f1_score": f1,
        "accuracy": accuracy,
        "fpr": fpr,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "support": support,
        "total": total,
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def split_by_session(
    manifest: pd.DataFrame,
    seed: int = 42,
) -> tuple[list[str], list[str], list[str]]:
    """Deterministically split sessions: 60% train / 15% val / 25% test for normals, all anomalies to test.

    Never splits a single session across sets.
    """
    if "session_id" not in manifest.columns:
        raise ValueError("Manifest DataFrame must contain a 'session_id' column")

    dedup = manifest.drop_duplicates(subset=["session_id"]).copy()
    role_col = "role_hint" if "role_hint" in dedup.columns else "scenario"

    normal_ids = sorted(
        str(sid) for sid in dedup.loc[dedup[role_col].astype(str) == "normal", "session_id"]
    )
    real_normal_ids = sorted(
        str(sid) for sid in dedup.loc[dedup[role_col].astype(str) == "real_normal", "session_id"]
    )
    anom_ids = sorted(
        str(sid)
        for sid in dedup.loc[~dedup[role_col].astype(str).isin(["normal", "real_normal"]), "session_id"]
    )

    n = len(normal_ids)
    rng = np.random.default_rng(int(seed))
    perm = [normal_ids[i] for i in rng.permutation(n)] if n > 0 else []

    if n == 0:
        train_ids: list[str] = []
        val_ids: list[str] = []
        test_norm_ids: list[str] = []
    elif n == 1:
        train_ids, val_ids, test_norm_ids = perm, [], []
    elif n == 2:
        train_ids, val_ids, test_norm_ids = [perm[0]], [perm[1]], []
    else:
        n_train = max(1, int(round(n * 0.60)))
        n_val = max(1, int(round(n * 0.15)))
        if n_train + n_val >= n:
            n_val = max(1, (n - n_train) // 2) if n_train < n - 1 else 1
            n_train = min(n_train, n - n_val - 1)
        train_ids = sorted(perm[:n_train])
        val_ids = sorted(perm[n_train : n_train + n_val])
        test_norm_ids = sorted(perm[n_train + n_val :])

    # Deterministic round-robin assignment for real_normal chunks: train, train, val, test
    for idx, rsid in enumerate(real_normal_ids):
        slot = idx % 4
        if slot in (0, 1):
            train_ids.append(rsid)
        elif slot == 2:
            val_ids.append(rsid)
        else:
            test_norm_ids.append(rsid)

    train_ids = sorted(train_ids)
    val_ids = sorted(val_ids)
    test_ids = sorted(test_norm_ids + anom_ids)
    return train_ids, val_ids, test_ids


def combine_hybrid_predictions(
    if_pred: Sequence[int],
    baseline_pred: Sequence[int],
) -> list[int]:
    """Combine Isolation Forest and Baseline predictions with logical OR per window."""
    if len(if_pred) != len(baseline_pred):
        raise ValueError(
            f"if_pred ({len(if_pred)}) and baseline_pred ({len(baseline_pred)}) must have equal length"
        )
    return [1 if (int(a) == 1 or int(b) == 1) else 0 for a, b in zip(if_pred, baseline_pred)]


def interval_overlaps(
    f_start: float,
    f_end: float,
    iv_start: float,
    iv_end: float,
    tolerance_s: float = 5.0,
) -> bool:
    """Return True if finding `[f_start, f_end]` overlaps `[iv_start - tolerance_s, iv_end + tolerance_s]`."""
    return float(f_end) >= (float(iv_start) - float(tolerance_s)) and float(f_start) <= (
        float(iv_end) + float(tolerance_s)
    )


def is_expected_finding_category(scenario: str, category: str) -> bool:
    """Return True when `category` matches expected detection types for `scenario`."""
    allowed = EXPECTED_EVENT_CATEGORIES.get(str(scenario).strip().lower())
    if allowed is None:
        return True
    return str(category).strip().upper() in allowed


def compute_event_level_metrics(
    session_evals: Sequence[dict[str, Any]],
    tolerance_s: float = 5.0,
) -> dict[str, Any]:
    """Aggregate end-to-end event detection recall, category accuracy, and normal false-alarm rates.

    Each element of `session_evals` expects:
        - `session_id`: str
        - `role`: `"normal"` or `"anomalous"`
        - `scenario`: str
        - `duration_s`: float
        - `intervals`: list of `{start, end, scenario}`
        - `findings`: list of `{category, start_ts, end_ts}`
    """
    per_scen: dict[str, dict[str, Any]] = {}
    events_total = 0
    events_detected = 0
    events_cat_correct = 0

    normal_sessions = 0
    normal_duration_s = 0.0
    false_alarms_total = 0

    for sess in session_evals:
        role = str(sess.get("role", "normal")).lower()
        sess_scen = str(sess.get("scenario", "normal"))
        dur_s = max(0.0, float(sess.get("duration_s", 0.0)))
        intervals = list(sess.get("intervals") or [])
        findings = list(sess.get("findings") or [])

        if role == "normal" and not intervals:
            normal_sessions += 1
            normal_duration_s += dur_s
            false_alarms_total += len(findings)
            continue

        bucket = per_scen.setdefault(
            sess_scen,
            {
                "sessions": 0,
                "events_total": 0,
                "events_detected": 0,
                "events_category_correct": 0,
            },
        )
        bucket["sessions"] += 1

        for iv in intervals:
            iv_start = float(iv["start"])
            iv_end = float(iv["end"])
            iv_scen = str(iv.get("scenario", sess_scen))
            overlapping = [
                f
                for f in findings
                if interval_overlaps(
                    float(f.get("start_ts", 0.0)),
                    float(f.get("end_ts", 0.0)),
                    iv_start,
                    iv_end,
                    tolerance_s=tolerance_s,
                )
            ]
            detected = len(overlapping) > 0
            cat_ok = any(
                is_expected_finding_category(iv_scen, str(f.get("category", "")))
                for f in overlapping
            )

            events_total += 1
            bucket["events_total"] += 1
            if detected:
                events_detected += 1
                bucket["events_detected"] += 1
            if cat_ok:
                events_cat_correct += 1
                bucket["events_category_correct"] += 1

    per_scenario_out: dict[str, dict[str, Any]] = {}
    for scen in sorted(per_scen.keys()):
        b = per_scen[scen]
        tot = b["events_total"]
        det = b["events_detected"]
        cat = b["events_category_correct"]
        per_scenario_out[scen] = {
            "sessions": b["sessions"],
            "events_total": tot,
            "events_detected": det,
            "events_category_correct": cat,
            "event_recall": round(det / tot, 4) if tot > 0 else 0.0,
            "category_correct_rate": round(cat / det, 4) if det > 0 else 0.0,
        }

    normal_hours = normal_duration_s / 3600.0
    fa_per_session = (false_alarms_total / normal_sessions) if normal_sessions > 0 else 0.0
    fa_per_hour = (false_alarms_total / normal_hours) if normal_hours > 0.0 else 0.0

    return {
        "tolerance_s": float(tolerance_s),
        "test_sessions_evaluated": len(session_evals),
        "events_total": events_total,
        "events_detected": events_detected,
        "events_category_correct": events_cat_correct,
        "event_recall": round(events_detected / events_total, 4) if events_total > 0 else 0.0,
        "category_correct_rate": round(events_cat_correct / events_detected, 4) if events_detected > 0 else 0.0,
        "per_scenario": per_scenario_out,
        "false_alarms": {
            "normal_test_sessions": normal_sessions,
            "normal_total_seconds": round(normal_duration_s, 2),
            "normal_total_hours": round(normal_hours, 4),
            "findings_total": false_alarms_total,
            "findings_per_session": round(fa_per_session, 4),
            "findings_per_hour": round(fa_per_hour, 4),
        },
    }
