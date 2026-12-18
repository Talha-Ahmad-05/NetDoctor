import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for evaluation metrics and leakage-free session splits.

Owner: Wahid
"""

import traceback
import pandas as pd

from engine.evaluation import (
    combine_hybrid_predictions,
    compute_event_level_metrics,
    evaluate,
    split_by_session,
)


def test_hand_computed_confusion_and_ignore_ambiguous() -> None:
    """Verify exact TP/FP/TN/FN, FPR, F1, zero-division safety, and ignoring `-1`."""
    y_true = [1, 1, 0, 0, 0, -1, -1]
    y_pred = [1, 0, 1, 0, 0, 1, 0]
    res = evaluate(y_true, y_pred)
    assert res["tp"] == 1
    assert res["fn"] == 1
    assert res["fp"] == 1
    assert res["tn"] == 2
    assert res["support"] == 2
    assert abs(res["precision"] - 0.5) < 1e-9
    assert abs(res["recall"] - 0.5) < 1e-9
    assert abs(res["f1"] - 0.5) < 1e-9
    assert abs(res["fpr"] - (1.0 / 3.0)) < 1e-9

    # Zero-division safety (no positives predicted or true)
    deg = evaluate([0, 0, -1], [0, 0, 1])
    assert deg["precision"] == 0.0 and deg["recall"] == 0.0 and deg["f1"] == 0.0 and deg["fpr"] == 0.0


def test_split_by_session_disjoint_and_deterministic() -> None:
    """Verify no session crosses splits, anomalous go to test only, and split is deterministic."""
    rows = [{"session_id": f"norm_{i:02d}", "role_hint": "normal", "scenario": "normal"} for i in range(20)]
    rows += [{"session_id": f"anom_{i:02d}", "role_hint": "anomalous", "scenario": "loss_heavy"} for i in range(6)]
    manifest = pd.DataFrame(rows)

    tr1, va1, te1 = split_by_session(manifest, seed=42)
    tr2, va2, te2 = split_by_session(manifest, seed=42)
    assert tr1 == tr2 and va1 == va2 and te1 == te2

    s_tr, s_va, s_te = set(tr1), set(va1), set(te1)
    assert s_tr.isdisjoint(s_va) and s_tr.isdisjoint(s_te) and s_va.isdisjoint(s_te)
    assert len(s_tr) + len(s_va) + len(s_te) == len(rows)

    anom_set = {f"anom_{i:02d}" for i in range(6)}
    assert anom_set.issubset(s_te)
    assert s_tr.isdisjoint(anom_set) and s_va.isdisjoint(anom_set)
    assert len(tr1) == 12 and len(va1) == 3 and len(te1) == 11


def test_hybrid_recall_and_event_level_consistency() -> None:
    """Verify Hybrid (IF OR Baseline) window recall dominates individuals and event-level math holds."""
    y_true = [1, 1, 1, 1, 0, 0, -1]
    if_pred = [1, 0, 0, 0, 0, 1, 1]
    bl_pred = [0, 1, 0, 0, 0, 0, 0]
    hyb_pred = combine_hybrid_predictions(if_pred, bl_pred)
    assert hyb_pred == [1, 1, 0, 0, 0, 1, 1]

    if_res = evaluate(y_true, if_pred)
    bl_res = evaluate(y_true, bl_pred)
    hyb_res = evaluate(y_true, hyb_pred)
    assert hyb_res["recall"] >= if_res["recall"]
    assert hyb_res["recall"] >= bl_res["recall"]
    assert hyb_res["tp"] == 2 and hyb_res["fn"] == 2

    sessions = [
        {
            "session_id": "norm_a",
            "role": "normal",
            "scenario": "normal",
            "duration_s": 180.0,
            "intervals": [],
            "findings": [{"category": "ANOMALY", "start_ts": 50.0, "end_ts": 55.0}],
        },
        {
            "session_id": "norm_b",
            "role": "normal",
            "scenario": "normal",
            "duration_s": 180.0,
            "intervals": [],
            "findings": [],
        },
        {
            "session_id": "scan_01",
            "role": "anomalous",
            "scenario": "portscan",
            "duration_s": 180.0,
            "intervals": [
                {"start": 40.0, "end": 55.0, "scenario": "portscan"},
                {"start": 100.0, "end": 120.0, "scenario": "portscan"},
            ],
            "findings": [
                # Overlaps [40-5, 55+5] = [35, 60] with expected PORT_SCAN
                {"category": "PORT_SCAN", "start_ts": 36.0, "end_ts": 42.0},
                # Overlaps second event but wrong category (FAULT instead of PORT_SCAN)
                {"category": "FAULT", "start_ts": 115.0, "end_ts": 125.0},
            ],
        },
    ]
    ev = compute_event_level_metrics(sessions, tolerance_s=5.0)
    assert ev["events_total"] == 2
    assert ev["events_detected"] == 2
    assert ev["events_category_correct"] == 1
    assert abs(ev["event_recall"] - 1.0) < 1e-9
    assert abs(ev["category_correct_rate"] - 0.5) < 1e-9
    assert ev["false_alarms"]["normal_test_sessions"] == 2
    assert ev["false_alarms"]["findings_total"] == 1
    assert abs(ev["false_alarms"]["findings_per_session"] - 0.5) < 1e-9
    assert abs(ev["false_alarms"]["findings_per_hour"] - 10.0) < 1e-9


def test_real_normal_round_robin_split() -> None:
    """Verify real_normal chunks split round-robin (train, train, val, test) without altering synthetic splits."""
    synth_rows = [{"session_id": f"norm_{i:02d}", "role_hint": "normal", "scenario": "normal"} for i in range(10)]
    synth_rows += [{"session_id": f"anom_{i:02d}", "role_hint": "anomalous", "scenario": "loss_heavy"} for i in range(3)]
    base_tr, base_va, base_te = split_by_session(pd.DataFrame(synth_rows), seed=42)

    real_rows = [
        {"session_id": f"ext_cap_{k}", "role_hint": "real_normal", "scenario": "external_normal"}
        for k in range(5, -1, -1)  # shuffled input order; split must sort by session_id first
    ]
    tr, va, te = split_by_session(pd.DataFrame(synth_rows + real_rows), seed=42)

    # Synthetic split remains completely invariant
    assert [s for s in tr if not s.startswith("ext_")] == base_tr
    assert [s for s in va if not s.startswith("ext_")] == base_va
    assert [s for s in te if not s.startswith("ext_")] == base_te

    # 6 sorted real chunks -> idx 0,1,4,5 train; 2 val; 3 test
    assert [s for s in tr if s.startswith("ext_")] == ["ext_cap_0", "ext_cap_1", "ext_cap_4", "ext_cap_5"]
    assert [s for s in va if s.startswith("ext_")] == ["ext_cap_2"]
    assert [s for s in te if s.startswith("ext_")] == ["ext_cap_3"]


def main() -> int:
    tests = [
        ("test_hand_computed_confusion_and_ignore_ambiguous", test_hand_computed_confusion_and_ignore_ambiguous),
        ("test_split_by_session_disjoint_and_deterministic", test_split_by_session_disjoint_and_deterministic),
        ("test_hybrid_recall_and_event_level_consistency", test_hybrid_recall_and_event_level_consistency),
        ("test_real_normal_round_robin_split", test_real_normal_round_robin_split),
    ]
    failures: list[str] = []
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failures.append(f"FAIL {name}:\n{traceback.format_exc()}")
    if failures:
        for msg in failures:
            print(msg, file=sys.stderr)
        return 1
    print(f"PASS {len(tests)}/{len(tests)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
