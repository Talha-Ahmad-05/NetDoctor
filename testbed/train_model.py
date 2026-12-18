import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""CLI entrypoint training Isolation Forest, benchmarking against baseline/hybrid, and saving charts.

Owner: Wahid
"""

import config
from service.training_service import train_and_evaluate


def main() -> None:
    """Run full training and 5-seed + event-level evaluation and print summary tables."""
    config.ensure_dirs()
    print("NetDoctor ML Trainer starting...")
    summary = train_and_evaluate(progress_cb=lambda pct, msg: print(f"  [{int(pct * 100):3d}%] {msg}"))

    ds = summary["dataset"]
    print("\n=== Dataset Summary ===")
    print(
        f"Sessions: {ds['sessions_total']} | "
        + ", ".join(f"{k}={v}" for k, v in sorted(ds["sessions_by_role"].items()))
    )
    print(
        f"Windows: total={ds['windows_total']}, clean={ds['clean_windows']}, "
        f"ambiguous(-1)={ds['ambiguous_excluded']}"
    )

    fs = summary["five_seed_summary"]
    print("\n=== 5-Seed Evaluation (Mean ± Std) ===")
    print(f"{'Model':<26} {'Precision':<16} {'Recall':<16} {'F1-Score':<16} {'FPR':<16}")
    for key, label in (
        ("isolation_forest", "Isolation Forest"),
        ("threshold_baseline", "Threshold Baseline"),
        ("hybrid", "Hybrid (Rules OR IF)"),
    ):
        row = fs.get(key, {})
        if not row:
            continue
        print(
            f"{label:<26} "
            f"{row['precision']['mean']:.3f} ± {row['precision']['std']:.3f}   "
            f"{row['recall']['mean']:.3f} ± {row['recall']['std']:.3f}   "
            f"{row['f1']['mean']:.3f} ± {row['f1']['std']:.3f}   "
            f"{row['fpr']['mean']:.3f} ± {row['fpr']['std']:.3f}"
        )

    print("\n=== Per-Scenario Recall (5-Seed Mean) ===")
    print(f"{'Scenario':<22} {'IF Recall':<12} {'Baseline':<12} {'Hybrid':<12} {'Test Windows'}")
    for scen, vals in sorted(summary["per_scenario_recall"].items()):
        hyb_r = float(vals.get("hybrid_recall_mean", 0.0))
        print(
            f"{scen:<22} "
            f"{vals['if_recall_mean']:.3f}        "
            f"{vals['baseline_recall_mean']:.3f}        "
            f"{hyb_r:.3f}        "
            f"{vals['windows']}"
        )

    ev = summary.get("event_level", {})
    print("\n=== Event-Level Evaluation (Seed-42 Test Sessions, ±5s Overlap) ===")
    print(f"{'Scenario':<22} {'Events':<8} {'Detected':<10} {'Evt Recall':<12} {'Cat-OK':<8} {'Cat Rate'}")
    for scen, ev_row in sorted(ev.get("per_scenario", {}).items()):
        print(
            f"{scen:<22} "
            f"{ev_row['events_total']:<8} "
            f"{ev_row['events_detected']:<10} "
            f"{ev_row['event_recall']:.3f}        "
            f"{ev_row['events_category_correct']:<8} "
            f"{ev_row['category_correct_rate']:.3f}"
        )
    print(
        f"{'OVERALL':<22} "
        f"{ev.get('events_total', 0):<8} "
        f"{ev.get('events_detected', 0):<10} "
        f"{ev.get('event_recall', 0.0):.3f}        "
        f"{ev.get('events_category_correct', 0):<8} "
        f"{ev.get('category_correct_rate', 0.0):.3f}"
    )
    fa = ev.get("false_alarms", {})
    print(
        f"Normal Test False Alarms: {fa.get('findings_total', 0)} findings across "
        f"{fa.get('normal_test_sessions', 0)} sessions ({fa.get('normal_total_hours', 0.0):.3f} hrs) -> "
        f"{fa.get('findings_per_session', 0.0):.3f}/session, {fa.get('findings_per_hour', 0.0):.3f}/hr"
    )

    rw = summary.get("real_world", {})
    print("\n=== Real-world check (Held-Out external_normal Chunks) ===")
    rw_status = rw.get("status", "insufficient")
    rw_roles = rw.get("per_role_counts", {})
    print(
        f"Status: {rw_status} | Files: {rw.get('files', 0)} | Chunks: {rw.get('chunks', 0)} | "
        f"Windows: total={rw.get('windows_total', 0)}, clean={rw.get('windows_clean', 0)}, "
        f"excluded_by_rules={rw.get('excluded_by_rules', 0)}"
    )
    print(
        f"Split: train={rw_roles.get('train_chunks', 0)} chunks ({rw_roles.get('train_windows', 0)} win x{rw.get('real_weight', config.REAL_WEIGHT)}={rw_roles.get('train_windows_weighted', 0)}), "
        f"val={rw_roles.get('val_chunks', 0)} chunks ({rw_roles.get('val_windows', 0)} win), "
        f"test={rw_roles.get('test_chunks', 0)} chunks ({rw_roles.get('test_windows', 0)} win)"
    )
    t_syn = summary.get("threshold_synthetic")
    t_real = summary.get("threshold_real")
    t_fin = summary.get("threshold")
    n_vr = summary.get("n_val_real", 0)
    t_real_str = f"{t_real:.6f}" if t_real is not None else "N/A"
    t_syn_str = f"{t_syn:.6f}" if t_syn is not None else "N/A"
    print(
        f"Thresholds: threshold_synthetic={t_syn_str}, threshold_real={t_real_str} "
        f"(n_val_real={n_vr}) -> final threshold={float(t_fin or 0.0):.6f}"
    )
    far = rw.get("false_alarm_rate", {})
    if rw_status == "ok" and far.get("test_windows", 0) > 0:
        n_rt = far["test_windows"]
        print(f"{'Model':<26} {'False Alarm Rate':<18} {'Flagged / Test Windows'}")
        for mkey, lbl, cnt_k in (
            ("isolation_forest", "Isolation Forest", "if_flagged"),
            ("threshold_baseline", "Threshold Baseline", "baseline_flagged"),
            ("hybrid", "Hybrid (Rules OR IF)", "hybrid_flagged"),
        ):
            rate_val = far.get(mkey)
            rate_str = f"{float(rate_val):.4f}" if rate_val is not None else "N/A"
            print(f"{lbl:<26} {rate_str:<18} {far.get(cnt_k, 0)} / {n_rt}")
    else:
        print("Insufficient real normal chunks (< 4 chunks of 120s); add captures to data/dataset/external_normal.")

    print(f"\nProduction model saved: {summary['model_path']}")
    print(f"Evaluation artifacts:   {config.EVAL_REPORTS_DIR}")


if __name__ == "__main__":
    main()
