import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Model training, multi-seed zero-leakage evaluation, and Matplotlib figure generation.

Owner: Wahid
"""

from collections.abc import Callable
import json
import pathlib
import sys as _sys
import threading
import time
from typing import Any, Optional, Union

import joblib
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
import numpy as np
import pandas as pd
import sklearn

import config
from engine.detector import AnomalyDetector, ThresholdBaseline
from engine.evaluation import combine_hybrid_predictions, compute_event_level_metrics, evaluate, split_by_session
from engine.exceptions import AnalysisCancelled
from engine.explainer import compute_baseline
from engine.features import FEATURE_COLUMNS, FeatureBuilder
from engine.models import WindowMetrics
from service.analysis_service import run_analysis
from service.dataset_service import build_effective_manifest, load_training_dataset
from testbed.dataset_generator import generate_dataset

logger = config.get_logger(__name__)

EVAL_SEEDS: tuple[int, ...] = (1, 2, 3, 4, 5)


def _save_fig(fig: Figure, path: pathlib.Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    FigureCanvasAgg(fig)
    fig.savefig(path, dpi=200, bbox_inches="tight", facecolor="#FFFFFF")


def _plot_confusion_matrix(cm: list[list[int]], title: str, out_path: pathlib.Path) -> None:
    arr = np.asarray(cm, dtype=int)
    fig = Figure(figsize=(4.6, 4.0), facecolor="#FFFFFF")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#FFFFFF")
    ax.imshow(arr, cmap="Blues", aspect="equal")

    labels = ["Normal (0)", "Anomaly (1)"]
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_yticklabels(labels, fontsize=9)
    ax.set_xlabel("Predicted Label", fontsize=10, fontweight="bold")
    ax.set_ylabel("True Label", fontsize=10, fontweight="bold")
    ax.set_title(title, fontsize=11, fontweight="bold", pad=10)

    thresh = arr.max() / 2.0 if arr.size else 0.0
    for i in range(2):
        for j in range(2):
            val = int(arr[i, j])
            ax.text(
                j,
                i,
                f"{val:,}",
                ha="center",
                va="center",
                color="#FFFFFF" if val > thresh else "#0F172A",
                fontsize=11,
                fontweight="bold",
            )
    fig.tight_layout()
    _save_fig(fig, out_path)


def _plot_comparison_bar(five_seed: dict[str, Any], out_path: pathlib.Path) -> None:
    metrics = ("precision", "recall", "f1", "fpr")
    titles = ("Precision", "Recall", "F1-Score", "FPR")
    if_means = [five_seed["isolation_forest"][m]["mean"] for m in metrics]
    if_stds = [five_seed["isolation_forest"][m]["std"] for m in metrics]
    bl_means = [five_seed["threshold_baseline"][m]["mean"] for m in metrics]
    bl_stds = [five_seed["threshold_baseline"][m]["std"] for m in metrics]
    has_hybrid = "hybrid" in five_seed and bool(five_seed["hybrid"])
    hyb_means = [five_seed["hybrid"][m]["mean"] for m in metrics] if has_hybrid else []
    hyb_stds = [five_seed["hybrid"][m]["std"] for m in metrics] if has_hybrid else []

    x = np.arange(len(metrics))
    fig = Figure(figsize=(7.2, 4.3), facecolor="#FFFFFF")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#FFFFFF")
    if has_hybrid:
        w = 0.25
        ax.bar(x - w, if_means, w, yerr=if_stds, capsize=3, label="Isolation Forest", color="#0284C7")
        ax.bar(x, bl_means, w, yerr=bl_stds, capsize=3, label="Threshold Baseline", color="#F59E0B")
        ax.bar(x + w, hyb_means, w, yerr=hyb_stds, capsize=3, label="Hybrid (Rules OR IF)", color="#7C3AED")
    else:
        w = 0.35
        ax.bar(x - w / 2, if_means, w, yerr=if_stds, capsize=4, label="Isolation Forest", color="#0284C7")
        ax.bar(x + w / 2, bl_means, w, yerr=bl_stds, capsize=4, label="Threshold Baseline", color="#F59E0B")
    ax.set_xticks(x)
    ax.set_xticklabels(titles, fontsize=10)
    ax.set_ylim(0.0, 1.12)
    ax.set_ylabel("Score (5-Seed Mean ± Std)", fontsize=10, fontweight="bold")
    ax.set_title("Isolation Forest vs Threshold Baseline vs Hybrid", fontsize=11, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=True, fontsize=8)
    fig.tight_layout()
    _save_fig(fig, out_path)


def _plot_event_recall(event_level: dict[str, Any], out_path: pathlib.Path) -> None:
    per_scen = event_level.get("per_scenario", {})
    scenarios = sorted(per_scen.keys())
    fig = Figure(figsize=(7.6, max(4.2, 0.48 * max(len(scenarios), 1) + 1.4)), facecolor="#FFFFFF")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#FFFFFF")
    if scenarios:
        y = np.arange(len(scenarios))
        h = 0.36
        ev_recs = [float(per_scen[s].get("event_recall", 0.0)) for s in scenarios]
        cat_rates = [float(per_scen[s].get("category_correct_rate", 0.0)) for s in scenarios]
        ax.barh(y + h / 2, ev_recs, h, label="Event Recall (±5s overlap)", color="#7C3AED")
        ax.barh(y - h / 2, cat_rates, h, label="Category-Correct Rate", color="#16A34A")
        ax.set_yticks(y)
        ax.set_yticklabels(scenarios, fontsize=9)
        ax.set_xlim(0.0, 1.08)
        ax.set_xlabel("Rate (0.0 - 1.0)", fontsize=10, fontweight="bold")
        ax.set_title("End-to-End Event Detection Recall on Seed-42 Test Sessions", fontsize=11, fontweight="bold")
        ax.grid(axis="x", linestyle="--", alpha=0.35)
        ax.legend(loc="lower right", frameon=True, fontsize=9)
    else:
        ax.text(0.5, 0.5, "No injected test events evaluated", ha="center", va="center", color="#64748B")
    fig.tight_layout()
    _save_fig(fig, out_path)


def _plot_per_scenario_recall(per_scen: dict[str, dict[str, float]], out_path: pathlib.Path) -> None:
    scenarios = sorted(per_scen.keys())
    if not scenarios:
        return
    if_vals = [per_scen[s]["if_recall_mean"] for s in scenarios]
    bl_vals = [per_scen[s]["baseline_recall_mean"] for s in scenarios]

    y = np.arange(len(scenarios))
    h = 0.36
    fig = Figure(figsize=(7.6, max(4.2, 0.48 * len(scenarios) + 1.4)), facecolor="#FFFFFF")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#FFFFFF")
    ax.barh(y + h / 2, if_vals, h, label="Isolation Forest", color="#0284C7")
    ax.barh(y - h / 2, bl_vals, h, label="Threshold Baseline", color="#F59E0B")
    ax.set_yticks(y)
    ax.set_yticklabels(scenarios, fontsize=9)
    ax.set_xlim(0.0, 1.08)
    ax.set_xlabel("Recall (5-Seed Mean)", fontsize=10, fontweight="bold")
    ax.set_title("Per-Scenario Anomaly Recall: IF vs Baseline", fontsize=11, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.legend(loc="lower right", frameon=True, fontsize=9)
    fig.tight_layout()
    _save_fig(fig, out_path)


def _plot_score_distribution(
    norm_scores: np.ndarray,
    anom_scores: np.ndarray,
    threshold: float,
    out_path: pathlib.Path,
) -> None:
    fig = Figure(figsize=(6.8, 4.2), facecolor="#FFFFFF")
    ax = fig.add_subplot(111)
    ax.set_facecolor("#FFFFFF")
    if len(norm_scores) > 0:
        ax.hist(norm_scores, bins=30, alpha=0.65, density=True, label="Normal Test Windows", color="#16A34A")
    if len(anom_scores) > 0:
        ax.hist(anom_scores, bins=30, alpha=0.65, density=True, label="Anomalous Test Windows", color="#DC2626")
    ax.axvline(threshold, color="#0F172A", linestyle="--", linewidth=1.8, label=f"Threshold ({threshold:.4f})")
    ax.set_xlabel("Anomaly Score (-score_samples, higher = more abnormal)", fontsize=10, fontweight="bold")
    ax.set_ylabel("Density", fontsize=10, fontweight="bold")
    ax.set_title("Isolation Forest Test Score Distribution (Seed 42)", fontsize=11, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=True, fontsize=9)
    fig.tight_layout()
    _save_fig(fig, out_path)


def _compute_baseline_from_df(df: pd.DataFrame) -> dict[str, dict[str, float]]:
    """Build `compute_baseline` statistics directly from a training windows DataFrame."""
    if df.empty:
        return compute_baseline([])
    wins: list[WindowMetrics] = []
    for row in df.itertuples(index=False):
        rtt_raw = getattr(row, "avg_handshake_rtt_ms", None)
        dns_raw = getattr(row, "avg_dns_response_ms", None)
        rtt_val = None if (rtt_raw is None or (isinstance(rtt_raw, float) and np.isnan(rtt_raw))) else float(rtt_raw)
        dns_val = None if (dns_raw is None or (isinstance(dns_raw, float) and np.isnan(dns_raw))) else float(dns_raw)
        wins.append(
            WindowMetrics(
                window_start=float(getattr(row, "window_start", 0.0)),
                window_end=float(getattr(row, "window_end", 0.0)),
                flow_count=int(getattr(row, "flow_count", 0)),
                packets=int(getattr(row, "packets", 0)),
                bytes=int(getattr(row, "bytes", 0)),
                throughput_bps=float(getattr(row, "throughput_bps", 0.0)),
                retransmissions=int(getattr(row, "retransmissions", 0)),
                retrans_rate=float(getattr(row, "retrans_rate", 0.0)),
                avg_handshake_rtt_ms=rtt_val,
                avg_dns_response_ms=dns_val,
                max_distinct_dst_ports=int(getattr(row, "max_distinct_dst_ports", 0)),
            )
        )
    return compute_baseline(wins)


def _run_single_seed(
    manifest_df: pd.DataFrame,
    clean_df: pd.DataFrame,
    seed: int,
    random_state: Optional[int] = None,
    dual_threshold: bool = False,
) -> dict[str, Any]:
    """Execute one leakage-free split -> train -> val-calibrate -> test evaluation."""
    train_ids, val_ids, test_ids = split_by_session(manifest_df, seed=seed)

    role_series = (
        clean_df["role_hint"].astype(str)
        if "role_hint" in clean_df.columns
        else pd.Series("normal", index=clean_df.index)
    )
    is_real = role_series == "real_normal"

    train_synth_df = clean_df[clean_df["session_id"].isin(train_ids) & (clean_df["label"] == 0) & (~is_real)]
    train_real_df = clean_df[clean_df["session_id"].isin(train_ids) & (clean_df["label"] == 0) & is_real]
    real_weight = max(1, int(config.REAL_WEIGHT))
    if not train_real_df.empty:
        real_rep = pd.concat([train_real_df] * real_weight, ignore_index=True)
        train_df = (
            pd.concat([train_synth_df, real_rep], ignore_index=True)
            .sample(frac=1.0, random_state=int(seed))
            .reset_index(drop=True)
        )
    else:
        train_df = train_synth_df

    val_df = clean_df[clean_df["session_id"].isin(val_ids) & (clean_df["label"] == 0)]
    val_synth_df = val_df[role_series.loc[val_df.index] != "real_normal"] if not val_df.empty else val_df
    val_real_df = val_df[role_series.loc[val_df.index] == "real_normal"] if not val_df.empty else val_df

    test_df = clean_df[clean_df["session_id"].isin(test_ids) & (~is_real)]
    real_test_df = clean_df[clean_df["session_id"].isin(test_ids) & is_real & (clean_df["label"] == 0)]

    builder = FeatureBuilder().fit(train_df)
    X_train = builder.transform(train_df)
    X_test = builder.transform(test_df)

    model_seed = seed if random_state is None else int(random_state)
    detector = AnomalyDetector(n_estimators=300, random_state=model_seed, target_fpr=config.ML_TARGET_FPR)

    if dual_threshold:
        X_val_synth = builder.transform(val_synth_df) if not val_synth_df.empty else X_train
        X_val_real = builder.transform(val_real_df) if not val_real_df.empty else None
        X_val = builder.transform(val_df) if not val_df.empty else X_train
        exp_baseline = _compute_baseline_from_df(train_df)
        detector.fit(
            X_train,
            val_normal_df=X_val_synth,
            builder=builder,
            val_real_normal_df=X_val_real,
            explanation_baseline=exp_baseline,
        )
    else:
        X_val = builder.transform(val_df) if not val_df.empty else X_train
        detector.fit(X_train, val_normal_df=X_val, builder=builder)
        X_val_synth = X_val

    baseline = ThresholdBaseline().fit()

    y_true = [int(v) for v in test_df["label"].tolist()]
    if_scores = detector.score(X_test)
    if_preds = detector.predict(X_test).tolist()
    bl_preds = baseline.predict(test_df).tolist()
    hyb_preds = combine_hybrid_predictions(if_preds, bl_preds)

    if_metrics = evaluate(y_true, if_preds)
    bl_metrics = evaluate(y_true, bl_preds)
    hyb_metrics = evaluate(y_true, hyb_preds)

    real_eval: dict[str, Any] = {
        "test_windows": int(len(real_test_df)),
        "if_flagged": 0,
        "baseline_flagged": 0,
        "hybrid_flagged": 0,
        "if_far": None,
        "baseline_far": None,
        "hybrid_far": None,
    }
    if not real_test_df.empty:
        X_real_test = builder.transform(real_test_df)
        if_r_preds = detector.predict(X_real_test).tolist()
        bl_r_preds = baseline.predict(real_test_df).tolist()
        hyb_r_preds = combine_hybrid_predictions(if_r_preds, bl_r_preds)
        n_rt = len(real_test_df)
        real_eval.update(
            {
                "if_flagged": int(sum(if_r_preds)),
                "baseline_flagged": int(sum(bl_r_preds)),
                "hybrid_flagged": int(sum(hyb_r_preds)),
                "if_far": round(float(sum(if_r_preds) / n_rt), 4),
                "baseline_far": round(float(sum(bl_r_preds) / n_rt), 4),
                "hybrid_far": round(float(sum(hyb_r_preds) / n_rt), 4),
            }
        )

    # Per-scenario recall over injected anomaly windows in test split
    per_scen: dict[str, dict[str, float]] = {}
    if not test_df.empty:
        test_reset = test_df.reset_index(drop=True)
        for scen in sorted(test_reset["scenario"].astype(str).unique()):
            if scen in ("normal", "external_normal"):
                continue
            mask = (test_reset["scenario"].astype(str) == scen) & (test_reset["label"] == 1)
            idxs = [int(i) for i, m in enumerate(mask) if m]
            if not idxs:
                continue
            y_sub = [y_true[i] for i in idxs]
            if_sub = [if_preds[i] for i in idxs]
            bl_sub = [bl_preds[i] for i in idxs]
            hyb_sub = [hyb_preds[i] for i in idxs]
            per_scen[scen] = {
                "if_recall": evaluate(y_sub, if_sub)["recall"],
                "baseline_recall": evaluate(y_sub, bl_sub)["recall"],
                "hybrid_recall": evaluate(y_sub, hyb_sub)["recall"],
                "windows": len(idxs),
            }

    return {
        "seed": seed,
        "train_sessions": len(train_ids),
        "val_sessions": len(val_ids),
        "test_sessions": len(test_ids),
        "train_ids": list(train_ids),
        "val_ids": list(val_ids),
        "test_ids": list(test_ids),
        "n_train_windows": len(X_train),
        "n_val_windows": len(X_val),
        "n_test_windows": len(X_test),
        "detector": detector,
        "if_metrics": if_metrics,
        "baseline_metrics": bl_metrics,
        "hybrid_metrics": hyb_metrics,
        "real_eval": real_eval,
        "per_scenario": per_scen,
        "y_test": np.asarray(y_true, dtype=int),
        "test_scores": if_scores,
    }


def _evaluate_event_level_on_test_sessions(
    ds_dir: pathlib.Path,
    manifest_df: pd.DataFrame,
    test_ids: list[str],
    model_path: pathlib.Path,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, Any]:
    """Run end-to-end `run_analysis()` on seed-42 TEST sessions and compute event/false-alarm metrics."""
    intervals_path = ds_dir / "intervals.json"
    intervals_map: dict[str, list[dict[str, Any]]] = {}
    if intervals_path.is_file():
        try:
            intervals_map = json.loads(intervals_path.read_text(encoding="utf-8"))
        except Exception:
            intervals_map = {}

    meta_by_sid: dict[str, dict[str, Any]] = {}
    for row in manifest_df.to_dict("records"):
        meta_by_sid[str(row["session_id"])] = row

    orig_model_path = config.MODEL_PATH
    session_evals: list[dict[str, Any]] = []
    try:
        config.MODEL_PATH = model_path  # type: ignore[misc]
        for sid in test_ids:
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled("Training cancelled during event-level evaluation")
            pcap_file = ds_dir / "sessions" / f"{sid}.pcap"
            if not pcap_file.is_file():
                continue
            res = run_analysis(pcap_file, cancel_event=cancel_event)
            meta = meta_by_sid.get(sid, {})
            role = str(meta.get("role_hint", "normal"))
            scenario = str(meta.get("scenario", "normal"))
            dur_s = float(res.summary.get("duration_s", meta.get("duration_s", 0.0)))
            session_evals.append(
                {
                    "session_id": sid,
                    "role": role,
                    "scenario": scenario,
                    "duration_s": dur_s,
                    "intervals": intervals_map.get(sid, []),
                    "findings": [
                        {
                            "category": f.category,
                            "start_ts": float(f.start_ts),
                            "end_ts": float(f.end_ts),
                        }
                        for f in res.findings
                    ],
                }
            )
    finally:
        config.MODEL_PATH = orig_model_path  # type: ignore[misc]

    return compute_event_level_metrics(session_evals, tolerance_s=5.0)


def train_and_evaluate(
    progress_cb: Optional[Callable[[float, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    dataset_dir: Union[str, pathlib.Path] = config.DATASET_DIR,
    model_path: Union[str, pathlib.Path] = config.MODEL_PATH,
    eval_dir: Union[str, pathlib.Path] = config.EVAL_REPORTS_DIR,
) -> dict[str, Any]:
    """Train, multi-seed evaluate, and persist production Isolation Forest model + plots + JSON summary."""
    t_start = time.perf_counter()
    ds_dir = pathlib.Path(dataset_dir)
    mdl_path = pathlib.Path(model_path)
    out_eval_dir = pathlib.Path(eval_dir)

    def _emit(pct: float, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(pct, msg)

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled("Training cancelled by user")

    _check_cancel()
    _emit(0.10, "Checking dataset manifest and captures...")
    manifest_path = ds_dir / "manifest.csv"
    if not manifest_path.is_file():
        generate_dataset(dataset_dir=ds_dir, verbose=False)

    _check_cancel()
    _emit(0.30, "Parsing/loading cached dataset windows...")
    raw_df = load_training_dataset(ds_dir)
    base_manifest_df = pd.read_csv(manifest_path)
    manifest_df = build_effective_manifest(base_manifest_df, raw_df)

    ambiguous_cnt = int((raw_df["label"] == -1).sum()) if not raw_df.empty else 0
    clean_df = raw_df[raw_df["label"] != -1].copy()

    _check_cancel()
    _emit(0.50, "Running 5-seed evaluation (IF vs Baseline)...")
    seed_runs: list[dict[str, Any]] = []
    for s in EVAL_SEEDS:
        _check_cancel()
        seed_runs.append(_run_single_seed(manifest_df, clean_df, seed=s))

    # Aggregate 5-seed mean +- std
    agg_keys = ("precision", "recall", "f1", "fpr", "accuracy")
    five_seed_summary: dict[str, dict[str, dict[str, float]]] = {
        "isolation_forest": {},
        "threshold_baseline": {},
        "hybrid": {},
    }
    for model_key, metric_src in (
        ("isolation_forest", "if_metrics"),
        ("threshold_baseline", "baseline_metrics"),
        ("hybrid", "hybrid_metrics"),
    ):
        for mk in agg_keys:
            vals = [float(r[metric_src][mk]) for r in seed_runs]
            five_seed_summary[model_key][mk] = {
                "mean": round(float(np.mean(vals)), 4),
                "std": round(float(np.std(vals, ddof=0)), 4),
            }

    all_scens = sorted({sc for r in seed_runs for sc in r["per_scenario"].keys()})
    per_scen_summary: dict[str, dict[str, Any]] = {}
    for sc in all_scens:
        if_recs = [r["per_scenario"][sc]["if_recall"] for r in seed_runs if sc in r["per_scenario"]]
        bl_recs = [r["per_scenario"][sc]["baseline_recall"] for r in seed_runs if sc in r["per_scenario"]]
        hyb_recs = [r["per_scenario"][sc]["hybrid_recall"] for r in seed_runs if sc in r["per_scenario"]]
        per_scen_summary[sc] = {
            "if_recall_mean": round(float(np.mean(if_recs)), 4) if if_recs else 0.0,
            "if_recall_std": round(float(np.std(if_recs, ddof=0)), 4) if if_recs else 0.0,
            "baseline_recall_mean": round(float(np.mean(bl_recs)), 4) if bl_recs else 0.0,
            "baseline_recall_std": round(float(np.std(bl_recs, ddof=0)), 4) if bl_recs else 0.0,
            "hybrid_recall_mean": round(float(np.mean(hyb_recs)), 4) if hyb_recs else 0.0,
            "hybrid_recall_std": round(float(np.std(hyb_recs, ddof=0)), 4) if hyb_recs else 0.0,
            "windows": int(seed_runs[0]["per_scenario"].get(sc, {}).get("windows", 0)),
        }

    _check_cancel()
    _emit(0.75, "Fitting production Isolation Forest (seed 42)...")
    prod_run = _run_single_seed(
        manifest_df,
        clean_df,
        seed=config.DATASET_SEED,
        random_state=config.DATASET_SEED,
        dual_threshold=True,
    )
    prod_detector: AnomalyDetector = prod_run["detector"]
    prod_detector.save(mdl_path)

    _check_cancel()
    _emit(0.84, "Evaluating end-to-end event detection on seed-42 test sessions...")
    synth_test_ids = [sid for sid in prod_run["test_ids"] if not sid.startswith("ext_")]
    event_level = _evaluate_event_level_on_test_sessions(
        ds_dir=ds_dir,
        manifest_df=base_manifest_df,
        test_ids=synth_test_ids,
        model_path=mdl_path,
        cancel_event=cancel_event,
    )

    _check_cancel()
    _emit(0.92, "Saving evaluation plots and JSON summary...")
    _plot_confusion_matrix(
        prod_run["if_metrics"]["confusion_matrix"],
        "Isolation Forest Confusion Matrix (Seed 42)",
        out_eval_dir / "confusion_matrix_if.png",
    )
    _plot_confusion_matrix(
        prod_run["baseline_metrics"]["confusion_matrix"],
        "Threshold Baseline Confusion Matrix (Seed 42)",
        out_eval_dir / "confusion_matrix_baseline.png",
    )
    _plot_comparison_bar(five_seed_summary, out_eval_dir / "comparison_bar.png")
    _plot_per_scenario_recall(per_scen_summary, out_eval_dir / "per_scenario_recall.png")
    _plot_event_recall(event_level, out_eval_dir / "event_recall.png")

    y_test = prod_run["y_test"]
    scores_test = prod_run["test_scores"]
    norm_s = scores_test[y_test == 0]
    anom_s = scores_test[y_test == 1]
    _plot_score_distribution(
        norm_s,
        anom_s,
        prod_detector.threshold,
        out_eval_dir / "score_distribution.png",
    )

    # Persist lightweight binned histogram data so ModelPage draws score distribution in active app theme
    if len(scores_test) > 0:
        s_min = float(np.min(scores_test))
        s_max = float(np.max(scores_test))
        if abs(s_max - s_min) < 1e-6:
            s_max = s_min + 0.1
        bin_edges = np.linspace(s_min, s_max, 29)
        norm_hist, _ = np.histogram(norm_s, bins=bin_edges, density=True) if len(norm_s) > 0 else (np.zeros(28), bin_edges)
        anom_hist, _ = np.histogram(anom_s, bins=bin_edges, density=True) if len(anom_s) > 0 else (np.zeros(28), bin_edges)
        score_histogram = {
            "edges": [round(float(x), 5) for x in bin_edges.tolist()],
            "normal_density": [round(float(x), 5) for x in np.nan_to_num(norm_hist, nan=0.0).tolist()],
            "anomalous_density": [round(float(x), 5) for x in np.nan_to_num(anom_hist, nan=0.0).tolist()],
        }
    else:
        score_histogram = {"edges": [], "normal_density": [], "anomalous_density": []}

    role_col = "role_hint" if "role_hint" in manifest_df.columns else "scenario"
    sessions_by_role = {str(k): int(v) for k, v in manifest_df[role_col].value_counts().to_dict().items()}
    sessions_by_scenario = {str(k): int(v) for k, v in manifest_df["scenario"].value_counts().to_dict().items()}
    windows_by_label = {str(k): int(v) for k, v in raw_df["label"].value_counts().to_dict().items()} if not raw_df.empty else {}

    # Real-world evaluation summary (external_normal chunks held out from seed-42 split)
    ext_dir = ds_dir / "external_normal"
    real_files_cnt = (
        len([p for p in ext_dir.iterdir() if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap")])
        if ext_dir.is_dir()
        else 0
    )
    has_role = not raw_df.empty and "role_hint" in raw_df.columns
    real_raw_df = raw_df[raw_df["role_hint"].astype(str) == "real_normal"] if has_role else pd.DataFrame()
    real_clean_df = real_raw_df[real_raw_df["label"] == 0] if not real_raw_df.empty else pd.DataFrame()
    real_excluded_cnt = int((real_raw_df["label"] == -1).sum()) if not real_raw_df.empty else 0

    real_chunk_ids = (
        set(manifest_df.loc[manifest_df[role_col].astype(str) == "real_normal", "session_id"].astype(str))
        if role_col in manifest_df.columns
        else set()
    )
    r_train_ids = [s for s in prod_run["train_ids"] if s in real_chunk_ids]
    r_val_ids = [s for s in prod_run["val_ids"] if s in real_chunk_ids]
    r_test_ids = [s for s in prod_run["test_ids"] if s in real_chunk_ids]
    r_train_w = int(real_clean_df["session_id"].isin(r_train_ids).sum()) if not real_clean_df.empty else 0
    r_val_w = int(real_clean_df["session_id"].isin(r_val_ids).sum()) if not real_clean_df.empty else 0
    r_test_w = int(real_clean_df["session_id"].isin(r_test_ids).sum()) if not real_clean_df.empty else 0

    real_eval = prod_run["real_eval"]
    rw_status = "ok" if (len(real_chunk_ids) >= 4 and int(real_eval["test_windows"]) > 0) else "insufficient"
    real_world = {
        "status": rw_status,
        "files": int(real_files_cnt),
        "chunks": int(len(real_chunk_ids)),
        "windows_total": int(len(real_raw_df)),
        "windows_clean": int(len(real_clean_df)),
        "excluded_by_rules": int(real_excluded_cnt),
        "real_weight": int(max(1, int(config.REAL_WEIGHT))),
        "threshold_synthetic": (
            round(float(prod_detector.threshold_synthetic), 6)
            if prod_detector.threshold_synthetic is not None
            else None
        ),
        "threshold_real": (
            round(float(prod_detector.threshold_real), 6)
            if prod_detector.threshold_real is not None
            else None
        ),
        "n_val_real": int(prod_detector.n_val_real),
        "per_role_counts": {
            "train_chunks": len(r_train_ids),
            "val_chunks": len(r_val_ids),
            "test_chunks": len(r_test_ids),
            "train_windows": r_train_w,
            "train_windows_weighted": r_train_w * max(1, int(config.REAL_WEIGHT)),
            "val_windows": r_val_w,
            "test_windows": r_test_w,
        },
        "false_alarm_rate": {
            "isolation_forest": real_eval["if_far"],
            "threshold_baseline": real_eval["baseline_far"],
            "hybrid": real_eval["hybrid_far"],
            "test_windows": int(real_eval["test_windows"]),
            "if_flagged": int(real_eval["if_flagged"]),
            "baseline_flagged": int(real_eval["baseline_flagged"]),
            "hybrid_flagged": int(real_eval["hybrid_flagged"]),
        },
    }

    elapsed_s = round(time.perf_counter() - t_start, 3)

    summary: dict[str, Any] = {
        "model_path": str(mdl_path),
        "trained_at": prod_detector._trained_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset": {
            "sessions_total": int(len(manifest_df)),
            "sessions_by_role": sessions_by_role,
            "sessions_by_scenario": sessions_by_scenario,
            "windows_total": int(len(raw_df)),
            "clean_windows": int(len(clean_df)),
            "ambiguous_excluded": ambiguous_cnt,
            "windows_by_label": windows_by_label,
        },
        "real_world": real_world,
        "threshold": round(float(prod_detector.threshold), 6),
        "threshold_synthetic": (
            round(float(prod_detector.threshold_synthetic), 6)
            if prod_detector.threshold_synthetic is not None
            else None
        ),
        "threshold_real": (
            round(float(prod_detector.threshold_real), 6)
            if prod_detector.threshold_real is not None
            else None
        ),
        "n_val_real": int(prod_detector.n_val_real),
        "target_fpr": config.ML_TARGET_FPR,
        "features": list(FEATURE_COLUMNS),
        "seed_42": {
            "train_sessions": prod_run["train_sessions"],
            "val_sessions": prod_run["val_sessions"],
            "test_sessions": prod_run["test_sessions"],
            "n_train_windows": prod_run["n_train_windows"],
            "n_val_windows": prod_run["n_val_windows"],
            "n_test_windows": prod_run["n_test_windows"],
            "isolation_forest": prod_run["if_metrics"],
            "threshold_baseline": prod_run["baseline_metrics"],
            "hybrid": prod_run["hybrid_metrics"],
            "per_scenario": prod_run["per_scenario"],
        },
        "five_seed_summary": five_seed_summary,
        "per_scenario_recall": per_scen_summary,
        "hybrid": {
            "rule": "ThresholdBaseline OR IsolationForest (per window)",
            "five_seed_summary": five_seed_summary["hybrid"],
            "seed_42": prod_run["hybrid_metrics"],
            "per_scenario_recall": {
                sc: {
                    "recall_mean": per_scen_summary[sc]["hybrid_recall_mean"],
                    "recall_std": per_scen_summary[sc]["hybrid_recall_std"],
                    "windows": per_scen_summary[sc]["windows"],
                }
                for sc in all_scens
            },
        },
        "event_level": event_level,
        "score_histogram": score_histogram,
        "versions": {
            "python": _sys.version.split()[0],
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "joblib": joblib.__version__,
        },
        "training_seconds": elapsed_s,
        "limitations": [
            "WindowMetrics aggregates L3/L4 telemetry and lacks L2 MAC-conflict features, so stealthy ARP spoofing is caught by ArpSpoofDetector rules rather than window-level ML.",
            "Trained predominantly on synthetic profile distributions; real enterprise captures should add external_normal traces for calibration.",
            "ThresholdBaseline can outperform unsupervised Isolation Forest on severe single-metric threshold breaches, while Isolation Forest excels on subtle/multivariate anomalies (loss_light, flood_burst, small_packet_storm, combined).",
            (
                f"Event-level false-alarm rate relies on only {event_level['false_alarms']['normal_test_sessions']} normal test session(s) "
                f"({event_level['false_alarms']['normal_total_seconds'] / 60.0:.1f} min of normal traffic in the seed-42 test split); "
                "larger real-world normal corpora are needed to tighten false-alarm confidence bounds."
            ),
        ],
    }

    summary_path = mdl_path.parent / "evaluation_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    _emit(1.0, "Training and evaluation complete.")
    return summary


def load_summary(
    model_dir: Union[str, pathlib.Path] = config.MODELS_DIR,
) -> Optional[dict[str, Any]]:
    """Load persisted `evaluation_summary.json` from `model_dir`, returning None if absent."""
    p = pathlib.Path(model_dir) / "evaluation_summary.json"
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
