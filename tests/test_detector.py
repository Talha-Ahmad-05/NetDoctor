import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for IsolationForest detector, validation FPR calibration, and schema validation.

Owner: Wahid
"""

import tempfile
import traceback
import joblib
import numpy as np
import pandas as pd

from engine.detector import AnomalyDetector
from engine.exceptions import ModelLoadError
from engine.features import FEATURE_COLUMNS


def _synthetic_feature_df(n: int, seed: int, anomaly: bool = False) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    if not anomaly:
        data = {
            "log_throughput": rng.normal(12.0, 0.35, size=n),
            "log_packets": rng.normal(4.2, 0.25, size=n),
            "flow_count": rng.normal(6.0, 1.5, size=n),
            "avg_packet_size": rng.normal(750.0, 60.0, size=n),
            "packets_per_flow": rng.normal(12.0, 2.0, size=n),
            "retrans_rate": rng.uniform(0.0, 0.008, size=n),
            "rtt_ms": rng.normal(22.0, 4.0, size=n),
            "dns_ms": rng.normal(25.0, 5.0, size=n),
            "log_dst_ports": rng.normal(1.1, 0.2, size=n),
            "has_rtt": np.ones(n),
            "has_dns": np.ones(n),
        }
    else:
        data = {
            "log_throughput": rng.normal(16.5, 0.3, size=n),
            "log_packets": rng.normal(8.2, 0.3, size=n),
            "flow_count": rng.normal(35.0, 4.0, size=n),
            "avg_packet_size": rng.normal(1350.0, 50.0, size=n),
            "packets_per_flow": rng.normal(95.0, 10.0, size=n),
            "retrans_rate": rng.uniform(0.10, 0.25, size=n),
            "rtt_ms": rng.normal(280.0, 30.0, size=n),
            "dns_ms": rng.normal(450.0, 40.0, size=n),
            "log_dst_ports": rng.normal(4.5, 0.3, size=n),
            "has_rtt": np.ones(n),
            "has_dns": np.ones(n),
        }
    return pd.DataFrame(data, columns=FEATURE_COLUMNS)


def test_planted_outliers_and_val_fpr() -> None:
    """Validation FPR stays near ML_TARGET_FPR and planted multivariate outliers score >= threshold."""
    train_df = _synthetic_feature_df(250, seed=10, anomaly=False)
    val_df = _synthetic_feature_df(100, seed=11, anomaly=False)
    outliers_df = _synthetic_feature_df(20, seed=12, anomaly=True)

    det = AnomalyDetector(n_estimators=100, random_state=42, target_fpr=0.02)
    det.fit(train_df, val_normal_df=val_df)

    val_preds = det.predict(val_df)
    val_fpr = float(val_preds.mean())
    assert 0.0 <= val_fpr <= 0.05, f"Validation FPR drifted from 0.02 target: {val_fpr}"

    out_preds = det.predict(outliers_df)
    assert out_preds.sum() == len(outliers_df), f"Expected all planted outliers flagged, got {out_preds.sum()}"


def test_save_load_identical_scores_and_bad_schema() -> None:
    """Save/load reproduces identical scores, and mismatched columns raise ModelLoadError."""
    train_df = _synthetic_feature_df(80, seed=20, anomaly=False)
    det = AnomalyDetector(n_estimators=50, random_state=42).fit(train_df)
    scores_before = det.score(train_df)

    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "model.joblib"
        det.save(path)
        loaded = AnomalyDetector.load(path)
        scores_after = loaded.score(train_df)
        assert np.allclose(scores_before, scores_after, atol=1e-12)

        bad_path = pathlib.Path(tmp) / "bad_cols.joblib"
        bundle = joblib.load(path)
        bundle["feature_columns"] = ["wrong_col_1", "wrong_col_2"]
        joblib.dump(bundle, bad_path)
        try:
            AnomalyDetector.load(bad_path)
            raise AssertionError("Expected ModelLoadError for mismatched feature_columns")
        except ModelLoadError:
            pass


def test_dual_threshold_calibration_and_bundle_metadata() -> None:
    """Verify max(synth, real), <50 real uses max, >=50 real uses higher quantile, and baseline saves."""
    train_df = _synthetic_feature_df(200, seed=30, anomaly=False)
    val_synth = _synthetic_feature_df(100, seed=31, anomaly=False)

    # Case 1: Fewer than 50 real validation windows with elevated scores -> uses exact max(real_scores)
    val_real_small = _synthetic_feature_df(18, seed=32, anomaly=True)  # shifted so max > synth quantile
    dummy_base = {"retrans_rate": {"median": 0.002, "mad": 0.001}}

    det_small = AnomalyDetector(n_estimators=60, random_state=42, target_fpr=0.02)
    det_small.fit(
        train_df,
        val_normal_df=val_synth,
        val_real_normal_df=val_real_small,
        explanation_baseline=dummy_base,
    )
    real_scores_small = det_small._raw_score(val_real_small)
    synth_scores = det_small._raw_score(val_synth)
    exp_synth = float(np.quantile(synth_scores, 0.98))
    exp_real_max = float(np.max(real_scores_small))

    assert det_small.n_val_real == 18
    assert abs(float(det_small.threshold_synthetic) - exp_synth) < 1e-12
    assert abs(float(det_small.threshold_real) - exp_real_max) < 1e-12
    assert abs(det_small.threshold - max(exp_synth, exp_real_max)) < 1e-12

    # Case 2: >= 50 real validation windows -> uses quantile(method="higher")
    val_real_big = _synthetic_feature_df(60, seed=33, anomaly=True)
    det_big = AnomalyDetector(n_estimators=60, random_state=42, target_fpr=0.02)
    det_big.fit(train_df, val_normal_df=val_synth, val_real_normal_df=val_real_big)
    real_scores_big = det_big._raw_score(val_real_big)
    exp_real_q = float(np.quantile(real_scores_big, 0.98, method="higher"))

    assert det_big.n_val_real == 60
    assert abs(float(det_big.threshold_real) - exp_real_q) < 1e-12
    assert abs(det_big.threshold - max(float(det_big.threshold_synthetic), exp_real_q)) < 1e-12

    # Case 3: When real val scores are LOWER than synthetic quantile, threshold picks synthetic
    val_real_low = train_df.iloc[:10].copy()
    det_low = AnomalyDetector(n_estimators=60, random_state=42, target_fpr=0.02)
    det_low.fit(train_df, val_normal_df=val_synth, val_real_normal_df=val_real_low)
    assert det_low.threshold >= float(det_low.threshold_synthetic)
    assert det_low.threshold == max(float(det_low.threshold_synthetic), float(det_low.threshold_real))

    # Case 4: Bundle save/load preserves thresholds, count, and explanation_baseline
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "dual.joblib"
        det_small.save(p)
        reloaded = AnomalyDetector.load(p)
        assert reloaded.n_val_real == 18
        assert abs(float(reloaded.threshold_synthetic) - exp_synth) < 1e-12
        assert abs(float(reloaded.threshold_real) - exp_real_max) < 1e-12
        assert reloaded.explanation_baseline == dummy_base


def main() -> int:
    tests = [
        ("test_planted_outliers_and_val_fpr", test_planted_outliers_and_val_fpr),
        ("test_save_load_identical_scores_and_bad_schema", test_save_load_identical_scores_and_bad_schema),
        ("test_dual_threshold_calibration_and_bundle_metadata", test_dual_threshold_calibration_and_bundle_metadata),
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
