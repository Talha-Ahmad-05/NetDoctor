import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Unsupervised Isolation Forest anomaly detector and fixed heuristic baseline.

Owner: Wahid
"""

from collections.abc import Sequence
import math
import pathlib
import time
from typing import Any, Optional, Self, Union

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

import config
from engine.exceptions import ModelLoadError, ModelNotTrainedError
from engine.features import FEATURE_COLUMNS, FeatureBuilder
from engine.models import WindowMetrics

MODEL_BUNDLE_VERSION = "1.0"


class AnomalyDetector:
    """RobustScaler + IsolationForest anomaly detector calibrated via validation normal FPR."""

    def __init__(
        self,
        n_estimators: int = 300,
        contamination: Union[str, float] = "auto",
        random_state: int = 42,
        target_fpr: float = config.ML_TARGET_FPR,
    ) -> None:
        self.n_estimators = int(n_estimators)
        self.contamination = contamination
        self.random_state = int(random_state)
        self.target_fpr = float(target_fpr)

        self._pipeline: Pipeline = Pipeline(
            [
                ("scaler", RobustScaler()),
                (
                    "iforest",
                    IsolationForest(
                        n_estimators=self.n_estimators,
                        contamination=self.contamination,
                        random_state=self.random_state,
                    ),
                ),
            ]
        )
        self._threshold: Optional[float] = None
        self._threshold_synthetic: Optional[float] = None
        self._threshold_real: Optional[float] = None
        self._n_val_real: int = 0
        self._builder: Optional[FeatureBuilder] = None
        self._explanation_baseline: Optional[dict[str, dict[str, float]]] = None
        self._feature_columns: list[str] = list(FEATURE_COLUMNS)
        self._trained_at: Optional[str] = None
        self._n_train: int = 0
        self._version: str = MODEL_BUNDLE_VERSION

    @property
    def threshold(self) -> float:
        """Decision threshold calibrated from validation normal windows."""
        if self._threshold is None:
            raise ModelNotTrainedError("AnomalyDetector is not fitted or calibrated.")
        return self._threshold

    @property
    def threshold_synthetic(self) -> Optional[float]:
        """Synthetic normal validation quantile threshold."""
        return self._threshold_synthetic

    @property
    def threshold_real(self) -> Optional[float]:
        """Real normal validation threshold (higher-quantile or max when < 50 windows)."""
        return self._threshold_real

    @property
    def n_val_real(self) -> int:
        """Number of real-world validation normal windows used during calibration."""
        return self._n_val_real

    @property
    def explanation_baseline(self) -> Optional[dict[str, dict[str, float]]]:
        """Training-set robust baseline stored in the model bundle for XAI explanations."""
        return self._explanation_baseline

    @property
    def builder(self) -> Optional[FeatureBuilder]:
        """Optional fitted FeatureBuilder persisted alongside the model."""
        return self._builder

    @property
    def feature_columns(self) -> list[str]:
        return list(self._feature_columns)

    @property
    def model_version(self) -> str:
        return self._version

    def _validate_df(self, X: pd.DataFrame) -> np.ndarray:
        if not isinstance(X, pd.DataFrame) or X.empty:
            raise ModelLoadError("Input feature matrix must be a non-empty pandas DataFrame.")
        missing = [c for c in self._feature_columns if c not in X.columns]
        if missing:
            raise ModelLoadError(f"Feature DataFrame missing expected columns: {missing}")
        return X[self._feature_columns].to_numpy(dtype=np.float64)

    def fit(
        self,
        train_df: pd.DataFrame,
        val_normal_df: Optional[pd.DataFrame] = None,
        builder: Optional[FeatureBuilder] = None,
        val_real_normal_df: Optional[pd.DataFrame] = None,
        explanation_baseline: Optional[dict[str, dict[str, float]]] = None,
    ) -> Self:
        """Fit scaler + Isolation Forest on normal-only training windows and calibrate threshold on val.

        When `val_real_normal_df` is non-empty, `threshold = max(threshold_synthetic, threshold_real)`
        where `threshold_real` uses `np.quantile(..., 1 - target_fpr, method="higher")` when at least
        50 real validation windows are available, else `np.max(real_scores)`.
        """
        if "label" in train_df.columns and (train_df["label"] == 1).any():
            raise ValueError("Leakage guard: training set must contain normal windows only.")

        X_train = self._validate_df(train_df)
        self._pipeline.fit(X_train)
        self._builder = builder
        self._explanation_baseline = explanation_baseline
        self._n_train = int(X_train.shape[0])
        self._trained_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        cal_df = val_normal_df if (val_normal_df is not None and not val_normal_df.empty) else train_df
        cal_scores = self._raw_score(cal_df)
        thr_synth = float(np.quantile(cal_scores, 1.0 - self.target_fpr))
        self._threshold_synthetic = thr_synth

        if val_real_normal_df is not None and not val_real_normal_df.empty:
            real_scores = self._raw_score(val_real_normal_df)
            n_real = int(len(real_scores))
            if n_real >= 50:
                thr_real = float(np.quantile(real_scores, 1.0 - self.target_fpr, method="higher"))
            else:
                thr_real = float(np.max(real_scores))
            self._threshold_real = thr_real
            self._n_val_real = n_real
            self._threshold = max(thr_synth, thr_real)
        else:
            self._threshold_real = None
            self._n_val_real = 0
            self._threshold = thr_synth
        return self

    def _raw_score(self, X: pd.DataFrame) -> np.ndarray:
        mat = self._validate_df(X)
        return np.asarray(-self._pipeline.score_samples(mat), dtype=np.float64)

    def score(self, X: pd.DataFrame) -> np.ndarray:
        """Compute anomaly scores (`-score_samples`, higher = more anomalous)."""
        if self._threshold is None:
            raise ModelNotTrainedError("AnomalyDetector must be fitted before score().")
        return self._raw_score(X)

    def predict(self, X: pd.DataFrame) -> np.ndarray:
        """Predict binary anomaly labels (`1` if score >= threshold, else `0`)."""
        scores = self.score(X)
        return (scores >= self.threshold).astype(int)

    def save(self, model_path: Union[str, pathlib.Path] = config.MODEL_PATH) -> None:
        """Serialize model pipeline, threshold, builder, and metadata bundle with joblib."""
        if self._threshold is None:
            raise ModelNotTrainedError("Cannot save an unfitted AnomalyDetector.")
        dest = pathlib.Path(model_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        bundle = {
            "pipeline": self._pipeline,
            "threshold": self._threshold,
            "threshold_synthetic": self._threshold_synthetic,
            "threshold_real": self._threshold_real,
            "n_val_real": self._n_val_real,
            "builder": self._builder,
            "explanation_baseline": self._explanation_baseline,
            "feature_columns": list(self._feature_columns),
            "sklearn_version": sklearn.__version__,
            "trained_at": self._trained_at,
            "n_train": self._n_train,
            "version": self._version,
            "target_fpr": self.target_fpr,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
        }
        joblib.dump(bundle, dest)

    @classmethod
    def load(cls, model_path: Union[str, pathlib.Path] = config.MODEL_PATH) -> "AnomalyDetector":
        """Load and validate a persisted `AnomalyDetector` bundle."""
        src = pathlib.Path(model_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Saved model not found: {src}")

        try:
            bundle = joblib.load(src)
        except Exception as exc:
            raise ModelLoadError(f"Failed to load joblib model bundle {src.name}: {exc}") from exc

        if not isinstance(bundle, dict):
            raise ModelLoadError(f"Invalid model bundle format in {src.name}")

        required = ("pipeline", "threshold", "feature_columns")
        for req in required:
            if req not in bundle:
                raise ModelLoadError(f"Model bundle missing required key '{req}'")

        cols = list(bundle["feature_columns"])
        if cols != list(FEATURE_COLUMNS):
            raise ModelLoadError(
                f"Model feature schema mismatch: expected {list(FEATURE_COLUMNS)}, got {cols}"
            )

        saved_sk = bundle.get("sklearn_version")
        if saved_sk and saved_sk != sklearn.__version__:
            config.get_logger(__name__).warning(
                "Loaded model trained with scikit-learn %s on runtime %s",
                saved_sk,
                sklearn.__version__,
            )

        inst = cls(
            n_estimators=int(bundle.get("n_estimators", 300)),
            random_state=int(bundle.get("random_state", 42)),
            target_fpr=float(bundle.get("target_fpr", config.ML_TARGET_FPR)),
        )
        inst._pipeline = bundle["pipeline"]
        inst._threshold = float(bundle["threshold"])
        inst._threshold_synthetic = (
            float(bundle["threshold_synthetic"])
            if bundle.get("threshold_synthetic") is not None
            else float(bundle["threshold"])
        )
        inst._threshold_real = (
            float(bundle["threshold_real"]) if bundle.get("threshold_real") is not None else None
        )
        inst._n_val_real = int(bundle.get("n_val_real", 0))
        inst._builder = bundle.get("builder")
        inst._explanation_baseline = bundle.get("explanation_baseline")
        inst._feature_columns = cols
        inst._trained_at = bundle.get("trained_at")
        inst._n_train = int(bundle.get("n_train", 0))
        inst._version = str(bundle.get("version", MODEL_BUNDLE_VERSION))
        return inst


class ThresholdBaseline:
    """Fixed threshold baseline evaluator operating directly on telemetry window metrics."""

    def __init__(
        self,
        retrans_thresh: float = config.FAULT_RETRANS_RATE,
        rtt_thresh_ms: float = config.FAULT_RTT_MS,
        dns_thresh_ms: float = config.FAULT_DNS_MS,
        ports_thresh: int = config.PORT_SCAN_MIN_PORTS,
    ) -> None:
        self.retrans_thresh = float(retrans_thresh)
        self.rtt_thresh_ms = float(rtt_thresh_ms)
        self.dns_thresh_ms = float(dns_thresh_ms)
        self.ports_thresh = int(ports_thresh)
        self.thresholds: dict[str, float] = {
            "retrans_rate": self.retrans_thresh,
            "avg_handshake_rtt_ms": self.rtt_thresh_ms,
            "avg_dns_response_ms": self.dns_thresh_ms,
            "max_distinct_dst_ports": float(self.ports_thresh),
        }

    def fit(self, X: Any = None) -> Self:
        """Retained for interface parity; uses fixed configured domain thresholds."""
        _ = X
        return self

    def _window_ratio(self, rr: Any, rtt: Any, dns: Any, ports: Any) -> float:
        ratios: list[float] = [
            float(rr or 0.0) / max(self.retrans_thresh, 1e-9),
            float(ports or 0.0) / max(float(self.ports_thresh), 1e-9),
        ]
        if rtt is not None:
            try:
                val = float(rtt)
                if math.isfinite(val):
                    ratios.append(val / max(self.rtt_thresh_ms, 1e-9))
            except (TypeError, ValueError):
                pass
        if dns is not None:
            try:
                val = float(dns)
                if math.isfinite(val):
                    ratios.append(val / max(self.dns_thresh_ms, 1e-9))
            except (TypeError, ValueError):
                pass
        return max(ratios)

    def score(self, data: Union[WindowMetrics, Sequence[WindowMetrics], pd.DataFrame]) -> np.ndarray:
        """Return max ratio against configured thresholds (`>= 1.0` breaches at least one rule)."""
        if isinstance(data, WindowMetrics):
            items: Sequence[WindowMetrics] = [data]
            return np.asarray([self._window_ratio(items[0].retrans_rate, items[0].avg_handshake_rtt_ms, items[0].avg_dns_response_ms, items[0].max_distinct_dst_ports)], dtype=np.float64)

        if isinstance(data, pd.DataFrame):
            if data.empty:
                return np.asarray([], dtype=np.float64)
            out = [
                self._window_ratio(
                    getattr(row, "retrans_rate", 0.0),
                    getattr(row, "avg_handshake_rtt_ms", None),
                    getattr(row, "avg_dns_response_ms", None),
                    getattr(row, "max_distinct_dst_ports", 0.0),
                )
                for row in data.itertuples(index=False)
            ]
            return np.asarray(out, dtype=np.float64)

        out = [
            self._window_ratio(
                w.retrans_rate,
                w.avg_handshake_rtt_ms,
                w.avg_dns_response_ms,
                w.max_distinct_dst_ports,
            )
            for w in data
        ]
        return np.asarray(out, dtype=np.float64)

    def predict(self, data: Union[WindowMetrics, Sequence[WindowMetrics], pd.DataFrame]) -> np.ndarray:
        """Predict `1` when any threshold is exceeded (`score >= 1.0`), else `0`."""
        return (self.score(data) >= 1.0).astype(int)

    def check(self, metrics: WindowMetrics) -> bool:
        """Check whether a single `WindowMetrics` object breaches any fixed baseline threshold."""
        return bool(self.score(metrics)[0] >= 1.0)
