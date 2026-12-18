import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Leakage-free feature builder and transformation pipeline for telemetry windows.

Owner: Wahid
"""

from collections.abc import Iterable, Sequence
import math
from typing import Optional, Self, Union
import numpy as np
import pandas as pd

from engine.exceptions import FeatureExtractionError
from engine.models import WindowMetrics

FEATURE_COLUMNS: list[str] = [
    "log_throughput",
    "log_packets",
    "flow_count",
    "avg_packet_size",
    "packets_per_flow",
    "retrans_rate",
    "rtt_ms",
    "dns_ms",
    "log_dst_ports",
    "has_rtt",
    "has_dns",
]


def _finite_float(val: object) -> Optional[float]:
    if val is None:
        return None
    try:
        f = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


class FeatureBuilder:
    """Fits missing-latency imputation medians on training data and builds finite feature matrices."""

    def __init__(self) -> None:
        self.rtt_median: float = 0.0
        self.dns_median: float = 0.0
        self._is_fitted: bool = False

    def fit(self, windows: Union[Iterable[WindowMetrics], pd.DataFrame]) -> Self:
        """Compute median handshake RTT and DNS latency strictly from `windows`."""
        rtts: list[float] = []
        dnss: list[float] = []

        if isinstance(windows, pd.DataFrame):
            if "avg_handshake_rtt_ms" in windows.columns:
                vals = pd.to_numeric(windows["avg_handshake_rtt_ms"], errors="coerce").dropna()
                rtts = [float(v) for v in vals if math.isfinite(float(v))]
            if "avg_dns_response_ms" in windows.columns:
                vals = pd.to_numeric(windows["avg_dns_response_ms"], errors="coerce").dropna()
                dnss = [float(v) for v in vals if math.isfinite(float(v))]
        else:
            for w in windows:
                r = _finite_float(getattr(w, "avg_handshake_rtt_ms", None))
                if r is not None:
                    rtts.append(r)
                d = _finite_float(getattr(w, "avg_dns_response_ms", None))
                if d is not None:
                    dnss.append(d)

        self.rtt_median = float(np.median(rtts)) if rtts else 0.0
        self.dns_median = float(np.median(dnss)) if dnss else 0.0
        self._is_fitted = True
        return self

    def transform(self, windows: Union[Iterable[WindowMetrics], pd.DataFrame]) -> pd.DataFrame:
        """Convert `WindowMetrics` items or window DataFrame into a finite 11-column feature DataFrame."""
        if not self._is_fitted:
            raise FeatureExtractionError("FeatureBuilder must be fit() before transform().")

        rows: list[dict[str, float]] = []
        index_vals: list[float] = []

        if isinstance(windows, pd.DataFrame):
            if windows.empty:
                return pd.DataFrame(columns=list(FEATURE_COLUMNS), dtype=np.float64)
            for row in windows.itertuples(index=False):
                tp = _finite_float(getattr(row, "throughput_bps", 0.0)) or 0.0
                pkts = _finite_float(getattr(row, "packets", 0.0)) or 0.0
                f_cnt = _finite_float(getattr(row, "flow_count", 0.0)) or 0.0
                byt = _finite_float(getattr(row, "bytes", 0.0)) or 0.0
                rr = _finite_float(getattr(row, "retrans_rate", 0.0)) or 0.0
                rtt = _finite_float(getattr(row, "avg_handshake_rtt_ms", None))
                dns = _finite_float(getattr(row, "avg_dns_response_ms", None))
                ports = _finite_float(getattr(row, "max_distinct_dst_ports", 0.0)) or 0.0
                w_start = _finite_float(getattr(row, "window_start", None))

                has_rtt = 1.0 if rtt is not None else 0.0
                has_dns = 1.0 if dns is not None else 0.0
                rows.append(
                    {
                        "log_throughput": math.log1p(max(0.0, tp)),
                        "log_packets": math.log1p(max(0.0, pkts)),
                        "flow_count": max(0.0, f_cnt),
                        "avg_packet_size": byt / max(1.0, pkts),
                        "packets_per_flow": pkts / max(1.0, f_cnt),
                        "retrans_rate": max(0.0, rr),
                        "rtt_ms": float(rtt) if rtt is not None else self.rtt_median,
                        "dns_ms": float(dns) if dns is not None else self.dns_median,
                        "log_dst_ports": math.log1p(max(0.0, ports)),
                        "has_rtt": has_rtt,
                        "has_dns": has_dns,
                    }
                )
                index_vals.append(w_start if w_start is not None else float(len(index_vals)))
        else:
            for w in windows:
                if not isinstance(w, WindowMetrics):
                    raise FeatureExtractionError(f"Expected WindowMetrics item, got {type(w).__name__}")
                tp = _finite_float(w.throughput_bps) or 0.0
                pkts = float(max(0, int(w.packets)))
                f_cnt = float(max(0, int(w.flow_count)))
                byt = float(max(0, int(w.bytes)))
                rr = _finite_float(w.retrans_rate) or 0.0
                rtt = _finite_float(w.avg_handshake_rtt_ms)
                dns = _finite_float(w.avg_dns_response_ms)
                ports = float(max(0, int(w.max_distinct_dst_ports)))

                has_rtt = 1.0 if rtt is not None else 0.0
                has_dns = 1.0 if dns is not None else 0.0
                rows.append(
                    {
                        "log_throughput": math.log1p(max(0.0, tp)),
                        "log_packets": math.log1p(max(0.0, pkts)),
                        "flow_count": f_cnt,
                        "avg_packet_size": byt / max(1.0, pkts),
                        "packets_per_flow": pkts / max(1.0, f_cnt),
                        "retrans_rate": max(0.0, rr),
                        "rtt_ms": float(rtt) if rtt is not None else self.rtt_median,
                        "dns_ms": float(dns) if dns is not None else self.dns_median,
                        "log_dst_ports": math.log1p(max(0.0, ports)),
                        "has_rtt": has_rtt,
                        "has_dns": has_dns,
                    }
                )
                index_vals.append(float(w.window_start))

        if not rows:
            return pd.DataFrame(columns=list(FEATURE_COLUMNS), dtype=np.float64)

        df = pd.DataFrame(rows, columns=list(FEATURE_COLUMNS), index=index_vals, dtype=np.float64)
        arr = np.nan_to_num(df.to_numpy(dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
        return pd.DataFrame(arr, columns=list(FEATURE_COLUMNS), index=df.index, dtype=np.float64)


def extract_features(
    windows: Union[Iterable[WindowMetrics], pd.DataFrame],
    builder: Optional[FeatureBuilder] = None,
) -> pd.DataFrame:
    """Transform `WindowMetrics` objects into clean ML feature vectors.

    If `builder` is None, fits a temporary `FeatureBuilder` on the input windows.
    """
    win_data: Union[list[WindowMetrics], pd.DataFrame] = (
        windows if isinstance(windows, pd.DataFrame) else list(windows)
    )
    active_builder = builder if builder is not None else FeatureBuilder().fit(win_data)
    return active_builder.transform(win_data)
