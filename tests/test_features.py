import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for leakage-free feature engineering and imputation.

Owner: Wahid
"""

import math
import traceback
import numpy as np

from engine.features import FEATURE_COLUMNS, FeatureBuilder, extract_features
from engine.models import WindowMetrics


def _win(
    start: float,
    tp: float = 100000.0,
    pkts: int = 50,
    flows: int = 5,
    rr: float = 0.01,
    rtt: float | None = 20.0,
    dns: float | None = 15.0,
    ports: int = 2,
) -> WindowMetrics:
    return WindowMetrics(
        window_start=start,
        window_end=start + 5.0,
        flow_count=flows,
        packets=pkts,
        bytes=int(tp * 5.0 / 8.0) if math.isfinite(tp) else 0,
        throughput_bps=tp,
        retransmissions=int(pkts * rr),
        retrans_rate=rr,
        avg_handshake_rtt_ms=rtt,
        avg_dns_response_ms=dns,
        max_distinct_dst_ports=ports,
    )


def test_imputation_and_indicator_flags() -> None:
    """Missing RTT/DNS get training medians and has_rtt/has_dns=0 without NaN or inf."""
    train = [
        _win(0.0, rtt=18.0, dns=12.0),
        _win(5.0, rtt=22.0, dns=28.0),
        _win(10.0, rtt=None, dns=None),
    ]
    builder = FeatureBuilder().fit(train)
    assert abs(builder.rtt_median - 20.0) < 1e-6
    assert abs(builder.dns_median - 20.0) < 1e-6

    test = [
        _win(100.0, rtt=None, dns=40.0),
        _win(105.0, rtt=30.0, dns=None),
    ]
    df = builder.transform(test)
    assert list(df.columns) == FEATURE_COLUMNS
    assert np.isfinite(df.to_numpy()).all()
    assert not df.isna().any().any()
    assert df.iloc[0]["has_rtt"] == 0.0 and df.iloc[0]["rtt_ms"] == 20.0
    assert df.iloc[0]["has_dns"] == 1.0 and df.iloc[0]["dns_ms"] == 40.0
    assert df.iloc[1]["has_rtt"] == 1.0 and df.iloc[1]["has_dns"] == 0.0


def test_extract_features_determinism() -> None:
    """Calling extract_features twice on identical windows yields bit-identical DataFrames."""
    wins = [_win(0.0, rtt=10.0, dns=None), _win(5.0, tp=float("nan"), pkts=0, flows=0)]
    df1 = extract_features(wins)
    df2 = extract_features(wins)
    assert np.isfinite(df1.to_numpy()).all()
    assert df1.equals(df2)


def main() -> int:
    tests = [
        ("test_imputation_and_indicator_flags", test_imputation_and_indicator_flags),
        ("test_extract_features_determinism", test_extract_features_determinism),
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
