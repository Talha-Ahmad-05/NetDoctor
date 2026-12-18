import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for interval-to-window labeling overlap semantics.

Owner: Wahid
"""

import tempfile
import traceback
import pandas as pd

import config
from engine.models import WindowMetrics
from service.dataset_service import chunk_external_windows, label_windows, load_training_dataset
from tests.pcap_builder import tcp_handshake, write_pcap


def _w(start: float, end: float) -> WindowMetrics:
    return WindowMetrics(start, end, 1, 10, 1000, 1600.0, 0, 0.0, 10.0, 10.0, 1)


def test_interval_overlap_labeling() -> None:
    """Overlap >= 2s -> 1, no overlap -> 0, partial 0 < ov < 2s -> -1 (ambiguous)."""
    windows = [
        _w(0.0, 5.0),    # no overlap -> 0
        _w(5.0, 10.0),   # overlap [8.5, 10.0] = 1.5s (< 2.0) -> -1
        _w(10.0, 15.0),  # overlap [10.0, 15.0] = 5.0s (>= 2.0) -> 1
        _w(15.0, 20.0),  # overlap [15.0, 17.0] = 2.0s (>= 2.0) -> 1
        _w(20.0, 25.0),  # boundary touch only -> 0
    ]
    intervals = [{"start": 8.5, "end": 17.0, "scenario": "loss_light"}]
    labels = label_windows(windows, intervals, min_overlap_s=2.0)
    assert labels == [0, -1, 1, 1, 0], f"Unexpected labels: {labels}"


def test_external_chunking_five_min_and_remainder_rule() -> None:
    """Verify 5-min external pcap -> two 120s chunks + remainder rule & ThresholdBaseline exclusion."""
    # Direct window test for exact 300s (2x120s + 60s/12-window remainder = 3 kept chunks)
    # vs 255s (2x120s + 15s/3-window remainder < 6 dropped -> 2 kept chunks)
    wins_300 = [_w(float(t), float(t + 5)) for t in range(0, 300, 5)]
    rows_300, excl_300 = chunk_external_windows(wins_300, stem="five_min")
    sids_300 = sorted({r["session_id"] for r in rows_300})
    assert excl_300 == 0
    assert sids_300 == ["ext_five_min_0", "ext_five_min_1", "ext_five_min_2"], f"Got {sids_300}"
    assert all(r["role_hint"] == "real_normal" for r in rows_300)

    # Built external PCAP file via load_training_dataset:
    # Span ~256s -> two full 120s chunks (24 wins each) + remainder < 6 windows dropped -> 2 chunks
    with tempfile.TemporaryDirectory() as tmp:
        ds_dir = pathlib.Path(tmp)
        (ds_dir / "sessions").mkdir(parents=True, exist_ok=True)
        ext_dir = ds_dir / "external_normal"
        ext_dir.mkdir(parents=True, exist_ok=True)
        pd.DataFrame([], columns=["session_id", "role_hint", "scenario", "seed", "packets", "duration_s"]).to_csv(
            ds_dir / "manifest.csv", index=False
        )

        # Build lightweight normal TCP traffic spanning t=0..255s (one handshake per 10s, plus high-RTT fault in window 2)
        frames = []
        base_ts = 1700000000.0
        for step_s in range(0, 260, 10):
            rtt_ms = 350.0 if step_s == 10 else 15.0  # window t=10..15 gets 350ms RTT -> excluded (-1) by ThresholdBaseline
            frames.extend(
                tcp_handshake(
                    "192.168.1.10",
                    "93.184.216.34",
                    rtt_ms=rtt_ms,
                    t_syn=base_ts + step_s,
                    sport=40000 + step_s,
                    dport=443,
                    side="client",
                )
            )
        write_pcap(ext_dir / "office_5min.pcap", frames)

        df = load_training_dataset(ds_dir)
        assert not df.empty
        chunk_ids = sorted(df["session_id"].astype(str).unique().tolist())
        assert chunk_ids == ["ext_office_5min_0", "ext_office_5min_1"], f"Expected 2 chunks after short remainder drop, got {chunk_ids}"
        assert set(df["role_hint"].astype(str).unique()) == {"real_normal"}
        assert (df["label"] == -1).sum() >= 1, "Expected rule-flagged high-RTT external window to be excluded (-1)"


def main() -> int:
    tests = [
        ("test_interval_overlap_labeling", test_interval_overlap_labeling),
        ("test_external_chunking_five_min_and_remainder_rule", test_external_chunking_five_min_and_remainder_rule),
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
