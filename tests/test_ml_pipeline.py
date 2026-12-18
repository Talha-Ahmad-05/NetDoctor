import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert end-to-end test for mini ML training, inference hook, and rule deduplication.

Owner: Wahid
"""

import tempfile
import traceback

import pandas as pd

import config
from engine.detector import AnomalyDetector
from engine.explainer import compute_baseline
from engine.features import FeatureBuilder
from engine.models import WindowMetrics
from service.analysis_service import _run_optional_ml, run_analysis
from service.dataset_service import build_effective_manifest
from service.training_service import _run_single_seed, train_and_evaluate
from testbed.dataset_generator import generate_dataset
from testbed.traffic_lib import simulate_session, write_raw_pcap
from tests.pcap_builder import data_with_retransmissions, port_scan, tcp_handshake, write_pcap


def test_mini_train_and_rule_dedup_pipeline() -> None:
    """Train mini IsolationForest on 3+1 sessions and verify ok status & zero duplicate ANOMALY on scan."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        ds_dir = tmp_path / "dataset"
        mdl_path = tmp_path / "isolation_forest.joblib"
        eval_dir = tmp_path / "eval"

        generate_dataset(
            dataset_dir=ds_dir,
            seed=42,
            session_s=45.0,
            normal_count=3,
            per_scenario_count=1,
            force=True,
            verbose=False,
        )
        summary = train_and_evaluate(
            dataset_dir=ds_dir,
            model_path=mdl_path,
            eval_dir=eval_dir,
        )
        assert mdl_path.is_file()
        assert (eval_dir / "confusion_matrix_if.png").is_file()
        assert (eval_dir / "event_recall.png").is_file()
        assert summary["dataset"]["sessions_total"] == 12
        assert "hybrid" in summary and "event_level" in summary
        fs = summary["five_seed_summary"]
        assert fs["hybrid"]["recall"]["mean"] + 1e-9 >= max(
            fs["isolation_forest"]["recall"]["mean"],
            fs["threshold_baseline"]["recall"]["mean"],
        )
        ev = summary["event_level"]
        assert ev["events_detected"] <= ev["events_total"]
        assert ev["events_category_correct"] <= ev["events_detected"]

        # Build a >= 25s (5+ windows) port-scan capture so ML runs and overlaps the PORT_SCAN rule
        scan_pcap = tmp_path / "scan_30s.pcap"
        frames, _ = simulate_session("scan_check", "portscan", seed=99, duration_s=55.0, profile_name="medium")
        write_raw_pcap(scan_pcap, frames)

        orig_model_path = config.MODEL_PATH
        try:
            config.MODEL_PATH = mdl_path  # type: ignore[misc]
            res = run_analysis(scan_pcap)
        finally:
            config.MODEL_PATH = orig_model_path  # type: ignore[misc]

        assert res.summary["ml"]["status"] == "ok", f"Got {res.summary['ml']}"
        assert any(f.category == "PORT_SCAN" for f in res.findings)
        # Rule-covered portscan windows must not create duplicate ANOMALY findings covering same interval
        scan_findings = [f for f in res.findings if f.category == "PORT_SCAN"]
        anom_findings = [f for f in res.findings if f.category == "ANOMALY"]
        for af in anom_findings:
            overlaps_scan = any(
                af.start_ts >= sf.start_ts - 5.0 and af.end_ts <= sf.end_ts + 5.0 for sf in scan_findings
            )
            assert not overlaps_scan, "Duplicate ANOMALY finding emitted over rule-covered span"


def test_real_weight_training_only_and_shift_guard() -> None:
    """Verify REAL_WEIGHT replicates training real rows only, and shift guard keeps rule findings."""
    # 1. Verify REAL_WEIGHT replication happens strictly on train_real_df, never val/test
    rows = []
    for i in range(4):
        sid = f"norm_{i:02d}"
        for w_idx in range(6):
            rows.append(
                {
                    "session_id": sid,
                    "role_hint": "normal",
                    "scenario": "normal",
                    "window_start": w_idx * 5.0,
                    "window_end": (w_idx + 1) * 5.0,
                    "flow_count": 3,
                    "packets": 50,
                    "bytes": 25000,
                    "throughput_bps": 40000.0,
                    "retransmissions": 0,
                    "retrans_rate": 0.0,
                    "avg_handshake_rtt_ms": 20.0,
                    "avg_dns_response_ms": 15.0,
                    "max_distinct_dst_ports": 2,
                    "label": 0,
                }
            )
    for k in range(4):
        sid = f"ext_office_{k}"
        for w_idx in range(6):
            rows.append(
                {
                    "session_id": sid,
                    "role_hint": "real_normal",
                    "scenario": "external_normal",
                    "window_start": w_idx * 5.0,
                    "window_end": (w_idx + 1) * 5.0,
                    "flow_count": 8,
                    "packets": 200,
                    "bytes": 100000,
                    "throughput_bps": 160000.0,
                    "retransmissions": 0,
                    "retrans_rate": 0.0,
                    "avg_handshake_rtt_ms": 25.0,
                    "avg_dns_response_ms": 18.0,
                    "max_distinct_dst_ports": 4,
                    "label": 0,
                }
            )
    clean_df = pd.DataFrame(rows)
    base_manifest = pd.DataFrame(
        [{"session_id": f"norm_{i:02d}", "role_hint": "normal", "scenario": "normal"} for i in range(4)]
    )
    eff_manifest = build_effective_manifest(base_manifest, clean_df)
    run_res = _run_single_seed(eff_manifest, clean_df, seed=42)
    # 4 normal sessions (seed=42 -> 2 train, 1 val, 1 test) + 4 real chunks (2 train, 1 val, 1 test)
    # Synthetic train = 2*6=12; real train = 2*6=12 replicated x3 -> 36; total train = 48
    expected_train = (2 * 6) + (2 * 6 * int(config.REAL_WEIGHT))
    assert run_res["n_train_windows"] == expected_train, f"Expected {expected_train}, got {run_res['n_train_windows']}"
    assert run_res["n_val_windows"] == 12, f"Expected 12 val windows (no replication), got {run_res['n_val_windows']}"
    assert run_res["real_eval"]["test_windows"] == 6, "Real test windows must not be replicated"

    # 2. Shift Guard test: ultra-low threshold flags 100% windows (>= 6) -> distribution_shift, 0 ANOMALY, rules kept
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        mdl_path = tmp_path / "shift_model.joblib"
        X_fit = pd.DataFrame(
            [
                {
                    "window_start": i * 5.0,
                    "window_end": (i + 1) * 5.0,
                    "flow_count": 3,
                    "packets": 50,
                    "bytes": 25000,
                    "throughput_bps": 40000.0,
                    "retransmissions": 0,
                    "retrans_rate": 0.0,
                    "avg_handshake_rtt_ms": 20.0,
                    "avg_dns_response_ms": 15.0,
                    "max_distinct_dst_ports": 2,
                }
                for i in range(12)
            ]
        )
        fb = FeatureBuilder().fit(X_fit)
        Xf = fb.transform(X_fit)
        det = AnomalyDetector(n_estimators=50, random_state=42, target_fpr=0.02).fit(Xf, builder=fb)
        det._threshold = -999.0  # force 100% flagged windows on any unseen capture
        det.save(mdl_path)

        # Build a >= 35s (7 windows) capture containing light TCP traffic + a 25-port SYN scan
        pcap_p = tmp_path / "shift_plus_scan.pcap"
        frames = []
        base_ts = 1700001000.0
        for s in range(0, 35, 5):
            frames.extend(
                tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=15.0, t_syn=base_ts + s, sport=50000 + s, dport=443)
            )
        frames.extend(port_scan("192.168.1.200", "192.168.1.10", ports=range(1000, 1025), start_ts=base_ts + 10.0))
        write_pcap(pcap_p, frames)

        orig_mdl = config.MODEL_PATH
        try:
            config.MODEL_PATH = mdl_path  # type: ignore[misc]
            res = run_analysis(pcap_p)
        finally:
            config.MODEL_PATH = orig_mdl  # type: ignore[misc]

        ml_meta = res.summary["ml"]
        assert ml_meta["status"] == "distribution_shift", f"Got ml={ml_meta}"
        assert ml_meta["flagged_fraction"] == 1.0
        assert ml_meta["anomalous_windows"] == 0
        assert ml_meta["raw_flagged_windows"] >= 6
        assert all(w.is_anomaly is False for w in res.windows)
        assert all(w.anomaly_score is not None for w in res.windows)
        assert not any(f.category == "ANOMALY" for f in res.findings)
        assert any(f.category == "PORT_SCAN" for f in res.findings), "Rule finding must NOT be suppressed!"


class _MockScoreDetector:
    """Minimal AnomalyDetector stub returning predetermined scores for exact debounce tests."""

    def __init__(self, scores: list[float], thr: float = 0.50) -> None:
        self._scores = scores
        self.threshold = float(thr)
        self.builder = None
        self.model_version = "mock-1.0"
        self.explanation_baseline = {"retrans_rate": {"median": 0.002, "mad": 0.001}}

    def score(self, _df: pd.DataFrame) -> object:
        import numpy as np
        return np.asarray(self._scores, dtype=float)

    def predict(self, _df: pd.DataFrame) -> object:
        import numpy as np
        return np.asarray([1 if s >= self.threshold else 0 for s in self._scores], dtype=int)


def _dummy_windows(n: int) -> list[WindowMetrics]:
    return [
        WindowMetrics(
            window_start=float(i * 5),
            window_end=float((i + 1) * 5),
            flow_count=4,
            packets=100,
            bytes=50000,
            throughput_bps=80000.0,
            retransmissions=0,
            retrans_rate=0.0,
            avg_handshake_rtt_ms=20.0,
            avg_dns_response_ms=15.0,
            max_distinct_dst_ports=2,
        )
        for i in range(n)
    ]


def test_debounce_blip_merge_and_split() -> None:
    """Verify blip suppression (1.1x single vs 2-consec vs 1.3x single) and merge gap 2 vs split gap 3."""
    import service.analysis_service as asvc

    with tempfile.TemporaryDirectory() as tmp:
        fake_model_path = pathlib.Path(tmp) / "fake_model.joblib"
        fake_model_path.write_bytes(b"stub")

        orig_path = config.MODEL_PATH
        orig_load = asvc.AnomalyDetector.load

        def _run_seq(scores: list[float]) -> tuple[list[WindowMetrics], list[object], dict[str, object]]:
            wins = _dummy_windows(len(scores))
            base = compute_baseline(wins)
            stub = _MockScoreDetector(scores, thr=0.50)
            asvc.AnomalyDetector.load = classmethod(lambda _cls, _p: stub)  # type: ignore[assignment]
            config.MODEL_PATH = fake_model_path  # type: ignore[misc]
            findings, meta, _ = _run_optional_ml(wins, [], base)
            return wins, list(findings), dict(meta)

        try:
            # 1) Single 1.1x blip (0.55 on thr=0.50) in 12 windows -> 0 findings, suppressed_blips=1, window stays flagged
            s1 = [0.40] * 12
            s1[4] = 0.55  # 1.1x threshold
            w1, f1, m1 = _run_seq(s1)
            assert len(f1) == 0, f"Single 1.1x blip must not emit finding, got {f1}"
            assert m1["suppressed_blips"] == 1
            assert w1[4].is_anomaly is True, "Timeline flag must remain True on single blip window"

            # 2) Two consecutive 1.1x windows -> 1 finding, suppressed_blips=0
            s2 = [0.40] * 12
            s2[4] = 0.55
            s2[5] = 0.55
            _, f2, m2 = _run_seq(s2)
            assert len(f2) == 1 and m2["suppressed_blips"] == 0

            # 3) Single strong 1.3x blip (0.65 on thr=0.50) -> 1 finding, suppressed_blips=0
            s3 = [0.40] * 12
            s3[6] = 0.65  # 1.3x threshold (>= 1.25x)
            _, f3, m3 = _run_seq(s3)
            assert len(f3) == 1 and m3["suppressed_blips"] == 0

            # 4) Gap of 2 clean windows ([2] and [5] at 1.1x in 12 windows -> 2/12 = 0.167 < 0.35) -> merges into 1 finding
            s4 = [0.40] * 12
            s4[2] = 0.55
            s4[5] = 0.55
            _, f4, m4 = _run_seq(s4)
            assert len(f4) == 1, f"Gap of 2 should merge into 1 finding, got {len(f4)}"
            assert f4[0].start_ts == 10.0 and f4[0].end_ts == 30.0  # type: ignore[attr-defined]
            assert m4["suppressed_blips"] == 0

            # 5) Gap of 3 clean windows ([2] and [6] both strong 1.3x in 12 windows) -> splits into 2 findings
            s5 = [0.40] * 12
            s5[2] = 0.65
            s5[6] = 0.65
            _, f5, m5 = _run_seq(s5)
            assert len(f5) == 2, f"Gap of 3 should split into 2 findings, got {len(f5)}"
            assert m5["suppressed_blips"] == 0
        finally:
            asvc.AnomalyDetector.load = orig_load  # type: ignore[assignment]
            config.MODEL_PATH = orig_path  # type: ignore[misc]


def test_model_baseline_normally_under_1pct_and_capture_fallback() -> None:
    """Verify capture with 9% retrans in every window uses model baseline ('normally under 1%') or fallback."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        pcap_p = tmp_path / "all_9pct.pcap"
        mdl_p = tmp_path / "normal_model.joblib"

        # Build 4 windows (20s) where EVERY window has ~9-10% TCP retransmissions (>= 5 retrans/window)
        frames = []
        base_ts = 1700002000.0
        for w_idx in range(4):
            t0 = base_ts + w_idx * 5.0
            frames.extend(tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=20.0, t_syn=t0, sport=51000 + w_idx))
            # 60 data segments + 6 retransmissions -> ~9.1% retransmission rate per window
            frames.extend(
                data_with_retransmissions(
                    "192.168.1.10",
                    "93.184.216.34",
                    sport=51000 + w_idx,
                    t_start=t0 + 0.1,
                    segment_count=60,
                    retrans_count=6,
                    spacing_s=0.05,
                    include_pure_acks=False,
                    include_keepalive=False,
                )
            )
        write_pcap(pcap_p, frames)

        # Save normal model carrying clean training baseline (<1% retrans median)
        rng_df = pd.DataFrame(
            [
                {
                    "window_start": i * 5.0,
                    "window_end": (i + 1) * 5.0,
                    "flow_count": 4,
                    "packets": 60,
                    "bytes": 30000,
                    "throughput_bps": 48000.0,
                    "retransmissions": 0,
                    "retrans_rate": 0.003,
                    "avg_handshake_rtt_ms": 20.0,
                    "avg_dns_response_ms": 15.0,
                    "max_distinct_dst_ports": 2,
                }
                for i in range(12)
            ]
        )
        fb = FeatureBuilder().fit(rng_df)
        Xf = fb.transform(rng_df)
        model_base = {
            "retrans_rate": {"median": 0.003, "mad": 0.001},
            "avg_handshake_rtt_ms": {"median": 20.0, "mad": 2.0},
            "avg_dns_response_ms": {"median": 15.0, "mad": 2.0},
        }
        det = AnomalyDetector(n_estimators=50, random_state=42).fit(
            Xf, builder=fb, explanation_baseline=model_base
        )
        det.save(mdl_p)

        orig_path = config.MODEL_PATH
        try:
            config.MODEL_PATH = mdl_p  # type: ignore[misc]
            res_with_model = run_analysis(pcap_p)
            faults = [f for f in res_with_model.findings if f.category == "FAULT"]
            assert faults, "Expected congestion FAULT finding for ~9% retransmissions"
            assert "normally under 1%" in faults[0].explanation, (
                f"Expected 'normally under 1%', got: {faults[0].explanation}"
            )

            # Without a model, fallback uses capture's own medians and says "typical in this capture"
            config.MODEL_PATH = tmp_path / "missing_model.joblib"  # type: ignore[misc]
            res_no_model = run_analysis(pcap_p)
            faults_no_m = [f for f in res_no_model.findings if f.category == "FAULT"]
            assert faults_no_m
            assert "typical in this capture" in faults_no_m[0].explanation, (
                f"Expected 'typical in this capture' fallback, got: {faults_no_m[0].explanation}"
            )
        finally:
            config.MODEL_PATH = orig_path  # type: ignore[misc]


def main() -> int:
    tests = [
        ("test_mini_train_and_rule_dedup_pipeline", test_mini_train_and_rule_dedup_pipeline),
        ("test_real_weight_training_only_and_shift_guard", test_real_weight_training_only_and_shift_guard),
        ("test_debounce_blip_merge_and_split", test_debounce_blip_merge_and_split),
        ("test_model_baseline_normally_under_1pct_and_capture_fallback", test_model_baseline_normally_under_1pct_and_capture_fallback),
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
