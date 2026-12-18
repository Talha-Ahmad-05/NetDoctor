import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for baseline robust Z-scores and deterministic XAI templates.

Owner: Wahid
"""

import traceback

from engine.explainer import compute_baseline, explain, robust_z, top_deviations
from engine.faults import CAUSE_CONGESTION
from engine.models import Finding, WindowMetrics


def _win(start: float, tp: float, rr: float, rtt: float | None, ports: int) -> WindowMetrics:
    return WindowMetrics(
        window_start=start,
        window_end=start + 5.0,
        flow_count=4,
        packets=100,
        bytes=int(tp * 5.0 / 8.0),
        throughput_bps=tp,
        retransmissions=int(rr * 100),
        retrans_rate=rr,
        avg_handshake_rtt_ms=rtt,
        avg_dns_response_ms=15.0,
        max_distinct_dst_ports=ports,
    )


def test_baseline_and_robust_z() -> None:
    """Verify MAD==0 fallback scale and None-ignoring median/MAD computation."""
    windows = [
        _win(0.0, 100000.0, 0.01, 20.0, 2),
        _win(5.0, 100000.0, 0.01, None, 2),
        _win(10.0, 100000.0, 0.01, 22.0, 2),
    ]
    base = compute_baseline(windows)
    assert base["throughput_bps"]["median"] == 100000.0
    assert base["throughput_bps"]["mad"] == 0.0
    z = robust_z(150000.0, base["throughput_bps"]["median"], base["throughput_bps"]["mad"])
    assert abs(z - 5.0) < 1e-6  # fallback scale is 0.1 * 100000 = 10000
    assert base["avg_handshake_rtt_ms"]["median"] == 21.0


def test_explain_templates_and_top_deviations() -> None:
    """Verify all categories emit deterministic numbers and required caveats."""
    windows = [_win(0.0, 100000.0, 0.01, 20.0, 2), _win(5.0, 110000.0, 0.01, 21.0, 2)]
    base = compute_baseline(windows)
    anomalous_w = _win(10.0, 900000.0, 0.12, 180.0, 3)

    devs = top_deviations(anomalous_w, base, k=3)
    assert len(devs) == 3

    fault_f = Finding(
        "FND-1",
        "FAULT",
        "MEDIUM",
        0.8,
        source_ip="192.168.1.14",
        evidence={"cause": CAUSE_CONGESTION, "retrans_rate_pct": 12.0},
    )
    txt_fault = explain(fault_f, window=anomalous_w, baseline=base)
    assert "12.0%" in txt_fault and "192.168.1.14" in txt_fault and "congestion" in txt_fault.lower()

    scan_f = Finding(
        "FND-2",
        "PORT_SCAN",
        "HIGH",
        0.95,
        source_ip="192.168.1.205",
        evidence={"max_distinct_ports": 200, "target_ip": "192.168.1.50", "duration_s": 5.0, "scan_type": "SYN"},
    )
    txt_scan = explain(scan_f)
    assert "200" in txt_scan and "suspected" in txt_scan.lower() and "dhcp" in txt_scan.lower()

    arp_f = Finding(
        "FND-3",
        "ARP_SPOOF",
        "HIGH",
        0.90,
        source_ip="192.168.1.1",
        evidence={"ip": "192.168.1.1", "macs": {"00:11:22:33:44:01": {"claims": 3}, "de:ad:be:ef:00:02": {"claims": 5}}},
    )
    txt_arp = explain(arp_f)
    assert "192.168.1.1" in txt_arp and "failover" in txt_arp.lower() and "suspected" in txt_arp.lower()

    anom_f = Finding("FND-4", "ANOMALY", "MEDIUM", 0.78, source_ip="capture-window")
    txt_anom = explain(anom_f, window=anomalous_w, baseline=base)
    assert "suspected" in txt_anom.lower()
    assert "typical for the training data (mostly lab traffic)" in txt_anom
    assert "about " in txt_anom and "times the typical value" in txt_anom
    assert "%" not in txt_anom, f"Increases >= 3x should not include '%': {txt_anom}"
    assert "baseline" not in txt_anom.lower() and "normally" not in txt_anom.lower()


def test_explainer_ratio_brackets_and_busier_sentence() -> None:
    """Verify >=3x multiplier, 1.25..3x +% above, decreases % below, and >=10x busy count sentence."""
    base = {
        "throughput_bps": {"median": 100000.0, "mad": 5000.0},
        "retrans_rate": {"median": 0.01, "mad": 0.002},
        "avg_handshake_rtt_ms": {"median": 20.0, "mad": 2.0},
        "avg_dns_response_ms": {"median": 15.0, "mad": 2.0},
        "max_distinct_dst_ports": {"median": 2.0, "mad": 1.0},
        "packets": {"median": 200.0, "mad": 20.0},
        "flow_count": {"median": 20.0, "mad": 2.0},
    }

    # 1) Moderate increase (1.25 <= ratio < 3): +80% above typical + decrease: 60% below typical
    mod_win = WindowMetrics(
        window_start=10.0,
        window_end=15.0,
        flow_count=20,
        packets=800,               # 4x -> "about 4 times the typical value (800 vs 200)"
        bytes=10000,
        throughput_bps=40000.0,    # -60% (diff 60000 > 50000) -> "60% below typical"
        retransmissions=0,
        retrans_rate=0.01,
        avg_handshake_rtt_ms=50.0, # 2.5x -> "+150% above typical"
        avg_dns_response_ms=15.0,
        max_distinct_dst_ports=2,
    )
    txt_mod = explain(
        Finding("FND-11", "ANOMALY", "LOW", 0.70, evidence={"start_offset_s": 10.0, "end_offset_s": 15.0}),
        window=mod_win,
        baseline=base,
    )
    assert "about 4 times the typical value (800 vs 200)" in txt_mod, txt_mod
    assert "+150% above typical" in txt_mod, txt_mod
    assert "60% below typical" in txt_mod, txt_mod
    assert "baseline" not in txt_mod.lower() and "normally" not in txt_mod.lower()
    assert "much busier" not in txt_mod, f"4x (<10x) must not trigger busy sentence: {txt_mod}"

    # 2) Busy count metric (>= 10x typical on flow_count or packets) triggers calibration advice sentence
    busy_win = WindowMetrics(
        window_start=10.0,
        window_end=25.0,
        flow_count=256,            # 12.8x typical (256 vs 20 -> "about 13 times...")
        packets=2000,              # 10x typical
        bytes=100000,
        throughput_bps=180000.0,   # +80% above typical
        retransmissions=0,
        retrans_rate=0.01,
        avg_handshake_rtt_ms=20.0,
        avg_dns_response_ms=15.0,
        max_distinct_dst_ports=2,
    )
    txt_busy = explain(
        Finding("FND-12", "ANOMALY", "MEDIUM", 0.82, evidence={"start_offset_s": 10.0, "end_offset_s": 25.0}),
        window=busy_win,
        baseline=base,
    )
    assert "about 13 times the typical value (256 vs 20)" in txt_busy, txt_busy
    assert (
        "This capture is much busier than the training data; retrain on this network's normal traffic for better calibration."
        in txt_busy
    ), txt_busy
    assert "typical for the training data (mostly lab traffic)" in txt_busy
    assert "baseline" not in txt_busy.lower() and "normally" not in txt_busy.lower()


def test_explainer_materiality_and_time_range() -> None:
    """Verify -50% changes below config floors and tiny/non-drop metrics are omitted."""
    # Tiny baseline: -50% change is below floors (packets 100, flow_count 10, throughput 50000)
    tiny_base = {
        "packets": {"median": 20.0, "mad": 2.0},
        "flow_count": {"median": 4.0, "mad": 1.0},
        "throughput_bps": {"median": 10000.0, "mad": 1000.0},
        "retrans_rate": {"median": 0.002, "mad": 0.001},
        "avg_handshake_rtt_ms": {"median": 100.0, "mad": 5.0},
        "avg_dns_response_ms": {"median": 20.0, "mad": 2.0},
        "max_distinct_dst_ports": {"median": 4.0, "mad": 1.0},
    }
    tiny_drop_win = WindowMetrics(
        window_start=120.0,
        window_end=180.0,
        flow_count=2,             # -50%, diff 2 <= 10 -> ignored
        packets=10,               # -50%, diff 10 <= 100 -> ignored
        bytes=3750,
        throughput_bps=5000.0,    # -50%, diff 5000 <= 50000 -> ignored
        retransmissions=0,
        retrans_rate=0.0,         # decrease on non-volume metric -> ignored
        avg_handshake_rtt_ms=60.0,  # -40%, decrease on non-volume metric -> ignored
        avg_dns_response_ms=30.0,   # +50%, diff 10 <= 20 -> ignored
        max_distinct_dst_ports=6,   # +50%, diff 2 <= 5 -> ignored
    )
    devs = top_deviations(tiny_drop_win, tiny_base, k=3)
    assert devs == [], f"Expected no material deviations, got {devs}"

    anom_f = Finding(
        "FND-10",
        "ANOMALY",
        "LOW",
        0.65,
        source_ip=None,
        start_ts=120.0,
        end_ts=180.0,
        evidence={"start_offset_s": 120.0, "end_offset_s": 180.0},
    )
    txt = explain(anom_f, window=tiny_drop_win, baseline=tiny_base)
    assert "between 120 s and 180 s into the capture" in txt, f"Bad wording: {txt}"
    assert "capture-window" not in txt
    assert "combination" in txt.lower() and "no single metric" in txt.lower()
    assert "not proven" in txt.lower()


def main() -> int:
    tests = [
        ("test_baseline_and_robust_z", test_baseline_and_robust_z),
        ("test_explain_templates_and_top_deviations", test_explain_templates_and_top_deviations),
        ("test_explainer_materiality_and_time_range", test_explainer_materiality_and_time_range),
        ("test_explainer_ratio_brackets_and_busier_sentence", test_explainer_ratio_brackets_and_busier_sentence),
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
