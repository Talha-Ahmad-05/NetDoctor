import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for flow reconstruction, RTT, retransmissions, DNS latency, and windows.

Owner: Haseeb
"""

import tempfile
import traceback

from engine.metrics import MetricsEngine, build_flows, compute_windows
from engine.models import PacketRecord
from engine.parser import parse_pcap
from tests.pcap_builder import (
    data_with_retransmissions,
    dns_exchange,
    port_scan,
    tcp_handshake,
    write_pcap,
)


def _records_from_pkts(pkts: list[object]) -> list[PacketRecord]:
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "m.pcap"
        write_pcap(p, pkts)
        return list(parse_pcap(p))


def test_handshake_rtt_client_server_and_karns_rule() -> None:
    """Verify client-side RTT, server-side RTT, and SYN-retransmission exclusion."""
    client_pkts = _records_from_pkts(
        tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=42.0, side="client")
    )
    flows_c = build_flows(client_pkts)
    assert len(flows_c) == 1
    assert flows_c[0].handshake_rtt_ms is not None
    assert abs(flows_c[0].handshake_rtt_ms - 42.0) < 0.2, f"Got {flows_c[0].handshake_rtt_ms}"

    server_pkts = _records_from_pkts(
        tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=55.0, side="server")
    )
    flows_s = build_flows(server_pkts)
    assert len(flows_s) == 1
    assert flows_s[0].handshake_rtt_ms is not None
    assert abs(flows_s[0].handshake_rtt_ms - 55.0) < 0.2, f"Got {flows_s[0].handshake_rtt_ms}"

    retrans_pkts = _records_from_pkts(
        tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=40.0, retrans_syn=True)
    )
    flows_r = build_flows(retrans_pkts)
    assert len(flows_r) == 1
    assert flows_r[0].handshake_rtt_ms is None, "Karn's rule must invalidate RTT on SYN retransmission"


def test_retransmissions_exclude_keepalives_and_pure_acks() -> None:
    """Verify exact TCP data retransmission count excluding pure ACKs and keep-alives."""
    hs = tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=20.0, t_syn=1700000000.0)
    data = data_with_retransmissions(
        "192.168.1.10",
        "93.184.216.34",
        t_start=1700000000.2,
        segment_count=6,
        retrans_count=3,
        include_pure_acks=True,
        include_keepalive=True,
    )
    recs = _records_from_pkts(hs + data)
    eng = MetricsEngine(window_s=5.0)
    for r in recs:
        eng.feed(r)
    flows, windows, _ = eng.finalize()
    assert len(flows) == 1
    assert flows[0].retransmissions == 3, f"Expected 3 retransmissions, got {flows[0].retransmissions}"
    assert windows[0].retransmissions == 3


def test_dns_delay_within_1ms_and_timeout() -> None:
    """Verify DNS response latency matches within 1ms and discards unanswered queries."""
    pkts = dns_exchange("192.168.1.10", "8.8.8.8", delay_ms=34.5, t_query=1700000000.0, dns_id=0xAA11)
    # Expired response (> 5s timeout) must be discarded
    pkts += dns_exchange("192.168.1.10", "8.8.8.8", delay_ms=6500.0, t_query=1700000001.0, sport=54322, dns_id=0xAA22)
    recs = _records_from_pkts(pkts)
    wins = compute_windows(recs, window_s=5.0)
    assert len(wins) == 2  # query at t=1 and resp at t=7.5 put second pkt in later window
    assert wins[0].avg_dns_response_ms is not None
    assert abs(wins[0].avg_dns_response_ms - 34.5) <= 1.0, f"Got {wins[0].avg_dns_response_ms}"
    assert wins[1].avg_dns_response_ms is None


def test_window_boundaries_and_empty_omission() -> None:
    """Verify tumbling boundaries omit empty windows and compute context/ports accurately."""
    p1 = dns_exchange("192.168.1.10", "8.8.8.8", delay_ms=10.0, t_query=1700000000.0, dns_id=1)
    # Gap from t=0..15 -> window [5, 10) and [10, 15) are empty and omitted
    p2 = port_scan("192.168.1.99", "192.168.1.50", ports=range(8000, 8005), start_ts=1700000016.0)
    recs = _records_from_pkts(p1 + p2)
    eng = MetricsEngine(window_s=5.0)
    for r in recs:
        eng.feed(r)
    flows, wins, ctx = eng.finalize()
    assert len(wins) == 2, f"Expected exactly 2 non-empty windows, got {len(wins)}"
    assert wins[0].window_start == 1700000000.0 and wins[0].window_end == 1700000005.0
    assert wins[1].window_start == 1700000015.0 and wins[1].window_end == 1700000020.0
    assert wins[1].max_distinct_dst_ports == 5
    assert "8.8.8.8" in ctx.dns_servers
    assert flows[0].flow_id == "F-0001"


def main() -> int:
    tests = [
        ("test_handshake_rtt_client_server_and_karns_rule", test_handshake_rtt_client_server_and_karns_rule),
        ("test_retransmissions_exclude_keepalives_and_pure_acks", test_retransmissions_exclude_keepalives_and_pure_acks),
        ("test_dns_delay_within_1ms_and_timeout", test_dns_delay_within_1ms_and_timeout),
        ("test_window_boundaries_and_empty_omission", test_window_boundaries_and_empty_omission),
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
