import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for port scan and ARP spoof detectors.

Owner: Talha
"""

import tempfile
import traceback

from engine.models import PacketRecord
from engine.parser import parse_pcap
from engine.security import detect_arp_spoof, detect_port_scan
from tests.pcap_builder import arp_conflict, port_scan, write_pcap


def _records_from_pkts(pkts: list[object]) -> list[PacketRecord]:
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "sec.pcap"
        write_pcap(p, pkts)
        return list(parse_pcap(p))


def test_port_scan_threshold_19_vs_20() -> None:
    """19 distinct ports yields no finding; 20 distinct ports yields PORT_SCAN finding."""
    pkts_19 = _records_from_pkts(
        port_scan("192.168.1.205", "192.168.1.50", ports=range(1, 20), start_ts=1700000000.0, rate_hz=50.0)
    )
    assert detect_port_scan(pkts_19, min_ports=20, window_s=5.0) == []

    pkts_20 = _records_from_pkts(
        port_scan(
            "192.168.1.205",
            "192.168.1.50",
            ports=range(1, 21),
            start_ts=1700000000.0,
            rate_hz=50.0,
            open_ports=(20,),
        )
    )
    findings = detect_port_scan(pkts_20, min_ports=20, window_s=5.0)
    assert len(findings) == 1
    assert findings[0].category == "PORT_SCAN"
    assert findings[0].suspected is True
    assert findings[0].evidence["max_distinct_ports"] == 20
    assert findings[0].evidence["ports_open"] == 1


def test_port_scan_spread_beyond_window() -> None:
    """Probes spaced wider than sliding window never trigger false port scan."""
    # 25 ports at 0.5 Hz = 1 probe every 2s -> at most 3 distinct ports in any 5s window
    pkts_slow = _records_from_pkts(
        port_scan("192.168.1.205", "192.168.1.50", ports=range(1, 26), start_ts=1700000000.0, rate_hz=0.5)
    )
    assert detect_port_scan(pkts_slow, min_ports=20, window_s=5.0) == []


def test_arp_spoof_window_and_flapping_confidence() -> None:
    """Verify two MACs inside 60s triggers ARP_SPOOF, 120s apart does not, and flapping raises confidence."""
    clean_switch = _records_from_pkts(
        arp_conflict(
            "192.168.1.1",
            claims=[(1700000000.0, "00:11:22:33:44:01"), (1700000010.0, "00:11:22:33:44:02")],
        )
    )
    res_single = detect_arp_spoof(clean_switch, window_s=60.0)
    assert len(res_single) == 1
    assert res_single[0].confidence == 0.55
    assert res_single[0].evidence["flapping"] is False

    distant = _records_from_pkts(
        arp_conflict(
            "192.168.1.1",
            claims=[(1700000000.0, "00:11:22:33:44:01"), (1700000120.0, "00:11:22:33:44:02")],
        )
    )
    assert detect_arp_spoof(distant, window_s=60.0) == []

    flapping_pkts = _records_from_pkts(
        arp_conflict(
            "192.168.1.1",
            claims=[
                (1700000000.0, "00:11:22:33:44:01", "00:11:22:33:44:01"),
                (1700000002.0, "de:ad:be:ef:00:02", "de:ad:be:ef:99:99"),
                (1700000004.0, "00:11:22:33:44:01", "00:11:22:33:44:01"),
                (1700000006.0, "de:ad:be:ef:00:02", "de:ad:be:ef:00:02"),
                (1700000008.0, "de:ad:be:ef:00:02", "de:ad:be:ef:00:02"),
                (1700000010.0, "de:ad:be:ef:00:02", "de:ad:be:ef:00:02"),
                (1700000012.0, "de:ad:be:ef:00:02", "de:ad:be:ef:00:02"),
            ],
        )
    )
    res_flap = detect_arp_spoof(flapping_pkts, window_s=60.0)
    assert len(res_flap) == 1
    assert res_flap[0].evidence["flapping"] is True
    assert res_flap[0].confidence == 0.95
    assert res_flap[0].severity == "HIGH"


def main() -> int:
    tests = [
        ("test_port_scan_threshold_19_vs_20", test_port_scan_threshold_19_vs_20),
        ("test_port_scan_spread_beyond_window", test_port_scan_spread_beyond_window),
        ("test_arp_spoof_window_and_flapping_confidence", test_arp_spoof_window_and_flapping_confidence),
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
