import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for streaming PCAP/PCAPNG parser.

Owner: Haseeb
"""

import tempfile
import threading
import traceback

from scapy.layers.dot11 import Dot11  # noqa: F401
from scapy.layers.inet import IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.inet6 import IPv6  # type: ignore[import-untyped]
from scapy.layers.l2 import Dot1Q, Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]

from engine.exceptions import AnalysisCancelled, PcapFormatError, PcapNotFoundError
from engine.models import ParseStats
from engine.parser import parse_pcap
from tests.pcap_builder import dns_exchange, tcp_handshake, write_pcap, write_pcapng


def test_parse_pcap_and_payload_padding() -> None:
    """Verify TCP payload_len excludes Ethernet trailer padding and decodes DNS without trailing dot."""
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "padding.pcap"
        # Short TCP segment (4-byte payload) padded with extra Raw? No: Ethernet padding sits after IP total len.
        # Construct Ethernet + 10-byte trailing bytes after IP+TCP (20+20+4=44 bytes IP len; padded frame > 60).
        pkt1 = (
            Ether(src="aa:aa:aa:aa:aa:01", dst="bb:bb:bb:bb:bb:01")
            / Dot1Q(vlan=10)
            / IP(src="10.0.0.1", dst="10.0.0.2", len=44)
            / TCP(sport=12345, dport=80, flags="PA", seq=10, ack=1)
            / Raw(load=b"ABCD" + b"\x00" * 16)
        )
        pkt1.time = 1700000000.5
        dns_pkts = dns_exchange("10.0.0.1", "8.8.8.8", delay_ms=15.0, qname="api.netdoctor.local.")
        write_pcap(p, [pkt1, *dns_pkts])

        stats = ParseStats()
        recs = list(parse_pcap(p, stats=stats))
        assert len(recs) == 3
        assert stats.parsed == 3 and stats.skipped == 0
        # First packet is dns at t=1700000000.0; padded packet is at t=1700000000.5
        tcp_rec = next(r for r in recs if r.proto == "TCP")
        assert tcp_rec.payload_len == 4, f"Expected header payload_len=4, got {tcp_rec.payload_len}"
        assert tcp_rec.tcp_flags == 0x18
        dns_rec = next(r for r in recs if r.proto == "DNS" and r.dns_is_response is False)
        assert dns_rec.dns_qname == "api.netdoctor.local"


def test_parse_pcapng_and_ipv6() -> None:
    """Verify `.pcapng` reading and IPv6 packet stats tracking."""
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "v6.pcapng"
        pkt = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
            / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / TCP(sport=50000, dport=443, flags="S", seq=777)
        )
        pkt.time = 1700000010.25
        write_pcapng(p, [pkt])

        stats = ParseStats()
        recs = list(parse_pcap(p, stats=stats))
        assert len(recs) == 1
        assert stats.ipv6 == 1
        assert recs[0].ip_src == "2001:db8::1"
        assert recs[0].proto == "TCP"
        assert recs[0].payload_len == 0


def test_truncated_pcap_no_crash() -> None:
    """Truncated PCAP yields valid preceding packets and never crashes."""
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "trunc.pcap"
        pkts = tcp_handshake("192.168.1.10", "1.1.1.1", rtt_ms=25.0)
        write_pcap(p, pkts)
        raw = p.read_bytes()
        p.write_bytes(raw[:-18])

        stats = ParseStats()
        recs = list(parse_pcap(p, stats=stats))
        assert len(recs) >= 2, f"Expected valid prefix packets, got {len(recs)}"
        assert stats.parsed == len(recs)


def test_validation_errors_and_cancel() -> None:
    """Verify missing file, wrong extension, bad magic, and cancel_event handling."""
    try:
        list(parse_pcap("non_existent_capture_xyz.pcap"))
        raise AssertionError("Expected PcapNotFoundError")
    except PcapNotFoundError:
        pass

    with tempfile.TemporaryDirectory() as tmp:
        bad_ext = pathlib.Path(tmp) / "notes.txt"
        bad_ext.write_text("hello", encoding="utf-8")
        try:
            list(parse_pcap(bad_ext))
            raise AssertionError("Expected PcapFormatError for bad suffix")
        except PcapFormatError:
            pass

        bad_hdr = pathlib.Path(tmp) / "corrupt.pcap"
        bad_hdr.write_bytes(b"NOT_A_PCAP_HEADER_12345")
        try:
            list(parse_pcap(bad_hdr))
            raise AssertionError("Expected PcapFormatError for corrupt header")
        except PcapFormatError:
            pass

        ok_file = pathlib.Path(tmp) / "ok.pcap"
        write_pcap(ok_file, tcp_handshake("10.0.0.1", "10.0.0.2", rtt_ms=10.0))
        ev = threading.Event()
        ev.set()
        try:
            list(parse_pcap(ok_file, cancel_event=ev))
            raise AssertionError("Expected AnalysisCancelled")
        except AnalysisCancelled:
            pass


def main() -> int:
    tests = [
        ("test_parse_pcap_and_payload_padding", test_parse_pcap_and_payload_padding),
        ("test_parse_pcapng_and_ipv6", test_parse_pcapng_and_ipv6),
        ("test_truncated_pcap_no_crash", test_truncated_pcap_no_crash),
        ("test_validation_errors_and_cancel", test_validation_errors_and_cancel),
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
