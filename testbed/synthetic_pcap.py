import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Synthetic PCAP sample generator producing 4 captures and ground-truth JSON.

Owner: Talha
"""

import json
import pathlib
from typing import Any, Sequence, Union

from scapy.utils import wrpcap  # type: ignore[import-untyped]

import config
from service.analysis_service import run_analysis
from tests.pcap_builder import (
    arp_conflict,
    data_with_retransmissions,
    dns_exchange,
    port_scan,
    tcp_handshake,
    write_pcap,
)


def write_synthetic_pcap(
    packets: Sequence[object],
    output_path: Union[str, pathlib.Path],
) -> pathlib.Path:
    """Write synthesized Scapy packets to a PCAP file cleanly."""
    dest = pathlib.Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(packets, key=lambda p: float(getattr(p, "time", 0.0)))
    wrpcap(str(dest), ordered)
    return dest


def generate_samples(captures_dir: pathlib.Path = config.CAPTURES_DIR) -> dict[str, Any]:
    """Generate `sample_normal.pcap`, `sample_fault.pcap`, `sample_portscan.pcap`,
    `sample_arpspoof.pcap`, and `sample_ground_truth.json`.
    """
    captures_dir.mkdir(parents=True, exist_ok=True)
    t0 = 1700000000.0

    # 1. Normal healthy baseline traffic (20ms RTT, clean transfers, 12ms DNS)
    normal_pkts: list[object] = []
    normal_pkts.extend(tcp_handshake("192.168.1.10", "93.184.216.34", rtt_ms=20.0, t_syn=t0, sport=51001, dport=443))
    normal_pkts.extend(
        data_with_retransmissions(
            "192.168.1.10",
            "93.184.216.34",
            sport=51001,
            dport=443,
            t_start=t0 + 0.1,
            segment_count=10,
            retrans_count=0,
            include_pure_acks=True,
            include_keepalive=False,
        )
    )
    normal_pkts.extend(dns_exchange("192.168.1.10", "8.8.8.8", delay_ms=12.0, t_query=t0 + 1.5, sport=53001, dns_id=0x1001))
    normal_pkts.extend(tcp_handshake("192.168.1.10", "151.101.65.140", rtt_ms=22.0, t_syn=t0 + 6.0, sport=51002, dport=443))
    normal_pkts.extend(
        data_with_retransmissions(
            "192.168.1.10",
            "151.101.65.140",
            sport=51002,
            dport=443,
            t_start=t0 + 6.1,
            segment_count=8,
            retrans_count=0,
            include_pure_acks=True,
            include_keepalive=False,
        )
    )
    normal_path = write_pcap(captures_dir / "sample_normal.pcap", normal_pkts)

    # 2. Fault capture: normal baseline windows (20ms RTT) + fault window (250ms RTT, retransmissions, slow DNS 420ms)
    fault_pkts: list[object] = []
    fault_pkts.extend(tcp_handshake("192.168.1.14", "198.51.100.22", rtt_ms=250.0, t_syn=t0, sport=52001, dport=443))
    fault_pkts.extend(
        data_with_retransmissions(
            "192.168.1.14",
            "198.51.100.22",
            sport=52001,
            dport=443,
            t_start=t0 + 0.35,
            segment_count=12,
            retrans_count=7,
            spacing_s=0.05,
            include_pure_acks=True,
            include_keepalive=True,
        )
    )
    fault_pkts.extend(dns_exchange("192.168.1.14", "8.8.8.8", delay_ms=420.0, t_query=t0 + 2.0, sport=54001, dns_id=0x2001))
    fault_pkts.extend(tcp_handshake("192.168.1.14", "93.184.216.34", rtt_ms=20.0, t_syn=t0 + 6.0, sport=52002, dport=443))
    fault_pkts.extend(tcp_handshake("192.168.1.14", "151.101.65.140", rtt_ms=22.0, t_syn=t0 + 11.0, sport=52003, dport=443))
    fault_path = write_pcap(captures_dir / "sample_fault.pcap", fault_pkts)

    # 3. Port scan capture: victim 192.168.1.50 baseline + 300-port TCP SYN scan from 192.168.1.205
    scan_pkts: list[object] = []
    scan_pkts.extend(tcp_handshake("192.168.1.50", "93.184.216.34", rtt_ms=15.0, t_syn=t0, sport=55001, dport=443))
    scan_pkts.extend(
        port_scan(
            src_ip="192.168.1.205",
            dst_ip="192.168.1.50",
            ports=range(1, 301),
            start_ts=t0 + 1.0,
            rate_hz=150.0,
            scan_type="SYN",
            open_ports=(22, 80, 443),
            closed_ports=(21, 23, 25),
        )
    )
    scan_path = write_pcap(captures_dir / "sample_portscan.pcap", scan_pkts)

    # 4. ARP spoof capture: flapping MAC claims on gateway 192.168.1.1
    arp_pkts = arp_conflict(
        "192.168.1.1",
        claims=[
            (t0 + 0.0, "00:11:22:33:44:01", "00:11:22:33:44:01"),
            (t0 + 1.0, "de:ad:be:ef:99:99", "de:ad:be:ef:11:11"),
            (t0 + 2.0, "00:11:22:33:44:01", "00:11:22:33:44:01"),
            (t0 + 3.0, "de:ad:be:ef:99:99", "de:ad:be:ef:11:11"),
            (t0 + 4.0, "de:ad:be:ef:99:99", "de:ad:be:ef:11:11"),
            (t0 + 5.0, "de:ad:be:ef:99:99", "de:ad:be:ef:11:11"),
            (t0 + 6.0, "de:ad:be:ef:99:99", "de:ad:be:ef:11:11"),
            (t0 + 7.0, "00:11:22:33:44:01", "00:11:22:33:44:01"),
        ],
    )
    arp_path = write_pcap(captures_dir / "sample_arpspoof.pcap", arp_pkts)

    # Analyze all 4 captures through the real pipeline to record exact ground truth
    samples = {}
    for key, p in (
        ("sample_normal.pcap", normal_path),
        ("sample_fault.pcap", fault_path),
        ("sample_portscan.pcap", scan_path),
        ("sample_arpspoof.pcap", arp_path),
    ):
        res = run_analysis(p)
        samples[key] = {
            "file": str(p.name),
            "packets_total": res.packets_total,
            "flows": len(res.flows),
            "windows": len(res.windows),
            "findings_count": len(res.findings),
            "acl_count": len(res.acl_recommendations),
            "findings_by_category": res.summary.get("findings_by_category", {}),
            "severities": [f.severity for f in res.findings],
            "retransmissions_total": sum(w.retransmissions for w in res.windows),
            "max_handshake_rtt_ms": max(
                (w.avg_handshake_rtt_ms for w in res.windows if w.avg_handshake_rtt_ms is not None),
                default=None,
            ),
            "max_dns_response_ms": max(
                (w.avg_dns_response_ms for w in res.windows if w.avg_dns_response_ms is not None),
                default=None,
            ),
            "max_distinct_dst_ports": max((w.max_distinct_dst_ports for w in res.windows), default=0),
        }

    gt_path = captures_dir / "sample_ground_truth.json"
    gt_path.write_text(json.dumps(samples, indent=2), encoding="utf-8")
    return samples


def main() -> None:
    """Generate synthetic PCAP fixtures and write sample_ground_truth.json."""
    config.ensure_dirs()
    gt = generate_samples(config.CAPTURES_DIR)
    print(f"Generated {len(gt)} synthetic PCAP captures in {config.CAPTURES_DIR}")


if __name__ == "__main__":
    main()
