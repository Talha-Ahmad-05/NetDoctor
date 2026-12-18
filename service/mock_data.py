import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""High-fidelity synthetic mock data generator for offline testing and GUI preview.

Owner: Shared (Haseeb, Wahid, Talha)
"""

import time
from engine.models import (
    AclRecommendation,
    AnalysisResult,
    Finding,
    Flow,
    WindowMetrics,
)


def build_mock_result(source_file: str = "demo_traffic_capture.pcap") -> AnalysisResult:
    """Build a comprehensive, realistic AnalysisResult for headless tests and GUI rendering.

    Generates ~40 flows across various protocols (HTTP, HTTPS, DNS, SSH, Database),
    ~30 chronological window metrics exhibiting both normal and degraded phases,
    and 4 representative findings covering all supported threat categories
    (FAULT, ANOMALY, PORT_SCAN, ARP_SPOOF) along with Cisco ACL recommendations.

    Args:
        source_file: Simulated filename for the capture.

    Returns:
        AnalysisResult fully populated with connected data models.
    """
    base_time = 1700000000.0  # Stable reference timestamp

    # -------------------------------------------------------------------------
    # 1. Generate ~40 Realistic Flows
    # -------------------------------------------------------------------------
    flows: list[Flow] = []

    # Standard benign web/DNS/SSH conversations
    standard_services = [
        ("192.168.1.105", "142.250.190.46", 52140, 443, "TCP", 120, 184500, 2, 24.5),
        ("192.168.1.105", "172.217.16.206", 52142, 443, "TCP", 85, 95300, 1, 26.1),
        ("192.168.1.110", "192.168.1.1", 54321, 53, "UDP", 45, 4120, 0, None),
        ("192.168.1.112", "8.8.8.8", 51200, 53, "UDP", 30, 2800, 0, None),
        ("192.168.1.115", "192.168.1.50", 49822, 22, "TCP", 310, 45200, 0, 1.8),
        ("192.168.1.120", "192.168.1.60", 50110, 5432, "TCP", 540, 782000, 4, 2.1),
        ("192.168.1.125", "104.244.42.1", 53100, 443, "TCP", 65, 82400, 0, 38.2),
        ("192.168.1.130", "151.101.65.140", 53102, 80, "TCP", 40, 32100, 0, 18.4),
        ("192.168.1.135", "192.168.1.70", 55400, 3306, "TCP", 410, 612000, 12, 3.4),
        ("192.168.1.140", "185.199.108.153", 56200, 443, "TCP", 195, 230400, 3, 21.8),
    ]

    flow_idx = 1
    for src, dst, sport, dport, proto, pkts, byte_cnt, retrans, rtt in standard_services:
        start_t = base_time + (flow_idx * 2.5)
        flows.append(
            Flow(
                flow_id=f"FLOW-{flow_idx:03d}-{src}:{sport}->{dst}:{dport}",
                src_ip=src,
                dst_ip=dst,
                src_port=sport,
                dst_port=dport,
                proto=proto,
                start_ts=start_t,
                end_ts=start_t + 45.0,
                packets=pkts,
                bytes=byte_cnt,
                retransmissions=retrans,
                handshake_rtt_ms=rtt,
            )
        )
        flow_idx += 1

    # Port scanning flows (single attacker probing multiple target ports on 192.168.1.50)
    attacker_ip = "192.168.1.205"
    scan_target = "192.168.1.50"
    for scanned_port in range(20, 45):  # 25 scanned ports
        start_t = base_time + 40.0 + (scanned_port - 20) * 0.1
        flows.append(
            Flow(
                flow_id=f"FLOW-{flow_idx:03d}-{attacker_ip}:{40000+scanned_port}->{scan_target}:{scanned_port}",
                src_ip=attacker_ip,
                dst_ip=scan_target,
                src_port=40000 + scanned_port,
                dst_port=scanned_port,
                proto="TCP",
                start_ts=start_t,
                end_ts=start_t + 0.05,
                packets=2,
                bytes=128,
                retransmissions=1,
                handshake_rtt_ms=None,
            )
        )
        flow_idx += 1

    # High retransmission fault flow (severely impaired connection)
    flows.append(
        Flow(
            flow_id=f"FLOW-{flow_idx:03d}-192.168.1.180:49152->198.51.100.22:443",
            src_ip="192.168.1.180",
            dst_ip="198.51.100.22",
            src_port=49152,
            dst_port=443,
            proto="TCP",
            start_ts=base_time + 80.0,
            end_ts=base_time + 120.0,
            packets=350,
            bytes=420000,
            retransmissions=128,
            handshake_rtt_ms=185.4,
        )
    )
    flow_idx += 1

    # Sudden high-throughput exfiltration / anomaly flow
    flows.append(
        Flow(
            flow_id=f"FLOW-{flow_idx:03d}-192.168.1.99:58200->203.0.113.88:8080",
            src_ip="192.168.1.99",
            dst_ip="203.0.113.88",
            src_port=58200,
            dst_port=8080,
            proto="TCP",
            start_ts=base_time + 100.0,
            end_ts=base_time + 130.0,
            packets=4200,
            bytes=5890000,
            retransmissions=15,
            handshake_rtt_ms=12.2,
        )
    )

    # Total flows generated is ~38 flows

    # -------------------------------------------------------------------------
    # 2. Generate ~30 Chronological Time Windows (5s intervals = 150s total)
    # -------------------------------------------------------------------------
    windows: list[WindowMetrics] = []
    total_packets = 0

    for i in range(30):
        w_start = base_time + (i * 5.0)
        w_end = w_start + 5.0

        # Normal baseline defaults
        active_flows = 8 + (i % 5)
        pkts = 250 + (i * 12)
        wire_bytes = pkts * 750
        throughput = (wire_bytes * 8) / 5.0
        retrans = 3 + (i % 3)
        rtt = 22.0 + (i % 6)
        dns_lat = 14.0 + (i % 4)
        distinct_ports = 3 + (i % 2)
        is_ano = False
        ano_score = 0.15

        # Inject Port Scan at window index 8 and 9 (around t=40s)
        if i in (8, 9):
            distinct_ports = 24
            pkts += 150
            ano_score = -0.62
            is_ano = True

        # Inject Fault (High Retransmission) at window index 16, 17 (around t=80s)
        elif i in (16, 17):
            retrans = 78
            rtt = 145.0
            ano_score = -0.58
            is_ano = True

        # Inject Volumetric Anomaly at window index 21, 22 (around t=105s)
        elif i in (21, 22):
            pkts = 2100
            wire_bytes = 2800000
            throughput = (wire_bytes * 8) / 5.0
            ano_score = -0.84
            is_ano = True

        total_packets += pkts

        windows.append(
            WindowMetrics(
                window_start=w_start,
                window_end=w_end,
                flow_count=active_flows,
                packets=pkts,
                bytes=wire_bytes,
                throughput_bps=throughput,
                retransmissions=retrans,
                retrans_rate=round(retrans / max(1, pkts), 4),
                avg_handshake_rtt_ms=round(rtt, 2),
                avg_dns_response_ms=round(dns_lat, 2),
                max_distinct_dst_ports=distinct_ports,
                anomaly_score=round(ano_score, 3),
                is_anomaly=is_ano,
            )
        )

    # -------------------------------------------------------------------------
    # 3. Generate 4 Representative Findings (one per category)
    # -------------------------------------------------------------------------
    findings: list[Finding] = [
        Finding(
            finding_id="FND-2026-001",
            category="PORT_SCAN",
            severity="HIGH",
            confidence=0.96,
            source_ip="192.168.1.205",
            source_mac="00:1a:2b:3c:4d:5e",
            start_ts=base_time + 40.0,
            end_ts=base_time + 45.0,
            evidence={
                "scanned_ports_count": 25,
                "target_host": "192.168.1.50",
                "probe_rate_pps": 50.0,
                "scan_type": "TCP SYN Half-Open",
            },
            explanation=(
                "Host 192.168.1.205 initiated rapid TCP SYN connections across 25 distinct "
                "destination ports on 192.168.1.50 within a 5-second interval. This behavior "
                "strongly indicates horizontal service reconnaissance or vulnerability scanning."
            ),
            suspected=True,
        ),
        Finding(
            finding_id="FND-2026-002",
            category="ARP_SPOOF",
            severity="HIGH",
            confidence=0.92,
            source_ip="192.168.1.1",
            source_mac="f8:e4:fb:11:22:33",
            start_ts=base_time + 62.0,
            end_ts=base_time + 65.0,
            evidence={
                "conflicting_ip": "192.168.1.1",
                "legitimate_mac": "00:0c:29:ab:cd:ef",
                "spoofed_mac": "f8:e4:fb:11:22:33",
                "gratuitous_arp_burst": 18,
            },
            explanation=(
                "Detected unsolicited gratuitous ARP replies claiming gateway IP 192.168.1.1 "
                "under MAC f8:e4:fb:11:22:33, conflicting with legitimate gateway MAC 00:0c:29:ab:cd:ef. "
                "This indicates an active Man-in-the-Middle (MitM) ARP cache poisoning attack."
            ),
            suspected=True,
        ),
        Finding(
            finding_id="FND-2026-003",
            category="FAULT",
            severity="MEDIUM",
            confidence=0.88,
            source_ip="192.168.1.180",
            source_mac="00:50:56:c0:00:08",
            start_ts=base_time + 80.0,
            end_ts=base_time + 90.0,
            evidence={
                "retransmission_rate": 0.365,
                "retransmitted_packets": 128,
                "avg_rtt_ms": 185.4,
                "baseline_rtt_ms": 22.0,
            },
            explanation=(
                "Communication with remote host 198.51.100.22 experienced severe degradation. "
                "Retransmission rate spiked to 36.5% with handshake latency exceeding 185ms (8x baseline), "
                "pointing to physical link congestion, MTU mismatch, or upstream router packet drops."
            ),
            suspected=False,
        ),
        Finding(
            finding_id="FND-2026-004",
            category="ANOMALY",
            severity="HIGH",
            confidence=0.85,
            source_ip="192.168.1.99",
            source_mac="70:85:c2:44:55:66",
            start_ts=base_time + 105.0,
            end_ts=base_time + 115.0,
            evidence={
                "anomaly_score": -0.84,
                "throughput_bps": 4480000.0,
                "baseline_throughput_bps": 380000.0,
                "destination_ip": "203.0.113.88",
            },
            explanation=(
                "Isolation Forest tagged window t=105s as an extreme multivariate outlier (score: -0.84). "
                "Outbound throughput surged to 4.48 Mbps (11.7x baseline) directed at an unrecognized external IP, "
                "exhibiting characteristics typical of unauthorized data staging or exfiltration."
            ),
            suspected=True,
        ),
    ]

    # -------------------------------------------------------------------------
    # 4. Generate ACL Recommendations for actionable threats
    # -------------------------------------------------------------------------
    acl_recommendations: list[AclRecommendation] = [
        AclRecommendation(
            finding_id="FND-2026-001",
            rules=[
                "! NetDoctor Automated Mitigation - Reconnaissance Quarantine",
                "ip access-list extended NETDOCTOR_DEFENSE",
                " remark Isolate scanning host 192.168.1.205",
                " deny ip host 192.168.1.205 any",
                " permit ip any any",
            ],
            note="Quarantine aggressive scanning host 192.168.1.205 to prevent service mapping.",
            warning="Ensure 192.168.1.205 is not an authorized internal Nessus/OpenVAS vulnerability scanner.",
            temporary=True,
        ),
        AclRecommendation(
            finding_id="FND-2026-002",
            rules=[
                "! NetDoctor MitM Mitigation - Dynamic ARP Inspection & Port Security",
                "mac access-list extended BLOCK_SPOOF_MAC",
                " deny host f8e4.fb11.2233 any",
                " permit any any",
                "!",
                "interface GigabitEthernet0/12",
                " switchport port-security violation shutdown",
            ],
            note="Filter rogue MAC f8:e4:fb:11:22:33 attempting to poison default gateway 192.168.1.1.",
            warning="Target IP is Default Gateway (Protected Host). Never block 192.168.1.1 IP; block malicious MAC only.",
            temporary=True,
        ),
        AclRecommendation(
            finding_id="FND-2026-004",
            rules=[
                "! NetDoctor Exfiltration Block",
                "ip access-list extended NETDOCTOR_EGRESS_FILTER",
                " remark Block suspected exfiltration destination 203.0.113.88",
                " deny ip any host 203.0.113.88",
                " permit ip any any",
            ],
            note="Terminate outbound communication channel towards suspect external destination 203.0.113.88.",
            warning="Verify whether 203.0.113.88 corresponds to a sanctioned cloud storage or offsite backup bucket.",
            temporary=True,
        ),
    ]

    # -------------------------------------------------------------------------
    # 5. Executive Summary
    # -------------------------------------------------------------------------
    summary = {
        "total_packets": total_packets,
        "total_bytes": sum(w.bytes for w in windows),
        "total_flows": len(flows),
        "total_windows": len(windows),
        "anomalous_windows": sum(1 for w in windows if w.is_anomaly),
        "security_findings_count": len(findings),
        "high_severity_count": sum(1 for f in findings if f.severity == "HIGH"),
        "active_acl_rules_count": len(acl_recommendations),
        "duration_seconds": round(windows[-1].window_end - windows[0].window_start, 1),
    }

    return AnalysisResult(
        source_file=source_file,
        packets_total=total_packets,
        flows=flows,
        windows=windows,
        findings=findings,
        acl_recommendations=acl_recommendations,
        summary=summary,
        generated_at=time.time(),
    )
