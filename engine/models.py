import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Core domain contracts and data models for NetDoctor.

Owner: Shared (Haseeb, Wahid, Talha)
"""

from dataclasses import asdict, dataclass, field
import time
from typing import Any, Optional, Sequence, Union
import pandas as pd


@dataclass
class PacketRecord:
    """Normalized metadata extracted from an individual network packet.

    Attributes:
        ts: Epoch timestamp in seconds.
        proto: Transport or network protocol identifier ('TCP', 'UDP', 'ARP', 'DNS', 'OTHER').
        length: Total wire frame length in bytes.
        eth_src: Source MAC address.
        eth_dst: Destination MAC address.
        ip_src: Source IPv4/IPv6 address.
        ip_dst: Destination IPv4/IPv6 address.
        src_port: Source transport layer port.
        dst_port: Destination transport layer port.
        tcp_flags: String representation of TCP flags (e.g., 'SYN', 'ACK', 'FIN').
        tcp_seq: TCP sequence number.
        tcp_ack: TCP acknowledgment number.
        payload_len: Length of application payload in bytes.
        dns_id: DNS query/response transaction ID.
        dns_is_response: True if this packet is a DNS reply, False if query.
        dns_qname: Queried domain name.
        arp_op: ARP operation code or name ('who-has', 'is-at').
        arp_psrc: ARP protocol source IP address.
        arp_hwsrc: ARP hardware source MAC address.
    """

    ts: float
    proto: str
    length: int
    eth_src: Optional[str] = None
    eth_dst: Optional[str] = None
    ip_src: Optional[str] = None
    ip_dst: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[Union[int, str]] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    payload_len: Optional[int] = None
    dns_id: Optional[int] = None
    dns_is_response: Optional[bool] = None
    dns_qname: Optional[str] = None
    arp_op: Optional[str] = None
    arp_psrc: Optional[str] = None
    arp_hwsrc: Optional[str] = None


@dataclass
class Flow:
    """Aggregated bidirectional network conversation (5-tuple).

    Attributes:
        flow_id: Canonical bidirectional identifier (e.g., '192.168.1.10:443-192.168.1.25:52341-TCP').
        src_ip: Flow initiator IP address.
        dst_ip: Flow responder IP address.
        src_port: Flow initiator transport port.
        dst_port: Flow responder transport port.
        proto: Protocol string ('TCP', 'UDP', etc.).
        start_ts: Timestamp of first observed packet in seconds.
        end_ts: Timestamp of last observed packet in seconds.
        packets: Total packets transmitted across this flow.
        bytes: Total wire bytes transferred across this flow.
        retransmissions: Count of retransmitted TCP packets.
        handshake_rtt_ms: Measured SYN-ACK round trip time in milliseconds.
    """

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    start_ts: float
    end_ts: float
    packets: int
    bytes: int
    retransmissions: int
    handshake_rtt_ms: Optional[float] = None


@dataclass
class WindowMetrics:
    """Aggregated network traffic metrics calculated over a sliding or fixed time window.

    Attributes:
        window_start: Epoch timestamp for the start of the window.
        window_end: Epoch timestamp for the end of the window.
        flow_count: Number of active flows in this window.
        packets: Total packets observed in the window.
        bytes: Total bytes observed in the window.
        throughput_bps: Network throughput in bits per second.
        retransmissions: Total TCP retransmissions observed.
        retrans_rate: Ratio of retransmitted packets to total packets.
        avg_handshake_rtt_ms: Average TCP handshake RTT in milliseconds.
        avg_dns_response_ms: Average DNS query-response latency in milliseconds.
        max_distinct_dst_ports: Maximum number of distinct destination ports contacted by any single host.
        anomaly_score: Anomaly score produced by ML detector (-1 to +1 range, or distance metric).
        is_anomaly: Binary classification indicating whether this window is anomalous.
    """

    window_start: float
    window_end: float
    flow_count: int
    packets: int
    bytes: int
    throughput_bps: float
    retransmissions: int
    retrans_rate: float
    avg_handshake_rtt_ms: Optional[float]
    avg_dns_response_ms: Optional[float]
    max_distinct_dst_ports: int
    anomaly_score: Optional[float] = None
    is_anomaly: bool = False


@dataclass
class Finding:
    """Security or operational anomaly detected during traffic analysis.

    Attributes:
        finding_id: Unique finding identifier (e.g., 'FND-2026-001').
        category: Category of finding ('FAULT', 'ANOMALY', 'PORT_SCAN', 'ARP_SPOOF').
        severity: Severity rating ('LOW', 'MEDIUM', 'HIGH').
        confidence: Confidence score between 0.0 and 1.0.
        source_ip: Source IP address associated with the event.
        source_mac: Source MAC address associated with the event.
        start_ts: Event start timestamp.
        end_ts: Event end timestamp.
        evidence: Key-value dictionary containing quantitative evidence and metric deviations.
        explanation: Human-readable plain-language explanation of the root cause.
        suspected: Whether the source entity is suspected of malicious or anomalous intent.
    """

    finding_id: str
    category: str
    severity: str
    confidence: float
    source_ip: Optional[str] = None
    source_mac: Optional[str] = None
    start_ts: float = 0.0
    end_ts: float = 0.0
    evidence: dict[str, Any] = field(default_factory=dict)
    explanation: str = ""
    suspected: bool = False


@dataclass
class AclRecommendation:
    """Recommended Access Control List (ACL) rule to mitigate an identified threat.

    Attributes:
        finding_id: ID of the corresponding Finding that triggered this recommendation.
        rules: List of Cisco-compatible ACL command strings.
        note: Contextual note explaining what this ACL accomplishes.
        warning: Safety warning regarding collateral impact or protected host overrides.
        temporary: Whether this recommendation is intended as an ephemeral block.
    """

    finding_id: str
    rules: list[str]
    note: str
    warning: str
    temporary: bool = True


@dataclass
class ParseStats:
    """Streaming parser counters accumulated during a single PCAP pass."""

    total: int = 0
    parsed: int = 0
    skipped: int = 0
    ipv6: int = 0
    non_ip: int = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None


@dataclass
class NetworkContext:
    """Inferred host roles and L2/L3 topology context from a capture."""

    capture_host: Optional[str] = None
    gateway_ips: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    mac_to_ips: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """Unified result payload produced by the traffic analysis pipeline.

    Attributes:
        source_file: File name or path of the analyzed PCAP.
        packets_total: Total packet count processed from the capture.
        flows: List of reconstructed network conversations.
        windows: List of windowed statistical metrics.
        findings: List of detected security and operational findings.
        acl_recommendations: List of synthesized ACL rule recommendations.
        summary: High-level executive statistics and summary counts.
        generated_at: Epoch timestamp of result generation.
    """

    source_file: str
    packets_total: int
    flows: list[Flow]
    windows: list[WindowMetrics]
    findings: list[Finding]
    acl_recommendations: list[AclRecommendation]
    summary: dict[str, Any] = field(default_factory=dict)
    generated_at: float = field(default_factory=time.time)


def to_dataframe(items: Sequence[Any]) -> pd.DataFrame:
    """Convert a sequence of dataclass instances into a pandas DataFrame.

    Args:
        items: Sequence of dataclass instances (e.g., list of Flow, WindowMetrics).

    Returns:
        pd.DataFrame containing the converted records, or an empty DataFrame if items is empty.
    """
    if not items:
        return pd.DataFrame()
    return pd.DataFrame([asdict(item) for item in items])
