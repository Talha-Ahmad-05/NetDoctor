import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Streaming rule-based security threat detectors for port scans and ARP spoofing.

Owner: Talha
"""

from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Optional

import config
from engine.metrics import tcp_flags_to_int
from engine.models import Finding, PacketRecord

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10
_URG = 0x20
_XMAS = _FIN | _PSH | _URG  # 0x29

_IGNORED_ARP_IPS = {"0.0.0.0", ""}
_IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", ""}


@dataclass
class _ScanEpisode:
    src_ip: str
    dst_ip: str
    start_ts: float
    end_ts: float
    last_probe_ts: float
    probes: int = 0
    max_distinct_ports: int = 0
    ports: set[int] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    mac_counts: Counter[str] = field(default_factory=Counter)
    open_ports: set[int] = field(default_factory=set)
    closed_ports: set[int] = field(default_factory=set)


class PortScanDetector:
    """Sliding-window port-scan detector supporting SYN, FIN/NULL/Xmas, and UDP probes."""

    def __init__(
        self,
        min_ports: int = config.PORT_SCAN_MIN_PORTS,
        window_s: float = float(config.PORT_SCAN_WINDOW_S),
        max_findings: int = config.MAX_FINDINGS,
    ) -> None:
        self.min_ports = max(2, int(min_ports))
        self.window_s = max(0.5, float(window_s))
        self.max_findings = max(1, int(max_findings))
        self.overflow_count: int = 0

        # Per (src_ip, dst_ip) sliding probe window
        self._windows: dict[tuple[str, str], deque[tuple[float, int, str, Optional[str]]]] = defaultdict(deque)
        self._port_counts: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
        self._active_episodes: dict[tuple[str, str], _ScanEpisode] = {}
        self._completed_episodes: list[_ScanEpisode] = []

    @staticmethod
    def _classify_probe(pkt: PacketRecord) -> Optional[str]:
        if pkt.proto == "UDP" and pkt.dst_port is not None:
            return "UDP"
        if pkt.tcp_flags is not None and pkt.dst_port is not None:
            flags = tcp_flags_to_int(pkt.tcp_flags)
            if (flags & _SYN) and not (flags & _ACK):
                return "SYN"
            if flags == 0x00 or flags == _FIN or (flags & _XMAS) == _XMAS:
                return "FIN/NULL/Xmas"
        return None

    def _evict_window(self, pair: tuple[str, str], now_ts: float) -> None:
        dq = self._windows[pair]
        cnt = self._port_counts[pair]
        while dq and (now_ts - dq[0][0]) > self.window_s:
            _, old_port, _, _ = dq.popleft()
            cnt[old_port] -= 1
            if cnt[old_port] <= 0:
                del cnt[old_port]

    def feed(self, pkt: PacketRecord) -> None:
        """Consume one packet record in streaming order."""
        if not pkt.ip_src or not pkt.ip_dst:
            return

        # Record target responses (SYN-ACK = open port, RST = closed port) for active episodes
        if pkt.tcp_flags is not None and pkt.src_port is not None:
            flags = tcp_flags_to_int(pkt.tcp_flags)
            rev_pair = (pkt.ip_dst, pkt.ip_src)
            ep = self._active_episodes.get(rev_pair)
            if ep is not None and (pkt.ts - ep.end_ts) <= self.window_s:
                probed_port = int(pkt.src_port)
                if probed_port in ep.ports:
                    if (flags & _SYN) and (flags & _ACK):
                        ep.open_ports.add(probed_port)
                    elif flags & _RST:
                        ep.closed_ports.add(probed_port)

        kind = self._classify_probe(pkt)
        if kind is None or pkt.dst_port is None:
            return

        pair = (pkt.ip_src, pkt.ip_dst)
        dport = int(pkt.dst_port)
        mac = pkt.eth_src.lower() if pkt.eth_src else None

        active = self._active_episodes.get(pair)
        if active is not None and (pkt.ts - active.last_probe_ts) > self.window_s:
            self._completed_episodes.append(self._active_episodes.pop(pair))
            active = None

        self._evict_window(pair, pkt.ts)
        dq = self._windows[pair]
        cnt = self._port_counts[pair]
        dq.append((pkt.ts, dport, kind, mac))
        cnt[dport] += 1

        distinct_now = len(cnt)
        if active is None:
            if distinct_now >= self.min_ports:
                ep = _ScanEpisode(
                    src_ip=pkt.ip_src,
                    dst_ip=pkt.ip_dst,
                    start_ts=dq[0][0],
                    end_ts=pkt.ts,
                    last_probe_ts=pkt.ts,
                    probes=len(dq),
                    max_distinct_ports=distinct_now,
                )
                for _t, p_port, p_kind, p_mac in dq:
                    ep.ports.add(p_port)
                    ep.kinds.add(p_kind)
                    if p_mac and p_mac not in _IGNORED_MACS:
                        ep.mac_counts[p_mac] += 1
                self._active_episodes[pair] = ep
        else:
            active.end_ts = max(active.end_ts, pkt.ts)
            active.last_probe_ts = max(active.last_probe_ts, pkt.ts)
            active.probes += 1
            active.ports.add(dport)
            active.kinds.add(kind)
            if mac and mac not in _IGNORED_MACS:
                active.mac_counts[mac] += 1
            if distinct_now > active.max_distinct_ports:
                active.max_distinct_ports = distinct_now

    def finalize(self) -> list[Finding]:
        """Finalize all port-scan episodes and convert to ranked `Finding` objects."""
        episodes = list(self._completed_episodes) + list(self._active_episodes.values())
        self._completed_episodes.clear()
        self._active_episodes.clear()

        episodes.sort(key=lambda e: (e.start_ts, e.src_ip, e.dst_ip))

        findings: list[Finding] = []
        t_thresh = float(self.min_ports)
        for idx, ep in enumerate(episodes, start=1):
            if ep.max_distinct_ports >= 100:
                severity = "HIGH"
            elif ep.max_distinct_ports >= (2 * self.min_ports):
                severity = "MEDIUM"
            else:
                severity = "LOW"

            ratio = max(0.0, (ep.max_distinct_ports - t_thresh) / (4.0 * t_thresh))
            confidence = round(min(0.99, 0.6 + 0.4 * min(1.0, ratio)), 3)

            scan_type = next(iter(ep.kinds)) if len(ep.kinds) == 1 else "mixed"
            src_mac: Optional[str] = None
            if ep.mac_counts:
                src_mac = min(ep.mac_counts.items(), key=lambda item: (-item[1], item[0]))[0]

            duration_s = round(max(0.0, ep.end_ts - ep.start_ts), 3)
            findings.append(
                Finding(
                    finding_id=f"PSN-{idx:04d}",
                    category="PORT_SCAN",
                    severity=severity,
                    confidence=confidence,
                    source_ip=ep.src_ip,
                    source_mac=src_mac,
                    start_ts=ep.start_ts,
                    end_ts=ep.end_ts,
                    evidence={
                        "target_ip": ep.dst_ip,
                        "max_distinct_ports": ep.max_distinct_ports,
                        "probes": ep.probes,
                        "duration_s": duration_s,
                        "ports_sample": sorted(ep.ports)[:15],
                        "scan_type": scan_type,
                        "ports_open": len(ep.open_ports),
                        "ports_closed": len(ep.closed_ports),
                    },
                    explanation="",
                    suspected=True,
                )
            )

        if len(findings) > self.max_findings:
            self.overflow_count = len(findings) - self.max_findings
            findings = findings[: self.max_findings]
        return findings


@dataclass
class _ArpEpisode:
    ip: str
    start_ts: float
    end_ts: float
    mac_stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    mac_order: list[str] = field(default_factory=list)
    transition_seq: list[str] = field(default_factory=list)
    mismatch_count: int = 0
    seen_claim_keys: set[tuple[float, str]] = field(default_factory=set)


class ArpSpoofDetector:
    """Sliding-window ARP conflict detector identifying L2 MAC flapping and spoofing."""

    def __init__(
        self,
        window_s: float = float(config.ARP_SPOOF_WINDOW_S),
        max_findings: int = config.MAX_FINDINGS,
    ) -> None:
        self.window_s = max(1.0, float(window_s))
        self.max_findings = max(1, int(max_findings))
        self.overflow_count: int = 0

        self._windows: dict[str, deque[tuple[float, str, Optional[str]]]] = defaultdict(deque)
        self._episodes: dict[str, _ArpEpisode] = {}

    def _record_claim(self, ep: _ArpEpisode, ts: float, mac: str, eth_src: Optional[str]) -> None:
        key = (ts, mac)
        if key in ep.seen_claim_keys:
            return
        ep.seen_claim_keys.add(key)

        if ts < ep.start_ts:
            ep.start_ts = ts
        if ts > ep.end_ts:
            ep.end_ts = ts

        if mac not in ep.mac_stats:
            ep.mac_stats[mac] = {"first_seen": ts, "last_seen": ts, "claims": 0}
            ep.mac_order.append(mac)
        stat = ep.mac_stats[mac]
        stat["first_seen"] = min(stat["first_seen"], ts)
        stat["last_seen"] = max(stat["last_seen"], ts)
        stat["claims"] += 1

        if not ep.transition_seq or ep.transition_seq[-1] != mac:
            ep.transition_seq.append(mac)

        if eth_src and eth_src not in _IGNORED_MACS and eth_src != mac:
            ep.mismatch_count += 1

    def feed(self, pkt: PacketRecord) -> None:
        """Consume a single ARP packet claim `(arp_psrc, arp_hwsrc)`."""
        if pkt.proto != "ARP" or not pkt.arp_psrc or not pkt.arp_hwsrc:
            return

        ip = pkt.arp_psrc.strip()
        mac = pkt.arp_hwsrc.strip().lower()
        if ip in _IGNORED_ARP_IPS or mac in _IGNORED_MACS:
            return

        eth_src = pkt.eth_src.strip().lower() if pkt.eth_src else None

        dq = self._windows[ip]
        while dq and (pkt.ts - dq[0][0]) > self.window_s:
            dq.popleft()
        dq.append((pkt.ts, mac, eth_src))

        distinct_macs = {m for _, m, _ in dq}
        ep = self._episodes.get(ip)

        if len(distinct_macs) >= 2:
            if ep is None:
                ep = _ArpEpisode(ip=ip, start_ts=dq[0][0], end_ts=pkt.ts)
                self._episodes[ip] = ep
            for c_ts, c_mac, c_eth in dq:
                self._record_claim(ep, c_ts, c_mac, c_eth)
        elif ep is not None and (pkt.ts - ep.end_ts) <= self.window_s:
            self._record_claim(ep, pkt.ts, mac, eth_src)

    def finalize(self) -> list[Finding]:
        """Finalize merged per-IP ARP conflict episodes into `Finding` instances."""
        episodes = sorted(self._episodes.values(), key=lambda e: (e.start_ts, e.ip))
        findings: list[Finding] = []

        for idx, ep in enumerate(episodes, start=1):
            if len(ep.mac_order) < 2:
                continue

            # Flapping occurs if a MAC returns after yielding to another MAC (A -> B -> A)
            flapping = len(ep.transition_seq) >= 3
            later_mac = ep.mac_order[1]
            second_claims = max(ep.mac_stats[m]["claims"] for m in ep.mac_order[1:])

            conf = 0.55
            if ep.mismatch_count > 0:
                conf += 0.15
            if flapping:
                conf += 0.15
            if second_claims >= 5:
                conf += 0.10
            conf = round(min(0.95, conf), 2)

            if conf >= 0.80:
                severity = "HIGH"
            elif conf >= 0.65:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            macs_evidence = {
                m: {
                    "first_seen": round(ep.mac_stats[m]["first_seen"], 3),
                    "last_seen": round(ep.mac_stats[m]["last_seen"], 3),
                    "claims": ep.mac_stats[m]["claims"],
                }
                for m in ep.mac_order
            }

            findings.append(
                Finding(
                    finding_id=f"ARP-{idx:04d}",
                    category="ARP_SPOOF",
                    severity=severity,
                    confidence=conf,
                    source_ip=ep.ip,
                    source_mac=later_mac,
                    start_ts=ep.start_ts,
                    end_ts=ep.end_ts,
                    evidence={
                        "ip": ep.ip,
                        "macs": macs_evidence,
                        "flapping": flapping,
                        "mismatch_count": ep.mismatch_count,
                        "transitions": len(ep.transition_seq),
                    },
                    explanation="",
                    suspected=True,
                )
            )

        if len(findings) > self.max_findings:
            self.overflow_count = len(findings) - self.max_findings
            findings = findings[: self.max_findings]
        return findings


def detect_port_scan(
    packets: Iterable[PacketRecord],
    min_ports: int = config.PORT_SCAN_MIN_PORTS,
    window_s: float = float(config.PORT_SCAN_WINDOW_S),
) -> list[Finding]:
    """Detect port scanning episodes across a sequence of parsed packets."""
    detector = PortScanDetector(min_ports=min_ports, window_s=window_s)
    for pkt in packets:
        detector.feed(pkt)
    return detector.finalize()


def detect_arp_spoof(
    packets: Iterable[PacketRecord],
    window_s: float = float(config.ARP_SPOOF_WINDOW_S),
) -> list[Finding]:
    """Detect ARP spoofing / conflicting MAC claims across a sequence of parsed packets."""
    detector = ArpSpoofDetector(window_s=window_s)
    for pkt in packets:
        detector.feed(pkt)
    return detector.finalize()
