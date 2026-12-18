import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Streaming flow reconstruction, window telemetry, and network context extraction.

Owner: Haseeb
"""

from collections import Counter, OrderedDict, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
import ipaddress
import math
from typing import Optional, Union

import config
from engine.models import Flow, NetworkContext, PacketRecord, WindowMetrics

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10
_URG = 0x20
_SEQ_MOD = 1 << 32
_IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", ""}


def tcp_flags_to_int(raw: Union[int, str, None]) -> int:
    """Normalize TCP flags represented as `int` or mnemonic string into a bitmask."""
    if raw is None:
        return 0
    if isinstance(raw, int):
        return raw
    s = str(raw).strip().upper()
    if not s:
        return 0
    if s.isdigit():
        return int(s)
    mask = 0
    token_map = (
        ("FIN", _FIN),
        ("SYN", _SYN),
        ("RST", _RST),
        ("PSH", _PSH),
        ("ACK", _ACK),
        ("URG", _URG),
    )
    for name, bit in token_map:
        if name in s:
            mask |= bit
    if mask == 0:
        char_map = {"F": _FIN, "S": _SYN, "R": _RST, "P": _PSH, "A": _ACK, "U": _URG}
        for ch in s:
            mask |= char_map.get(ch, 0)
    return mask


def _is_valid_unicast_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast)


def _is_private_host_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_unspecified
    )


def _is_public_unicast_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _seq_gt(a: int, b: int) -> bool:
    """RFC 1982 wrap-safe unsigned 32-bit comparison (a > b)."""
    diff = (a - b) & 0xFFFFFFFF
    return 0 < diff < 0x80000000


@dataclass
class _DirectionSeqState:
    seen_seqs: OrderedDict[int, None] = field(default_factory=OrderedDict)
    highest_seq_end: Optional[int] = None


@dataclass
class _ActiveFlowState:
    order: int
    proto: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    start_ts: float
    end_ts: float
    packets: int = 0
    bytes: int = 0
    retransmissions: int = 0
    # Handshake tracking
    isn: Optional[int] = None
    syn_ts: Optional[float] = None
    synack_ts: Optional[float] = None
    synack_seq: Optional[int] = None
    ack_ts: Optional[float] = None
    established: bool = False
    closed: bool = False
    handshake_ambiguous: bool = False
    handshake_attributed: bool = False
    # Directional TCP sequence tracking
    dir_states: tuple[_DirectionSeqState, _DirectionSeqState] = field(
        default_factory=lambda: (_DirectionSeqState(), _DirectionSeqState())
    )


@dataclass
class _WindowAccumulator:
    window_start: float
    window_end: float
    flow_orders: set[int] = field(default_factory=set)
    packets: int = 0
    bytes: int = 0
    retransmissions: int = 0
    tcp_data_packets: int = 0
    rtt_samples: list[float] = field(default_factory=list)
    dns_samples: list[float] = field(default_factory=list)
    pair_dst_ports: dict[tuple[str, str], set[int]] = field(default_factory=lambda: defaultdict(set))


class MetricsEngine:
    """Single-pass streaming engine computing flows, window metrics, and network context."""

    def __init__(
        self,
        window_s: float = float(config.WINDOW_SECONDS),
        idle_timeout_s: float = float(config.FLOW_IDLE_TIMEOUT_S),
        evict_every_packets: int = config.FLOW_EVICT_EVERY_PACKETS,
        seq_history_limit: int = config.TCP_RETRANS_SEQ_WINDOW,
        dns_match_timeout_s: float = float(config.DNS_MATCH_TIMEOUT_S),
    ) -> None:
        self.window_s = max(0.1, float(window_s))
        self.idle_timeout_s = max(1.0, float(idle_timeout_s))
        self.evict_every_packets = max(100, int(evict_every_packets))
        self.seq_history_limit = max(64, int(seq_history_limit))
        self.dns_match_timeout_s = max(0.5, float(dns_match_timeout_s))

        self._t0: Optional[float] = None
        self._packet_count: int = 0
        self._flow_seq: int = 0

        self._active_flows: dict[tuple[str, tuple[str, int], tuple[str, int]], _ActiveFlowState] = {}
        self._finished_records: list[tuple[int, Flow]] = []
        self._windows: dict[int, _WindowAccumulator] = {}

        # DNS pending queries keyed by (client_ip, server_ip, client_port, dns_id) -> query_ts
        self._pending_dns: dict[tuple[str, str, int, int], float] = {}

        # Context trackers
        self._ip_pkt_total: int = 0
        self._ip_presence: Counter[str] = Counter()
        self._dns_servers: set[str] = set()
        self._mac_to_ips: dict[str, set[str]] = defaultdict(set)
        self._public_dst_macs: Counter[str] = Counter()

        self._finalized: Optional[tuple[list[Flow], list[WindowMetrics], NetworkContext]] = None

    def _window_index(self, ts: float) -> int:
        assert self._t0 is not None
        return math.floor((ts - self._t0) / self.window_s)

    def _get_window(self, idx: int) -> _WindowAccumulator:
        win = self._windows.get(idx)
        if win is None:
            assert self._t0 is not None
            w_start = self._t0 + idx * self.window_s
            win = _WindowAccumulator(window_start=w_start, window_end=w_start + self.window_s)
            self._windows[idx] = win
        return win

    def _finalize_flow_state(self, state: _ActiveFlowState) -> None:
        """Compute handshake RTT with Karn's rule, attribute to SYN-ACK window, and archive Flow."""
        rtt_ms: Optional[float] = None
        if (
            not state.handshake_attributed
            and not state.handshake_ambiguous
            and state.syn_ts is not None
            and state.synack_ts is not None
        ):
            d1 = (state.synack_ts - state.syn_ts) * 1000.0
            if state.ack_ts is not None:
                d2 = (state.ack_ts - state.synack_ts) * 1000.0
                cand = max(d1, d2)
            else:
                cand = d1
            if cand >= 0.0:
                rtt_ms = cand
                synack_idx = self._window_index(state.synack_ts)
                self._get_window(synack_idx).rtt_samples.append(rtt_ms)
            state.handshake_attributed = True

        self._finished_records.append(
            (
                state.order,
                Flow(
                    flow_id="",  # Assigned sequentially in start_ts order at finalize()
                    src_ip=state.src_ip,
                    dst_ip=state.dst_ip,
                    src_port=state.src_port,
                    dst_port=state.dst_port,
                    proto=state.proto,
                    start_ts=state.start_ts,
                    end_ts=state.end_ts,
                    packets=state.packets,
                    bytes=state.bytes,
                    retransmissions=state.retransmissions,
                    handshake_rtt_ms=rtt_ms,
                ),
            )
        )

    def _evict_idle(self, current_ts: float) -> None:
        expired_keys = [
            key
            for key, st in self._active_flows.items()
            if (current_ts - st.end_ts) > self.idle_timeout_s
        ]
        for key in expired_keys:
            state = self._active_flows.pop(key)
            self._finalize_flow_state(state)

        # Also prune expired unanswered DNS queries
        cutoff = current_ts - self.dns_match_timeout_s
        stale_dns = [dk for dk, q_ts in self._pending_dns.items() if q_ts < cutoff]
        for dk in stale_dns:
            self._pending_dns.pop(dk, None)

    def _update_context(self, pkt: PacketRecord) -> None:
        if pkt.eth_src and pkt.eth_src.lower() not in _IGNORED_MACS and _is_valid_unicast_ip(pkt.ip_src):
            assert pkt.ip_src is not None
            self._mac_to_ips[pkt.eth_src.lower()].add(pkt.ip_src)

        if pkt.proto == "ARP" and pkt.arp_hwsrc and pkt.arp_hwsrc.lower() not in _IGNORED_MACS:
            if _is_valid_unicast_ip(pkt.arp_psrc):
                assert pkt.arp_psrc is not None
                self._mac_to_ips[pkt.arp_hwsrc.lower()].add(pkt.arp_psrc)

        if pkt.ip_src and pkt.ip_dst:
            self._ip_pkt_total += 1
            self._ip_presence[pkt.ip_src] += 1
            if pkt.ip_dst != pkt.ip_src:
                self._ip_presence[pkt.ip_dst] += 1

            if (
                _is_public_unicast_ip(pkt.ip_dst)
                and pkt.eth_dst
                and pkt.eth_dst.lower() not in _IGNORED_MACS
            ):
                self._public_dst_macs[pkt.eth_dst.lower()] += 1

        if pkt.proto == "DNS" and pkt.dns_is_response is True and pkt.ip_src:
            self._dns_servers.add(pkt.ip_src)

    def _update_dns_latency(self, pkt: PacketRecord, win: _WindowAccumulator) -> None:
        if (
            pkt.proto != "DNS"
            or pkt.dns_id is None
            or not pkt.ip_src
            or not pkt.ip_dst
            or pkt.src_port is None
            or pkt.dst_port is None
        ):
            return

        if pkt.dns_is_response is False:
            key = (pkt.ip_src, pkt.ip_dst, int(pkt.src_port), int(pkt.dns_id))
            self._pending_dns[key] = pkt.ts
        elif pkt.dns_is_response is True:
            key = (pkt.ip_dst, pkt.ip_src, int(pkt.dst_port), int(pkt.dns_id))
            q_ts = self._pending_dns.pop(key, None)
            if q_ts is not None:
                dt_s = pkt.ts - q_ts
                if 0.0 <= dt_s <= self.dns_match_timeout_s:
                    win.dns_samples.append(dt_s * 1000.0)

    def feed(self, pkt: PacketRecord) -> None:
        """Ingest a single normalized `PacketRecord` in streaming fashion."""
        if self._t0 is None:
            self._t0 = pkt.ts

        self._packet_count += 1
        self._finalized = None

        win_idx = self._window_index(pkt.ts)
        win = self._get_window(win_idx)
        win.packets += 1
        win.bytes += pkt.length

        self._update_context(pkt)
        self._update_dns_latency(pkt, win)

        flags = tcp_flags_to_int(pkt.tcp_flags)
        is_tcp_transport = (pkt.tcp_flags is not None) or pkt.proto == "TCP"
        is_syn_only = is_tcp_transport and bool(flags & _SYN) and not bool(flags & _ACK)
        is_syn_ack = is_tcp_transport and bool(flags & _SYN) and bool(flags & _ACK)

        if pkt.ip_src and pkt.ip_dst and pkt.dst_port is not None:
            if is_syn_only or pkt.proto == "UDP":
                win.pair_dst_ports[(pkt.ip_src, pkt.ip_dst)].add(int(pkt.dst_port))

        # Flow tracking applies strictly to TCP, UDP, and DNS packets with endpoints
        if (
            pkt.proto in ("TCP", "UDP", "DNS")
            and pkt.ip_src
            and pkt.ip_dst
            and pkt.src_port is not None
            and pkt.dst_port is not None
        ):
            sport = int(pkt.src_port)
            dport = int(pkt.dst_port)
            ep1 = (pkt.ip_src, sport)
            ep2 = (pkt.ip_dst, dport)
            canon = (pkt.proto, ep1, ep2) if ep1 <= ep2 else (pkt.proto, ep2, ep1)

            state = self._active_flows.get(canon)
            need_new = state is None
            if state is not None:
                if (pkt.ts - state.end_ts) > self.idle_timeout_s:
                    self._finalize_flow_state(state)
                    need_new = True
                elif (
                    is_tcp_transport
                    and is_syn_only
                    and (state.established or state.closed)
                    and pkt.tcp_seq is not None
                    and state.isn is not None
                    and int(pkt.tcp_seq) != state.isn
                ):
                    self._finalize_flow_state(state)
                    need_new = True

            if need_new or state is None:
                self._flow_seq += 1
                state = _ActiveFlowState(
                    order=self._flow_seq,
                    proto=pkt.proto,
                    src_ip=pkt.ip_src,
                    dst_ip=pkt.ip_dst,
                    src_port=sport,
                    dst_port=dport,
                    start_ts=pkt.ts,
                    end_ts=pkt.ts,
                )
                self._active_flows[canon] = state

            if pkt.ts < state.start_ts:
                state.start_ts = pkt.ts
            if pkt.ts > state.end_ts:
                state.end_ts = pkt.ts

            state.packets += 1
            state.bytes += pkt.length
            win.flow_orders.add(state.order)

            if is_tcp_transport:
                self._update_tcp_flow_metrics(pkt, state, win, flags, is_syn_only, is_syn_ack)

        if self._packet_count % self.evict_every_packets == 0:
            self._evict_idle(pkt.ts)

    def _update_tcp_flow_metrics(
        self,
        pkt: PacketRecord,
        state: _ActiveFlowState,
        win: _WindowAccumulator,
        flags: int,
        is_syn_only: bool,
        is_syn_ack: bool,
    ) -> None:
        # 1. Handshake RTT tracking
        if is_syn_only:
            if state.syn_ts is None:
                # Ensure flow initiator matches SYN sender even if first packet arrived out of order
                if pkt.ip_src and pkt.ip_dst and pkt.src_port is not None and pkt.dst_port is not None:
                    state.src_ip = pkt.ip_src
                    state.src_port = int(pkt.src_port)
                    state.dst_ip = pkt.ip_dst
                    state.dst_port = int(pkt.dst_port)
                state.syn_ts = pkt.ts
                state.isn = int(pkt.tcp_seq) if pkt.tcp_seq is not None else None
            elif pkt.ip_src == state.src_ip and pkt.src_port == state.src_port:
                # SYN retransmission with same ISN makes handshake ambiguous (Karn's rule)
                state.handshake_ambiguous = True
        elif is_syn_ack:
            if state.synack_ts is None:
                state.synack_ts = pkt.ts
                state.synack_seq = int(pkt.tcp_seq) if pkt.tcp_seq is not None else None
            else:
                state.handshake_ambiguous = True
        elif (
            bool(flags & _ACK)
            and not bool(flags & _SYN)
            and not bool(flags & _RST)
            and pkt.ip_src == state.src_ip
            and pkt.src_port == state.src_port
            and state.synack_ts is not None
            and state.synack_seq is not None
            and state.ack_ts is None
            and (pkt.payload_len or 0) == 0
            and pkt.tcp_ack is not None
            and int(pkt.tcp_ack) == ((state.synack_seq + 1) & 0xFFFFFFFF)
        ):
            state.ack_ts = pkt.ts
            state.established = True

        if bool(flags & _FIN) or bool(flags & _RST):
            state.closed = True

        # 2. Directional TCP data retransmissions (excluding keep-alives & pure ACKs)
        plen = pkt.payload_len or 0
        if plen > 0 and pkt.tcp_seq is not None:
            state.established = True
            dir_idx = 0 if (pkt.ip_src == state.src_ip and pkt.src_port == state.src_port) else 1
            d_state = state.dir_states[dir_idx]
            seq = int(pkt.tcp_seq) & 0xFFFFFFFF

            # Keep-alive probe: payload <= 1 byte at highest_seq_end - 1 (wrap-safe)
            is_keepalive = (
                d_state.highest_seq_end is not None
                and plen <= 1
                and seq == ((d_state.highest_seq_end - 1) & 0xFFFFFFFF)
            )
            if not is_keepalive:
                win.tcp_data_packets += 1
                if seq in d_state.seen_seqs:
                    state.retransmissions += 1
                    win.retransmissions += 1
                    d_state.seen_seqs.move_to_end(seq)
                else:
                    d_state.seen_seqs[seq] = None
                    if len(d_state.seen_seqs) > self.seq_history_limit:
                        d_state.seen_seqs.popitem(last=False)

                seq_end = (seq + plen) & 0xFFFFFFFF
                if d_state.highest_seq_end is None or _seq_gt(seq_end, d_state.highest_seq_end):
                    d_state.highest_seq_end = seq_end

    def finalize(self) -> tuple[list[Flow], list[WindowMetrics], NetworkContext]:
        """Finalize remaining active flows, compute window aggregates, and build NetworkContext."""
        if self._finalized is not None:
            return self._finalized

        for state in list(self._active_flows.values()):
            self._finalize_flow_state(state)
        self._active_flows.clear()

        # Assign sequential flow IDs ordered deterministically by (start_ts, order)
        self._finished_records.sort(key=lambda pair: (pair[1].start_ts, pair[0]))
        flows: list[Flow] = []
        for idx, (_order, flow) in enumerate(self._finished_records, start=1):
            flow.flow_id = f"F-{idx:04d}"
            flows.append(flow)

        windows: list[WindowMetrics] = []
        for idx in sorted(self._windows.keys()):
            acc = self._windows[idx]
            if acc.packets <= 0:
                continue
            retrans_rate = (
                acc.retransmissions / acc.tcp_data_packets if acc.tcp_data_packets > 0 else 0.0
            )
            avg_rtt = sum(acc.rtt_samples) / len(acc.rtt_samples) if acc.rtt_samples else None
            avg_dns = sum(acc.dns_samples) / len(acc.dns_samples) if acc.dns_samples else None
            max_ports = max((len(ports) for ports in acc.pair_dst_ports.values()), default=0)

            windows.append(
                WindowMetrics(
                    window_start=acc.window_start,
                    window_end=acc.window_end,
                    flow_count=len(acc.flow_orders),
                    packets=acc.packets,
                    bytes=acc.bytes,
                    throughput_bps=(acc.bytes * 8.0) / self.window_s,
                    retransmissions=acc.retransmissions,
                    retrans_rate=retrans_rate,
                    avg_handshake_rtt_ms=avg_rtt,
                    avg_dns_response_ms=avg_dns,
                    max_distinct_dst_ports=max_ports,
                    anomaly_score=None,
                    is_anomaly=False,
                )
            )

        # NetworkContext extraction
        capture_host: Optional[str] = None
        if self._ip_pkt_total > 0 and self._ip_presence:
            ranked = sorted(self._ip_presence.items(), key=lambda item: (-item[1], item[0]))
            top_ip, top_cnt = ranked[0]
            second_cnt = ranked[1][1] if len(ranked) > 1 else -1
            if (top_cnt / self._ip_pkt_total) >= 0.80 and top_cnt > second_cnt:
                capture_host = top_ip

        gateway_ips: list[str] = []
        if self._public_dst_macs:
            top_mac, _ = min(
                self._public_dst_macs.items(),
                key=lambda item: (-item[1], item[0]),
            )
            gateway_ips = sorted(
                ip for ip in self._mac_to_ips.get(top_mac, set()) if _is_private_host_ip(ip)
            )

        mac_to_ips = {
            mac: sorted(ips) for mac, ips in sorted(self._mac_to_ips.items()) if ips
        }
        context = NetworkContext(
            capture_host=capture_host,
            gateway_ips=gateway_ips,
            dns_servers=sorted(self._dns_servers),
            mac_to_ips=mac_to_ips,
        )

        self._finalized = (flows, windows, context)
        return self._finalized


def build_flows(packets: Iterable[PacketRecord]) -> list[Flow]:
    """Reconstruct bidirectional conversation flows from parsed packet records.

    Args:
        packets: Iterable of parsed `PacketRecord` objects.

    Returns:
        List of `Flow` objects ordered sequentially by start time.
    """
    engine = MetricsEngine()
    for pkt in packets:
        engine.feed(pkt)
    flows, _, _ = engine.finalize()
    return flows


def compute_windows(
    packets: Iterable[PacketRecord],
    flows: Iterable[Flow] = (),
    window_s: float = float(config.WINDOW_SECONDS),
) -> list[WindowMetrics]:
    """Aggregate streaming packet telemetry into sorted tumbling time windows.

    Args:
        packets: Iterable of parsed `PacketRecord` objects.
        flows: Optional precomputed flows (retained for API compatibility).
        window_s: Tumbling window size in seconds.

    Returns:
        Sorted list of non-empty `WindowMetrics` instances.
    """
    _ = flows
    engine = MetricsEngine(window_s=window_s)
    for pkt in packets:
        engine.feed(pkt)
    _, windows, _ = engine.finalize()
    return windows
