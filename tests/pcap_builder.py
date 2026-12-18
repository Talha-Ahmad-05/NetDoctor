import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Deterministic Scapy packet fixture builders with explicit timestamps for tests.

Owner: Talha
"""

import pathlib
from typing import Iterable, Sequence, Union

from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]
from scapy.layers.inet import IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.l2 import ARP, Ether  # type: ignore[import-untyped]
from scapy.packet import Raw  # type: ignore[import-untyped]
from scapy.utils import wrpcap, wrpcapng  # type: ignore[import-untyped]


def tcp_handshake(
    client: str,
    server: str,
    rtt_ms: float,
    t_syn: float = 1700000000.0,
    sport: int = 52000,
    dport: int = 443,
    side: str = "client",
    client_seq: int = 1000,
    server_seq: int = 2000,
    client_mac: str = "aa:aa:aa:aa:aa:01",
    server_mac: str = "bb:bb:bb:bb:bb:01",
    retrans_syn: bool = False,
) -> list[object]:
    """Build a 3-way TCP handshake captured at client-side or server-side vantage point."""
    rtt_s = rtt_ms / 1000.0
    near_zero_s = 0.0005

    if side == "server":
        d1 = near_zero_s
        d2 = rtt_s
    else:
        d1 = rtt_s
        d2 = near_zero_s

    t_synack = t_syn + d1
    t_ack = t_synack + d2

    packets: list[object] = []

    syn = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client, dst=server)
        / TCP(sport=sport, dport=dport, flags="S", seq=client_seq, ack=0)
    )
    syn.time = t_syn
    packets.append(syn)

    if retrans_syn:
        syn_dup = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src=client, dst=server)
            / TCP(sport=sport, dport=dport, flags="S", seq=client_seq, ack=0)
        )
        syn_dup.time = t_syn + (d1 * 0.4)
        packets.append(syn_dup)

    synack = (
        Ether(src=server_mac, dst=client_mac)
        / IP(src=server, dst=client)
        / TCP(sport=dport, dport=sport, flags="SA", seq=server_seq, ack=client_seq + 1)
    )
    synack.time = t_synack
    packets.append(synack)

    ack = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client, dst=server)
        / TCP(sport=sport, dport=dport, flags="A", seq=client_seq + 1, ack=server_seq + 1)
    )
    ack.time = t_ack
    packets.append(ack)

    return packets


def keepalive(
    client: str,
    server: str,
    sport: int,
    dport: int,
    seq_prior_byte: int,
    ack: int,
    ts: float,
    payload: bytes = b"\x00",
    client_mac: str = "aa:aa:aa:aa:aa:01",
    server_mac: str = "bb:bb:bb:bb:bb:01",
) -> object:
    """Build a 1-byte TCP keep-alive probe (`seq == highest_seq_end - 1`)."""
    pkt = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client, dst=server)
        / TCP(sport=sport, dport=dport, flags="A", seq=seq_prior_byte, ack=ack)
        / Raw(load=payload[:1])
    )
    pkt.time = ts
    return pkt


def data_with_retransmissions(
    client: str,
    server: str,
    sport: int = 52000,
    dport: int = 443,
    t_start: float = 1700000001.0,
    start_seq: int = 1001,
    server_ack: int = 2001,
    segment_count: int = 6,
    retrans_count: int = 2,
    payload_size: int = 100,
    spacing_s: float = 0.05,
    include_pure_acks: bool = True,
    include_keepalive: bool = True,
    client_mac: str = "aa:aa:aa:aa:aa:01",
    server_mac: str = "bb:bb:bb:bb:bb:01",
) -> list[object]:
    """Build TCP data segments with controlled retransmissions, pure ACKs, and a keep-alive."""
    packets: list[object] = []
    cur_t = t_start
    seq = start_seq
    payload = b"X" * payload_size

    seg_seqs: list[int] = []
    for _ in range(segment_count):
        pkt = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src=client, dst=server)
            / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=server_ack)
            / Raw(load=payload)
        )
        pkt.time = cur_t
        packets.append(pkt)
        seg_seqs.append(seq)
        seq += payload_size
        cur_t += spacing_s

        if include_pure_acks:
            ack_pkt = (
                Ether(src=server_mac, dst=client_mac)
                / IP(src=server, dst=client)
                / TCP(sport=dport, dport=sport, flags="A", seq=server_ack, ack=seq)
            )
            ack_pkt.time = cur_t + (spacing_s * 0.2)
            packets.append(ack_pkt)
            cur_t += spacing_s * 0.4

    # Retransmit first `retrans_count` data segments
    for idx in range(retrans_count):
        dup_seq = seg_seqs[idx % len(seg_seqs)]
        dup_pkt = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src=client, dst=server)
            / TCP(sport=sport, dport=dport, flags="PA", seq=dup_seq, ack=server_ack)
            / Raw(load=payload)
        )
        dup_pkt.time = cur_t
        packets.append(dup_pkt)
        cur_t += spacing_s

    if include_keepalive:
        packets.append(
            keepalive(
                client=client,
                server=server,
                sport=sport,
                dport=dport,
                seq_prior_byte=seq - 1,
                ack=server_ack,
                ts=cur_t + spacing_s,
                client_mac=client_mac,
                server_mac=server_mac,
            )
        )

    return packets


def dns_exchange(
    client: str,
    server: str,
    delay_ms: float,
    t_query: float = 1700000000.0,
    sport: int = 54321,
    dns_id: int = 0x1234,
    qname: str = "example.com.",
    client_mac: str = "aa:aa:aa:aa:aa:01",
    server_mac: str = "bb:bb:bb:bb:bb:53",
    include_response: bool = True,
) -> list[object]:
    """Build a DNS UDP query and optional response separated by `delay_ms`."""
    packets: list[object] = []
    q = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client, dst=server)
        / UDP(sport=sport, dport=53)
        / DNS(id=dns_id, qr=0, rd=1, qd=DNSQR(qname=qname))
    )
    q.time = t_query
    packets.append(q)

    if include_response:
        r = (
            Ether(src=server_mac, dst=client_mac)
            / IP(src=server, dst=client)
            / UDP(sport=53, dport=sport)
            / DNS(id=dns_id, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname))
        )
        r.time = t_query + (delay_ms / 1000.0)
        packets.append(r)

    return packets


def port_scan(
    src_ip: str,
    dst_ip: str,
    ports: Iterable[int],
    start_ts: float = 1700000010.0,
    rate_hz: float = 100.0,
    scan_type: str = "SYN",
    src_port: int = 44000,
    src_mac: str = "de:ad:be:ef:00:01",
    dst_mac: str = "bb:bb:bb:bb:bb:50",
    open_ports: Sequence[int] = (),
    closed_ports: Sequence[int] = (),
) -> list[object]:
    """Build port-scan probes (SYN/FIN/NULL/Xmas/UDP) plus optional open/closed replies."""
    dt = 1.0 / max(0.01, float(rate_hz))
    open_set = set(open_ports)
    closed_set = set(closed_ports)
    packets: list[object] = []

    for idx, dport in enumerate(ports):
        ts = start_ts + idx * dt
        if scan_type.upper() == "UDP":
            pkt = (
                Ether(src=src_mac, dst=dst_mac)
                / IP(src=src_ip, dst=dst_ip)
                / UDP(sport=src_port + (idx % 1000), dport=dport)
                / Raw(load=b"probe")
            )
        else:
            flag_map = {"SYN": "S", "FIN": "F", "NULL": 0, "XMAS": "FPU"}
            tcp_flag = flag_map.get(scan_type.upper(), "S")
            pkt = (
                Ether(src=src_mac, dst=dst_mac)
                / IP(src=src_ip, dst=dst_ip)
                / TCP(sport=src_port + (idx % 1000), dport=dport, flags=tcp_flag, seq=5000 + idx)
            )
        pkt.time = ts
        packets.append(pkt)

        if dport in open_set and scan_type.upper() != "UDP":
            reply = (
                Ether(src=dst_mac, dst=src_mac)
                / IP(src=dst_ip, dst=src_ip)
                / TCP(sport=dport, dport=src_port + (idx % 1000), flags="SA", seq=9000 + idx, ack=5001 + idx)
            )
            reply.time = ts + 0.002
            packets.append(reply)
        elif dport in closed_set and scan_type.upper() != "UDP":
            reply = (
                Ether(src=dst_mac, dst=src_mac)
                / IP(src=dst_ip, dst=src_ip)
                / TCP(sport=dport, dport=src_port + (idx % 1000), flags="RA", seq=0, ack=5001 + idx)
            )
            reply.time = ts + 0.002
            packets.append(reply)

    return packets


def arp_conflict(
    ip: str,
    claims: Sequence[tuple[float, str]] | Sequence[tuple[float, str, str]],
    dst_mac: str = "ff:ff:ff:ff:ff:ff",
) -> list[object]:
    """Build ARP `is-at` packets from `(ts, arp_hwsrc)` or `(ts, arp_hwsrc, eth_src)` tuples."""
    packets: list[object] = []
    for item in claims:
        if len(item) == 3:
            ts, hwsrc, eth_src = item  # type: ignore[misc]
        else:
            ts, hwsrc = item  # type: ignore[misc]
            eth_src = hwsrc
        pkt = Ether(src=eth_src, dst=dst_mac) / ARP(op=2, psrc=ip, hwsrc=hwsrc, pdst=ip)
        pkt.time = float(ts)
        packets.append(pkt)
    return packets


def write_pcap(path: Union[str, pathlib.Path], packets: Sequence[object]) -> pathlib.Path:
    """Write packets sorted by timestamp to a standard `.pcap` file."""
    dest = pathlib.Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(packets, key=lambda p: float(getattr(p, "time", 0.0)))
    wrpcap(str(dest), ordered)
    return dest


def write_pcapng(path: Union[str, pathlib.Path], packets: Sequence[object]) -> pathlib.Path:
    """Write packets sorted by timestamp to a `.pcapng` file."""
    dest = pathlib.Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(packets, key=lambda p: float(getattr(p, "time", 0.0)))
    wrpcapng(str(dest), ordered)
    return dest
