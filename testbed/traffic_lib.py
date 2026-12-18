import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Fast deterministic PCAP wire-format encoder and traffic session simulator.

Owner: Talha
"""

import ipaddress
import math
import pathlib
import struct
from typing import Any, Optional
import numpy as np

HOST_IP = "192.168.1.10"
HOST_MAC = "aa:bb:cc:dd:ee:10"
GW_IP = "192.168.1.1"
GW_MAC = "00:11:22:33:44:01"
LAN_TARGET_IP = "192.168.1.50"
LAN_TARGET_MAC = "00:11:22:33:44:50"
DNS_SERVERS: tuple[str, ...] = ("192.168.1.1", "8.8.8.8")
REMOTE_SERVERS: tuple[str, ...] = (
    "93.184.216.34",
    "151.101.65.140",
    "142.250.190.46",
    "104.244.42.1",
    "172.217.16.206",
    "185.199.108.153",
)
SAMPLE_DOMAINS: tuple[str, ...] = (
    "api.example.com",
    "cdn.netdoctor.org",
    "auth.cloudservice.net",
    "metrics.telemetry.io",
    "updates.vendor.com",
)

PROFILES: dict[str, dict[str, Any]] = {
    "light": {
        "flow_rate": 0.35,
        "seg_range": (4, 8),
        "payload_choices": (128, 256, 512, 1460),
        "rtt_med_range": (10.0, 22.0),
        "dns_med_range": (15.0, 35.0),
    },
    "medium": {
        "flow_rate": 0.65,
        "seg_range": (6, 11),
        "payload_choices": (180, 512, 1024, 1460),
        "rtt_med_range": (15.0, 32.0),
        "dns_med_range": (20.0, 45.0),
    },
    "heavy": {
        "flow_rate": 1.10,
        "seg_range": (7, 13),
        "payload_choices": (256, 768, 1460, 1460),
        "rtt_med_range": (18.0, 40.0),
        "dns_med_range": (22.0, 55.0),
    },
    "bulk": {
        "flow_rate": 0.55,
        "seg_range": (14, 22),
        "payload_choices": (512, 1460, 1460, 1460),
        "rtt_med_range": (14.0, 45.0),
        "dns_med_range": (18.0, 60.0),
    },
}

ANOMALY_SCENARIOS: tuple[str, ...] = (
    "loss_light",
    "loss_heavy",
    "delay",
    "dns_slow",
    "flood_burst",
    "small_packet_storm",
    "portscan",
    "arp_spoof",
    "combined",
)

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_PSH = 0x08
_ACK = 0x10


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", "").replace(".", ""))


def _ip_bytes(ip: str) -> bytes:
    return ipaddress.IPv4Address(ip).packed


def _encode_dns_qname(qname: str) -> bytes:
    parts = [p.encode("ascii") for p in qname.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def build_tcp_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload_len: int = 0,
) -> bytes:
    """Encode an Ethernet + IPv4 + TCP binary frame cleanly without Scapy overhead."""
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + b"\x08\x00"
    total_len = 20 + 20 + max(0, int(payload_len))
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0x4000,
        64,
        6,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport & 0xFFFF,
        dport & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags & 0xFF,
        65535,
        0,
        0,
    )
    if payload_len > 0:
        return eth + ip + tcp + (b"N" * payload_len)
    return eth + ip + tcp


def build_udp_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
) -> bytes:
    """Encode an Ethernet + IPv4 + UDP binary frame."""
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + b"\x08\x00"
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0x4000,
        64,
        17,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    udp = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, udp_len, 0)
    return eth + ip + udp + payload


def build_dns_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    dns_id: int,
    qname: str,
    is_response: bool,
) -> bytes:
    """Encode an Ethernet + IPv4 + UDP + RFC1035 DNS query/response frame."""
    flags = 0x8180 if is_response else 0x0100
    hdr = struct.pack("!HHHHHH", dns_id & 0xFFFF, flags, 1, 1 if is_response else 0, 0, 0)
    question = _encode_dns_qname(qname) + struct.pack("!HH", 1, 1)
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _ip_bytes(REMOTE_SERVERS[0])) if is_response else b""
    return build_udp_frame(src_mac, dst_mac, src_ip, dst_ip, sport, dport, hdr + question + answer)


def build_arp_frame(
    eth_src: str,
    eth_dst: str,
    op: int,
    hwsrc: str,
    psrc: str,
    hwdst: str,
    pdst: str,
) -> bytes:
    """Encode an Ethernet + ARP binary frame."""
    eth = _mac_bytes(eth_dst) + _mac_bytes(eth_src) + b"\x08\x06"
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        int(op),
        _mac_bytes(hwsrc),
        _ip_bytes(psrc),
        _mac_bytes(hwdst),
        _ip_bytes(pdst),
    )
    return eth + arp


def write_raw_pcap(path: pathlib.Path, records: list[tuple[float, bytes]]) -> int:
    """Sort raw `(ts, frame_bytes)` records chronologically and write a standard PCAP."""
    path.parent.mkdir(parents=True, exist_ok=True)
    records.sort(key=lambda item: item[0])
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in records:
            sec = int(ts)
            usec = max(0, min(999_999, int(round((ts - sec) * 1_000_000))))
            flen = len(frame)
            fh.write(struct.pack("<IIII", sec, usec, flen, flen))
            fh.write(frame)
    return len(records)


def _match_interval(ts: float, intervals: list[dict[str, Any]]) -> list[str]:
    active: list[str] = []
    for iv in intervals:
        if iv["start"] <= ts <= iv["end"]:
            sc = str(iv["scenario"])
            if "+" in sc:
                active.extend(sc.split("+"))
            else:
                active.append(sc)
    return active


def _pick_intervals(
    rng: np.random.Generator,
    scenario: str,
    t0: float,
    duration_s: float,
) -> list[dict[str, Any]]:
    if scenario == "normal":
        return []

    n_intervals = int(rng.integers(1, 4))
    t_min = t0 + 20.0
    t_max = t0 + duration_s - 5.0
    if t_max - t_min < 28.0:
        t_min = t0 + 15.0
        t_max = t0 + duration_s - 2.0

    # Partition available timeline into slots so non-overlapping random intervals fit cleanly
    slot_span = (t_max - t_min) / n_intervals
    intervals: list[dict[str, Any]] = []
    comb_pairs = (
        ("loss_light", "flood_burst"),
        ("delay", "small_packet_storm"),
        ("loss_light", "portscan"),
        ("dns_slow", "flood_burst"),
    )

    for idx in range(n_intervals):
        s_lo = t_min + idx * slot_span
        s_hi = t_min + (idx + 1) * slot_span - 2.0
        max_len = min(70.0, s_hi - s_lo)
        if max_len < 25.0:
            iv_len = max(15.0, max_len)
        else:
            iv_len = float(rng.uniform(25.0, max_len))
        slack = max(0.0, (s_hi - s_lo) - iv_len)
        iv_start = round(s_lo + float(rng.uniform(0.0, slack)), 2)
        iv_end = round(min(t_max, iv_start + iv_len), 2)

        if scenario == "combined":
            a, b = comb_pairs[(idx + int(rng.integers(0, len(comb_pairs)))) % len(comb_pairs)]
            sc_label = f"{a}+{b}"
        else:
            sc_label = scenario
        intervals.append({"start": iv_start, "end": iv_end, "scenario": sc_label})

    return intervals


def simulate_session(
    session_id: str,
    scenario: str,
    seed: int,
    duration_s: float = 180.0,
    max_packets: int = 60000,
    profile_name: Optional[str] = None,
) -> tuple[list[tuple[float, bytes]], list[dict[str, Any]]]:
    """Generate deterministic `(ts, frame_bytes)` sequence and interval metadata for one session."""
    rng = np.random.default_rng(int(seed))
    prof_keys = tuple(PROFILES.keys())
    if profile_name is None or profile_name not in PROFILES:
        profile_name = prof_keys[int(rng.integers(0, len(prof_keys)))]
    prof = PROFILES[profile_name]

    t0 = 1700000000.0
    t_end = t0 + float(duration_s)
    intervals = _pick_intervals(rng, scenario, t0, duration_s)

    base_rtt_med = float(rng.uniform(*prof["rtt_med_range"]))
    base_dns_med = float(rng.uniform(*prof["dns_med_range"]))
    base_retrans_p = float(rng.uniform(0.001, 0.008))
    dns_server = DNS_SERVERS[int(rng.integers(0, len(DNS_SERVERS)))]

    frames: list[tuple[float, bytes]] = []
    sport_counter = 50000
    dns_id_counter = 100

    # 1. Background Poisson TCP flows + matching ~1-per-2 DNS queries
    cur_t = t0 + 0.1
    flow_rate = float(prof["flow_rate"])
    while cur_t < t_end - 1.5 and len(frames) < int(max_packets * 0.72):
        gap = float(rng.exponential(1.0 / flow_rate))
        cur_t += gap
        if cur_t >= t_end - 1.0:
            break

        sport = sport_counter
        sport_counter = 50000 + ((sport_counter + 1 - 50000) % 14000)
        server_ip = REMOTE_SERVERS[int(rng.integers(0, len(REMOTE_SERVERS)))]
        dport = 443 if rng.random() < 0.8 else 80
        active_mods = _match_interval(cur_t, intervals)

        # Optional pre-flow DNS lookup (~50% of flows)
        if rng.random() < 0.5:
            dns_id_counter = (dns_id_counter + 1) & 0xFFFF
            dns_delay_ms = float(rng.lognormal(mean=math.log(base_dns_med), sigma=0.35))
            if "dns_slow" in active_mods:
                dns_delay_ms = float(rng.uniform(380.0, 880.0))
            qname = SAMPLE_DOMAINS[int(rng.integers(0, len(SAMPLE_DOMAINS)))]
            frames.append((cur_t, build_dns_frame(HOST_MAC, GW_MAC, HOST_IP, dns_server, sport + 1000, 53, dns_id_counter, qname, False)))
            frames.append((cur_t + dns_delay_ms / 1000.0, build_dns_frame(GW_MAC, HOST_MAC, dns_server, HOST_IP, 53, sport + 1000, dns_id_counter, qname, True)))

        # Handshake
        rtt_ms = float(rng.lognormal(mean=math.log(base_rtt_med), sigma=0.35))
        if "delay" in active_mods:
            rtt_ms += float(rng.uniform(140.0, 400.0))
        elif "loss_light" in active_mods:
            rtt_ms += float(rng.uniform(8.0, 25.0))

        syn_seq = int(rng.integers(1000, 900000))
        sa_seq = int(rng.integers(1000, 900000))
        rtt_s = min(1.2, rtt_ms / 1000.0)

        t_syn = cur_t + 0.002
        t_sa = t_syn + rtt_s
        t_ack = t_sa + 0.0004
        frames.append((t_syn, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server_ip, sport, dport, syn_seq, 0, _SYN, 0)))
        frames.append((t_sa, build_tcp_frame(GW_MAC, HOST_MAC, server_ip, HOST_IP, dport, sport, sa_seq, syn_seq + 1, _SYN | _ACK, 0)))
        frames.append((t_ack, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server_ip, sport, dport, syn_seq + 1, sa_seq + 1, _ACK, 0)))

        # Data segments + retransmissions
        n_segs = int(rng.integers(prof["seg_range"][0], prof["seg_range"][1] + 1))
        seg_t = t_ack + 0.005
        seq = syn_seq + 1
        retrans_prob = base_retrans_p
        if "loss_heavy" in active_mods:
            retrans_prob = float(rng.uniform(0.10, 0.18))
        elif "loss_light" in active_mods:
            retrans_prob = float(rng.uniform(0.025, 0.038))

        seg_spacing = 0.035 if len(active_mods) == 0 else 0.025
        for s_idx in range(n_segs):
            plen = int(rng.choice(prof["payload_choices"]))
            frames.append((seg_t, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server_ip, sport, dport, seq, sa_seq + 1, _PSH | _ACK, plen)))
            if rng.random() < retrans_prob:
                frames.append((seg_t + 0.012, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server_ip, sport, dport, seq, sa_seq + 1, _PSH | _ACK, plen)))
            seq += plen
            if s_idx % 2 == 1:
                frames.append((seg_t + 0.008, build_tcp_frame(GW_MAC, HOST_MAC, server_ip, HOST_IP, dport, sport, sa_seq + 1, seq, _ACK, 0)))
            seg_t += seg_spacing

        # FIN close
        frames.append((seg_t + 0.01, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server_ip, sport, dport, seq, sa_seq + 1, _FIN | _ACK, 0)))
        frames.append((seg_t + 0.015, build_tcp_frame(GW_MAC, HOST_MAC, server_ip, HOST_IP, dport, sport, sa_seq + 1, seq + 1, _FIN | _ACK, 0)))

    # 2. Light UDP background chatter
    udp_t = t0 + 0.8
    while udp_t < t_end - 0.5 and len(frames) < int(max_packets * 0.78):
        frames.append((udp_t, build_udp_frame(HOST_MAC, GW_MAC, HOST_IP, REMOTE_SERVERS[2], 58123, 123, b"U" * 48)))
        udp_t += float(rng.uniform(2.5, 5.5))

    # 3. Periodic legitimate ARP request/reply for gateway
    arp_t = t0 + 3.0
    while arp_t < t_end - 1.0:
        frames.append((arp_t, build_arp_frame(HOST_MAC, "ff:ff:ff:ff:ff:ff", 1, HOST_MAC, HOST_IP, "00:00:00:00:00:00", GW_IP)))
        frames.append((arp_t + 0.002, build_arp_frame(GW_MAC, HOST_MAC, 2, GW_MAC, GW_IP, HOST_MAC, HOST_IP)))
        arp_t += float(rng.uniform(22.0, 34.0))

    # 4. Sustained scenario injections covering every 5s window cleanly inside each interval
    for iv_idx, iv in enumerate(intervals):
        iv_s, iv_e = float(iv["start"]), float(iv["end"])
        sub_scenarios = str(iv["scenario"]).split("+")
        for sc in sub_scenarios:
            if len(frames) >= max_packets - 200:
                break
            _inject_interval_traffic(
                sc=sc,
                iv_s=iv_s,
                iv_e=iv_e,
                iv_idx=iv_idx,
                rng=rng,
                dns_server=dns_server,
                frames=frames,
                budget_left=max(0, max_packets - len(frames)),
            )

    if len(frames) > max_packets:
        frames.sort(key=lambda item: item[0])
        frames = frames[:max_packets]
    return frames, intervals


def _inject_interval_traffic(
    sc: str,
    iv_s: float,
    iv_e: float,
    iv_idx: int,
    rng: np.random.Generator,
    dns_server: str,
    frames: list[tuple[float, bytes]],
    budget_left: int,
) -> None:
    """Inject consistent scenario packets across [iv_s, iv_e] so active windows match label=1."""
    if budget_left < 20 or iv_e <= iv_s:
        return

    if sc in ("loss_light", "loss_heavy"):
        # Deterministic segment stream with exact target retransmission rate across the interval
        target_rate = float(rng.uniform(0.025, 0.036)) if sc == "loss_light" else float(rng.uniform(0.10, 0.16))
        sport = 59100 + iv_idx
        server = REMOTE_SERVERS[0]
        frames.append((iv_s, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 443, 1000, 0, _SYN, 0)))
        frames.append((iv_s + 0.02, build_tcp_frame(GW_MAC, HOST_MAC, server, HOST_IP, 443, sport, 2000, 1001, _SYN | _ACK, 0)))
        frames.append((iv_s + 0.021, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 443, 1001, 2001, _ACK, 0)))

        dt = 0.08 if sc == "loss_light" else 0.09
        t = iv_s + 0.05
        seq = 1001
        retrans_every = max(6, round(1.0 / target_rate))
        seg_num = 0
        while t < iv_e - 0.1 and len(frames) < len(frames) + budget_left - 10:
            plen = 1200
            frames.append((t, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 443, seq, 2001, _PSH | _ACK, plen)))
            seg_num += 1
            if seg_num % retrans_every == 0:
                frames.append((t + 0.015, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 443, seq, 2001, _PSH | _ACK, plen)))
            seq += plen
            t += dt
            if seg_num > budget_left // 2:
                break

    elif sc == "delay":
        # Multiple delayed handshakes across interval windows
        t = iv_s + 0.2
        c_idx = 0
        while t < iv_e - 0.5 and budget_left >= 6:
            sport = 57000 + iv_idx * 100 + c_idx
            c_idx += 1
            rtt_ms = float(rng.uniform(220.0, 420.0))
            t_sa = t + rtt_ms / 1000.0
            frames.append((t, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, REMOTE_SERVERS[1], sport, 443, 3000 + c_idx, 0, _SYN, 0)))
            frames.append((t_sa, build_tcp_frame(GW_MAC, HOST_MAC, REMOTE_SERVERS[1], HOST_IP, 443, sport, 4000, 3001 + c_idx, _SYN | _ACK, 0)))
            frames.append((t_sa + 0.001, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, REMOTE_SERVERS[1], sport, 443, 3001 + c_idx, 4001, _ACK, 0)))
            t += 1.8
            budget_left -= 3

    elif sc == "dns_slow":
        t = iv_s + 0.2
        q_idx = 0
        while t < iv_e - 0.95 and budget_left >= 4:
            sport = 56000 + iv_idx * 100 + q_idx
            did = (2000 + iv_idx * 100 + q_idx) & 0xFFFF
            q_idx += 1
            delay_ms = float(rng.uniform(380.0, 880.0))
            qname = SAMPLE_DOMAINS[q_idx % len(SAMPLE_DOMAINS)]
            frames.append((t, build_dns_frame(HOST_MAC, GW_MAC, HOST_IP, dns_server, sport, 53, did, qname, False)))
            frames.append((t + delay_ms / 1000.0, build_dns_frame(GW_MAC, HOST_MAC, dns_server, HOST_IP, 53, sport, did, qname, True)))
            t += 1.6
            budget_left -= 2

    elif sc == "flood_burst":
        # High-volume 1460-byte unidirectional burst (8-20x bytes, zero retrans)
        sport = 58200 + iv_idx
        server = REMOTE_SERVERS[3]
        frames.append((iv_s, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 8080, 10000, 0, _SYN, 0)))
        frames.append((iv_s + 0.015, build_tcp_frame(GW_MAC, HOST_MAC, server, HOST_IP, 8080, sport, 20000, 10001, _SYN | _ACK, 0)))
        frames.append((iv_s + 0.016, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 8080, 10001, 20001, _ACK, 0)))
        t = iv_s + 0.03
        seq = 10001
        emitted = 3
        dt = float(rng.uniform(0.012, 0.025))
        while t < iv_e - 0.05 and emitted < budget_left:
            frames.append((t, build_tcp_frame(HOST_MAC, GW_MAC, HOST_IP, server, sport, 8080, seq, 20001, _PSH | _ACK, 1460)))
            seq += 1460
            emitted += 1
            t += dt

    elif sc == "small_packet_storm":
        # ~10x packet rate with tiny 24-36 byte payloads
        emitted = 0
        t = iv_s + 0.02
        dt = float(rng.uniform(0.008, 0.015))
        flow_mod = 0
        seq = 30000
        while t < iv_e - 0.02 and emitted < budget_left:
            sport = 55000 + (flow_mod % 8)
            plen = int(rng.integers(20, 44))
            frames.append((t, build_udp_frame(HOST_MAC, GW_MAC, HOST_IP, LAN_TARGET_IP, sport, 9000 + (flow_mod % 4), b"P" * plen)))
            flow_mod += 1
            seq += plen
            emitted += 1
            t += dt

    elif sc == "portscan":
        # Continuous TCP SYN scan (25-400 distinct ports in bursts, always >= 20 inside 5s)
        n_ports = int(rng.integers(40, 260))
        t = iv_s + 0.05
        emitted = 0
        port_cursor = 1
        while t < iv_e - 0.1 and emitted < min(budget_left, n_ports * 3):
            sweep_ports = min(n_ports, max(25, n_ports // max(1, int((iv_e - iv_s) / 5.0))))
            dt_probe = min(0.12, 3.6 / max(25, sweep_ports))
            for k in range(sweep_ports):
                if t >= iv_e - 0.05 or emitted >= budget_left:
                    break
                dport = ((port_cursor + k) % 1024) + 1
                frames.append((t, build_tcp_frame(HOST_MAC, LAN_TARGET_MAC, HOST_IP, LAN_TARGET_IP, 45000 + (k % 500), dport, 7000 + k, 0, _SYN, 0)))
                emitted += 1
                t += dt_probe
            port_cursor += 37
            t += 0.25

    elif sc == "arp_spoof":
        attacker_mac = f"de:ad:be:ef:00:{10 + iv_idx:02x}"
        t = iv_s + 0.1
        flip = False
        emitted = 0
        while t < iv_e - 0.1 and emitted < budget_left:
            mac = attacker_mac if not flip else GW_MAC
            eth_s = f"de:ad:be:ef:99:{10 + iv_idx:02x}" if (not flip and emitted % 3 == 0) else mac
            frames.append((t, build_arp_frame(eth_s, "ff:ff:ff:ff:ff:ff", 2, mac, GW_IP, HOST_MAC, HOST_IP)))
            flip = not flip
            emitted += 1
            t += 0.8
