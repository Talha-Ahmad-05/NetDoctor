import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Streaming PCAP/PCAPNG parser extracting normalized packet records.

Owner: Haseeb
"""

from collections.abc import Iterator
import gc
import pathlib
import struct
import threading
from typing import Any, Optional, Union

from scapy.error import Scapy_Exception  # type: ignore[import-untyped]
from scapy.layers.dns import DNS  # type: ignore[import-untyped]
from scapy.layers.inet import IP, TCP, UDP  # type: ignore[import-untyped]
from scapy.layers.inet6 import IPv6  # type: ignore[import-untyped]
from scapy.layers.l2 import ARP, Ether  # type: ignore[import-untyped]
from scapy.utils import PcapReader  # type: ignore[import-untyped]

import config
from engine.exceptions import AnalysisCancelled, PcapFormatError, PcapNotFoundError
from engine.models import PacketRecord, ParseStats

logger = config.get_logger(__name__)

_VALID_SUFFIXES: tuple[str, ...] = (".pcap", ".pcapng", ".cap")
_VALID_MAGICS: set[bytes] = {
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian microsecond
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian microsecond
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian nanosecond
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian nanosecond
    b"\x34\xcd\xb2\xa1",  # Modified libpcap LE
    b"\xa1\xb2\xcd\x34",  # Modified libpcap BE
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
}


def _decode_dns_qname(dns_layer: Any) -> Optional[str]:
    """Decode DNS query domain name safely without trailing dot."""
    qd = getattr(dns_layer, "qd", None)
    if qd is None:
        return None
    raw_qname = getattr(qd, "qname", None)
    if not raw_qname:
        return None
    if isinstance(raw_qname, bytes):
        decoded = raw_qname.decode("utf-8", errors="replace")
    else:
        decoded = str(raw_qname)
    cleaned = decoded.strip().rstrip(".")
    return cleaned if cleaned else None


def _extract_packet_record(pkt: Any) -> tuple[PacketRecord, bool, bool]:
    """Convert a Scapy packet into a `PacketRecord`, plus `(is_ipv6, is_non_ip)` flags."""
    ts = float(pkt.time)
    wirelen = getattr(pkt, "wirelen", None)
    length = int(wirelen) if wirelen is not None else len(pkt)

    eth_src: Optional[str] = None
    eth_dst: Optional[str] = None
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        if getattr(eth, "src", None):
            eth_src = str(eth.src).lower()
        if getattr(eth, "dst", None):
            eth_dst = str(eth.dst).lower()

    ip_src: Optional[str] = None
    ip_dst: Optional[str] = None
    is_ipv6 = False
    is_non_ip = False
    ip_total_len: Optional[int] = None
    ip_hdr_len: int = 0
    ipv6_plen: Optional[int] = None

    if pkt.haslayer(IP):
        ip = pkt[IP]
        ip_src = str(ip.src)
        ip_dst = str(ip.dst)
        ihl = getattr(ip, "ihl", None)
        ip_hdr_len = (int(ihl) if ihl is not None else 5) * 4
        raw_ip_len = getattr(ip, "len", None)
        ip_total_len = int(raw_ip_len) if raw_ip_len is not None else len(ip)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        ip_src = str(ip6.src)
        ip_dst = str(ip6.dst)
        is_ipv6 = True
        raw_plen = getattr(ip6, "plen", None)
        ipv6_plen = int(raw_plen) if raw_plen is not None else len(ip6.payload)
    else:
        is_non_ip = True

    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[int] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    payload_len: Optional[int] = None
    dns_id: Optional[int] = None
    dns_is_response: Optional[bool] = None
    dns_qname: Optional[str] = None
    arp_op: Optional[str] = None
    arp_psrc: Optional[str] = None
    arp_hwsrc: Optional[str] = None

    proto = "OTHER"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        proto = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = int(tcp.flags)
        tcp_seq = int(tcp.seq)
        tcp_ack = int(tcp.ack)
        dataofs = getattr(tcp, "dataofs", None)
        tcp_hdr_bytes = (int(dataofs) if dataofs is not None else 5) * 4
        if ip_total_len is not None:
            payload_len = max(0, ip_total_len - ip_hdr_len - tcp_hdr_bytes)
        elif ipv6_plen is not None:
            payload_len = max(0, ipv6_plen - tcp_hdr_bytes)
        else:
            payload_len = 0
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        proto = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        raw_udp_len = getattr(udp, "len", None)
        udp_len = int(raw_udp_len) if raw_udp_len is not None else len(udp)
        payload_len = max(0, udp_len - 8)
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        proto = "ARP"
        raw_op = getattr(arp, "op", None)
        if raw_op == 1:
            arp_op = "who-has"
        elif raw_op == 2:
            arp_op = "is-at"
        elif raw_op is not None:
            arp_op = str(raw_op)
        raw_psrc = getattr(arp, "psrc", None)
        raw_hwsrc = getattr(arp, "hwsrc", None)
        arp_psrc = str(raw_psrc) if raw_psrc is not None else None
        arp_hwsrc = str(raw_hwsrc).lower() if raw_hwsrc is not None else None

    if proto in ("TCP", "UDP") and (src_port == 53 or dst_port == 53) and pkt.haslayer(DNS):
        proto = "DNS"
        dns = pkt[DNS]
        dns_id = int(getattr(dns, "id", 0))
        dns_is_response = int(getattr(dns, "qr", 0)) == 1
        dns_qname = _decode_dns_qname(dns)

    record = PacketRecord(
        ts=ts,
        proto=proto,
        length=length,
        eth_src=eth_src,
        eth_dst=eth_dst,
        ip_src=ip_src,
        ip_dst=ip_dst,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        tcp_seq=tcp_seq,
        tcp_ack=tcp_ack,
        payload_len=payload_len,
        dns_id=dns_id,
        dns_is_response=dns_is_response,
        dns_qname=dns_qname,
        arp_op=arp_op,
        arp_psrc=arp_psrc,
        arp_hwsrc=arp_hwsrc,
    )
    return record, is_ipv6, is_non_ip


def parse_pcap(
    path: Union[str, pathlib.Path],
    stats: Optional[ParseStats] = None,
    cancel_event: Optional[threading.Event] = None,
    max_packets: Optional[int] = None,
) -> Iterator[PacketRecord]:
    """Stream-parse a PCAP/PCAPNG file into normalized `PacketRecord` objects.

    Validates existence, suffix (`.pcap`, `.pcapng`, `.cap`), and readability upfront.
    Malformed or truncated frames are counted in `stats.skipped` and skipped safely.

    Args:
        path: Capture file path.
        stats: Optional `ParseStats` instance updated incrementally during streaming.
        cancel_event: Optional threading event to abort parsing cleanly.
        max_packets: Optional packet cap overriding `config.MAX_PACKETS`.

    Yields:
        `PacketRecord` instances in file order.

    Raises:
        PcapNotFoundError: If the path does not exist or is not a file.
        PcapFormatError: If the file suffix is invalid or header is unreadable/corrupt.
        AnalysisCancelled: If `cancel_event` is set while parsing.
    """
    p = pathlib.Path(path)
    if not p.exists() or not p.is_file():
        raise PcapNotFoundError(f"Capture file does not exist: {p}")

    if p.suffix.lower() not in _VALID_SUFFIXES:
        raise PcapFormatError(
            f"Unsupported capture extension '{p.suffix}' for {p.name}; expected .pcap, .pcapng, or .cap"
        )

    st_stats = stats if stats is not None else ParseStats()
    packet_cap = max_packets if max_packets is not None else config.MAX_PACKETS

    try:
        file_size = p.stat().st_size
        with p.open("rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        raise PcapFormatError(f"Cannot read capture file {p}: {exc}") from exc

    # A completely empty 0-byte capture produces 0 parsed records cleanly.
    if file_size == 0:
        return

    if len(magic) < 4 or magic not in _VALID_MAGICS:
        raise PcapFormatError(f"Unrecognized PCAP/PCAPNG file header in {p.name}")

    try:
        reader = PcapReader(str(p))
    except (Scapy_Exception, OSError, EOFError, struct.error, ValueError) as exc:
        gc.collect()
        raise PcapFormatError(f"Failed to open capture {p.name}: {exc}") from exc

    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled("Capture parsing cancelled by user")

            if packet_cap is not None and st_stats.parsed >= packet_cap:
                break

            try:
                pkt = reader.read_packet()
            except EOFError:
                break
            except (Scapy_Exception, struct.error, OSError, ValueError) as exc:
                st_stats.total += 1
                st_stats.skipped += 1
                logger.warning("Stopping after truncated/corrupt packet in %s: %s", p.name, exc)
                break

            if pkt is None:
                break

            st_stats.total += 1
            try:
                record, is_ipv6, is_non_ip = _extract_packet_record(pkt)
            except Exception as exc:
                st_stats.skipped += 1
                logger.warning("Skipping malformed packet #%d in %s: %s", st_stats.total, p.name, exc)
                continue

            st_stats.parsed += 1
            if is_ipv6:
                st_stats.ipv6 += 1
            if is_non_ip:
                st_stats.non_ip += 1
            if st_stats.first_ts is None or record.ts < st_stats.first_ts:
                st_stats.first_ts = record.ts
            if st_stats.last_ts is None or record.ts > st_stats.last_ts:
                st_stats.last_ts = record.ts

            yield record
    finally:
        try:
            reader.close()
        except Exception:
            pass
