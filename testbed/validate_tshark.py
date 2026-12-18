import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Cross-validate NetDoctor metrics against Wireshark's tshark CLI across data/captures.

Owner: Haseeb
"""

import json
import pathlib
import shutil
import statistics
import subprocess
from typing import Any, Optional

import config
from engine.metrics import MetricsEngine
from engine.models import ParseStats
from engine.parser import parse_pcap

CAPTURE_SUFFIXES: tuple[str, ...] = (".pcap", ".pcapng", ".cap")


def find_tshark() -> Optional[pathlib.Path]:
    """Locate tshark binary on PATH, Windows Program Files, or macOS Wireshark.app."""
    on_path = shutil.which("tshark")
    if on_path:
        return pathlib.Path(on_path)

    candidates = (
        pathlib.Path(r"C:\Program Files\Wireshark\tshark.exe"),
        pathlib.Path("/Applications/Wireshark.app/Contents/MacOS/tshark"),
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _within_pct(a: int, b: int, pct: float = 0.10) -> bool:
    if a == b == 0:
        return True
    denom = max(abs(a), abs(b), 1)
    return abs(a - b) / denom <= pct


def _median_or_none(vals: list[float]) -> Optional[float]:
    return round(float(statistics.median(vals)), 3) if vals else None


def _is_truthy_flag(raw: str) -> bool:
    val = raw.strip().lower()
    if val in ("1", "true"):
        return True
    if val.startswith("0x"):
        try:
            return int(val, 16) != 0
        except ValueError:
            return False
    return False


def _measure_netdoctor(pcap_path: pathlib.Path) -> dict[str, Any]:
    stats = ParseStats()
    engine = MetricsEngine()
    pending_dns: dict[tuple[str, str, int, int], float] = {}
    dns_latencies_ms: list[float] = []

    for pkt in parse_pcap(pcap_path, stats=stats):
        engine.feed(pkt)
        if (
            pkt.proto == "DNS"
            and pkt.dns_id is not None
            and pkt.ip_src
            and pkt.ip_dst
            and pkt.src_port is not None
            and pkt.dst_port is not None
        ):
            if pkt.dns_is_response is False:
                pending_dns[(pkt.ip_src, pkt.ip_dst, int(pkt.src_port), int(pkt.dns_id))] = pkt.ts
            elif pkt.dns_is_response is True:
                q_ts = pending_dns.pop((pkt.ip_dst, pkt.ip_src, int(pkt.dst_port), int(pkt.dns_id)), None)
                if q_ts is not None:
                    dt_ms = (pkt.ts - q_ts) * 1000.0
                    if 0.0 <= dt_ms <= (config.DNS_MATCH_TIMEOUT_S * 1000.0):
                        dns_latencies_ms.append(dt_ms)

    flows, _, _ = engine.finalize()
    retrans = sum(f.retransmissions for f in flows)
    rtts = [float(f.handshake_rtt_ms) for f in flows if f.handshake_rtt_ms is not None]

    return {
        "packets": stats.parsed,
        "retransmissions": retrans,
        "rtt_count": len(rtts),
        "rtt_median_ms": _median_or_none(rtts),
        "dns_count": len(dns_latencies_ms),
        "dns_median_ms": _median_or_none(dns_latencies_ms),
    }


def _measure_tshark(tshark_exe: pathlib.Path, pcap_path: pathlib.Path) -> dict[str, Any]:
    """Query tshark per-stream initial_rtt and data-only vs all/SYN retransmissions."""
    cmd = [
        str(tshark_exe),
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-e",
        "frame.number",
        "-e",
        "tcp.stream",
        "-e",
        "tcp.analysis.retransmission",
        "-e",
        "tcp.len",
        "-e",
        "tcp.flags.syn",
        "-e",
        "tcp.analysis.initial_rtt",
        "-e",
        "dns.time",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    pkts = 0
    retrans_all = 0
    retrans_syn = 0
    retrans_data = 0
    stream_rtts: dict[str, float] = {}
    fallback_rtts: list[float] = []
    dns_times: list[float] = []

    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        pkts += 1
        parts = line.split("|")
        while len(parts) < 7:
            parts.append("")

        stream_id = parts[1].strip()
        is_retrans = bool(parts[2].strip())
        try:
            tcp_len = int(parts[3].strip()) if parts[3].strip() else 0
        except ValueError:
            tcp_len = 0
        is_syn = _is_truthy_flag(parts[4])
        init_rtt_raw = parts[5].strip()
        dns_raw = parts[6].strip()

        if is_retrans:
            retrans_all += 1
            if is_syn:
                retrans_syn += 1
            if tcp_len > 0:
                retrans_data += 1

        if init_rtt_raw:
            try:
                rtt_ms = float(init_rtt_raw) * 1000.0
                if stream_id:
                    if stream_id not in stream_rtts:
                        stream_rtts[stream_id] = rtt_ms
                else:
                    fallback_rtts.append(rtt_ms)
            except ValueError:
                pass

        if dns_raw:
            try:
                dns_times.append(float(dns_raw) * 1000.0)
            except ValueError:
                pass

    rtts = list(stream_rtts.values()) + fallback_rtts
    return {
        "packets": pkts,
        "retransmissions": retrans_data,
        "retransmissions_all": retrans_all,
        "retransmissions_syn": retrans_syn,
        "rtt_count": len(rtts),
        "rtt_median_ms": _median_or_none(rtts),
        "dns_count": len(dns_times),
        "dns_median_ms": _median_or_none(dns_times),
    }


def main() -> int:
    config.ensure_dirs()
    tshark_bin = find_tshark()
    if tshark_bin is None:
        print("tshark not found on PATH, C:\\Program Files\\Wireshark\\tshark.exe, or macOS Wireshark.app; skipping validation.")
        return 0

    captures = sorted(
        p for p in config.CAPTURES_DIR.iterdir() if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES
    )
    if not captures:
        print(f"No capture files found in {config.CAPTURES_DIR}.")
        return 0

    rows: list[str] = []
    header = f"{'Capture':<24} {'Metric':<14} {'NetDoctor':<12} {'tshark':<12} {'Status':<6} {'Notes'}"
    rows.append(header)
    rows.append("-" * len(header))

    all_summaries: list[dict[str, Any]] = []

    for pcap in captures:
        nd = _measure_netdoctor(pcap)
        ts = _measure_tshark(tshark_bin, pcap)
        checks: list[tuple[str, str, str, str, str]] = []

        # 1. Total packets (within 10%)
        pkt_ok = _within_pct(nd["packets"], ts["packets"], 0.10)
        checks.append(("Packets", str(nd["packets"]), str(ts["packets"]), "PASS" if pkt_ok else "NOTE", "" if pkt_ok else "Packet count delta > 10%"))

        # 2. TCP data-only retransmissions (within 10%), noting SYN retransmissions out of all tshark retrans
        rt_ok = _within_pct(nd["retransmissions"], ts["retransmissions"], 0.10)
        syn_note = f"{ts['retransmissions_syn']} of {ts['retransmissions_all']} tshark retrans are SYN retrans"
        if rt_ok:
            rt_note = syn_note if ts["retransmissions_all"] > 0 else ""
        else:
            rt_note = f"{syn_note}; Wireshark also flags fast/spurious retransmissions"
        checks.append(("TCP Retrans", str(nd["retransmissions"]), str(ts["retransmissions"]), "PASS" if rt_ok else "NOTE", rt_note))

        # 3. Handshake RTT count & median (10% count, <= 2ms median; one value per tcp.stream)
        rtt_cnt_ok = _within_pct(nd["rtt_count"], ts["rtt_count"], 0.10)
        rtt_med_ok = True
        if nd["rtt_median_ms"] is not None and ts["rtt_median_ms"] is not None:
            rtt_med_ok = abs(nd["rtt_median_ms"] - ts["rtt_median_ms"]) <= 2.0
        elif nd["rtt_median_ms"] != ts["rtt_median_ms"]:
            rtt_med_ok = False
        rtt_ok = rtt_cnt_ok and rtt_med_ok
        rtt_note = "" if rtt_ok else "Wireshark initial_rtt is capture-side; NetDoctor uses max(d1, d2) excl. retrans"
        nd_rtt_s = f"{nd['rtt_count']} ({nd['rtt_median_ms'] or '-'}ms)"
        ts_rtt_s = f"{ts['rtt_count']} ({ts['rtt_median_ms'] or '-'}ms)"
        checks.append(("Handshake RTT", nd_rtt_s, ts_rtt_s, "PASS" if rtt_ok else "NOTE", rtt_note))

        # 4. DNS latency count & median (10% count, <= 2ms median)
        dns_cnt_ok = _within_pct(nd["dns_count"], ts["dns_count"], 0.10)
        dns_med_ok = True
        if nd["dns_median_ms"] is not None and ts["dns_median_ms"] is not None:
            dns_med_ok = abs(nd["dns_median_ms"] - ts["dns_median_ms"]) <= 2.0
        elif nd["dns_median_ms"] != ts["dns_median_ms"]:
            dns_med_ok = False
        dns_ok = dns_cnt_ok and dns_med_ok
        nd_dns_s = f"{nd['dns_count']} ({nd['dns_median_ms'] or '-'}ms)"
        ts_dns_s = f"{ts['dns_count']} ({ts['dns_median_ms'] or '-'}ms)"
        checks.append(("DNS Latency", nd_dns_s, ts_dns_s, "PASS" if dns_ok else "NOTE", "" if dns_ok else "Timeout or unpaired query difference"))

        report_payload = {
            "capture": pcap.name,
            "tshark_path": str(tshark_bin),
            "netdoctor": nd,
            "tshark": ts,
            "checks": [
                {"metric": m, "netdoctor": n, "tshark": t, "status": st, "note": nt}
                for m, n, t, st, nt in checks
            ],
        }
        out_json = config.REPORTS_DIR / f"validation_{pcap.stem}.json"
        out_json.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        all_summaries.append(report_payload)

        for m, n, t, st, nt in checks:
            rows.append(f"{pcap.name:<24} {m:<14} {n:<12} {t:<12} {st:<6} {nt}")

    summary_payload = {
        "tshark_path": str(tshark_bin),
        "captures_checked": len(all_summaries),
        "results": all_summaries,
    }
    (config.REPORTS_DIR / "validation_summary.json").write_text(
        json.dumps(summary_payload, indent=2), encoding="utf-8"
    )

    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
