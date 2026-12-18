import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Deterministic operational fault detector over telemetry windows and flows.

Owner: Haseeb
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
import statistics
from typing import Any

import config
from engine.models import Finding, Flow, WindowMetrics

CAUSE_CONGESTION = "congestion or a weak link"
CAUSE_LATENCY = "high latency"
CAUSE_SLOW_DNS = "slow DNS"


@dataclass
class _FaultEpisode:
    cause: str
    start_ts: float
    end_ts: float
    window_count: int = 1
    max_mult: float = 1.0
    max_retrans_rate: float = 0.0
    total_retrans: int = 0
    max_rtt_ms: float = 0.0
    max_dns_ms: float = 0.0
    rtt_threshold_ms: float = config.FAULT_RTT_MS
    evidence_extra: dict[str, Any] = field(default_factory=dict)


def _severity_for_multiple(mult: float) -> str:
    if mult >= 4.0:
        return "HIGH"
    if mult >= 2.0:
        return "MEDIUM"
    return "LOW"


def _pick_source_ip(cause: str, start_ts: float, end_ts: float, flows: Sequence[Flow]) -> str:
    overlapping = [f for f in flows if f.end_ts >= start_ts and f.start_ts <= end_ts]
    if not overlapping:
        return "n/a"

    if cause == CAUSE_CONGESTION:
        best = max(overlapping, key=lambda f: (f.retransmissions, f.bytes, -f.start_ts))
        return best.src_ip or "n/a"

    if cause == CAUSE_LATENCY:
        best = max(
            overlapping,
            key=lambda f: (f.handshake_rtt_ms if f.handshake_rtt_ms is not None else -1.0, f.packets),
        )
        return best.src_ip or "n/a"

    # CAUSE_SLOW_DNS
    dns_flows = [f for f in overlapping if f.proto == "DNS" or f.dst_port == 53 or f.src_port == 53]
    pool = dns_flows if dns_flows else overlapping
    best = max(pool, key=lambda f: (f.packets, f.bytes))
    return best.src_ip or "n/a"


def detect_faults(
    windows: Sequence[WindowMetrics],
    flows: Sequence[Flow],
) -> list[Finding]:
    """Detect and merge deterministic operational fault episodes from window metrics.

    Rules:
        - `retrans_rate >= FAULT_RETRANS_RATE` and `retransmissions >= FAULT_MIN_RETRANS` ->
          cause `'congestion or a weak link'`
        - `avg_handshake_rtt_ms >= max(FAULT_RTT_MS, 3 * capture_median_rtt)` ->
          cause `'high latency'`
        - `avg_dns_response_ms >= FAULT_DNS_MS` ->
          cause `'slow DNS'`

    Consecutive windows exhibiting the same cause are merged into a single `Finding`.
    """
    if not windows:
        return []

    rtt_vals = [w.avg_handshake_rtt_ms for w in windows if w.avg_handshake_rtt_ms is not None]
    median_rtt = float(statistics.median(rtt_vals)) if rtt_vals else 0.0
    rtt_thresh = max(float(config.FAULT_RTT_MS), 3.0 * median_rtt)

    active: dict[str, _FaultEpisode] = {}
    completed: list[_FaultEpisode] = []

    for win in windows:
        triggered: list[tuple[str, float, dict[str, Any]]] = []

        if (
            win.retrans_rate >= config.FAULT_RETRANS_RATE
            and win.retransmissions >= config.FAULT_MIN_RETRANS
        ):
            mult = win.retrans_rate / max(config.FAULT_RETRANS_RATE, 1e-9)
            triggered.append(
                (
                    CAUSE_CONGESTION,
                    mult,
                    {
                        "retrans_rate": round(win.retrans_rate, 4),
                        "retransmissions": win.retransmissions,
                        "retrans_threshold": config.FAULT_RETRANS_RATE,
                    },
                )
            )

        if win.avg_handshake_rtt_ms is not None and win.avg_handshake_rtt_ms >= rtt_thresh:
            mult = win.avg_handshake_rtt_ms / max(rtt_thresh, 1e-9)
            triggered.append(
                (
                    CAUSE_LATENCY,
                    mult,
                    {
                        "avg_handshake_rtt_ms": round(win.avg_handshake_rtt_ms, 2),
                        "rtt_threshold_ms": round(rtt_thresh, 2),
                        "median_rtt_ms": round(median_rtt, 2),
                    },
                )
            )

        if win.avg_dns_response_ms is not None and win.avg_dns_response_ms >= config.FAULT_DNS_MS:
            mult = win.avg_dns_response_ms / max(config.FAULT_DNS_MS, 1e-9)
            triggered.append(
                (
                    CAUSE_SLOW_DNS,
                    mult,
                    {
                        "avg_dns_response_ms": round(win.avg_dns_response_ms, 2),
                        "dns_threshold_ms": float(config.FAULT_DNS_MS),
                    },
                )
            )

        triggered_map = {cause: (mult, extra) for cause, mult, extra in triggered}

        # Close active episodes that did not repeat in this contiguous window
        for cause in list(active.keys()):
            ep = active[cause]
            is_contiguous = abs(win.window_start - ep.end_ts) <= 1e-6
            if cause not in triggered_map or not is_contiguous:
                completed.append(active.pop(cause))

        for cause, (mult, extra) in triggered_map.items():
            if cause in active:
                ep = active[cause]
                ep.end_ts = win.window_end
                ep.window_count += 1
                ep.max_mult = max(ep.max_mult, mult)
                ep.max_retrans_rate = max(ep.max_retrans_rate, win.retrans_rate)
                ep.total_retrans += win.retransmissions
                if win.avg_handshake_rtt_ms is not None:
                    ep.max_rtt_ms = max(ep.max_rtt_ms, win.avg_handshake_rtt_ms)
                if win.avg_dns_response_ms is not None:
                    ep.max_dns_ms = max(ep.max_dns_ms, win.avg_dns_response_ms)
                ep.evidence_extra.update(extra)
            else:
                active[cause] = _FaultEpisode(
                    cause=cause,
                    start_ts=win.window_start,
                    end_ts=win.window_end,
                    window_count=1,
                    max_mult=mult,
                    max_retrans_rate=win.retrans_rate,
                    total_retrans=win.retransmissions,
                    max_rtt_ms=win.avg_handshake_rtt_ms or 0.0,
                    max_dns_ms=win.avg_dns_response_ms or 0.0,
                    rtt_threshold_ms=rtt_thresh,
                    evidence_extra=dict(extra),
                )

    completed.extend(active.values())
    completed.sort(key=lambda ep: (ep.start_ts, ep.cause))

    findings: list[Finding] = []
    for idx, ep in enumerate(completed, start=1):
        src_ip = _pick_source_ip(ep.cause, ep.start_ts, ep.end_ts, flows)
        severity = _severity_for_multiple(ep.max_mult)
        conf = round(min(0.95, 0.65 + 0.10 * min(3.0, max(0.0, ep.max_mult - 1.0))), 2)

        evidence: dict[str, Any] = {
            "cause": ep.cause,
            "windows_affected": ep.window_count,
            "threshold_multiple": round(ep.max_mult, 2),
        }
        if ep.cause == CAUSE_CONGESTION:
            evidence["retrans_rate_pct"] = round(ep.max_retrans_rate * 100.0, 2)
            evidence["retransmissions"] = ep.total_retrans
            evidence["threshold_pct"] = round(config.FAULT_RETRANS_RATE * 100.0, 2)
        elif ep.cause == CAUSE_LATENCY:
            evidence["avg_handshake_rtt_ms"] = round(ep.max_rtt_ms, 2)
            evidence["rtt_threshold_ms"] = round(ep.rtt_threshold_ms, 2)
        else:
            evidence["avg_dns_response_ms"] = round(ep.max_dns_ms, 2)
            evidence["dns_threshold_ms"] = float(config.FAULT_DNS_MS)

        findings.append(
            Finding(
                finding_id=f"FLT-{idx:04d}",
                category="FAULT",
                severity=severity,
                confidence=conf,
                source_ip=src_ip,
                source_mac=None,
                start_ts=ep.start_ts,
                end_ts=ep.end_ts,
                evidence=evidence,
                explanation="",
                suspected=False,
            )
        )

    return findings
