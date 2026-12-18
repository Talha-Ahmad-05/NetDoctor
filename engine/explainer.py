import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Deterministic plain-language explainer using robust median/MAD baselines.

Owner: Wahid
"""

from collections.abc import Sequence
import statistics
from typing import Any, Optional

import config
from engine.faults import CAUSE_CONGESTION, CAUSE_LATENCY, CAUSE_SLOW_DNS
from engine.models import Finding, WindowMetrics

BASELINE_METRICS: tuple[str, ...] = (
    "throughput_bps",
    "retrans_rate",
    "avg_handshake_rtt_ms",
    "avg_dns_response_ms",
    "max_distinct_dst_ports",
    "packets",
    "flow_count",
)


def compute_baseline(windows: Sequence[WindowMetrics]) -> dict[str, dict[str, float]]:
    """Compute per-metric `{median, mad}` robust baseline summaries across windows."""
    baseline: dict[str, dict[str, float]] = {}
    for metric in BASELINE_METRICS:
        vals: list[float] = []
        for win in windows:
            raw = getattr(win, metric, None)
            if raw is not None:
                vals.append(float(raw))
        if not vals:
            baseline[metric] = {"median": 0.0, "mad": 0.0}
            continue
        med = float(statistics.median(vals))
        mad = float(statistics.median([abs(v - med) for v in vals]))
        baseline[metric] = {"median": med, "mad": mad}
    return baseline


def robust_z(x: float, median: float, mad: float) -> float:
    """Compute robust Z-score with safe fallback scale when MAD == 0."""
    scale = (1.4826 * mad) if mad > 0.0 else max(0.1 * abs(median), 1e-9)
    return (x - median) / scale


def top_deviations(
    window: WindowMetrics,
    baseline: dict[str, dict[str, float]],
    k: int = 3,
) -> list[dict[str, Any]]:
    """Return top `k` material metrics deviating from `baseline`, ranked by |robust_z|.

    A metric qualifies only when its relative change >= `config.EXPLAINER_REL_MIN` (25%)
    AND its absolute difference strictly exceeds its configured floor in
    `config.EXPLAINER_ABS_FLOORS`. Decreases count only for volume metrics
    (`config.EXPLAINER_DECREASE_METRICS`) at >= `config.EXPLAINER_DECREASE_REL_MIN` (50%).
    """
    devs: list[dict[str, Any]] = []
    floors = config.EXPLAINER_ABS_FLOORS
    rel_up_min = float(config.EXPLAINER_REL_MIN)
    rel_dn_min = float(config.EXPLAINER_DECREASE_REL_MIN)
    dn_metrics = set(config.EXPLAINER_DECREASE_METRICS)

    for metric in BASELINE_METRICS:
        stats = baseline.get(metric)
        if stats is None:
            continue
        raw = getattr(window, metric, None)
        if raw is None:
            continue
        val = float(raw)
        med = float(stats.get("median", 0.0))
        mad = float(stats.get("mad", 0.0))
        diff = val - med
        abs_diff = abs(diff)
        floor = float(floors.get(metric, 0.0))

        # Absolute materiality floor filter
        if abs_diff <= floor:
            continue

        if abs(med) > 1e-9:
            rel_change = diff / abs(med)
            pct = rel_change * 100.0
        else:
            rel_change = 1.0 if diff > 0.0 else (-1.0 if diff < 0.0 else 0.0)
            pct = 100.0 if diff > 0.0 else (-100.0 if diff < 0.0 else 0.0)

        if diff < 0.0:
            if metric not in dn_metrics:
                continue
            if (-rel_change) < rel_dn_min:
                continue
        else:
            if abs(med) > 1e-9 and rel_change < rel_up_min:
                continue

        z = robust_z(val, med, mad)
        direction = "above" if val >= med else "below"
        ratio = (val / abs(med)) if abs(med) > 1e-9 else (float("inf") if diff > 0.0 else 0.0)
        item: dict[str, Any] = {
            "metric": metric,
            "value": val,
            "median": med,
            "z": z,
            "direction": direction,
            "pct_change": pct,
            "ratio": ratio,
        }
        item["text"] = _format_deviation(item)
        devs.append(item)
    devs.sort(key=lambda item: (-abs(item["z"]), item["metric"]))
    return devs[: max(1, k)]


def _fmt_metric_val(metric: str, val: float) -> str:
    if metric in ("flow_count", "packets", "max_distinct_dst_ports") and abs(val - round(val)) < 1e-6:
        return str(int(round(val)))
    return f"{val:.2f}"


def _format_deviation(d: dict[str, Any]) -> str:
    """Format a single deviation entry into plain-language magnitude phrasing."""
    metric = str(d["metric"])
    val = float(d["value"])
    med = float(d["median"])
    pct = float(d["pct_change"])
    ratio = float(d.get("ratio", (val / abs(med)) if abs(med) > 1e-9 else 0.0))
    x_s = _fmt_metric_val(metric, val)
    y_s = _fmt_metric_val(metric, med)

    if val < med:
        p = round(abs(pct))
        return f"{metric} {p:.0f}% below typical ({x_s} vs {y_s})"
    if abs(med) > 1e-9 and ratio >= 3.0:
        n_mult = round(ratio)
        return f"{metric}: about {n_mult} times the typical value ({x_s} vs {y_s})"
    if abs(med) > 1e-9:
        p = round(pct)
        return f"{metric} +{p:.0f}% above typical ({x_s} vs {y_s})"
    return f"{metric} elevated ({x_s} vs typical {y_s})"


def explain(
    finding: Finding,
    window: Optional[WindowMetrics] = None,
    baseline: Optional[dict[str, Any]] = None,
) -> str:
    """Generate a deterministic, plain-language explanation containing measured numbers."""
    ev = finding.evidence or {}
    base = baseline or {}
    src_ip = finding.source_ip or "unknown host"
    is_cap = bool(base.get("_is_capture_baseline", False))
    norm_label = "typical in this capture" if is_cap else "normally"

    if finding.category == "FAULT":
        cause = str(ev.get("cause", CAUSE_CONGESTION))
        if cause == CAUSE_CONGESTION:
            rate_pct = float(ev.get("retrans_rate_pct", (window.retrans_rate * 100.0) if window else 0.0))
            norm_pct = float(base.get("retrans_rate", {}).get("median", 0.0)) * 100.0
            norm_desc = f"{norm_label} under 1%" if norm_pct < 1.0 else f"{norm_label} {norm_pct:.1f}%"
            rtt_val = window.avg_handshake_rtt_ms if (window and window.avg_handshake_rtt_ms is not None) else ev.get("avg_handshake_rtt_ms")
            rtt_note = f" and elevated round-trip time ({rtt_val:.1f} ms)" if rtt_val is not None else ""
            return (
                f"High TCP retransmissions ({rate_pct:.1f}% of segments, {norm_desc})"
                f"{rtt_note} involving {src_ip}. Likely congestion or a weak link."
            )
        if cause == CAUSE_LATENCY:
            rtt_ms = float(ev.get("avg_handshake_rtt_ms", (window.avg_handshake_rtt_ms or 0.0) if window else 0.0))
            norm_ms = float(base.get("avg_handshake_rtt_ms", {}).get("median", ev.get("rtt_threshold_ms", 20.0)))
            return (
                f"Elevated TCP handshake RTT ({rtt_ms:.1f} ms, {norm_label} {norm_ms:.1f} ms) "
                f"observed on traffic with {src_ip}. Likely high latency or upstream congestion."
            )
        # CAUSE_SLOW_DNS
        dns_ms = float(ev.get("avg_dns_response_ms", (window.avg_dns_response_ms or 0.0) if window else 0.0))
        norm_ms = float(base.get("avg_dns_response_ms", {}).get("median", 15.0))
        return (
            f"Slow DNS responses ({dns_ms:.1f} ms average, {norm_label} {norm_ms:.1f} ms) "
            f"observed for {src_ip}. Likely slow DNS resolver or upstream lookup bottleneck."
        )

    if finding.category == "PORT_SCAN":
        ports = int(ev.get("max_distinct_ports", 0))
        target = ev.get("target_ip", "target host")
        dur = float(ev.get("duration_s", max(0.0, finding.end_ts - finding.start_ts)))
        scan_type = ev.get("scan_type", "TCP")
        open_p = int(ev.get("ports_open", 0))
        closed_p = int(ev.get("ports_closed", 0))
        return (
            f"Host {src_ip} contacted {ports} distinct {scan_type} ports on {target} in {dur:.1f} seconds "
            f"(open replies: {open_p}, closed resets: {closed_p}). Likely port scan (suspected). "
            f"Suggested temporary ACL for review: deny traffic from this host (check the current DHCP lease first). "
            f"Note: heuristic detection is suspected, not proven."
        )

    if finding.category == "ARP_SPOOF":
        ip_claimed = str(ev.get("ip", src_ip))
        macs_map = ev.get("macs", {})
        if isinstance(macs_map, dict) and macs_map:
            mac_summary = ", ".join(
                f"{mac} ({info.get('claims', 1)} claims)" for mac, info in macs_map.items()
            )
        else:
            mac_summary = finding.source_mac or "multiple MACs"
        return (
            f"Multiple MAC addresses claimed IP {ip_claimed} ({mac_summary}). "
            f"A router failover, a replaced network card, or a DHCP lease change can produce the same signal; "
            f"which MAC is legitimate cannot be determined from a single capture point. "
            f"Conflict indicators are suspected, not proven."
        )

    if finding.category == "ANOMALY":
        s_off = ev.get("start_offset_s")
        e_off = ev.get("end_offset_s")
        if s_off is not None and e_off is not None:
            location_phrase = f"between {float(s_off):g} s and {float(e_off):g} s into the capture"
        elif finding.end_ts > finding.start_ts:
            if finding.start_ts < 1e8:
                location_phrase = f"between {float(finding.start_ts):g} s and {float(finding.end_ts):g} s into the capture"
            else:
                dur = finding.end_ts - finding.start_ts
                location_phrase = f"over a {dur:g} s interval"
        elif finding.source_ip and finding.source_ip not in ("capture-window", "n/a", "—"):
            location_phrase = f"for {finding.source_ip}"
        else:
            location_phrase = "in this capture window"

        is_much_busier = False
        if window is not None and base:
            devs = top_deviations(window, base, k=3)
            parts = [str(d.get("text") or _format_deviation(d)) for d in devs]
            if parts:
                metrics_desc = "; ".join(parts)
            else:
                metrics_desc = "the combination of metrics is unusual although no single metric stands out"
            for count_metric in ("flow_count", "packets"):
                c_stats = base.get(count_metric)
                raw_c = getattr(window, count_metric, None)
                if c_stats is not None and raw_c is not None:
                    c_med = float(c_stats.get("median", 0.0))
                    if c_med > 1e-9 and float(raw_c) >= 10.0 * c_med:
                        is_much_busier = True
                        break
        else:
            filtered_ev = {
                k: v for k, v in ev.items() if k not in ("start_offset_s", "end_offset_s", "top_deviations")
            }
            metrics_desc = ", ".join(f"{k}={v}" for k, v in list(filtered_ev.items())[:3]) or (
                "the combination of metrics is unusual although no single metric stands out"
            )
        busier_note = (
            " This capture is much busier than the training data; retrain on this network's normal traffic for better calibration."
            if is_much_busier
            else ""
        )
        return (
            f"Unusual traffic profile detected {location_phrase} compared to what is typical for the training data "
            f"(mostly lab traffic): {metrics_desc}.{busier_note} Statistical anomaly indicators are suspected, not proven."
        )

    return f"Diagnostic event {finding.finding_id} recorded for {src_ip}."
