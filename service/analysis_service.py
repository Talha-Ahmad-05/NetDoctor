import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Traffic analysis pipeline orchestration service.

Owner: Haseeb
"""

from collections import Counter
from collections.abc import Callable
import pathlib
import threading
import time
from typing import Any, Optional, Union

import config
from engine.acl import generate_acl
from engine.detector import AnomalyDetector
from engine.exceptions import AnalysisCancelled, EmptyCaptureError, ModelLoadError
from engine.explainer import compute_baseline, explain, top_deviations
from engine.faults import detect_faults
from engine.features import FeatureBuilder, extract_features
from engine.metrics import MetricsEngine
from engine.models import AclRecommendation, AnalysisResult, Finding, WindowMetrics
from engine.parser import parse_pcap
from engine.models import ParseStats
from engine.security import ArpSpoofDetector, PortScanDetector
from service.mock_data import build_mock_result

logger = config.get_logger(__name__)

_SEVERITY_RANK: dict[str, int] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _find_matching_window(
    finding: Finding,
    windows: list[WindowMetrics],
) -> Optional[WindowMetrics]:
    """Return the first telemetry window overlapping `finding`, if any."""
    for win in windows:
        if win.window_end >= finding.start_ts and win.window_start <= finding.end_ts:
            return win
    return None


def _is_covered_by_rules(
    ep_windows: list[WindowMetrics],
    rule_findings: list[Finding],
) -> bool:
    """Return True if every window in an anomalous ML span overlaps an existing rule finding."""
    if not rule_findings or not ep_windows:
        return False
    for w in ep_windows:
        covered = any(
            min(w.window_end, rf.end_ts) > max(w.window_start, rf.start_ts)
            for rf in rule_findings
        )
        if not covered:
            return False
    return True


def _run_optional_ml(
    windows: list[WindowMetrics],
    rule_findings: list[Finding],
    fallback_baseline: dict[str, dict[str, float]],
) -> tuple[list[Finding], dict[str, Any], Optional[dict[str, dict[str, float]]]]:
    """Run saved Isolation Forest model (`config.MODEL_PATH`) with span merging, blip suppression, and rule dedup."""
    meta: dict[str, Any] = {
        "status": "not_trained",
        "threshold": None,
        "anomalous_windows": 0,
        "model_version": None,
        "explained_by_rules": 0,
        "suppressed_blips": 0,
    }
    model_path = config.MODEL_PATH
    detector: Optional[AnomalyDetector] = None
    model_baseline: Optional[dict[str, dict[str, float]]] = None

    if model_path.is_file():
        try:
            detector = AnomalyDetector.load(model_path)
            model_baseline = detector.explanation_baseline
        except FileNotFoundError:
            detector = None
        except (ModelLoadError, ValueError, TypeError) as exc:
            logger.warning("Incompatible ML model %s: %s", model_path.name, exc)
            if len(windows) < 3:
                meta["status"] = "too_short"
            else:
                meta["status"] = "incompatible_model"
            return [], meta, None
        except NotImplementedError:
            detector = None
        except Exception as exc:
            logger.warning("ML anomaly model load failed: %s", exc)
            if len(windows) < 3:
                meta["status"] = "too_short"
            else:
                meta["status"] = "incompatible_model"
            return [], meta, None

    if len(windows) < 3:
        meta["status"] = "too_short"
        return [], meta, model_baseline

    if detector is None:
        return [], meta, None

    try:
        builder = detector.builder if detector.builder is not None else FeatureBuilder().fit(windows)
        features_df = extract_features(windows, builder=builder)
        scores = detector.score(features_df)
        preds = detector.predict(features_df)
        thr = float(detector.threshold)
    except (ModelLoadError, ValueError, TypeError) as exc:
        logger.warning("Incompatible ML model %s: %s", model_path.name, exc)
        meta["status"] = "incompatible_model"
        return [], meta, model_baseline
    except NotImplementedError:
        return [], meta, model_baseline
    except Exception as exc:
        logger.warning("ML anomaly inference failed: %s", exc)
        meta["status"] = "incompatible_model"
        return [], meta, model_baseline

    anomalous_cnt = 0
    for win, pred, score in zip(windows, preds, scores):
        win.anomaly_score = float(score)
        win.is_anomaly = int(pred) == 1
        if win.is_anomaly:
            anomalous_cnt += 1

    total_wins = len(windows)
    flagged_fraction = round(float(anomalous_cnt / total_wins), 4) if total_wins > 0 else 0.0

    # Shift Guard: if >= 6 windows and >= ML_SHIFT_GUARD_FRACTION flagged, suppress ML findings
    if total_wins >= 6 and flagged_fraction >= float(config.ML_SHIFT_GUARD_FRACTION):
        for win in windows:
            win.is_anomaly = False
        shift_msg = (
            "This capture looks unlike the training data. Anomaly findings are suppressed. "
            "Add this network's normal captures to data/dataset/external_normal and retrain."
        )
        meta.update(
            {
                "status": "distribution_shift",
                "threshold": round(thr, 6),
                "anomalous_windows": 0,
                "raw_flagged_windows": anomalous_cnt,
                "total_windows": total_wins,
                "flagged_fraction": flagged_fraction,
                "model_version": detector.model_version,
                "explained_by_rules": 0,
                "suppressed_blips": 0,
                "message": shift_msg,
            }
        )
        return [], meta, model_baseline

    # Debounce merge: group anomalous windows separated by <= ML_MERGE_GAP_WINDOWS windows
    cap_start = float(windows[0].window_start)
    win_w = float(config.WINDOW_SECONDS)
    max_gap = int(config.ML_MERGE_GAP_WINDOWS)
    min_consec = int(config.ML_MIN_CONSECUTIVE)
    strong_ratio = float(config.ML_STRONG_RATIO)

    episodes: list[list[tuple[WindowMetrics, float]]] = []
    current_ep: list[tuple[WindowMetrics, float]] = []
    last_anom_idx = -1
    for idx, (win, score) in enumerate(zip(windows, scores)):
        if not win.is_anomaly:
            continue
        if not current_ep:
            current_ep.append((win, float(score)))
            last_anom_idx = idx
        else:
            idx_gap = idx - last_anom_idx - 1
            time_gap = int(round(max(0.0, win.window_start - current_ep[-1][0].window_end) / max(1e-6, win_w)))
            gap = max(idx_gap, time_gap)
            if gap <= max_gap:
                current_ep.append((win, float(score)))
            else:
                episodes.append(current_ep)
                current_ep = [(win, float(score))]
            last_anom_idx = idx
    if current_ep:
        episodes.append(current_ep)

    active_baseline = model_baseline if model_baseline is not None else fallback_baseline
    ml_findings: list[Finding] = []
    explained_by_rules = 0
    suppressed_blips = 0
    denom = max(abs(thr), 1e-9)

    for ep in episodes:
        ep_wins = [w for w, _ in ep]
        peak_win, peak_score = max(ep, key=lambda item: item[1])
        ratio = peak_score / denom

        # Emit only if span has >= ML_MIN_CONSECUTIVE anomalous windows OR peak >= ML_STRONG_RATIO * thr
        if len(ep_wins) < min_consec and ratio < strong_ratio:
            suppressed_blips += 1
            continue

        if _is_covered_by_rules(ep_wins, rule_findings):
            explained_by_rules += 1
            continue

        if ratio >= 1.25:
            severity = "HIGH"
        elif ratio >= 1.10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        conf = round(min(0.95, max(0.50, 0.50 + (peak_score - thr) / denom)), 3)
        devs = top_deviations(peak_win, active_baseline, k=3)
        start_off_s = round(max(0.0, ep_wins[0].window_start - cap_start), 1)
        end_off_s = round(max(0.0, ep_wins[-1].window_end - cap_start), 1)
        f = Finding(
            finding_id="",
            category="ANOMALY",
            severity=severity,
            confidence=conf,
            source_ip=None,
            source_mac=None,
            start_ts=ep_wins[0].window_start,
            end_ts=ep_wins[-1].window_end,
            evidence={
                "score": round(peak_score, 4),
                "threshold": round(thr, 4),
                "ratio": round(ratio, 3),
                "windows_count": len(ep_wins),
                "start_offset_s": start_off_s,
                "end_offset_s": end_off_s,
                "top_deviations": [
                    f"{d['metric']}: {d['value']:.2f} ({d['pct_change']:+.0f}% {d['direction']})"
                    for d in devs
                ],
            },
            explanation="",
            suspected=False,
        )
        f.explanation = explain(f, window=peak_win, baseline=active_baseline)
        ml_findings.append(f)

    meta.update(
        {
            "status": "ok",
            "threshold": round(thr, 6),
            "anomalous_windows": anomalous_cnt,
            "raw_flagged_windows": anomalous_cnt,
            "total_windows": total_wins,
            "flagged_fraction": flagged_fraction,
            "model_version": detector.model_version,
            "explained_by_rules": explained_by_rules,
            "suppressed_blips": suppressed_blips,
        }
    )
    return ml_findings, meta, model_baseline


def run_analysis(
    pcap_path: Union[str, pathlib.Path],
    progress_cb: Optional[Callable[[float, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> AnalysisResult:
    """Execute the single-pass streaming network analysis pipeline on a PCAP/PCAPNG file.

    Streams packets through `parse_pcap`, feeding `MetricsEngine`, `PortScanDetector`,
    and `ArpSpoofDetector` in one pass, then runs fault detection, optional ML scoring,
    Cisco ACL synthesis, and plain-language explanations.

    Args:
        pcap_path: Path to `.pcap`, `.pcapng`, or `.cap` file.
        progress_cb: Optional callback accepting `(progress_fraction: float, status_msg: str)`.
        cancel_event: Optional `threading.Event` checked between batches and during I/O.

    Returns:
        Populated `AnalysisResult` dataclass.

    Raises:
        PcapNotFoundError: If the file is missing.
        PcapFormatError: If the extension or header is invalid.
        EmptyCaptureError: If zero valid packets were parsed.
        AnalysisCancelled: If cancelled via `cancel_event`.
    """
    t_start = time.perf_counter()
    path_obj = pathlib.Path(pcap_path)
    logger.info("Starting streaming analysis on: %s", path_obj.name)

    def _emit(pct: float, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(pct, msg)

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled("Analysis cancelled by user")

    _check_cancel()
    _emit(0.15, "Parsing packets & streaming flows...")

    stats = ParseStats()
    metrics_engine = MetricsEngine(window_s=float(config.WINDOW_SECONDS))
    scan_detector = PortScanDetector(
        min_ports=config.PORT_SCAN_MIN_PORTS,
        window_s=float(config.PORT_SCAN_WINDOW_S),
        max_findings=config.MAX_FINDINGS,
    )
    arp_detector = ArpSpoofDetector(
        window_s=float(config.ARP_SPOOF_WINDOW_S),
        max_findings=config.MAX_FINDINGS,
    )

    protocol_counts: Counter[str] = Counter()
    ip_bytes: Counter[str] = Counter()
    batch_size = max(1, int(config.ANALYSIS_BATCH_SIZE))

    for idx, pkt in enumerate(parse_pcap(path_obj, stats=stats, cancel_event=cancel_event), start=1):
        metrics_engine.feed(pkt)
        scan_detector.feed(pkt)
        arp_detector.feed(pkt)

        protocol_counts[pkt.proto] += 1
        if pkt.ip_src:
            ip_bytes[pkt.ip_src] += pkt.length

        if idx % batch_size == 0:
            _check_cancel()

    _check_cancel()
    if stats.parsed == 0:
        raise EmptyCaptureError(f"Capture contains zero valid packets: {path_obj.name}")

    _emit(0.40, "Computing flow metrics and time windows...")
    flows, windows, context = metrics_engine.finalize()
    _check_cancel()

    _emit(0.65, "Detecting operational faults & evaluating security rules...")
    fault_findings = detect_faults(windows, flows)
    scan_findings = scan_detector.finalize()
    arp_findings = arp_detector.finalize()
    _check_cancel()

    _emit(0.85, "Running ML anomaly inference...")
    capture_baseline = compute_baseline(windows)
    capture_baseline["_is_capture_baseline"] = True  # type: ignore[assignment]
    rule_findings: list[Finding] = fault_findings + scan_findings + arp_findings
    ml_findings, ml_meta, model_baseline = _run_optional_ml(windows, rule_findings, capture_baseline)
    explanation_baseline = model_baseline if model_baseline is not None else capture_baseline
    _check_cancel()

    combined: list[Finding] = rule_findings + ml_findings
    combined.sort(key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), f.start_ts, f.category))

    overflow_findings = scan_detector.overflow_count + arp_detector.overflow_count
    if len(combined) > config.MAX_FINDINGS:
        overflow_findings += len(combined) - config.MAX_FINDINGS
        combined = combined[: config.MAX_FINDINGS]

    acl_recommendations: list[AclRecommendation] = []

    _emit(0.96, "Building ACL recommendations and explanations...")
    for idx, finding in enumerate(combined, start=1):
        ref_ts = finding.start_ts if finding.start_ts else (stats.first_ts or 0.0)
        year = time.gmtime(ref_ts).tm_year if ref_ts else 2026
        finding.finding_id = f"FND-{year}-{idx:03d}"

        matched_win = _find_matching_window(finding, windows)
        finding.explanation = explain(finding, window=matched_win, baseline=explanation_baseline)

        acl_rec = generate_acl(
            finding,
            context=context,
            min_confidence=config.ACL_MIN_CONFIDENCE,
            protected_hosts=config.PROTECTED_HOSTS,
        )
        if acl_rec is not None:
            acl_recommendations.append(acl_rec)

    capture_start = stats.first_ts if stats.first_ts is not None else 0.0
    capture_end = stats.last_ts if stats.last_ts is not None else capture_start
    duration_s = round(max(0.0, capture_end - capture_start), 3)

    top_talkers = [
        {"ip": ip, "bytes": byte_cnt}
        for ip, byte_cnt in sorted(ip_bytes.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    ]
    findings_by_category = dict(sorted(Counter(f.category for f in combined).items()))
    elapsed_s = round(time.perf_counter() - t_start, 4)

    summary: dict[str, Any] = {
        "packets_total": stats.total,
        "parsed": stats.parsed,
        "skipped": stats.skipped,
        "ipv6": stats.ipv6,
        "non_ip": stats.non_ip,
        "duration_s": duration_s,
        "duration_seconds": round(duration_s, 1),
        "capture_start": capture_start,
        "capture_end": capture_end,
        "protocol_counts": dict(sorted(protocol_counts.items())),
        "top_talkers": top_talkers,
        "findings_by_category": findings_by_category,
        "ml_status": ml_meta["status"],
        "ml": ml_meta,
        "is_demo": False,
        "analysis_seconds": elapsed_s,
        "parse_warnings": stats.skipped,
        "overflow_findings": overflow_findings,
    }

    _emit(1.0, "Analysis complete.")
    return AnalysisResult(
        source_file=path_obj.name,
        packets_total=stats.parsed,
        flows=flows,
        windows=windows,
        findings=combined,
        acl_recommendations=acl_recommendations,
        summary=summary,
    )


def run_demo(
    progress_cb: Optional[Callable[[float, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> AnalysisResult:
    """Run the 5-stage simulated demo analysis pipeline (intended for a worker thread).

    Args:
        progress_cb: Optional callback accepting `(progress_fraction, status_msg)`.
        cancel_event: Optional `threading.Event` checked between/during stages.

    Returns:
        Simulated `AnalysisResult` with `summary["is_demo"] = True`.

    Raises:
        AnalysisCancelled: If `cancel_event` is set before completion.
    """
    logger.info("Starting simulated demo analysis run...")
    stages: tuple[tuple[float, str], ...] = (
        (0.20, "Parsing packets..."),
        (0.40, "Computing metrics..."),
        (0.65, "Detecting anomalies..."),
        (0.85, "Checking security rules..."),
        (1.00, "Building explanations..."),
    )
    for progress, status in stages:
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled("Demo analysis cancelled")
        if progress_cb:
            progress_cb(progress, status)
        if cancel_event is not None:
            if cancel_event.wait(0.15):
                raise AnalysisCancelled("Demo analysis cancelled")
        else:
            time.sleep(0.15)

    if cancel_event is not None and cancel_event.is_set():
        raise AnalysisCancelled("Demo analysis cancelled")

    result = build_mock_result(source_file="demo_corporate_capture.pcap")
    result.summary["is_demo"] = True
    logger.info(
        "Demo analysis completed: %d packets, %d flows, %d findings.",
        result.packets_total,
        len(result.flows),
        len(result.findings),
    )
    return result
