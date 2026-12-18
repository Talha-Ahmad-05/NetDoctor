import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Dataset labeling, streaming window extraction, and manifest-hashed CSV caching service.

Owner: Wahid
"""

from collections.abc import Iterable, Sequence
import hashlib
import json
import pathlib
from typing import Any, Optional, Union
import pandas as pd

import config
from engine.detector import ThresholdBaseline
from engine.metrics import MetricsEngine
from engine.models import WindowMetrics
from engine.parser import parse_pcap

logger = config.get_logger(__name__)

EXTERNAL_MAX_DURATION_S: float = 1200.0  # Cap external normal captures at first 20 minutes
_CACHE_SCHEMA_VERSION: str = "real_chunks_v2"


def label_windows(
    windows: Sequence[WindowMetrics],
    intervals: Sequence[dict[str, Any]],
    min_overlap_s: float = config.LABEL_MIN_OVERLAP_S,
) -> list[int]:
    """Label windows using injected anomaly intervals (`1` anomaly, `0` normal, `-1` ambiguous).

    Args:
        windows: Chronological `WindowMetrics` instances.
        intervals: Sequence of `{"start": float, "end": float, ...}` intervals.
        min_overlap_s: Minimum seconds of overlap required to label a window `1`.

    Returns:
        List of integer labels aligned 1-to-1 with `windows`:
        - `1` if any interval (or combined overlap) covers >= `min_overlap_s` of the window,
        - `0` if zero overlap with all intervals,
        - `-1` (AMBIGUOUS) if partial overlap `0 < overlap < min_overlap_s`.
    """
    labels: list[int] = []
    min_ov = float(min_overlap_s)
    eps = 1e-9

    parsed_intervals: list[tuple[float, float]] = []
    for iv in intervals:
        s = float(iv["start"])
        e = float(iv["end"])
        if e > s:
            parsed_intervals.append((s, e))

    for win in windows:
        if not parsed_intervals:
            labels.append(0)
            continue

        total_overlap = 0.0
        max_single = 0.0
        for iv_s, iv_e in parsed_intervals:
            ov = min(win.window_end, iv_e) - max(win.window_start, iv_s)
            if ov > eps:
                total_overlap += ov
                if ov > max_single:
                    max_single = ov

        # Clamp cumulative overlap at window duration cleanly in case of overlapping intervals
        effective_overlap = min(max(0.0, win.window_end - win.window_start), max(max_single, total_overlap))
        if effective_overlap + eps >= min_ov:
            labels.append(1)
        elif effective_overlap <= eps:
            labels.append(0)
        else:
            labels.append(-1)

    return labels


def _compute_manifest_hash(
    manifest_path: pathlib.Path,
    intervals_path: pathlib.Path,
    external_files: Sequence[pathlib.Path],
) -> str:
    h = hashlib.sha256()
    if manifest_path.is_file():
        h.update(manifest_path.read_bytes())
    if intervals_path.is_file():
        h.update(intervals_path.read_bytes())
    h.update(
        (
            f"v={_CACHE_SCHEMA_VERSION}|w={config.WINDOW_SECONDS}|ov={config.LABEL_MIN_OVERLAP_S}"
            f"|ec={config.EXTERNAL_CHUNK_S}|ew={config.MIN_EXTERNAL_CHUNK_WINDOWS}"
            f"|rr={config.FAULT_RETRANS_RATE}|rtt={config.FAULT_RTT_MS}"
            f"|dns={config.FAULT_DNS_MS}|p={config.PORT_SCAN_MIN_PORTS}"
        ).encode("utf-8")
    )
    for ext in external_files:
        st = ext.stat()
        h.update(f"{ext.name}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8"))
    return h.hexdigest()


def chunk_external_windows(
    windows: Sequence[WindowMetrics],
    stem: str,
    chunk_s: float = float(config.EXTERNAL_CHUNK_S),
    min_windows: int = int(config.MIN_EXTERNAL_CHUNK_WINDOWS),
    baseline: Optional[ThresholdBaseline] = None,
) -> tuple[list[dict[str, Any]], int]:
    """Split chronological external windows into fixed `chunk_s` time buckets from capture start.

    Drops chunks with fewer than `min_windows` windows, labels windows flagged by
    `ThresholdBaseline` as `-1` (`rule_excluded=True`), and assigns session IDs
    `ext_<stem>_<k>` with `role_hint='real_normal'`.
    """
    if not windows:
        return [], 0

    bl = baseline if baseline is not None else ThresholdBaseline().fit()
    t0 = float(windows[0].window_start)
    c_len = max(float(config.WINDOW_SECONDS), float(chunk_s))

    buckets: dict[int, list[WindowMetrics]] = {}
    for win in windows:
        idx = max(0, int((float(win.window_start) - t0 + 1e-6) // c_len))
        buckets.setdefault(idx, []).append(win)

    rows: list[dict[str, Any]] = []
    excluded_cnt = 0
    for chunk_idx in sorted(buckets.keys()):
        chunk_wins = buckets[chunk_idx]
        if len(chunk_wins) < int(min_windows):
            continue
        sid = f"ext_{stem}_{chunk_idx}"
        preds = bl.predict(chunk_wins)
        for win, pred in zip(chunk_wins, preds):
            is_rule_fault = int(pred) == 1
            if is_rule_fault:
                excluded_cnt += 1
            rows.append(
                {
                    "session_id": sid,
                    "role_hint": "real_normal",
                    "scenario": "external_normal",
                    "external_file": stem,
                    "rule_excluded": is_rule_fault,
                    "window_start": win.window_start,
                    "window_end": win.window_end,
                    "flow_count": win.flow_count,
                    "packets": win.packets,
                    "bytes": win.bytes,
                    "throughput_bps": win.throughput_bps,
                    "retransmissions": win.retransmissions,
                    "retrans_rate": win.retrans_rate,
                    "avg_handshake_rtt_ms": win.avg_handshake_rtt_ms,
                    "avg_dns_response_ms": win.avg_dns_response_ms,
                    "max_distinct_dst_ports": win.max_distinct_dst_ports,
                    "anomaly_score": win.anomaly_score,
                    "is_anomaly": win.is_anomaly,
                    "label": -1 if is_rule_fault else 0,
                }
            )
    return rows, excluded_cnt


def build_effective_manifest(manifest_df: pd.DataFrame, windows_df: pd.DataFrame) -> pd.DataFrame:
    """Append discovered `real_normal` chunk session IDs from `windows_df` to `manifest_df`."""
    out = manifest_df.copy()
    if windows_df.empty or "role_hint" not in windows_df.columns:
        return out

    existing_sids = set(out["session_id"].astype(str)) if "session_id" in out.columns else set()
    real_rows = windows_df[windows_df["role_hint"].astype(str) == "real_normal"]
    extra: list[dict[str, Any]] = []
    for sid in sorted(real_rows["session_id"].astype(str).unique()):
        if sid in existing_sids:
            continue
        sub = real_rows[real_rows["session_id"].astype(str) == sid]
        dur_s = float(sub["window_end"].max() - sub["window_start"].min()) if not sub.empty else 0.0
        extra.append(
            {
                "session_id": sid,
                "role_hint": "real_normal",
                "scenario": "external_normal",
                "seed": int(config.DATASET_SEED),
                "packets": int(sub["packets"].sum()) if not sub.empty else 0,
                "duration_s": round(dur_s, 2),
            }
        )
    if not extra:
        return out
    return pd.concat([out, pd.DataFrame(extra)], ignore_index=True)


def _resolve_session_pcap(dataset_dir: pathlib.Path, session_id: str) -> Optional[pathlib.Path]:
    for ext in (".pcap", ".pcapng", ".cap"):
        cand = dataset_dir / "sessions" / f"{session_id}{ext}"
        if cand.is_file():
            return cand
    ext_dir = dataset_dir / "external_normal"
    if ext_dir.is_dir():
        for ext in (".pcap", ".pcapng", ".cap"):
            cand = ext_dir / f"{session_id}{ext}"
            if cand.is_file():
                return cand
    return None


def _extract_session_windows(
    pcap_path: pathlib.Path,
    max_duration_s: Optional[float] = None,
) -> list[WindowMetrics]:
    eng = MetricsEngine(window_s=float(config.WINDOW_SECONDS))
    first_ts: Optional[float] = None
    for pkt in parse_pcap(pcap_path, max_packets=config.MAX_PACKETS):
        if first_ts is None:
            first_ts = pkt.ts
        if max_duration_s is not None and (pkt.ts - first_ts) > max_duration_s:
            break
        eng.feed(pkt)
    _, windows, _ = eng.finalize()
    return windows


def load_training_dataset(
    directory_path: Union[str, pathlib.Path] = config.DATASET_DIR,
) -> pd.DataFrame:
    """Load/parse all sessions into labeled windows, backed by manifest-hashed CSV cache.

    Parses sessions directly with `parse_pcap` + `MetricsEngine` (never `run_analysis`).
    """
    dataset_dir = pathlib.Path(directory_path)
    manifest_path = dataset_dir / "manifest.csv"
    intervals_path = dataset_dir / "intervals.json"
    cache_path = dataset_dir / "windows_cache.csv"
    hash_path = dataset_dir / ".windows_cache.sha256"

    if not manifest_path.is_file():
        raise FileNotFoundError(f"Dataset manifest not found: {manifest_path}")

    ext_dir = dataset_dir / "external_normal"
    external_files: list[pathlib.Path] = []
    if ext_dir.is_dir():
        external_files = sorted(
            p for p in ext_dir.iterdir() if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap")
        )

    cur_hash = _compute_manifest_hash(manifest_path, intervals_path, external_files)
    if cache_path.is_file() and hash_path.is_file():
        if hash_path.read_text(encoding="utf-8").strip() == cur_hash:
            return pd.read_csv(cache_path)

    manifest_df = pd.read_csv(manifest_path)
    intervals_map: dict[str, list[dict[str, Any]]] = {}
    if intervals_path.is_file():
        intervals_map = json.loads(intervals_path.read_text(encoding="utf-8"))

    rows: list[dict[str, Any]] = []
    seen_sids: set[str] = set()

    for rec in manifest_df.itertuples(index=False):
        sid = str(getattr(rec, "session_id"))
        scenario = str(getattr(rec, "scenario"))
        role_hint = str(getattr(rec, "role_hint", "normal" if scenario == "normal" else "anomalous"))
        seen_sids.add(sid)
        pcap_path = _resolve_session_pcap(dataset_dir, sid)
        if pcap_path is None:
            logger.warning("Session PCAP missing for %s; skipping", sid)
            continue

        is_external = pcap_path.parent.name == "external_normal"
        windows = _extract_session_windows(
            pcap_path,
            max_duration_s=EXTERNAL_MAX_DURATION_S if is_external else None,
        )
        session_intervals = intervals_map.get(sid, [])
        labels = label_windows(windows, session_intervals, min_overlap_s=config.LABEL_MIN_OVERLAP_S)

        for win, lbl in zip(windows, labels):
            rows.append(
                {
                    "session_id": sid,
                    "role_hint": role_hint,
                    "scenario": scenario,
                    "external_file": "",
                    "rule_excluded": False,
                    "window_start": win.window_start,
                    "window_end": win.window_end,
                    "flow_count": win.flow_count,
                    "packets": win.packets,
                    "bytes": win.bytes,
                    "throughput_bps": win.throughput_bps,
                    "retransmissions": win.retransmissions,
                    "retrans_rate": win.retrans_rate,
                    "avg_handshake_rtt_ms": win.avg_handshake_rtt_ms,
                    "avg_dns_response_ms": win.avg_dns_response_ms,
                    "max_distinct_dst_ports": win.max_distinct_dst_ports,
                    "anomaly_score": win.anomaly_score,
                    "is_anomaly": win.is_anomaly,
                    "label": lbl,
                }
            )

    # Parse each external_normal capture once (cached via manifest hash), chunk by EXTERNAL_CHUNK_S,
    # drop chunks with < MIN_EXTERNAL_CHUNK_WINDOWS, and exclude ThresholdBaseline fault windows (-1).
    baseline = ThresholdBaseline().fit()
    for ext_file in external_files:
        sid_stem = ext_file.stem
        if sid_stem in seen_sids:
            continue
        windows = _extract_session_windows(ext_file, max_duration_s=EXTERNAL_MAX_DURATION_S)
        chunk_rows, _ = chunk_external_windows(windows, stem=sid_stem, baseline=baseline)
        rows.extend(chunk_rows)

    out_df = pd.DataFrame(rows)
    out_df.to_csv(cache_path, index=False)
    hash_path.write_text(cur_hash, encoding="utf-8")
    return out_df
