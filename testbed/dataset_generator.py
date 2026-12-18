import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Seeded synthetic ML dataset generator (74 captures + external normals + manifest/intervals).

Owner: Talha
"""

import argparse
import csv
import json
import pathlib
from typing import Any

import config
from engine.parser import parse_pcap
from engine.models import ParseStats
from testbed.traffic_lib import (
    ANOMALY_SCENARIOS,
    PROFILES,
    simulate_session,
    write_raw_pcap,
)


def generate_dataset(
    dataset_dir: pathlib.Path = config.DATASET_DIR,
    seed: int = config.DATASET_SEED,
    session_s: float = float(config.DATASET_SESSION_S),
    max_packets: int = config.DATASET_MAX_PACKETS_PER_SESSION,
    normal_count: int = 20,
    per_scenario_count: int = 6,
    force: bool = False,
    verbose: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    """Generate idempotent labeled dataset sessions, `manifest.csv`, and `intervals.json`."""
    sessions_dir = dataset_dir / "sessions"
    ext_dir = dataset_dir / "external_normal"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    ext_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = dataset_dir / "manifest.csv"
    intervals_path = dataset_dir / "intervals.json"

    specs: list[tuple[str, str, str, int, str]] = []
    prof_names = tuple(PROFILES.keys())
    run_seed = int(seed)

    for i in range(1, normal_count + 1):
        sid = f"normal_{i:03d}"
        prof = prof_names[(i - 1) % len(prof_names)]
        specs.append((sid, "normal", "normal", run_seed + i, prof))

    scen_offset = 100
    for s_idx, scenario in enumerate(ANOMALY_SCENARIOS):
        for k in range(1, per_scenario_count + 1):
            sid = f"{scenario}_{k:02d}"
            prof = prof_names[(s_idx + k - 1) % len(prof_names)]
            specs.append((sid, "anomalous", scenario, run_seed + scen_offset + s_idx * 20 + k, prof))

    existing_intervals: dict[str, list[dict[str, Any]]] = {}
    if intervals_path.is_file() and not force:
        try:
            existing_intervals = json.loads(intervals_path.read_text(encoding="utf-8"))
        except Exception:
            existing_intervals = {}

    existing_manifest_map: dict[str, dict[str, Any]] = {}
    if manifest_path.is_file() and not force:
        with manifest_path.open("r", newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                existing_manifest_map[row["session_id"]] = row

    manifest_rows: list[dict[str, Any]] = []
    intervals_out: dict[str, list[dict[str, Any]]] = {}
    generated_cnt = 0
    skipped_cnt = 0

    for idx, (sid, role_hint, scenario, sess_seed, prof) in enumerate(specs, start=1):
        pcap_path = sessions_dir / f"{sid}.pcap"
        if (
            not force
            and pcap_path.is_file()
            and sid in existing_manifest_map
            and sid in existing_intervals
        ):
            manifest_rows.append(existing_manifest_map[sid])
            intervals_out[sid] = existing_intervals[sid]
            skipped_cnt += 1
            continue

        frames, ivs = simulate_session(
            session_id=sid,
            scenario=scenario,
            seed=sess_seed,
            duration_s=session_s,
            max_packets=max_packets,
            profile_name=prof,
        )
        pkt_count = write_raw_pcap(pcap_path, frames)
        actual_dur = round(max(0.0, frames[-1][0] - frames[0][0]), 2) if len(frames) >= 2 else 0.0
        manifest_rows.append(
            {
                "session_id": sid,
                "role_hint": role_hint,
                "scenario": scenario,
                "seed": sess_seed,
                "packets": pkt_count,
                "duration_s": actual_dur,
            }
        )
        intervals_out[sid] = ivs
        generated_cnt += 1
        if verbose and idx % 15 == 0:
            print(f"  Generated {idx}/{len(specs)} sessions (latest: {sid}, {pkt_count} pkts)...")

    # Optional external normal captures under data/dataset/external_normal/*.pcap|pcapng
    for ext_file in sorted(
        p for p in ext_dir.iterdir() if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap")
    ):
        sid = ext_file.stem
        st = ParseStats()
        count = 0
        first_t = None
        last_t = None
        for pkt in parse_pcap(ext_file, stats=st, max_packets=config.MAX_PACKETS):
            if first_t is None:
                first_t = pkt.ts
            if (pkt.ts - first_t) > 1200.0:
                break
            last_t = pkt.ts
            count += 1
        dur = round(max(0.0, (last_t or 0.0) - (first_t or 0.0)), 2)
        manifest_rows.append(
            {
                "session_id": sid,
                "role_hint": "normal",
                "scenario": "external_normal",
                "seed": 0,
                "packets": count,
                "duration_s": dur,
            }
        )
        intervals_out[sid] = []

    fieldnames = ["session_id", "role_hint", "scenario", "seed", "packets", "duration_s"]
    with manifest_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in manifest_rows:
            writer.writerow(row)

    intervals_path.write_text(json.dumps(intervals_out, indent=2), encoding="utf-8")
    if verbose:
        print(f"Dataset ready: {generated_cnt} generated, {skipped_cnt} reused, {len(manifest_rows)} total sessions.")
    return manifest_path, intervals_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate NetDoctor ML training/evaluation dataset.")
    parser.add_argument("--force", action="store_true", help="Regenerate all sessions even if files already exist.")
    args = parser.parse_args()

    config.ensure_dirs()
    print(f"Generating dataset in {config.DATASET_DIR} (seed={config.DATASET_SEED}, force={args.force})...")
    manifest_p, intervals_p = generate_dataset(force=args.force, verbose=True)
    print(f"Done: {manifest_p.name} and {intervals_p.name} written.")


if __name__ == "__main__":
    main()
