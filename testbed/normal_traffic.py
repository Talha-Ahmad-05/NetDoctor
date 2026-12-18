import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Synthetic benign 120s demo PCAP generator writing `data/captures/demo_normal.pcap`.

Owner: Talha
"""

import pathlib
from typing import Union

import config
from testbed.traffic_lib import simulate_session, write_raw_pcap


def generate_normal_traffic(
    output_pcap: Union[str, pathlib.Path] = config.CAPTURES_DIR / "demo_normal.pcap",
) -> pathlib.Path:
    """Generate a 120s baseline benign capture and return its path."""
    dest = pathlib.Path(output_pcap)
    frames, _ = simulate_session(
        session_id="demo_normal",
        scenario="normal",
        seed=config.DATASET_SEED,
        duration_s=120.0,
        profile_name="medium",
    )
    write_raw_pcap(dest, frames)
    return dest


def main() -> None:
    """Generate `data/captures/demo_normal.pcap` and print the path."""
    config.ensure_dirs()
    out = generate_normal_traffic()
    print(out)


if __name__ == "__main__":
    main()
