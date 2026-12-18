import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Synthetic 120s fault injection demo PCAP generator writing `data/captures/demo_fault.pcap`.

Owner: Talha
"""

import pathlib
from typing import Union

import config
from testbed.traffic_lib import simulate_session, write_raw_pcap


def generate_fault_traffic(
    output_pcap: Union[str, pathlib.Path] = config.CAPTURES_DIR / "demo_fault.pcap",
) -> pathlib.Path:
    """Generate a 120s capture with high retransmission/latency faults and return its path."""
    dest = pathlib.Path(output_pcap)
    frames, _ = simulate_session(
        session_id="demo_fault",
        scenario="loss_heavy",
        seed=config.DATASET_SEED + 1,
        duration_s=120.0,
        profile_name="medium",
    )
    write_raw_pcap(dest, frames)
    return dest


def main() -> None:
    """Generate `data/captures/demo_fault.pcap` and print the path."""
    config.ensure_dirs()
    out = generate_fault_traffic()
    print(out)


if __name__ == "__main__":
    main()
