# Computer Networks Semester Project — NetDoctor: An Explainable AI-Assisted Network Traffic Analyzer

NetDoctor analyses saved Wireshark captures (`.pcap` / `.pcapng`): per-flow metrics, fault diagnosis, port-scan and ARP-spoof detection, Isolation Forest anomaly detection and Cisco ACL recommendations with plain-language explanations. It recommends rules only and never enforces them.

## Group Members & Contributions

- **Abdul Haseeb (546727):** Report and demo coverage of the PCAP Parser, Flow & Window Metrics, Fault Rules and Analysis Pipeline (`engine/parser.py`, `engine/metrics.py`, `engine/faults.py`, `service/analysis_service.py`)
- **Muhammad Abdul Wahid (544618):** Report and demo coverage of the Isolation Forest, Evaluation, Explanations and HTML Report (`engine/features.py`, `engine/detector.py`, `engine/evaluation.py`, `engine/explainer.py`, `service/training_service.py`, `service/report_service.py`)
- **Talha Ahmad (550866) — Lead Developer:** Designed and implemented the complete system: `NetDoctor.py`, `NetDoctor.vbs`, `config.py`, `engine/` (`parser.py`, `metrics.py`, `faults.py`, `security.py`, `acl.py`, `features.py`, `detector.py`, `evaluation.py`, `explainer.py`), `service/`, `presentation/` (Desktop GUI), `testbed/`, `tests/`, `data/`, Wireshark validation & Technical Report

## Build Instructions

Requires Python 3.14 on Windows 10/11. Install the libraries (no virtual environment needed):

```bash
pip install -r requirements.txt
```

Wireshark (with Npcap) is only needed for the Live Capture feature and for `testbed/validate_tshark.py`.

## Execution

Run the desktop application:

```bash
python NetDoctor.py
```

Or double-click `NetDoctor.vbs` to launch it without a terminal window. Use **Try Demo Capture** for a quick demo, or **Open PCAP** and pick a file from `data/captures/` (`demo_normal.pcap`, `demo_fault.pcap`, `demo_attack.pcap`, `sample_arpspoof.pcap`). For **Capture & Analyze**, run as administrator.

Run the self-checks and the unit test suite:

```bash
python NetDoctor.py --selftest
python NetDoctor.py --guitest
python tests/test_parser.py
python tests/test_metrics.py
python tests/test_security.py
python tests/test_acl.py
python tests/test_detector.py
python tests/test_pipeline.py
```

Generate the dataset, train the model and compare the results with Wireshark:

```bash
python testbed/dataset_generator.py
python testbed/train_model.py
python testbed/validate_tshark.py
```

All sample captures are synthetic. Analyze only networks you own or are authorized to test.
