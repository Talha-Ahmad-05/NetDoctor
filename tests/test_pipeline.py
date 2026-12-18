import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert end-to-end integration tests for streaming analysis_service pipeline.

Owner: Haseeb
"""

import tempfile
import threading
import traceback

from engine.exceptions import AnalysisCancelled, EmptyCaptureError
from service.analysis_service import run_analysis
from service.report_service import export_html_report
from testbed.synthetic_pcap import generate_samples
from tests.pcap_builder import write_pcap


def test_empty_pcap_raises_empty_capture_error() -> None:
    """Empty capture files (0-byte and 0-packet header) raise EmptyCaptureError."""
    with tempfile.TemporaryDirectory() as tmp:
        empty_raw = pathlib.Path(tmp) / "empty0.pcap"
        empty_raw.write_bytes(b"")
        try:
            run_analysis(empty_raw)
            raise AssertionError("Expected EmptyCaptureError for 0-byte pcap")
        except EmptyCaptureError:
            pass

        empty_hdr = pathlib.Path(tmp) / "empty_hdr.pcap"
        write_pcap(empty_hdr, [])
        try:
            run_analysis(empty_hdr)
            raise AssertionError("Expected EmptyCaptureError for 0-packet pcap")
        except EmptyCaptureError:
            pass


def test_real_samples_determinism_and_html_report() -> None:
    """Verify full pipeline across synthetic samples, determinism, and HTML export."""
    with tempfile.TemporaryDirectory() as tmp:
        cap_dir = pathlib.Path(tmp) / "captures"
        gt = generate_samples(cap_dir)
        assert gt["sample_normal.pcap"]["findings_count"] == 0
        assert gt["sample_fault.pcap"]["findings_by_category"].get("FAULT", 0) >= 2
        assert gt["sample_portscan.pcap"]["findings_by_category"].get("PORT_SCAN", 0) == 1
        assert gt["sample_arpspoof.pcap"]["findings_by_category"].get("ARP_SPOOF", 0) == 1

        scan_path = cap_dir / "sample_portscan.pcap"
        r1 = run_analysis(scan_path)
        r2 = run_analysis(scan_path)

        assert r1.flows == r2.flows
        assert r1.windows == r2.windows
        assert r1.findings == r2.findings
        assert r1.acl_recommendations == r2.acl_recommendations
        assert r1.summary["is_demo"] is False
        assert r1.summary["ml_status"] in ("not_trained", "too_short", "ok")

        out_html = pathlib.Path(tmp) / "real_report.html"
        export_html_report(r1, out_html)
        assert out_html.is_file() and out_html.stat().st_size > 500


def test_cancel_event_aborts_cleanly() -> None:
    """Verify cancel_event raises AnalysisCancelled without completing pipeline."""
    with tempfile.TemporaryDirectory() as tmp:
        cap_dir = pathlib.Path(tmp) / "captures"
        generate_samples(cap_dir)
        ev = threading.Event()
        ev.set()
        try:
            run_analysis(cap_dir / "sample_portscan.pcap", cancel_event=ev)
            raise AssertionError("Expected AnalysisCancelled")
        except AnalysisCancelled:
            pass


def main() -> int:
    tests = [
        ("test_empty_pcap_raises_empty_capture_error", test_empty_pcap_raises_empty_capture_error),
        ("test_real_samples_determinism_and_html_report", test_real_samples_determinism_and_html_report),
        ("test_cancel_event_aborts_cleanly", test_cancel_event_aborts_cleanly),
    ]
    failures: list[str] = []
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failures.append(f"FAIL {name}:\n{traceback.format_exc()}")
    if failures:
        for msg in failures:
            print(msg, file=sys.stderr)
        return 1
    print(f"PASS {len(tests)}/{len(tests)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
