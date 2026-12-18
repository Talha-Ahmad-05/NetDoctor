import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Comprehensive unit tests for core domain models, mock generator, and data conversion.

Owner: Shared (Haseeb, Wahid, Talha)
"""

import tempfile
import unittest
import pandas as pd

import config
from engine.models import (
    AclRecommendation,
    AnalysisResult,
    Finding,
    Flow,
    PacketRecord,
    WindowMetrics,
    to_dataframe,
)
from service.mock_data import build_mock_result
from service.report_service import export_html_report


class TestModelsAndMock(unittest.TestCase):
    """Test verification suite for data models, contracts, and mock telemetry."""

    def setUp(self) -> None:
        """Initialize test fixtures."""
        config.ensure_dirs()
        self.mock_result = build_mock_result("test_sample.pcap")

    def test_packet_record_instantiation(self) -> None:
        """Verify PacketRecord creation with default optional fields."""
        pkt = PacketRecord(
            ts=1700000000.123,
            proto="TCP",
            length=64,
            ip_src="192.168.1.10",
            ip_dst="192.168.1.50",
            src_port=54321,
            dst_port=443,
            tcp_flags="SYN",
        )
        self.assertEqual(pkt.proto, "TCP")
        self.assertEqual(pkt.length, 64)
        self.assertIsNone(pkt.dns_id)
        self.assertIsNone(pkt.arp_op)

    def test_flow_instantiation(self) -> None:
        """Verify Flow contract and metric tracking."""
        flow = Flow(
            flow_id="FLOW-001",
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            src_port=50000,
            dst_port=80,
            proto="TCP",
            start_ts=100.0,
            end_ts=145.0,
            packets=50,
            bytes=32000,
            retransmissions=2,
            handshake_rtt_ms=18.5,
        )
        self.assertEqual(flow.packets, 50)
        self.assertEqual(flow.retransmissions, 2)
        self.assertAlmostEqual(flow.handshake_rtt_ms, 18.5)

    def test_window_metrics_instantiation(self) -> None:
        """Verify WindowMetrics contract and outlier flagging."""
        window = WindowMetrics(
            window_start=100.0,
            window_end=105.0,
            flow_count=12,
            packets=450,
            bytes=350000,
            throughput_bps=560000.0,
            retransmissions=4,
            retrans_rate=0.0089,
            avg_handshake_rtt_ms=21.4,
            avg_dns_response_ms=12.1,
            max_distinct_dst_ports=3,
            anomaly_score=0.12,
            is_anomaly=False,
        )
        self.assertEqual(window.flow_count, 12)
        self.assertFalse(window.is_anomaly)

    def test_to_dataframe_conversion(self) -> None:
        """Verify conversion of dataclass sequences to pandas DataFrames."""
        empty_df = to_dataframe([])
        self.assertTrue(empty_df.empty)

        flows_df = to_dataframe(self.mock_result.flows)
        self.assertIsInstance(flows_df, pd.DataFrame)
        self.assertFalse(flows_df.empty)
        self.assertIn("flow_id", flows_df.columns)
        self.assertIn("retransmissions", flows_df.columns)
        self.assertEqual(len(flows_df), len(self.mock_result.flows))

        windows_df = to_dataframe(self.mock_result.windows)
        self.assertIn("throughput_bps", windows_df.columns)
        self.assertIn("is_anomaly", windows_df.columns)
        self.assertEqual(len(windows_df), len(self.mock_result.windows))

    def test_mock_result_generation(self) -> None:
        """Verify build_mock_result generates expected volume and category coverage."""
        result = self.mock_result
        self.assertIsInstance(result, AnalysisResult)
        self.assertGreaterEqual(len(result.flows), 30, "Should generate ~40 flows")
        self.assertGreaterEqual(len(result.windows), 25, "Should generate ~30 windows")
        self.assertEqual(len(result.findings), 4, "Should generate exactly 4 representative findings")

        # Verify all 4 threat categories are represented
        categories = {f.category for f in result.findings}
        self.assertEqual(
            categories,
            {"FAULT", "ANOMALY", "PORT_SCAN", "ARP_SPOOF"},
            "All 4 finding categories must be present in mock result",
        )

        # Verify ACL recommendations
        self.assertGreaterEqual(len(result.acl_recommendations), 2)
        for acl in result.acl_recommendations:
            self.assertIsInstance(acl, AclRecommendation)
            self.assertTrue(any("permit" in r.lower() for r in acl.rules), "Must have safety permit line")

        # Verify summary dictionary
        self.assertIn("total_packets", result.summary)
        self.assertGreater(result.summary["total_packets"], 0)

    def test_export_html_report(self) -> None:
        """Verify that export_html_report creates a valid, readable HTML document."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_file = pathlib.Path(tmp_dir) / "test_report.html"
            generated_path = export_html_report(self.mock_result, out_file)
            self.assertTrue(generated_path.exists())
            content = generated_path.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", content)
            self.assertIn("NetDoctor", content)
            self.assertIn("FND-2026-001", content)


if __name__ == "__main__":
    unittest.main()
