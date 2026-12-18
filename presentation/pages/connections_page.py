import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Connections and 5-tuple flow explorer with search, sort, and detail drawer integration.

Owner: Talha
"""

from collections.abc import Callable
from typing import Any, Optional
import customtkinter as ctk

from engine.models import AnalysisResult, Flow
from presentation.components.data_table import DataTable
from presentation.components.stat_card import StatCard
from presentation.pages.base_page import BasePage
from presentation.theme import SPACE_1, SPACE_2


class ConnectionsPage(BasePage):
    """View presenting reconstructed 5-tuple conversations and flow performance metrics."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_inspect_flow: Optional[Callable[[Flow], None]] = None,
        on_copy_toast: Optional[Callable[[str], None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="Connections & Flows",
            description="Searchable and sortable 5-tuple conversations. Click any row to inspect metrics.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No Conversations Loaded",
            empty_subtitle="Open a .pcap capture or run Demo Capture to explore bidirectional 5-tuple flows.",
            **kwargs,
        )
        self._on_inspect_flow = on_inspect_flow

        self.content_frame.grid_rowconfigure(0, weight=0)
        self.content_frame.grid_rowconfigure(1, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        cards_grid = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        cards_grid.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_2))
        for i in range(3):
            cards_grid.grid_columnconfigure(i, weight=1, uniform="conn_cards")

        self.card_flows = StatCard(
            cards_grid,
            title="Total Conversations",
            initial_value="0",
            subtitle="Unique 5-tuples",
            accent_token="accent_fg",
            badge_bg_token="accent_bg",
            icon_name="connections",
        )
        self.card_flows.grid(row=0, column=0, padx=(0, SPACE_1), sticky="nsew")

        self.card_retrans = StatCard(
            cards_grid,
            title="TCP Retransmissions",
            initial_value="0",
            subtitle="Duplicate segments",
            accent_token="warning_fg",
            badge_bg_token="warning_bg",
            icon_name="warning",
        )
        self.card_retrans.grid(row=0, column=1, padx=SPACE_1, sticky="nsew")

        self.card_avg_rtt = StatCard(
            cards_grid,
            title="Mean Handshake RTT",
            initial_value="0.0 ms",
            subtitle="SYN to SYN-ACK latency",
            accent_token="success_fg",
            badge_bg_token="success_bg",
            icon_name="anomalies",
        )
        self.card_avg_rtt.grid(row=0, column=2, padx=(SPACE_1, 0), sticky="nsew")

        self._table = DataTable(
            self.content_frame,
            searchable=True,
            search_placeholder="Search by IP, port, or protocol...",
            on_row_select=self._handle_row_select,
            on_copy_toast=on_copy_toast,
            columns=[
                ("flow_id", "Flow ID", 240),
                ("proto", "Proto", 65),
                ("src", "Source", 165),
                ("dst", "Destination", 165),
                ("duration", "Duration", 85),
                ("packets", "Packets", 80),
                ("bytes", "Bytes", 95),
                ("retrans", "Retrans", 75),
                ("rtt", "RTT (ms)", 85),
            ],
        )
        self._table.grid(row=1, column=0, sticky="nsew")

    def _handle_row_select(self, _row: Any, payload: Any) -> None:
        if isinstance(payload, Flow) and self._on_inspect_flow:
            self._on_inspect_flow(payload)

    def select_first_row(self) -> bool:
        return self._table.select_first_row()

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        total_retrans = sum(f.retransmissions for f in result.flows)
        rtt_vals = [f.handshake_rtt_ms for f in result.flows if f.handshake_rtt_ms is not None]
        mean_rtt = sum(rtt_vals) / len(rtt_vals) if rtt_vals else 0.0

        self.card_flows.update_value(f"{len(result.flows):,}")
        self.card_retrans.update_value(f"{total_retrans:,}")
        self.card_avg_rtt.update_value(f"{mean_rtt:.1f} ms")

        rows = [
            (
                f.flow_id,
                f.proto,
                f"{f.src_ip}:{f.src_port}",
                f"{f.dst_ip}:{f.dst_port}",
                f"{max(0.0, f.end_ts - f.start_ts):.2f}s",
                f"{f.packets:,}",
                f"{f.bytes:,}",
                f.retransmissions,
                f"{f.handshake_rtt_ms:.1f}" if f.handshake_rtt_ms is not None else "-",
            )
            for f in result.flows
        ]
        self._table.set_rows(rows, payloads=result.flows)
