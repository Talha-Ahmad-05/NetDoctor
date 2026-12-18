import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Executive dashboard with verdict banner, count-up KPIs, Matplotlib charts, and findings.

Owner: Talha
"""

from collections.abc import Callable
import tkinter as tk
from typing import Any, Optional
import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
from PIL import ImageTk

from engine.models import AnalysisResult, Finding
from presentation.assets import bucket_size, get_background, get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.data_table import DataTable
from presentation.components.stat_card import StatCard
from presentation.pages.base_page import BasePage
from presentation.theme import (
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_WARNING,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    RADIUS_CARD,
    SEVERITY_TOKEN_MAP,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    color,
    current_mode,
    font_h2,
    font_h3,
    font_small,
    style_axes,
    style_figure,
    token,
)


class DashboardPage(BasePage):
    """Primary overview page with verdict banner, KPIs, 3 Matplotlib charts, and findings."""

    has_charts: bool = True

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_inspect_finding: Optional[Callable[[Finding], None]] = None,
        on_copy_toast: Optional[Callable[[str], None]] = None,
        on_navigate: Optional[Callable[[str], None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="Executive Dashboard",
            description="Network telemetry overview, anomaly distributions, and prioritized findings.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No Capture Analyzed Yet",
            empty_subtitle="Open a .pcap file or run Demo Capture to inspect the security verdict, KPIs, and traffic charts.",
            **kwargs,
        )
        self._on_inspect_finding = on_inspect_finding
        self._on_navigate = on_navigate
        self._result: Optional[AnalysisResult] = None
        self._pending_count_up = False
        self._charts_dirty = False
        self._rendered_mode: str = current_mode()
        self._last_chart_sizes: dict[str, tuple[int, int]] = {}
        self._banner_bg_photo: Optional[ImageTk.PhotoImage] = None
        self._last_banner_bg_key: Optional[tuple[int, int, str]] = None

        self.content_frame.grid_rowconfigure(0, weight=0)
        self.content_frame.grid_rowconfigure(1, weight=0)
        self.content_frame.grid_rowconfigure(2, weight=0)
        self.content_frame.grid_rowconfigure(3, weight=0)
        self.content_frame.grid_rowconfigure(4, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        # ---------------------------------------------------------------------
        # 0. Verdict Hero Banner (2px severity border + soft background image)
        # ---------------------------------------------------------------------
        self._verdict_card = ctk.CTkFrame(
            self.content_frame,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=2,
            corner_radius=RADIUS_CARD,
            height=1,
        )
        self._verdict_card.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_1 + 4))

        self._banner_bg_label = tk.Label(
            self._verdict_card,
            bg=color("surface"),
            borderwidth=0,
            highlightthickness=0,
        )
        self._banner_bg_label.place(x=4, y=4, relwidth=1.0, relheight=1.0, width=-8, height=-8)

        banner_inner = ctk.CTkFrame(self._verdict_card, fg_color="transparent", height=1)
        banner_inner.pack(fill="x", padx=SPACE_2, pady=SPACE_1 + 4)
        banner_inner.grid_columnconfigure(0, weight=1)
        banner_inner.grid_columnconfigure(1, weight=0)

        banner_left = ctk.CTkFrame(banner_inner, fg_color="transparent", height=1)
        banner_left.grid(row=0, column=0, sticky="nsew", padx=(0, SPACE_2))

        self._verdict_title_lbl = ctk.CTkLabel(
            banner_left,
            text="AWAITING CAPTURE",
            font=font_h2(),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            wraplength=320,
            height=0,
        )
        self._verdict_title_lbl.pack(fill="x")
        bind_wrap_to_parent(self._verdict_title_lbl, banner_left, padding=16, min_wrap=160)

        self._verdict_sub_lbl = ctk.CTkLabel(
            banner_left,
            text="Open a .pcap file or run Demo Capture to generate a security verdict",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=320,
            height=0,
        )
        self._verdict_sub_lbl.pack(fill="x", pady=(2, 0))
        bind_wrap_to_parent(self._verdict_sub_lbl, banner_left, padding=16, min_wrap=160)

        # Right side: Three outcome pills (Port Scan / ARP Spoof / Anomaly)
        pills_row = ctk.CTkFrame(banner_inner, fg_color="transparent", height=1)
        pills_row.grid(row=0, column=1, sticky="e")

        self._outcome_pills: dict[str, tuple[ctk.CTkFrame, ctk.CTkLabel]] = {}
        for key, label in (
            ("PORT_SCAN", "Port Scan: 0"),
            ("ARP_SPOOF", "ARP Spoof: 0"),
            ("ANOMALY", "Anomaly: 0"),
            ("ML_STATUS", "ML: Not Loaded"),
        ):
            pill = ctk.CTkFrame(
                pills_row,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BADGE,
                height=1,
            )
            pill.pack(side="left", padx=(SPACE_1, 0))
            lbl = ctk.CTkLabel(
                pill,
                text=label,
                font=font_small(bold=True),
                text_color=COLOR_MUTED,
                height=0,
                padx=SPACE_1 + 2,
                pady=SPACE_XS + 1,
            )
            lbl.pack()
            self._outcome_pills[key] = (pill, lbl)

        self._verdict_card.bind("<Configure>", lambda _e: self._request_banner_bg(), add=True)

        # ---------------------------------------------------------------------
        # 0b. Distribution Shift Guard Banner (hidden unless distribution_shift)
        # ---------------------------------------------------------------------
        self._shift_banner = ctk.CTkFrame(
            self.content_frame,
            fg_color=COLOR_WARNING_BG,
            border_color=COLOR_WARNING,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        shift_pad = ctk.CTkFrame(self._shift_banner, fg_color="transparent", height=1)
        shift_pad.pack(fill="x", padx=SPACE_2, pady=SPACE_1 + 2)
        ctk.CTkLabel(
            shift_pad,
            text="",
            image=get_icon("warning", color_token="warning_fg", size=(16, 16)),
        ).pack(side="left", padx=(0, SPACE_1))

        shift_txt_col = ctk.CTkFrame(shift_pad, fg_color="transparent", height=1)
        shift_txt_col.pack(side="left", fill="x", expand=True)
        self._shift_banner_lbl = ctk.CTkLabel(
            shift_txt_col,
            text="",
            font=font_small(bold=True),
            text_color=COLOR_WARNING_FG,
            anchor="w",
            justify="left",
            wraplength=420,
            height=0,
        )
        self._shift_banner_lbl.pack(fill="x")
        bind_wrap_to_parent(self._shift_banner_lbl, shift_txt_col, padding=12, min_wrap=160)

        self._shift_model_btn = HoverButton(
            shift_pad,
            text="Open Model page",
            variant="secondary",
            height=30,
            border_spacing=10,
            font=font_small(bold=True),
            command=lambda: self._jump("model"),
        )
        self._shift_model_btn.pack(side="right", padx=(SPACE_1, 0))
        self._shift_banner.grid(row=1, column=0, sticky="ew", pady=(0, SPACE_1 + 4))
        self._shift_banner.grid_remove()

        # ---------------------------------------------------------------------
        # 1. KPI Stat Cards Row
        # ---------------------------------------------------------------------
        kpi_row = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        kpi_row.grid(row=2, column=0, sticky="ew", pady=(0, SPACE_1 + 4))
        for i in range(4):
            kpi_row.grid_columnconfigure(i, weight=1, uniform="dash_kpi")

        self.card_packets = StatCard(
            kpi_row,
            title="Packets",
            initial_value="0",
            subtitle="Awaiting capture",
            accent_token="accent_fg",
            badge_bg_token="accent_bg",
            icon_name="dashboard",
        )
        self.card_packets.grid(row=0, column=0, padx=(0, SPACE_1), sticky="nsew")

        self.card_flows = StatCard(
            kpi_row,
            title="Flows",
            initial_value="0",
            subtitle="Bidirectional 5-tuples",
            accent_token="success_fg",
            badge_bg_token="success_bg",
            icon_name="connections",
            on_click=lambda: self._jump("connections"),
        )
        self.card_flows.grid(row=0, column=1, padx=SPACE_1, sticky="nsew")

        self.card_anomalies = StatCard(
            kpi_row,
            title="Anomalous windows",
            initial_value="0",
            subtitle="0 of 0 windows flagged",
            accent_token="violet_fg",
            badge_bg_token="violet_bg",
            icon_name="anomalies",
            on_click=lambda: self._jump("anomalies"),
        )
        self.card_anomalies.grid(row=0, column=2, padx=SPACE_1, sticky="nsew")

        self.card_findings = StatCard(
            kpi_row,
            title="Security Findings",
            initial_value="0",
            subtitle="Prioritized incidents",
            accent_token="danger_fg",
            badge_bg_token="danger_bg",
            icon_name="security",
            on_click=lambda: self._jump("security"),
        )
        self.card_findings.grid(row=0, column=3, padx=(SPACE_1, 0), sticky="nsew")

        # ---------------------------------------------------------------------
        # 2. Three Matplotlib Charts Row (Figure + FigureCanvasTkAgg)
        # ---------------------------------------------------------------------
        charts_row = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        charts_row.grid(row=3, column=0, sticky="ew", pady=(0, SPACE_1 + 4))
        charts_row.grid_columnconfigure(0, weight=4, uniform="dash_charts")
        charts_row.grid_columnconfigure(1, weight=4, uniform="dash_charts")
        charts_row.grid_columnconfigure(2, weight=3, uniform="dash_charts")

        self._chart_tp_card = Card(charts_row, height=192, hover_lift=True)
        self._chart_tp_card.grid(row=0, column=0, padx=(0, SPACE_1), sticky="nsew")
        self._chart_tp_card.pack_propagate(False)

        self._chart_rtt_card = Card(charts_row, height=192, hover_lift=True)
        self._chart_rtt_card.grid(row=0, column=1, padx=SPACE_1, sticky="nsew")
        self._chart_rtt_card.pack_propagate(False)

        self._chart_sev_card = Card(charts_row, height=192, hover_lift=True)
        self._chart_sev_card.grid(row=0, column=2, padx=(SPACE_1, 0), sticky="nsew")
        self._chart_sev_card.pack_propagate(False)

        self._fig_tp = Figure(figsize=(4.0, 1.85), dpi=100)
        style_figure(self._fig_tp)
        self._canvas_tp = FigureCanvasTkAgg(self._fig_tp, master=self._chart_tp_card)
        self._canvas_tp.get_tk_widget().pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        self._fig_rtt = Figure(figsize=(4.0, 1.85), dpi=100)
        style_figure(self._fig_rtt)
        self._canvas_rtt = FigureCanvasTkAgg(self._fig_rtt, master=self._chart_rtt_card)
        self._canvas_rtt.get_tk_widget().pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        self._fig_sev = Figure(figsize=(3.0, 1.85), dpi=100)
        style_figure(self._fig_sev)
        self._canvas_sev = FigureCanvasTkAgg(self._fig_sev, master=self._chart_sev_card)
        self._canvas_sev.get_tk_widget().pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        # ---------------------------------------------------------------------
        # 3. Recent Findings List
        # ---------------------------------------------------------------------
        findings_section = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        findings_section.grid(row=4, column=0, sticky="nsew")
        findings_section.grid_rowconfigure(1, weight=1)
        findings_section.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            findings_section,
            text="Recent Findings",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).grid(row=0, column=0, sticky="w", pady=(0, SPACE_XS))

        self._table = DataTable(
            findings_section,
            searchable=False,
            severity_column="severity",
            on_row_select=self._handle_row_select,
            on_copy_toast=on_copy_toast,
            columns=[
                ("id", "Finding ID", 120),
                ("category", "Category", 120),
                ("severity", "Severity", 95),
                ("confidence", "Confidence", 95),
                ("source_ip", "Source IP", 130),
                ("explanation", "Plain-Language Diagnostic", 460),
            ],
        )
        self._table.grid(row=1, column=0, sticky="nsew")

        self._render_empty_charts()

    def _jump(self, page_key: str) -> None:
        if self._on_navigate:
            self._on_navigate(page_key)

    def _handle_row_select(self, _row: Any, payload: Any) -> None:
        if isinstance(payload, Finding) and self._on_inspect_finding:
            self._on_inspect_finding(payload)

    def _request_banner_bg(self) -> None:
        if not self.winfo_exists() or not self._is_active_page:
            return
        w = max(480, self._verdict_card.winfo_width())
        h = max(80, self._verdict_card.winfo_height())
        mode = current_mode()
        bw, bh = bucket_size((w, h))
        key = (bw, bh, mode)
        if key == self._last_banner_bg_key and self._banner_bg_photo is not None:
            return
        self._last_banner_bg_key = key

        photo = get_background(
            (bw, bh),
            mode=mode,
            host=self,
            on_ready=lambda p, k=key: self._apply_banner_bg(p, k),
        )
        if photo is not None:
            self._apply_banner_bg(photo, key)

    def _apply_banner_bg(self, photo: ImageTk.PhotoImage, key: tuple[int, int, str]) -> None:
        if key != self._last_banner_bg_key or not self.winfo_exists() or not self._banner_bg_label.winfo_exists():
            return
        self._banner_bg_photo = photo
        self._banner_bg_label.configure(image=photo)
        self._banner_bg_label.lower()

    def _update_verdict_banner(self, result: AnalysisResult) -> None:
        """Format verdict banner purely from max severity and category counts in result."""
        severities = {f.severity.upper() for f in result.findings}
        if "HIGH" in severities:
            verdict_text = "ATTENTION NEEDED"
            sev_tok = "danger"
        elif "MEDIUM" in severities:
            verdict_text = "REVIEW RECOMMENDED"
            sev_tok = "warning"
        else:
            verdict_text = "ALL CLEAR"
            sev_tok = "success"

        high_cnt = sum(1 for f in result.findings if f.severity.upper() == "HIGH")
        self._verdict_card.configure(border_color=token(sev_tok))
        self._verdict_title_lbl.configure(text=verdict_text, text_color=token(f"{sev_tok}_fg"))
        self._verdict_sub_lbl.configure(
            text=f"{len(result.findings)} findings  ·  {high_cnt} high  ·  {result.packets_total:,} packets"
        )

        counts = {
            "PORT_SCAN": sum(1 for f in result.findings if f.category == "PORT_SCAN"),
            "ARP_SPOOF": sum(1 for f in result.findings if f.category == "ARP_SPOOF"),
            "ANOMALY": sum(1 for f in result.findings if f.category == "ANOMALY"),
        }
        labels_map = {"PORT_SCAN": "Port Scan", "ARP_SPOOF": "ARP Spoof", "ANOMALY": "Anomaly"}
        tok_map = {"PORT_SCAN": "danger", "ARP_SPOOF": "warning", "ANOMALY": "violet"}

        for cat in ("PORT_SCAN", "ARP_SPOOF", "ANOMALY"):
            pill, lbl = self._outcome_pills[cat]
            cnt = counts[cat]
            lbl.configure(text=f"{labels_map[cat]}: {cnt}")
            if cnt > 0:
                t_name = tok_map[cat]
                pill.configure(fg_color=token(f"{t_name}_bg"), border_color=token(t_name))
                lbl.configure(text_color=token(f"{t_name}_fg"))
            else:
                pill.configure(fg_color=COLOR_SURFACE_ALT, border_color=COLOR_BORDER)
                lbl.configure(text_color=COLOR_MUTED)

        # ML status chip in verdict banner + Distribution Shift guard banner
        ml_pill, ml_lbl = self._outcome_pills["ML_STATUS"]
        ml_meta = result.summary.get("ml") or {}
        ml_st = str(ml_meta.get("status", result.summary.get("ml_status", "not_trained")))
        if result.summary.get("is_demo"):
            ml_txt, ml_tok = "ML: Demo", "accent"
        elif ml_st == "ok":
            ml_txt, ml_tok = "ML: Active", "success"
        elif ml_st == "distribution_shift":
            ml_txt, ml_tok = "ML: Shift", "warning"
        elif ml_st == "too_short":
            ml_txt, ml_tok = "ML: Too Short", "accent"
        elif ml_st == "incompatible_model":
            ml_txt, ml_tok = "ML: Incompatible", "danger"
        else:
            ml_txt, ml_tok = "ML: Not Trained", "warning"
        ml_pill.configure(fg_color=token(f"{ml_tok}_bg"), border_color=token(ml_tok))
        ml_lbl.configure(text=ml_txt, text_color=token(f"{ml_tok}_fg"))

        if not result.summary.get("is_demo") and ml_st == "distribution_shift":
            msg = str(
                ml_meta.get(
                    "message",
                    "This capture looks unlike the training data. Anomaly findings are suppressed. "
                    "Add this network's normal captures to data/dataset/external_normal and retrain.",
                )
            )
            self._shift_banner_lbl.configure(text=msg)
            self._shift_banner.grid(row=1, column=0, sticky="ew", pady=(0, SPACE_1 + 4))
        else:
            self._shift_banner.grid_remove()

    def on_show(self) -> None:
        super().on_show()
        self.after(1, self._request_banner_bg)
        if self._charts_dirty:
            self.after(1, self._flush_dirty_charts)
        if self._pending_count_up and self._result is not None:
            self._pending_count_up = False
            self._run_kpi_count_ups(self._result)

    def _flush_dirty_charts(self) -> None:
        if not self._charts_dirty or not self.winfo_exists():
            return
        self._charts_dirty = False
        if self._rendered_mode != current_mode():
            if self._result is not None:
                self._render_charts(self._result)
            else:
                self._render_empty_charts()

    def _run_kpi_count_ups(self, result: AnalysisResult) -> None:
        anom_count = sum(1 for w in result.windows if w.is_anomaly)
        total_wins = len(result.windows)
        high_count = sum(1 for f in result.findings if f.severity == "HIGH")
        duration = result.summary.get("duration_seconds", result.summary.get("duration_s", 0))

        ml_meta = result.summary.get("ml") or {}
        ml_st = str(ml_meta.get("status", result.summary.get("ml_status", "")))
        if not result.summary.get("is_demo") and ml_st == "distribution_shift":
            anom_sub = "suppressed: distribution shift"
        else:
            anom_sub = f"{anom_count} of {total_wins} windows flagged"

        self.card_packets.animate_value(
            result.packets_total,
            fmt="{:,}",
            subtitle=f"{duration}s capture duration",
        )
        self.card_flows.animate_value(
            len(result.flows),
            fmt="{:,}",
            subtitle="Active conversations",
        )
        self.card_anomalies.animate_value(
            anom_count,
            fmt="{:,}",
            subtitle=anom_sub,
        )
        self.card_findings.animate_value(
            len(result.findings),
            fmt="{:,}",
            subtitle=f"{high_count} high severity",
        )

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        self._result = result
        self._pending_count_up = True

        self._update_verdict_banner(result)
        self._render_charts(result)

        rows = [
            (
                f.finding_id,
                f.category,
                f.severity,
                f"{f.confidence * 100:.0f}%",
                "—" if (not f.source_ip or f.source_ip in ("capture-window", "n/a")) else f.source_ip,
                f.explanation,
            )
            for f in result.findings
        ]
        self._table.set_rows(rows, payloads=result.findings)

        if self._is_active_page:
            self._pending_count_up = False
            self._run_kpi_count_ups(result)

    def _render_empty_charts(self) -> None:
        self._rendered_mode = current_mode()
        muted_hex = color("muted")
        for fig, canvas, title in (
            (self._fig_tp, self._canvas_tp, "Throughput (kbps)"),
            (self._fig_rtt, self._canvas_rtt, "Retransmissions & RTT"),
            (self._fig_sev, self._canvas_sev, "Severity Breakdown"),
        ):
            style_figure(fig)
            fig.clear()
            ax = fig.add_subplot(111)
            style_axes(ax, title=title)
            ax.text(0.5, 0.5, "No capture loaded", color=muted_hex, ha="center", va="center", fontsize=9)
            ax.set_xticks([])
            ax.set_yticks([])
            fig.tight_layout(pad=0.9)
            canvas.draw_idle()

    def _render_charts(self, result: AnalysisResult) -> None:
        windows = result.windows
        if not windows:
            self._render_empty_charts()
            return
        self._rendered_mode = current_mode()

        t0 = windows[0].window_start
        xs = [w.window_start - t0 for w in windows]
        tp_kbps = [w.throughput_bps / 1000.0 for w in windows]
        rtts = [w.avg_handshake_rtt_ms for w in windows]
        retrans_pct = [w.retrans_rate * 100.0 for w in windows]

        accent_hex = color("accent")
        fill_hex = color("chart_fill")
        danger_hex = color("danger")
        violet_hex = color("violet")
        warning_hex = color("warning")
        surface_hex = color("surface")
        text_hex = color("text")
        muted_hex = color("muted")

        # 1. Throughput Line Chart
        style_figure(self._fig_tp)
        self._fig_tp.clear()
        ax1 = self._fig_tp.add_subplot(111)
        style_axes(ax1, title="Throughput Over Time", xlabel="Elapsed (s)", ylabel="kbps")
        ax1.plot(xs, tp_kbps, color=accent_hex, linewidth=1.8, zorder=3)
        ax1.fill_between(xs, tp_kbps, color=fill_hex, alpha=0.55, zorder=2)
        anom_x = [x for x, w in zip(xs, windows) if w.is_anomaly]
        anom_y = [y for y, w in zip(tp_kbps, windows) if w.is_anomaly]
        if anom_x:
            ax1.scatter(anom_x, anom_y, color=danger_hex, s=26, zorder=4, label="Anomaly")
        self._fig_tp.tight_layout(pad=0.9)
        self._canvas_tp.draw_idle()

        # 2. Retransmission & RTT Chart
        style_figure(self._fig_rtt)
        self._fig_rtt.clear()
        ax2 = self._fig_rtt.add_subplot(111)
        style_axes(ax2, title="Handshake RTT & Retransmissions", xlabel="Elapsed (s)", ylabel="RTT (ms)")
        ax2.plot(xs, rtts, color=violet_hex, linewidth=1.7, label="RTT (ms)")
        valid_rtts = [float(v) for v in rtts if v is not None]
        max_rtt = max(valid_rtts) if valid_rtts else 0.0
        ax2.set_ylim(0.0, max(10.0, max_rtt * 1.15))
        ax2_r = ax2.twinx()
        ax2_r.bar(xs, retrans_pct, width=3.2, color=warning_hex, alpha=0.35, label="Retrans %")
        max_retrans = max((float(v) for v in retrans_pct), default=0.0)
        ax2_r.set_ylim(0.0, max(1.0, max_retrans * 1.2))
        ax2_r.spines["top"].set_visible(False)
        ax2_r.spines["left"].set_visible(False)
        ax2_r.spines["bottom"].set_visible(False)
        ax2_r.spines["right"].set_color(surface_hex)
        ax2_r.tick_params(axis="y", colors=warning_hex, labelsize=8, length=2)
        ax2_r.set_ylabel("Retrans %", color=warning_hex, fontsize=8)
        self._fig_rtt.tight_layout(pad=0.9)
        self._canvas_rtt.draw_idle()

        # 3. Severity Donut Chart
        style_figure(self._fig_sev)
        self._fig_sev.clear()
        ax3 = self._fig_sev.add_subplot(111)
        style_axes(ax3, title="Findings by Severity", show_grid=False)
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in result.findings:
            sev = f.severity.upper()
            if sev in counts:
                counts[sev] += 1

        labels = [k for k, v in counts.items() if v > 0]
        vals = [counts[k] for k in labels]
        colors = [color(SEVERITY_TOKEN_MAP[k]) for k in labels]

        if vals:
            wedges, _ = ax3.pie(
                vals,
                colors=colors,
                startangle=90,
                wedgeprops={"width": 0.36, "edgecolor": surface_hex, "linewidth": 2},
            )
            ax3.text(
                0,
                0,
                f"{sum(vals)}\nTotal",
                ha="center",
                va="center",
                color=text_hex,
                fontsize=10,
                fontweight="bold",
            )
            ax3.legend(
                wedges,
                [f"{lbl} ({val})" for lbl, val in zip(labels, vals)],
                loc="lower center",
                bbox_to_anchor=(0.5, -0.14),
                ncol=len(labels),
                frameon=False,
                fontsize=8,
                labelcolor=muted_hex,
            )
        else:
            ax3.text(0.5, 0.5, "No findings", color=muted_hex, ha="center", va="center")
            ax3.set_xticks([])
            ax3.set_yticks([])

        self._fig_sev.tight_layout(pad=0.8)
        self._canvas_sev.draw_idle()

    def on_theme_change(self) -> None:
        super().on_theme_change()
        if self._banner_bg_label.winfo_exists():
            self._banner_bg_label.configure(bg=color("surface"))
        self._last_banner_bg_key = None
        self._charts_dirty = True
        if self._is_active_page:
            self.after(1, self._request_banner_bg)
            self.after(1, self._flush_dirty_charts)

    def on_resize(self) -> None:
        if not self._is_active_page:
            return
        self._request_banner_bg()
        for key, fig, canvas in (
            ("tp", self._fig_tp, self._canvas_tp),
            ("rtt", self._fig_rtt, self._canvas_rtt),
            ("sev", self._fig_sev, self._canvas_sev),
        ):
            w_widget = canvas.get_tk_widget()
            cur = (w_widget.winfo_width(), w_widget.winfo_height())
            prev = self._last_chart_sizes.get(key)
            if prev is not None and abs(cur[0] - prev[0]) < 8 and abs(cur[1] - prev[1]) < 8:
                continue
            self._last_chart_sizes[key] = cur
            try:
                fig.tight_layout(pad=0.9)
                canvas.draw_idle()
            except Exception:
                pass
