import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Isolation Forest anomaly timeline, legend, explanation card, and live theming.

Owner: Wahid
"""

from collections.abc import Callable
from typing import Any, Optional
import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from engine.models import AnalysisResult, WindowMetrics
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.data_table import DataTable
from presentation.pages.base_page import BasePage
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_ACCENT_BG,
    COLOR_ACCENT_FG,
    COLOR_BORDER,
    COLOR_DANGER,
    COLOR_DANGER_BG,
    COLOR_DANGER_FG,
    COLOR_MUTED,
    COLOR_SUCCESS_BG,
    COLOR_SUCCESS_FG,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_WARNING,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    color,
    current_mode,
    font_body,
    font_h3,
    font_small,
    style_axes,
    style_figure,
)


class AnomaliesPage(BasePage):
    """View presenting anomaly-score timeline, ML status banner, threshold, and window telemetry."""

    THRESHOLD_SCORE = 0.55
    has_charts: bool = True

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_inspect_window: Optional[Callable[[WindowMetrics, float], None]] = None,
        on_copy_toast: Optional[Callable[[str], None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        on_open_model: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="ML Anomaly Detection",
            description="Unsupervised Isolation Forest decision scores across chronological traffic windows.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No Window Telemetry Yet",
            empty_subtitle="Open a .pcap capture or run Demo Capture to score time windows for statistical anomalies.",
            **kwargs,
        )
        self._on_inspect_window = on_inspect_window
        self._on_open_model = on_open_model
        self._t0: float = 0.0
        self._result: Optional[AnalysisResult] = None
        self._charts_dirty = False
        self._rendered_mode: str = current_mode()
        self._last_chart_size: Optional[tuple[int, int]] = None

        self.content_frame.grid_rowconfigure(0, weight=0)
        self.content_frame.grid_rowconfigure(1, weight=0)
        self.content_frame.grid_rowconfigure(2, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        # 0. ML Status Banner (shown dynamically by ml_status: ok / not_trained / too_short / incompatible)
        self._ml_banner = ctk.CTkFrame(
            self.content_frame,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        self._ml_banner.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_1 + 2))

        banner_pad = ctk.CTkFrame(self._ml_banner, fg_color="transparent", height=1)
        banner_pad.pack(fill="x", padx=SPACE_2, pady=SPACE_1 + 2)
        self._ml_banner_icon = ctk.CTkLabel(
            banner_pad,
            text="",
            image=get_icon("model", color_token="accent_fg", size=(16, 16)),
        )
        self._ml_banner_icon.pack(side="left", padx=(0, SPACE_1))

        banner_txt_col = ctk.CTkFrame(banner_pad, fg_color="transparent", height=1)
        banner_txt_col.pack(side="left", fill="x", expand=True)

        self._ml_banner_lbl = ctk.CTkLabel(
            banner_txt_col,
            text="Awaiting capture telemetry...",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=420,
            height=0,
        )
        self._ml_banner_lbl.pack(fill="x")
        bind_wrap_to_parent(self._ml_banner_lbl, banner_txt_col, padding=12, min_wrap=160)

        self._train_link_btn = HoverButton(
            banner_pad,
            text="Train it from the Model page",
            variant="primary",
            height=30,
            border_spacing=10,
            font=font_small(bold=True),
            command=lambda: self._on_open_model() if self._on_open_model else None,
        )

        # 1. Chart + Explanation Row
        top_row = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        top_row.grid(row=1, column=0, sticky="ew", pady=(0, SPACE_1 + 2))
        top_row.grid_columnconfigure(0, weight=5, uniform="anom_top")
        top_row.grid_columnconfigure(1, weight=2, uniform="anom_top", minsize=220)

        chart_card = Card(top_row, height=205, hover_lift=True)
        chart_card.grid(row=0, column=0, padx=(0, SPACE_2), sticky="nsew")
        chart_card.pack_propagate(False)

        self._fig = Figure(figsize=(6.4, 2.2), dpi=100)
        style_figure(self._fig)
        self._mpl_canvas = FigureCanvasTkAgg(self._fig, master=chart_card)
        self._mpl_canvas.get_tk_widget().pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        info_card = Card(top_row, height=1, hover_lift=True)
        info_card.grid(row=0, column=1, sticky="nsew")

        info_inner = ctk.CTkFrame(info_card, fg_color="transparent", height=1)
        info_inner.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)

        ctk.CTkLabel(
            info_inner,
            text="How Scoring Works",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x")

        explain_lbl = ctk.CTkLabel(
            info_inner,
            text=(
                "RobustScaler + Isolation Forest scores each 5s window by tree path depth. "
                "Higher scores indicate rarer multivariate traffic profiles relative to normal baselines."
            ),
            font=font_small(),
            text_color=COLOR_MUTED,
            justify="left",
            anchor="w",
            wraplength=200,
            height=0,
        )
        explain_lbl.pack(fill="x", pady=(SPACE_XS, SPACE_1 + 2))
        bind_wrap_to_parent(explain_lbl, info_inner, padding=24, min_wrap=140, debounce_ms=80)

        legend_items = (
            (COLOR_ACCENT, "Window Score Series"),
            (COLOR_WARNING, "Calibrated Threshold"),
            (COLOR_DANGER, "Flagged Anomalous Window"),
        )
        for dot_color, label_txt in legend_items:
            row = ctk.CTkFrame(info_inner, fg_color="transparent", height=1)
            row.pack(fill="x", pady=2)
            dot = ctk.CTkFrame(row, width=10, height=10, corner_radius=5, fg_color=dot_color)
            dot.pack(side="left", padx=(0, SPACE_1))
            ctk.CTkLabel(
                row,
                text=label_txt,
                font=font_small(bold=True),
                text_color=COLOR_TEXT,
                anchor="w",
                height=0,
            ).pack(side="left")

        info_card.refresh_hover_bindings()

        self._table = DataTable(
            self.content_frame,
            searchable=True,
            search_placeholder="Filter windows by score, status, or port count...",
            severity_column="status",
            on_row_select=self._handle_row_select,
            on_copy_toast=on_copy_toast,
            columns=[
                ("start", "Window", 100),
                ("flows", "Flows", 70),
                ("packets", "Packets", 85),
                ("throughput", "Throughput (kbps)", 135),
                ("retrans_rate", "Retrans %", 90),
                ("rtt", "Avg RTT (ms)", 100),
                ("ports", "Max Dst Ports", 105),
                ("score", "Anomaly Score", 110),
                ("status", "Status", 95),
            ],
        )
        self._table.grid(row=2, column=0, sticky="nsew")

        self._render_empty_chart()

    def _handle_row_select(self, _row: Any, payload: Any) -> None:
        if isinstance(payload, WindowMetrics) and self._on_inspect_window:
            self._on_inspect_window(payload, self._t0)

    def _render_empty_chart(self) -> None:
        self._rendered_mode = current_mode()
        style_figure(self._fig)
        self._fig.clear()
        ax = self._fig.add_subplot(111)
        style_axes(ax, title="Isolation Forest Score Timeline")
        ax.text(0.5, 0.5, "No window telemetry available", color=color("muted"), ha="center", va="center")
        ax.set_xticks([])
        ax.set_yticks([])
        self._fig.tight_layout(pad=1.0)
        self._mpl_canvas.draw_idle()

    def _update_ml_banner(self, result: AnalysisResult) -> None:
        ml = result.summary.get("ml") or {}
        status = str(ml.get("status", result.summary.get("ml_status", "not_trained")))

        if result.summary.get("is_demo"):
            self._ml_banner.configure(fg_color=COLOR_ACCENT_BG, border_color=COLOR_ACCENT)
            self._ml_banner_lbl.configure(
                text="Demo simulation mode • Showing illustrative pre-scored Isolation Forest series.",
                text_color=COLOR_ACCENT_FG,
            )
            self._train_link_btn.pack_forget()
            return

        if status == "ok":
            thr = float(ml.get("threshold", self.THRESHOLD_SCORE))
            anom_w = int(ml.get("anomalous_windows", 0))
            dedup = int(ml.get("explained_by_rules", 0))
            ver = str(ml.get("model_version", "1.0"))
            extra = f" • {dedup} span(s) already explained by rules" if dedup > 0 else ""
            self._ml_banner.configure(fg_color=COLOR_SUCCESS_BG, border_color=COLOR_SUCCESS_FG)
            self._ml_banner_lbl.configure(
                text=f"Isolation Forest v{ver} active • Threshold: {thr:.4f} • Flagged windows: {anom_w}{extra}",
                text_color=COLOR_SUCCESS_FG,
            )
            self._train_link_btn.pack_forget()
        elif status == "distribution_shift":
            msg = str(
                ml.get(
                    "message",
                    "This capture looks unlike the training data. Anomaly findings are suppressed. "
                    "Add this network's normal captures to data/dataset/external_normal and retrain.",
                )
            )
            raw_w = int(ml.get("raw_flagged_windows", 0))
            tot_w = int(ml.get("total_windows", len(result.windows)))
            self._ml_banner.configure(fg_color=COLOR_WARNING_BG, border_color=COLOR_WARNING)
            self._ml_banner_lbl.configure(
                text=f"Distribution shift ({raw_w}/{tot_w} raw windows flagged) • {msg}",
                text_color=COLOR_WARNING_FG,
            )
            self._train_link_btn.configure(text="Open Model page")
            if self._on_open_model is not None:
                self._train_link_btn.pack(side="right", padx=(SPACE_1, 0))
        elif status == "too_short":
            self._ml_banner.configure(fg_color=COLOR_SURFACE_ALT, border_color=COLOR_BORDER)
            self._ml_banner_lbl.configure(
                text="Capture too short (< 3 windows) for ML anomaly scoring — heuristic rules still ran.",
                text_color=COLOR_MUTED,
            )
            self._train_link_btn.pack_forget()
        elif status == "incompatible_model":
            self._ml_banner.configure(fg_color=COLOR_DANGER_BG, border_color=COLOR_DANGER_FG)
            self._ml_banner_lbl.configure(
                text="Saved ML model schema is incompatible — retrain to restore anomaly scoring.",
                text_color=COLOR_DANGER_FG,
            )
            self._train_link_btn.configure(text="Train it from the Model page")
            if self._on_open_model is not None:
                self._train_link_btn.pack(side="right", padx=(SPACE_1, 0))
        else:  # not_trained
            self._ml_banner.configure(fg_color=COLOR_WARNING_BG, border_color=COLOR_WARNING_FG)
            self._ml_banner_lbl.configure(
                text="ML detector is not trained yet — only deterministic fault and security rules ran.",
                text_color=COLOR_WARNING_FG,
            )
            self._train_link_btn.configure(text="Train it from the Model page")
            if self._on_open_model is not None:
                self._train_link_btn.pack(side="right", padx=(SPACE_1, 0))

    def _render_chart(self, result: AnalysisResult) -> None:
        windows = result.windows
        if not windows:
            self._render_empty_chart()
            return
        self._rendered_mode = current_mode()

        self._t0 = windows[0].window_start
        xs = [w.window_start - self._t0 for w in windows]
        has_scores = any(w.anomaly_score is not None for w in windows)
        scores = [float(w.anomaly_score) if w.anomaly_score is not None else 0.0 for w in windows]

        ml = result.summary.get("ml") or {}
        if ml.get("threshold") is not None:
            thr = float(ml["threshold"])
        elif has_scores and min(scores) < 0.0 and max(scores) <= 0.5:
            thr = -0.35
        else:
            thr = self.THRESHOLD_SCORE

        style_figure(self._fig)
        self._fig.clear()
        ax = self._fig.add_subplot(111)
        style_axes(ax, title="Anomaly Score Timeline (Isolation Forest)", xlabel="Capture Time (s)", ylabel="Score")

        danger_bg = color("danger_bg")
        warning_hex = color("warning")
        accent_hex = color("accent")
        danger_hex = color("danger")
        muted_hex = color("muted")

        if not has_scores:
            ax.text(0.5, 0.5, "No ML scores available (model not trained or capture < 3 windows)", color=muted_hex, ha="center", va="center", transform=ax.transAxes, fontsize=9)
            ax.set_xticks([])
            ax.set_yticks([])
            self._fig.tight_layout(pad=1.0)
            self._mpl_canvas.draw_idle()
            return

        for x, w in zip(xs, windows):
            if w.is_anomaly:
                ax.axvspan(x, x + (w.window_end - w.window_start), color=danger_bg, alpha=0.75, zorder=1)

        ax.axhline(thr, color=warning_hex, linestyle="--", linewidth=1.4, zorder=2, label=f"Threshold ({thr:.3f})")
        ax.plot(xs, scores, color=accent_hex, linewidth=1.8, marker="o", markersize=3.5, zorder=3)

        anom_x = [x for x, w in zip(xs, windows) if w.is_anomaly]
        anom_y = [s for s, w in zip(scores, windows) if w.is_anomaly]
        if anom_x:
            ax.scatter(anom_x, anom_y, color=danger_hex, s=42, zorder=4)

        all_y = scores + [thr]
        y_min = min(all_y)
        y_max = max(all_y)
        pad = max(0.05, (y_max - y_min) * 0.15)
        ax.set_ylim(y_min - pad, y_max + pad)
        self._fig.tight_layout(pad=1.0)
        self._mpl_canvas.draw_idle()

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        self._result = result
        self._update_ml_banner(result)
        self._render_chart(result)
        windows = result.windows
        if not windows:
            self._table.set_rows([])
            return

        rows = [
            (
                f"+{w.window_start - self._t0:.1f}s",
                w.flow_count,
                f"{w.packets:,}",
                f"{w.throughput_bps / 1000.0:,.1f}",
                f"{w.retrans_rate * 100:.1f}%",
                f"{w.avg_handshake_rtt_ms:.1f}" if w.avg_handshake_rtt_ms is not None else "-",
                w.max_distinct_dst_ports,
                f"{w.anomaly_score:+.3f}" if w.anomaly_score is not None else "N/A",
                "HIGH" if w.is_anomaly else "LOW",
            )
            for w in windows
        ]
        self._table.set_rows(rows, payloads=windows)

    def on_show(self) -> None:
        super().on_show()
        if self._charts_dirty:
            self.after(1, self._flush_dirty_charts)

    def _flush_dirty_charts(self) -> None:
        if not self._charts_dirty or not self.winfo_exists():
            return
        self._charts_dirty = False
        if self._rendered_mode != current_mode():
            if self._result is not None:
                self._render_chart(self._result)
            else:
                self._render_empty_chart()

    def on_theme_change(self) -> None:
        super().on_theme_change()
        self._charts_dirty = True
        if self._is_active_page:
            self.after(1, self._flush_dirty_charts)

    def on_resize(self) -> None:
        if not self._is_active_page:
            return
        w_widget = self._mpl_canvas.get_tk_widget()
        cur = (w_widget.winfo_width(), w_widget.winfo_height())
        if self._last_chart_size is not None:
            if abs(cur[0] - self._last_chart_size[0]) < 8 and abs(cur[1] - self._last_chart_size[1]) < 8:
                return
        self._last_chart_size = cur
        try:
            self._fig.tight_layout(pad=1.0)
            self._mpl_canvas.draw_idle()
        except Exception:
            pass
