import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""ML Model Inspector, themed evaluation charts, dataset breakdown, and Retrain trigger.

Owner: Wahid
"""

from collections.abc import Callable
import os
import subprocess
from typing import Any, Optional
import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import numpy as np

import config
from engine.models import AnalysisResult
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.data_table import DataTable
from presentation.components.scroll_frame import ScrollFrame
from presentation.pages.base_page import BasePage
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_ACCENT_BG,
    COLOR_ACCENT_FG,
    COLOR_BG,
    COLOR_BORDER,
    COLOR_DANGER_BG,
    COLOR_DANGER_FG,
    COLOR_MUTED,
    COLOR_SUCCESS_BG,
    COLOR_SUCCESS_FG,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    DARK_PALETTE,
    LIGHT_PALETTE,
    RADIUS_BADGE,
    RADIUS_CARD,
    SPACE_1,
    SPACE_2,
    SPACE_3,
    SPACE_XS,
    bind_wrap_to_parent,
    color,
    current_mode,
    font_body,
    font_h2,
    font_h3,
    font_kpi,
    font_mono,
    font_small,
    style_axes,
    style_figure,
)
from service.training_service import load_summary

HOW_IT_WORKS_STEPS: tuple[str, ...] = (
    "1. Stream-parse PCAP/PCAPNG packets via PcapReader into normalized records (bounded memory).",
    "2. Aggregate packets into bidirectional flows and 5-second tumbling telemetry windows.",
    "3. Extract 11 finite window features with training-only median imputation for missing RTT/DNS.",
    "4. Fit RobustScaler + IsolationForest (300 trees) strictly on normal-only training windows.",
    "5. Calibrate anomaly threshold on separate validation normal windows targeting 2% FPR.",
    "6. Score unseen captures, merge consecutive anomalous spans, deduplicate against rules, and explain top Z-score deviations.",
)


def _open_eval_folder(folder: pathlib.Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    try:
        if sys.platform.startswith("win"):
            os.startfile(str(folder))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(folder)])
        else:
            subprocess.Popen(["xdg-open", str(folder)])
    except Exception:
        pass


class ModelPage(BasePage):
    """ML model benchmark dashboard rendering live-themed charts from `evaluation_summary.json`."""

    has_charts: bool = True

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_retrain: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="ML Anomaly Model",
            description="Isolation Forest training metadata, 5-seed benchmark vs fixed thresholds, and scenario diagnostics.",
            **kwargs,
        )
        self._on_retrain = on_retrain
        self._summary: Optional[dict[str, Any]] = None
        self._charts_dirty = False
        self._rendered_mode: str = current_mode()

        if self.header_actions is not None:
            self._folder_btn = HoverButton(
                self.header_actions,
                text="  Open evaluation folder",
                variant="secondary",
                height=34,
                border_spacing=12,
                image=get_icon("folder", color_token="text", size=(15, 15)),
                compound="left",
                command=lambda: _open_eval_folder(config.EVAL_REPORTS_DIR),
            )
            self._folder_btn.pack(side="right", padx=(SPACE_1, 0))

            self._retrain_btn = HoverButton(
                self.header_actions,
                text="  Retrain & Evaluate",
                variant="primary",
                height=34,
                border_spacing=12,
                image=get_icon("play", color_token="text_on_accent", size=(14, 14)),
                compound="left",
                command=self._handle_retrain,
            )
            self._retrain_btn.pack(side="right")

        self.content_frame.grid_rowconfigure(0, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        self._scroll = ScrollFrame(self.content_frame, bg_token="bg", fg_color=COLOR_BG)
        self._scroll.grid(row=0, column=0, sticky="nsew")
        inner = self._scroll.inner

        # ---------------------------------------------------------------------
        # 1. Model Status Card
        # ---------------------------------------------------------------------
        self._status_card = Card(inner, hover_lift=False, height=1)
        self._status_card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))

        st_pad = ctk.CTkFrame(self._status_card, fg_color="transparent", height=1)
        st_pad.pack(fill="x", padx=SPACE_2, pady=SPACE_2)

        st_top = ctk.CTkFrame(st_pad, fg_color="transparent", height=1)
        st_top.pack(fill="x", pady=(0, SPACE_1))
        ctk.CTkLabel(
            st_top,
            text="Production Model Status",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(side="left")

        self._model_badge = ctk.CTkFrame(
            st_top,
            fg_color=COLOR_SUCCESS_BG,
            border_color=COLOR_SUCCESS_FG,
            border_width=1,
            corner_radius=RADIUS_BADGE,
            height=1,
        )
        self._model_badge.pack(side="right")
        self._model_badge_lbl = ctk.CTkLabel(
            self._model_badge,
            text="READY",
            font=font_small(bold=True),
            text_color=COLOR_SUCCESS_FG,
            height=0,
            padx=SPACE_1 + 2,
            pady=2,
        )
        self._model_badge_lbl.pack()

        meta_grid = ctk.CTkFrame(st_pad, fg_color="transparent", height=1)
        meta_grid.pack(fill="x")
        for col in range(3):
            meta_grid.grid_columnconfigure(col, weight=1, uniform="mdl_meta")

        self._meta_value_labels: dict[str, ctk.CTkLabel] = {}
        for idx, (key, title) in enumerate(
            (
                ("trained_at", "Trained (UTC)"),
                ("windows", "Clean / Total Windows"),
                ("threshold", "Threshold (2% FPR)"),
                ("features", "Features"),
                ("sklearn", "scikit-learn"),
            )
        ):
            r, c = divmod(idx, 3)
            box = ctk.CTkFrame(
                meta_grid,
                fg_color=COLOR_SURFACE_ALT,
                corner_radius=8,
                height=1,
            )
            box.grid(
                row=r,
                column=c,
                sticky="nsew",
                padx=(0 if c == 0 else SPACE_1, 0),
                pady=(0 if r == 0 else SPACE_1, 0),
            )
            ctk.CTkLabel(
                box,
                text=title,
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                height=0,
            ).pack(fill="x", padx=SPACE_1 + 2, pady=(SPACE_1, 0))
            val_lbl = ctk.CTkLabel(
                box,
                text="—",
                font=font_mono(12, bold=True),
                text_color=COLOR_TEXT,
                anchor="w",
                height=0,
            )
            val_lbl.pack(fill="x", padx=SPACE_1 + 2, pady=(2, SPACE_1))
            self._meta_value_labels[key] = val_lbl

        # ---------------------------------------------------------------------
        # 2. 4 KPI Cards (IF metric, Baseline comparison, Up/Down delta badge)
        # ---------------------------------------------------------------------
        kpi_row = ctk.CTkFrame(inner, fg_color="transparent", height=1)
        kpi_row.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        for col in range(4):
            kpi_row.grid_columnconfigure(col, weight=1, uniform="mdl_kpi")

        self._kpi_widgets: dict[str, tuple[ctk.CTkLabel, ctk.CTkLabel, ctk.CTkFrame, ctk.CTkLabel]] = {}
        kpi_specs = (
            ("precision", "Precision (5-Seed)"),
            ("recall", "Recall (5-Seed)"),
            ("f1", "F1-Score (5-Seed)"),
            ("fpr", "False Positive Rate"),
        )
        for col, (metric_key, label) in enumerate(kpi_specs):
            card = Card(kpi_row, hover_lift=True, height=1)
            card.grid(
                row=0,
                column=col,
                sticky="nsew",
                padx=(0 if col == 0 else SPACE_1, 0),
            )
            pad = ctk.CTkFrame(card, fg_color="transparent", height=1)
            pad.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)

            ctk.CTkLabel(
                pad,
                text=label.upper(),
                font=font_small(bold=True),
                text_color=COLOR_MUTED,
                anchor="w",
                height=0,
            ).pack(fill="x")

            val_lbl = ctk.CTkLabel(
                pad,
                text="0.000",
                font=font_kpi(),
                text_color=COLOR_TEXT,
                anchor="w",
                height=0,
            )
            val_lbl.pack(fill="x", pady=(SPACE_XS, 2))

            base_lbl = ctk.CTkLabel(
                pad,
                text="Baseline: —",
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                height=0,
            )
            base_lbl.pack(fill="x")

            delta_pill = ctk.CTkFrame(
                pad,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BADGE,
                height=1,
            )
            delta_pill.pack(anchor="w", pady=(SPACE_1, 0))
            delta_lbl = ctk.CTkLabel(
                delta_pill,
                text="—",
                font=font_small(bold=True),
                text_color=COLOR_MUTED,
                height=0,
                padx=SPACE_1,
                pady=2,
            )
            delta_lbl.pack()

            self._kpi_widgets[metric_key] = (val_lbl, base_lbl, delta_pill, delta_lbl)
            card.refresh_hover_bindings()

        # ---------------------------------------------------------------------
        # 2b. Real-World Check Card (external_normal held-out verification)
        # ---------------------------------------------------------------------
        rw_card = Card(inner, hover_lift=False, height=1)
        rw_card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        rw_pad = ctk.CTkFrame(rw_card, fg_color="transparent", height=1)
        rw_pad.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)

        rw_hdr = ctk.CTkFrame(rw_pad, fg_color="transparent", height=1)
        rw_hdr.pack(fill="x", pady=(0, SPACE_1))
        ctk.CTkLabel(
            rw_hdr,
            text="Real-World Check (external_normal)",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(side="left")

        self._rw_badge = ctk.CTkFrame(
            rw_hdr,
            fg_color=COLOR_WARNING_BG,
            border_color=COLOR_WARNING_FG,
            border_width=1,
            corner_radius=RADIUS_BADGE,
            height=1,
        )
        self._rw_badge.pack(side="right")
        self._rw_badge_lbl = ctk.CTkLabel(
            self._rw_badge,
            text="INSUFFICIENT DATA",
            font=font_small(bold=True),
            text_color=COLOR_WARNING_FG,
            height=0,
            padx=SPACE_1 + 2,
            pady=2,
        )
        self._rw_badge_lbl.pack()

        self._rw_empty_lbl = ctk.CTkLabel(
            rw_pad,
            text=(
                "No sufficient real-world normal baseline yet (need at least 4 chunks of 120 s). "
                "Place normal .pcap/.pcapng captures in data/dataset/external_normal and retrain."
            ),
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=520,
            height=0,
        )
        self._rw_empty_lbl.pack(fill="x", pady=(2, 0))
        bind_wrap_to_parent(self._rw_empty_lbl, rw_pad, padding=24, min_wrap=200)

        self._rw_grid = ctk.CTkFrame(rw_pad, fg_color="transparent", height=1)
        for col in range(3):
            self._rw_grid.grid_columnconfigure(col, weight=1, uniform="mdl_rw")

        self._rw_value_labels: dict[str, ctk.CTkLabel] = {}
        rw_specs = (
            ("corpus", "Files & Chunks"),
            ("windows", "Clean / Total Real"),
            ("split", "Train / Val / Test"),
            ("if_far", "IF Real FAR"),
            ("bl_far", "Baseline Real FAR"),
            ("hyb_far", "Hybrid Real FAR"),
        )
        for idx, (rkey, rtitle) in enumerate(rw_specs):
            r, c = divmod(idx, 3)
            box = ctk.CTkFrame(
                self._rw_grid,
                fg_color=COLOR_SURFACE_ALT,
                corner_radius=8,
                height=1,
            )
            box.grid(
                row=r,
                column=c,
                sticky="nsew",
                padx=(0 if c == 0 else SPACE_1, 0),
                pady=(0 if r == 0 else SPACE_1, 0),
            )
            ctk.CTkLabel(
                box,
                text=rtitle,
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                height=0,
            ).pack(fill="x", padx=SPACE_1 + 2, pady=(SPACE_1, 0))
            v_lbl = ctk.CTkLabel(
                box,
                text="—",
                font=font_mono(12, bold=True),
                text_color=COLOR_TEXT,
                anchor="w",
                height=0,
            )
            v_lbl.pack(fill="x", padx=SPACE_1 + 2, pady=(2, SPACE_1))
            self._rw_value_labels[rkey] = v_lbl

        # ---------------------------------------------------------------------
        # 3. Charts Grid (Row 1: Comparison Bars, CM IF, CM Baseline)
        # ---------------------------------------------------------------------
        charts_r1 = ctk.CTkFrame(inner, fg_color="transparent", height=1)
        charts_r1.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        charts_r1.grid_columnconfigure(0, weight=5, uniform="mdl_c1")
        charts_r1.grid_columnconfigure(1, weight=3, uniform="mdl_c1")
        charts_r1.grid_columnconfigure(2, weight=3, uniform="mdl_c1")

        self._fig_cmp = Figure(figsize=(4.6, 2.3), dpi=100)
        self._canvas_cmp = self._make_chart_card(charts_r1, 0, self._fig_cmp, height=235)

        self._fig_cm_if = Figure(figsize=(3.0, 2.3), dpi=100)
        self._canvas_cm_if = self._make_chart_card(charts_r1, 1, self._fig_cm_if, height=235)

        self._fig_cm_bl = Figure(figsize=(3.0, 2.3), dpi=100)
        self._canvas_cm_bl = self._make_chart_card(charts_r1, 2, self._fig_cm_bl, height=235, last=True)

        # Row 2: Per-Scenario Recall + Score Distribution Histogram
        charts_r2 = ctk.CTkFrame(inner, fg_color="transparent", height=1)
        charts_r2.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        charts_r2.grid_columnconfigure(0, weight=1, uniform="mdl_c2")
        charts_r2.grid_columnconfigure(1, weight=1, uniform="mdl_c2")

        self._fig_scen = Figure(figsize=(5.0, 2.6), dpi=100)
        self._canvas_scen = self._make_chart_card(charts_r2, 0, self._fig_scen, height=260)

        self._fig_hist = Figure(figsize=(5.0, 2.6), dpi=100)
        self._canvas_hist = self._make_chart_card(charts_r2, 1, self._fig_hist, height=260, last=True)

        # ---------------------------------------------------------------------
        # 4. Model Comparison (IF / Baseline / Hybrid) + Dataset & Event Tables
        # ---------------------------------------------------------------------
        cmp_tbl_card = ctk.CTkFrame(inner, fg_color="transparent", height=165)
        cmp_tbl_card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        cmp_tbl_card.pack_propagate(False)

        ctk.CTkLabel(
            cmp_tbl_card,
            text="5-Seed Window Evaluation (Isolation Forest vs Threshold Baseline vs Hybrid)",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            wraplength=520,
            height=0,
        ).pack(fill="x", pady=(0, SPACE_XS))
        bind_wrap_to_parent(cmp_tbl_card.winfo_children()[-1], cmp_tbl_card, padding=16, min_wrap=240)

        self._model_cmp_table = DataTable(
            cmp_tbl_card,
            searchable=False,
            empty_title="No 5-seed benchmark rows",
            empty_subtitle="Train model to compare IF, Baseline, and Hybrid.",
            columns=[
                ("model", "Model", 210),
                ("precision", "Precision", 130),
                ("recall", "Recall", 130),
                ("f1", "F1-Score", 130),
                ("fpr", "FPR", 130),
            ],
        )
        self._model_cmp_table.pack(fill="both", expand=True)

        tbl_card = ctk.CTkFrame(inner, fg_color="transparent", height=270)
        tbl_card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        tbl_card.pack_propagate(False)

        ctk.CTkLabel(
            tbl_card,
            text="Dataset Sessions & Per-Scenario Window Recall",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(0, SPACE_XS))

        self._dataset_table = DataTable(
            tbl_card,
            searchable=False,
            empty_title="No benchmark rows loaded",
            empty_subtitle="Run training to populate per-scenario metrics.",
            columns=[
                ("scenario", "Scenario", 160),
                ("role", "Role", 90),
                ("sessions", "Sessions", 75),
                ("test_windows", "Test Wins", 85),
                ("if_recall", "IF Recall", 95),
                ("bl_recall", "Baseline", 95),
                ("hyb_recall", "Hybrid", 95),
            ],
        )
        self._dataset_table.pack(fill="both", expand=True)

        ev_tbl_card = ctk.CTkFrame(inner, fg_color="transparent", height=300)
        ev_tbl_card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        ev_tbl_card.pack_propagate(False)

        ctk.CTkLabel(
            ev_tbl_card,
            text="End-to-End Event-Level Evaluation (Seed-42 Test Sessions, ±5s Overlap)",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            wraplength=520,
            height=0,
        ).pack(fill="x", pady=(0, SPACE_XS))
        bind_wrap_to_parent(ev_tbl_card.winfo_children()[-1], ev_tbl_card, padding=16, min_wrap=240)

        self._event_summary_lbl = ctk.CTkLabel(
            ev_tbl_card,
            text="Event evaluation awaiting training...",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=520,
            height=0,
        )
        self._event_summary_lbl.pack(fill="x", pady=(0, SPACE_XS))
        bind_wrap_to_parent(self._event_summary_lbl, ev_tbl_card, padding=16, min_wrap=240)

        self._event_table = DataTable(
            ev_tbl_card,
            searchable=False,
            empty_title="No event-level evaluation rows",
            empty_subtitle="Run Retrain & Evaluate to benchmark full test sessions.",
            columns=[
                ("scenario", "Scenario", 165),
                ("events", "Events", 80),
                ("detected", "Detected", 90),
                ("evt_recall", "Event Recall", 110),
                ("cat_ok", "Cat-Correct", 105),
                ("cat_rate", "Category Rate", 120),
            ],
        )
        self._event_table.pack(fill="both", expand=True)

        # ---------------------------------------------------------------------
        # 5. Bottom Info Row: "How It Works" + "Honest Limitations"
        # ---------------------------------------------------------------------
        info_row = ctk.CTkFrame(inner, fg_color="transparent", height=1)
        info_row.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))
        info_row.grid_columnconfigure(0, weight=1, uniform="mdl_info")
        info_row.grid_columnconfigure(1, weight=1, uniform="mdl_info")

        how_card = Card(info_row, hover_lift=False, height=1)
        how_card.grid(row=0, column=0, sticky="nsew", padx=(0, SPACE_1))
        how_pad = ctk.CTkFrame(how_card, fg_color="transparent", height=1)
        how_pad.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)
        ctk.CTkLabel(
            how_pad,
            text="How It Works",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(0, SPACE_1))

        for step_txt in HOW_IT_WORKS_STEPS:
            lbl = ctk.CTkLabel(
                how_pad,
                text=step_txt,
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                wraplength=260,
                height=0,
            )
            lbl.pack(fill="x", pady=2)
            bind_wrap_to_parent(lbl, how_pad, padding=16, min_wrap=180)

        lim_card = Card(info_row, hover_lift=False, height=1)
        lim_card.grid(row=0, column=1, sticky="nsew", padx=(SPACE_1, 0))
        self._lim_pad = ctk.CTkFrame(lim_card, fg_color="transparent", height=1)
        self._lim_pad.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)
        ctk.CTkLabel(
            self._lim_pad,
            text="Honest Limitations",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(0, SPACE_1))
        self._lim_list_wrap = ctk.CTkFrame(self._lim_pad, fg_color="transparent", height=1)
        self._lim_list_wrap.pack(fill="both", expand=True)

        # ---------------------------------------------------------------------
        # Empty State Overlay when evaluation_summary.json is missing
        # ---------------------------------------------------------------------
        self._no_summary_overlay = ctk.CTkFrame(self.content_frame, fg_color=COLOR_BG, corner_radius=0)
        empty_card = ctk.CTkFrame(
            self._no_summary_overlay,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_CARD,
            width=480,
            height=1,
        )
        empty_card.place(relx=0.5, rely=0.45, anchor="center")

        badge = ctk.CTkFrame(empty_card, width=48, height=48, corner_radius=24, fg_color=COLOR_ACCENT_BG)
        badge.pack(pady=(SPACE_3, SPACE_2))
        badge.pack_propagate(False)
        ctk.CTkLabel(
            badge,
            text="",
            image=get_icon("model", color_token="accent_fg", size=(22, 22)),
        ).place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(
            empty_card,
            text="No Trained Model Summary Found",
            font=font_h2(),
            text_color=COLOR_TEXT,
            height=0,
        ).pack(padx=SPACE_3)

        ctk.CTkLabel(
            empty_card,
            text="Train the Isolation Forest detector on the synthetic/external dataset to view evaluation metrics, ROC/PR comparisons, and score distributions.",
            font=font_body(),
            text_color=COLOR_MUTED,
            justify="center",
            wraplength=400,
            height=0,
        ).pack(padx=SPACE_3, pady=(SPACE_XS, SPACE_2))

        self._train_now_btn = HoverButton(
            empty_card,
            text="  Train now",
            variant="primary",
            height=38,
            border_spacing=16,
            image=get_icon("play", color_token="text_on_accent", size=(15, 15)),
            compound="left",
            command=self._handle_retrain,
        )
        self._train_now_btn.pack(pady=(0, SPACE_3))

        self.refresh_summary()

    def _make_chart_card(
        self,
        parent: ctk.CTkFrame,
        col: int,
        fig: Figure,
        height: int,
        last: bool = False,
    ) -> FigureCanvasTkAgg:
        card = Card(parent, height=height, hover_lift=True)
        card.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else SPACE_1, 0))
        card.pack_propagate(False)
        style_figure(fig)
        canvas = FigureCanvasTkAgg(fig, master=card)
        canvas.get_tk_widget().pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)
        return canvas

    def _handle_retrain(self) -> None:
        if self._on_retrain is not None:
            self._on_retrain()

    def set_load_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for btn in (self._retrain_btn, self._train_now_btn):
            if btn is not None and btn.winfo_exists():
                btn.configure(state=state)
                if enabled:
                    btn.resync_hover()

    def show_empty_model_state(self, show: bool) -> None:
        """Toggle the no-summary empty card explicitly (also usable in tests)."""
        if show:
            self._no_summary_overlay.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
            self._no_summary_overlay.lift()
        else:
            self._no_summary_overlay.place_forget()

    def refresh_summary(self, summary: Optional[dict[str, Any]] = None) -> None:
        """Reload `evaluation_summary.json` (or accept provided dict) and refresh all widgets."""
        loaded = summary if summary is not None else load_summary()
        self._summary = loaded
        if loaded is None:
            self.show_empty_model_state(True)
            self._render_empty_charts()
            return

        self.show_empty_model_state(False)
        ds = loaded.get("dataset", {})
        vers = loaded.get("versions", {})
        trained_str = str(loaded.get("trained_at", "Unknown")).replace("T", " ").replace("Z", " UTC")
        feat_list = loaded.get("features", [])

        self._meta_value_labels["trained_at"].configure(text=trained_str)
        self._meta_value_labels["windows"].configure(
            text=f"{ds.get('clean_windows', 0):,} / {ds.get('windows_total', 0):,} ({ds.get('ambiguous_excluded', 0)} excl)"
        )
        self._meta_value_labels["threshold"].configure(text=f"{float(loaded.get('threshold', 0.0)):.4f}")
        self._meta_value_labels["features"].configure(text=f"{len(feat_list)} normalized")
        self._meta_value_labels["sklearn"].configure(text=str(vers.get("scikit_learn", "?")))

        fs = loaded.get("five_seed_summary", {})
        if_s = fs.get("isolation_forest", {})
        bl_s = fs.get("threshold_baseline", {})

        for mkey, (val_lbl, base_lbl, pill, delta_lbl) in self._kpi_widgets.items():
            if_m = float(if_s.get(mkey, {}).get("mean", 0.0))
            if_sd = float(if_s.get(mkey, {}).get("std", 0.0))
            bl_m = float(bl_s.get(mkey, {}).get("mean", 0.0))
            delta = if_m - bl_m

            val_lbl.configure(text=f"{if_m:.3f}")
            base_lbl.configure(text=f"±{if_sd:.3f}  ·  Base {bl_m:.3f}")

            arrow = "▲" if delta >= 0 else "▼"
            # For FPR, lower is better; for precision/recall/F1, higher is better.
            is_good = (delta <= 0.005) if mkey == "fpr" else (delta >= -0.005)
            fg_c = COLOR_SUCCESS_FG if is_good else COLOR_WARNING_FG
            bg_c = COLOR_SUCCESS_BG if is_good else COLOR_WARNING_BG
            pill.configure(fg_color=bg_c, border_color=fg_c)
            delta_lbl.configure(text=f"{arrow} {delta:+.3f} vs Baseline", text_color=fg_c)

        # Populate 5-Seed Model Comparison table (IF, Baseline, Hybrid)
        hyb_s = fs.get("hybrid", {})
        cmp_rows: list[tuple[Any, ...]] = []
        for mkey, label in (
            ("isolation_forest", "Isolation Forest"),
            ("threshold_baseline", "Threshold Baseline"),
            ("hybrid", "Hybrid (Rules OR IF)"),
        ):
            src = fs.get(mkey, {})
            if not src:
                continue
            cmp_rows.append(
                (
                    label,
                    f"{src.get('precision', {}).get('mean', 0.0):.3f} ± {src.get('precision', {}).get('std', 0.0):.3f}",
                    f"{src.get('recall', {}).get('mean', 0.0):.3f} ± {src.get('recall', {}).get('std', 0.0):.3f}",
                    f"{src.get('f1', {}).get('mean', 0.0):.3f} ± {src.get('f1', {}).get('std', 0.0):.3f}",
                    f"{src.get('fpr', {}).get('mean', 0.0):.3f} ± {src.get('fpr', {}).get('std', 0.0):.3f}",
                )
            )
        self._model_cmp_table.set_rows(cmp_rows)

        # Populate dataset breakdown table
        scen_counts = ds.get("sessions_by_scenario", {})
        per_scen = loaded.get("per_scenario_recall", {})
        table_rows: list[tuple[Any, ...]] = []
        for scen in sorted(scen_counts.keys()):
            role = "normal" if scen in ("normal", "external_normal") else "anomalous"
            sc_cnt = scen_counts.get(scen, 0)
            ps = per_scen.get(scen)
            if ps:
                table_rows.append(
                    (
                        scen,
                        role,
                        sc_cnt,
                        ps.get("windows", 0),
                        f"{ps.get('if_recall_mean', 0.0):.3f}",
                        f"{ps.get('baseline_recall_mean', 0.0):.3f}",
                        f"{ps.get('hybrid_recall_mean', 0.0):.3f}" if "hybrid_recall_mean" in ps else "—",
                    )
                )
            else:
                table_rows.append((scen, role, sc_cnt, "—", "—", "—", "—"))
        self._dataset_table.set_rows(table_rows)

        # Populate End-to-End Event-Level Evaluation table & false-alarm line
        ev = loaded.get("event_level", {})
        ev_rows: list[tuple[Any, ...]] = []
        if ev:
            fa = ev.get("false_alarms", {})
            self._event_summary_lbl.configure(
                text=(
                    f"Overall Event Recall: {float(ev.get('event_recall', 0.0)):.3f} "
                    f"({int(ev.get('events_detected', 0))}/{int(ev.get('events_total', 0))})  •  "
                    f"Category-Correct Rate: {float(ev.get('category_correct_rate', 0.0)):.3f}  •  "
                    f"Normal False Alarms: {float(fa.get('findings_per_session', 0.0)):.3f}/session "
                    f"({float(fa.get('findings_per_hour', 0.0)):.3f}/hr across {int(fa.get('normal_test_sessions', 0))} sessions)"
                )
            )
            for sc, er in sorted(ev.get("per_scenario", {}).items()):
                ev_rows.append(
                    (
                        sc,
                        int(er.get("events_total", 0)),
                        int(er.get("events_detected", 0)),
                        f"{float(er.get('event_recall', 0.0)):.3f}",
                        int(er.get("events_category_correct", 0)),
                        f"{float(er.get('category_correct_rate', 0.0)):.3f}",
                    )
                )
        else:
            self._event_summary_lbl.configure(text="Retrain to compute event-level metrics on seed-42 test sessions.")
        self._event_table.set_rows(ev_rows)

        # Populate Real-World Check Card
        rw = loaded.get("real_world") or {}
        rw_status = str(rw.get("status", "insufficient"))
        rw_files = int(rw.get("files", 0))
        rw_chunks = int(rw.get("chunks", 0))
        rw_tot = int(rw.get("windows_total", 0))
        rw_clean = int(rw.get("windows_clean", 0))
        rw_excl = int(rw.get("excluded_by_rules", 0))
        rw_roles = rw.get("per_role_counts", {})
        rw_far = rw.get("false_alarm_rate", {})
        n_rt = int(rw_far.get("test_windows", 0)) if isinstance(rw_far, dict) else 0

        if rw_status == "ok" and n_rt > 0:
            self._rw_badge.configure(fg_color=COLOR_SUCCESS_BG, border_color=COLOR_SUCCESS_FG)
            self._rw_badge_lbl.configure(text="VERIFIED", text_color=COLOR_SUCCESS_FG)
            self._rw_empty_lbl.pack_forget()
            self._rw_grid.pack(fill="x")

            self._rw_value_labels["corpus"].configure(text=f"{rw_files} file(s) • {rw_chunks} chunks")
            self._rw_value_labels["windows"].configure(
                text=f"{rw_clean:,} / {rw_tot:,} ({rw_excl} rule-excl)"
            )
            self._rw_value_labels["split"].configure(
                text=(
                    f"{rw_roles.get('train_chunks', 0)} / "
                    f"{rw_roles.get('val_chunks', 0)} / "
                    f"{rw_roles.get('test_chunks', 0)} (w×{rw.get('real_weight', config.REAL_WEIGHT)})"
                )
            )
            for lbl_key, m_key, cnt_key in (
                ("if_far", "isolation_forest", "if_flagged"),
                ("bl_far", "threshold_baseline", "baseline_flagged"),
                ("hyb_far", "hybrid", "hybrid_flagged"),
            ):
                rate = rw_far.get(m_key)
                cnt = int(rw_far.get(cnt_key, 0))
                txt = f"{float(rate) * 100:.1f}% ({cnt}/{n_rt})" if rate is not None else "—"
                self._rw_value_labels[lbl_key].configure(text=txt)
        else:
            self._rw_badge.configure(fg_color=COLOR_WARNING_BG, border_color=COLOR_WARNING_FG)
            self._rw_badge_lbl.configure(text="INSUFFICIENT DATA", text_color=COLOR_WARNING_FG)
            self._rw_grid.pack_forget()
            self._rw_empty_lbl.configure(
                text=(
                    f"Real-world evaluation status: {rw_status} ({rw_files} file(s), {rw_chunks} chunk(s) >= 6 windows; need >= 4 chunks). "
                    "Add normal .pcap/.pcapng captures to data/dataset/external_normal and retrain."
                )
            )
            self._rw_empty_lbl.pack(fill="x", pady=(2, 0))

        # Populate Limitations bullets
        for child in list(self._lim_list_wrap.winfo_children()):
            child.destroy()
        limitations = loaded.get("limitations", [])
        if not limitations:
            limitations = ["No additional model limitations recorded."]
        for lim in limitations:
            lbl = ctk.CTkLabel(
                self._lim_list_wrap,
                text=f"• {lim}",
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                wraplength=260,
                height=0,
            )
            lbl.pack(fill="x", pady=3)
            bind_wrap_to_parent(lbl, self._lim_list_wrap, padding=16, min_wrap=180)

        self._render_charts(loaded)

    def _render_empty_charts(self) -> None:
        self._rendered_mode = current_mode()
        muted_hex = color("muted")
        for fig, canvas, title in (
            (self._fig_cmp, self._canvas_cmp, "IF vs Baseline (5-Seed Mean)"),
            (self._fig_cm_if, self._canvas_cm_if, "Confusion Matrix (IF)"),
            (self._fig_cm_bl, self._canvas_cm_bl, "Confusion Matrix (Baseline)"),
            (self._fig_scen, self._canvas_scen, "Per-Scenario Recall"),
            (self._fig_hist, self._canvas_hist, "Score Histogram"),
        ):
            style_figure(fig)
            fig.clear()
            ax = fig.add_subplot(111)
            style_axes(ax, title=title)
            ax.text(0.5, 0.5, "Train model to inspect", color=muted_hex, ha="center", va="center", fontsize=9)
            ax.set_xticks([])
            ax.set_yticks([])
            fig.tight_layout(pad=0.9)
            canvas.draw_idle()

    def _render_charts(self, summary: dict[str, Any]) -> None:
        self._rendered_mode = current_mode()
        accent_hex = color("accent")
        warn_hex = color("warning")
        violet_hex = color("violet")
        text_hex = color("text")
        muted_hex = color("muted")
        success_hex = color("success")
        danger_hex = color("danger")
        surface_alt_hex = color("surface_alt")

        # 1. Comparison Bar Chart (IF vs Baseline vs Hybrid)
        fs = summary.get("five_seed_summary", {})
        if_s = fs.get("isolation_forest", {})
        bl_s = fs.get("threshold_baseline", {})
        hyb_s = fs.get("hybrid", {})
        metrics = ("precision", "recall", "f1", "fpr")
        labels = ("Precision", "Recall", "F1", "FPR")

        style_figure(self._fig_cmp)
        self._fig_cmp.clear()
        ax1 = self._fig_cmp.add_subplot(111)
        style_axes(ax1, title="5-Seed Mean Comparison")
        xs = np.arange(len(metrics))
        if_m = [float(if_s.get(m, {}).get("mean", 0.0)) for m in metrics]
        if_e = [float(if_s.get(m, {}).get("std", 0.0)) for m in metrics]
        bl_m = [float(bl_s.get(m, {}).get("mean", 0.0)) for m in metrics]
        bl_e = [float(bl_s.get(m, {}).get("std", 0.0)) for m in metrics]
        if hyb_s:
            w = 0.25
            hyb_m = [float(hyb_s.get(m, {}).get("mean", 0.0)) for m in metrics]
            hyb_e = [float(hyb_s.get(m, {}).get("std", 0.0)) for m in metrics]
            ax1.bar(xs - w, if_m, w, yerr=if_e, capsize=2, color=accent_hex, label="IF")
            ax1.bar(xs, bl_m, w, yerr=bl_e, capsize=2, color=warn_hex, label="Base")
            ax1.bar(xs + w, hyb_m, w, yerr=hyb_e, capsize=2, color=violet_hex, label="Hybrid")
        else:
            w = 0.36
            ax1.bar(xs - w / 2, if_m, w, yerr=if_e, capsize=3, color=accent_hex, label="IF")
            ax1.bar(xs + w / 2, bl_m, w, yerr=bl_e, capsize=3, color=warn_hex, label="Baseline")
        ax1.set_xticks(xs)
        ax1.set_xticklabels(labels, fontsize=8, color=muted_hex)
        ax1.set_ylim(0.0, 1.12)
        ax1.legend(frameon=False, fontsize=8, labelcolor=text_hex, loc="upper right")
        self._fig_cmp.tight_layout(pad=0.8)
        self._canvas_cmp.draw_idle()

        # 2 & 3. Two Confusion Matrices (Seed 42)
        s42 = summary.get("seed_42", {})
        for fig, canvas, key, title in (
            (self._fig_cm_if, self._canvas_cm_if, "isolation_forest", "Confusion Matrix: IF"),
            (self._fig_cm_bl, self._canvas_cm_bl, "threshold_baseline", "Confusion Matrix: Baseline"),
        ):
            cm = np.asarray(s42.get(key, {}).get("confusion_matrix", [[0, 0], [0, 0]]), dtype=int)
            style_figure(fig)
            fig.clear()
            ax = fig.add_subplot(111)
            style_axes(ax, title=title, show_grid=False)
            cmap = "Blues" if current_mode() == "Light" else "GnBu"
            ax.imshow(cm, cmap=cmap, aspect="equal")
            ax.set_xticks([0, 1])
            ax.set_yticks([0, 1])
            ax.set_xticklabels(["Norm", "Anom"], fontsize=8, color=muted_hex)
            ax.set_yticklabels(["Norm", "Anom"], fontsize=8, color=muted_hex)
            ax.set_xlabel("Pred", fontsize=8, color=muted_hex)
            ax.set_ylabel("True", fontsize=8, color=muted_hex)
            mid = cm.max() / 2.0 if cm.size else 0.0
            for r in range(2):
                for c in range(2):
                    val = int(cm[r, c])
                    if (val > mid and current_mode() == "Dark") or (val <= mid and current_mode() == "Light"):
                        txt_c = LIGHT_PALETTE["text"]
                    else:
                        txt_c = LIGHT_PALETTE["surface"]
                    ax.text(c, r, f"{val:,}", ha="center", va="center", color=txt_c, fontsize=9, fontweight="bold")
            fig.tight_layout(pad=0.8)
            canvas.draw_idle()

        # 4. Per-Scenario Recall Bars
        per_scen = summary.get("per_scenario_recall", {})
        scens = sorted(per_scen.keys())
        style_figure(self._fig_scen)
        self._fig_scen.clear()
        ax4 = self._fig_scen.add_subplot(111)
        style_axes(ax4, title="Per-Scenario Recall (5-Seed Mean)", xlabel="Recall")
        if scens:
            ys = np.arange(len(scens))
            has_hyb_scen = any("hybrid_recall_mean" in per_scen[s] for s in scens)
            if_r = [float(per_scen[s].get("if_recall_mean", 0.0)) for s in scens]
            bl_r = [float(per_scen[s].get("baseline_recall_mean", 0.0)) for s in scens]
            if has_hyb_scen:
                h = 0.26
                hy_r = [float(per_scen[s].get("hybrid_recall_mean", 0.0)) for s in scens]
                ax4.barh(ys + h, if_r, h, color=accent_hex, label="IF")
                ax4.barh(ys, bl_r, h, color=warn_hex, label="Base")
                ax4.barh(ys - h, hy_r, h, color=violet_hex, label="Hybrid")
            else:
                h = 0.36
                ax4.barh(ys + h / 2, if_r, h, color=accent_hex, label="IF")
                ax4.barh(ys - h / 2, bl_r, h, color=warn_hex, label="Baseline")
            ax4.set_yticks(ys)
            ax4.set_yticklabels(scens, fontsize=8, color=muted_hex)
            ax4.set_xlim(0.0, 1.08)
            ax4.legend(frameon=False, fontsize=8, labelcolor=text_hex, loc="lower right")
        else:
            ax4.text(0.5, 0.5, "No per-scenario data", color=muted_hex, ha="center", va="center")
        self._fig_scen.tight_layout(pad=0.8)
        self._canvas_scen.draw_idle()

        # 5. Score Distribution Histogram + Threshold Line
        hist_data = summary.get("score_histogram", {})
        edges = hist_data.get("edges", [])
        norm_d = hist_data.get("normal_density", [])
        anom_d = hist_data.get("anomalous_density", [])
        thr = float(summary.get("threshold", 0.5))

        style_figure(self._fig_hist)
        self._fig_hist.clear()
        ax5 = self._fig_hist.add_subplot(111)
        style_axes(ax5, title="Score Distribution (Seed 42)", xlabel="Anomaly Score", ylabel="Density")
        if len(edges) >= 2 and len(norm_d) == len(edges) - 1:
            centers = [(edges[i] + edges[i + 1]) / 2.0 for i in range(len(edges) - 1)]
            widths = [(edges[i + 1] - edges[i]) * 0.9 for i in range(len(edges) - 1)]
            ax5.bar(centers, norm_d, width=widths, alpha=0.65, color=success_hex, label="Normal")
            ax5.bar(centers, anom_d, width=widths, alpha=0.60, color=danger_hex, label="Anomalous")
            ax5.axvline(thr, color=text_hex, linestyle="--", linewidth=1.6, label=f"Threshold ({thr:.3f})")
            ax5.legend(frameon=False, fontsize=8, labelcolor=text_hex)
        else:
            ax5.axvspan(thr, thr + 0.1, color=surface_alt_hex, alpha=0.3)
            ax5.axvline(thr, color=text_hex, linestyle="--", linewidth=1.5, label=f"Threshold ({thr:.3f})")
            ax5.text(0.5, 0.5, "Retrain to populate histogram bins", color=muted_hex, ha="center", va="center", transform=ax5.transAxes)
        self._fig_hist.tight_layout(pad=0.8)
        self._canvas_hist.draw_idle()

    def on_result(self, result: AnalysisResult) -> None:
        _ = result

    def on_show(self) -> None:
        super().on_show()
        if self._charts_dirty:
            self.after(1, self._flush_dirty_charts)

    def _flush_dirty_charts(self) -> None:
        if not self._charts_dirty or not self.winfo_exists():
            return
        self._charts_dirty = False
        if self._rendered_mode != current_mode():
            if self._summary is not None:
                self._render_charts(self._summary)
            else:
                self._render_empty_charts()

    def on_theme_change(self) -> None:
        super().on_theme_change()
        self._charts_dirty = True
        if self._is_active_page:
            self.after(1, self._flush_dirty_charts)
