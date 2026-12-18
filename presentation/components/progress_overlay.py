import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""In-window modal analysis progress overlay with spinner, step checkmarks, and live theming.

Owner: Talha
"""

import time
import tkinter as tk
from typing import Optional, Sequence
import customtkinter as ctk

import config
from presentation.animations import AppState, animate, ease_out_cubic, lerp_color
from presentation.assets import get_icon
from presentation.components.sheet import ModalSheet, SheetManager
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_ACCENT_BG,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SUCCESS,
    COLOR_SUCCESS_BG,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    color,
    font_body,
    font_small,
)

ANALYSIS_STEPS: tuple[tuple[float, str], ...] = (
    (0.15, "Parsing packets"),
    (0.35, "Computing metrics"),
    (0.60, "Detecting anomalies"),
    (0.85, "Checking security rules"),
    (0.95, "Building explanations"),
)


class AnalysisProgressOverlay:
    """Controls an in-window modal sheet displaying live pipeline steps and spinner."""

    def __init__(self, sheet_manager: SheetManager) -> None:
        self._sheet_manager = sheet_manager
        self._sheet: Optional[ModalSheet] = None
        self._spinner_canvas: Optional[tk.Canvas] = None
        self._spinner_track: Optional[int] = None
        self._spinner_arc: Optional[int] = None
        self._spinner_angle: float = 0.0
        self._spinner_after: Optional[str] = None
        self._progress_bar: Optional[ctk.CTkProgressBar] = None
        self._status_lbl: Optional[ctk.CTkLabel] = None
        self._telemetry_lbl: Optional[ctk.CTkLabel] = None
        self._step_rows: list[tuple[ctk.CTkFrame, ctk.CTkLabel, ctk.CTkLabel, float]] = []
        self._completed_steps: set[int] = set()
        self._steps: tuple[tuple[float, str], ...] = ANALYSIS_STEPS
        self._start_ts: float = 0.0
        self._last_ui_update_ts: float = 0.0
        self._last_packets: Optional[int] = None

    @property
    def is_open(self) -> bool:
        return self._sheet is not None and self._sheet.winfo_exists()

    @property
    def sheet(self) -> Optional[ModalSheet]:
        return self._sheet

    def open(
        self,
        filename: str,
        title: str = "Analyzing Network Capture",
        subtitle: Optional[str] = None,
        steps: Optional[Sequence[tuple[float, str]]] = None,
    ) -> None:
        self.close(immediate=True)
        self._completed_steps.clear()
        self._step_rows.clear()
        self._steps = tuple(steps) if steps is not None else ANALYSIS_STEPS
        self._start_ts = time.perf_counter()
        self._last_ui_update_ts = 0.0
        self._last_packets = None

        self._sheet = self._sheet_manager.open_sheet(
            title=title,
            subtitle=subtitle if subtitle is not None else f"Source: {filename}",
            width=480,
            height=0,
            closeable=False,
            builder=self._build_contents,
        )

    def _build_contents(self, sheet: ModalSheet) -> None:
        body = sheet.body

        top_row = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            corner_radius=RADIUS_BUTTON,
            border_width=1,
            border_color=COLOR_BORDER,
            height=1,
        )
        top_row.pack(fill="x", pady=(0, SPACE_2))

        self._spinner_canvas = tk.Canvas(
            top_row,
            width=36,
            height=36,
            bg=color("surface_alt"),
            highlightthickness=0,
        )
        self._spinner_canvas.pack(side="left", padx=(SPACE_2, SPACE_1), pady=SPACE_1 + 2)
        self._spinner_track = self._spinner_canvas.create_oval(
            5, 5, 31, 31, outline=color("border"), width=3
        )
        self._spinner_arc = self._spinner_canvas.create_arc(
            5, 5, 31, 31,
            start=0,
            extent=100,
            style="arc",
            outline=color("accent"),
            width=3,
        )

        status_col = ctk.CTkFrame(top_row, fg_color="transparent", height=1)
        status_col.pack(side="left", fill="x", expand=True, padx=(0, SPACE_2), pady=SPACE_1)

        self._status_lbl = ctk.CTkLabel(
            status_col,
            text="Initializing pipeline...",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            height=0,
            wraplength=340,
        )
        self._status_lbl.pack(fill="x")

        self._telemetry_lbl = ctk.CTkLabel(
            status_col,
            text="Elapsed: 0.0s",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        )
        self._telemetry_lbl.pack(fill="x", pady=(2, 0))

        self._progress_bar = ctk.CTkProgressBar(
            body,
            height=8,
            corner_radius=4,
            fg_color=COLOR_SURFACE_ALT,
            progress_color=COLOR_ACCENT,
        )
        self._progress_bar.set(0.05)
        self._progress_bar.pack(fill="x", pady=(0, SPACE_2))

        steps_card = ctk.CTkFrame(body, fg_color="transparent", height=1)
        steps_card.pack(fill="both", expand=True, pady=(0, SPACE_1))

        for idx, (threshold, label_text) in enumerate(self._steps):
            row = ctk.CTkFrame(
                steps_card,
                fg_color=COLOR_SURFACE_ALT,
                corner_radius=RADIUS_BUTTON,
                height=1,
            )
            row.pack(fill="x", pady=SPACE_XS)

            badge = ctk.CTkFrame(
                row,
                width=24,
                height=24,
                corner_radius=12,
                fg_color=COLOR_SURFACE,
                border_width=1,
                border_color=COLOR_BORDER,
            )
            badge.pack(side="left", padx=(SPACE_1 + 2, SPACE_1), pady=SPACE_1)
            badge.pack_propagate(False)

            icon_lbl = ctk.CTkLabel(
                badge,
                text=str(idx + 1),
                font=font_small(bold=True),
                text_color=COLOR_MUTED,
                height=0,
            )
            icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

            step_lbl = ctk.CTkLabel(
                row,
                text=label_text,
                font=font_body(),
                text_color=COLOR_MUTED,
                anchor="w",
                height=0,
            )
            step_lbl.pack(side="left", fill="x", expand=True, pady=SPACE_1)

            self._step_rows.append((badge, icon_lbl, step_lbl, threshold))

        self._tick_spinner()

    def _refresh_telemetry_label(self, force: bool = False) -> None:
        if self._telemetry_lbl is None or not self._telemetry_lbl.winfo_exists():
            return
        now = time.perf_counter()
        if not force and (now - self._last_ui_update_ts) < 0.10:  # Cap UI updates at 10 Hz
            return
        self._last_ui_update_ts = now
        elapsed = max(0.0, now - self._start_ts)
        if self._last_packets is not None and self._last_packets > 0:
            txt = f"Packets processed: {self._last_packets:,}  •  Elapsed: {elapsed:.1f}s"
        else:
            txt = f"Elapsed: {elapsed:.1f}s"
        self._telemetry_lbl.configure(text=txt)

    def _tick_spinner(self) -> None:
        if self._spinner_canvas is None or not self._spinner_canvas.winfo_exists():
            return
        if config.ANIMATIONS_ENABLED and not AppState.resizing and self._spinner_arc is not None:
            self._spinner_angle = (self._spinner_angle - 10) % 360
            try:
                self._spinner_canvas.itemconfig(self._spinner_arc, start=self._spinner_angle)
            except tk.TclError:
                return
        self._refresh_telemetry_label(force=False)
        self._spinner_after = self._spinner_canvas.after(20, self._tick_spinner)

    def restyle_theme(self) -> None:
        if self._spinner_canvas is not None and self._spinner_canvas.winfo_exists():
            self._spinner_canvas.configure(bg=color("surface_alt"))
            if self._spinner_track is not None:
                self._spinner_canvas.itemconfig(self._spinner_track, outline=color("border"))
            if self._spinner_arc is not None:
                self._spinner_canvas.itemconfig(self._spinner_arc, outline=color("accent"))

    def update_progress(
        self,
        fraction: float,
        status_text: str,
        packets: Optional[int] = None,
    ) -> None:
        if self._sheet is None or not self._sheet.winfo_exists():
            return
        if packets is not None:
            self._last_packets = packets
        clamped = max(0.0, min(1.0, fraction))
        now = time.perf_counter()
        # Cap status/progress bar redraws at max 10/sec unless reaching completion
        if clamped < 0.99 and (now - self._last_ui_update_ts) < 0.10 and self._last_ui_update_ts > 0.0:
            return
        self._refresh_telemetry_label(force=True)
        if self._progress_bar is not None and self._progress_bar.winfo_exists():
            self._progress_bar.set(clamped)
        if self._status_lbl is not None and self._status_lbl.winfo_exists():
            self._status_lbl.configure(text=status_text)

        for idx, (badge, icon_lbl, step_lbl, threshold) in enumerate(self._step_rows):
            if clamped >= threshold and idx not in self._completed_steps:
                self._completed_steps.add(idx)
                self._mark_step_done(badge, icon_lbl, step_lbl)
            elif clamped >= threshold - 0.15 and idx not in self._completed_steps:
                if badge.winfo_exists():
                    badge.configure(fg_color=COLOR_ACCENT_BG, border_color=COLOR_ACCENT)
                if icon_lbl.winfo_exists():
                    icon_lbl.configure(text_color=COLOR_ACCENT)
                if step_lbl.winfo_exists():
                    step_lbl.configure(text_color=COLOR_TEXT)

    def _mark_step_done(
        self,
        badge: ctk.CTkFrame,
        icon_lbl: ctk.CTkLabel,
        step_lbl: ctk.CTkLabel,
    ) -> None:
        if not badge.winfo_exists():
            return
        icon_lbl.configure(
            text="",
            image=get_icon("check", color_token="success_fg", size=(12, 12)),
        )
        step_lbl.configure(text_color=COLOR_TEXT)

        bg_start = color("surface")
        bg_end = color("success_bg")
        bd_start = color("border")
        bd_end = color("success")

        def _anim(t: float) -> None:
            if not badge.winfo_exists():
                return
            badge.configure(
                fg_color=lerp_color(bg_start, bg_end, t),
                border_color=lerp_color(bd_start, bd_end, t),
            )

        def _restore() -> None:
            if badge.winfo_exists():
                badge.configure(fg_color=COLOR_SUCCESS_BG, border_color=COLOR_SUCCESS)

        animate(badge, ms=180, on_step=_anim, easing=ease_out_cubic, on_done=_restore, key="step_done")

    def close(self, immediate: bool = False) -> None:
        if self._spinner_after is not None and self._spinner_canvas is not None:
            try:
                if self._spinner_canvas.winfo_exists():
                    self._spinner_canvas.after_cancel(self._spinner_after)
            except tk.TclError:
                pass
            self._spinner_after = None

        if self._sheet is not None:
            sheet_ref = self._sheet
            self._sheet = None
            self._sheet_manager.close_sheet(sheet_ref, immediate=immediate)
