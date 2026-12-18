import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Sliding 360px right-hand inspector drawer with ScrollFrame and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Any, Callable, Optional
import customtkinter as ctk

import config
from presentation.animations import animate, cancel_widget_animations, ease_out_cubic
from presentation.assets import get_icon
from presentation.components.button import HoverButton, IconButton
from presentation.components.scroll_frame import ScrollFrame
from presentation.components.tooltip import Tooltip
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    DETAIL_PANEL_WIDTH,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    SEVERITY_BG_COLORS,
    SEVERITY_COLORS,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    ellipsize_text,
    font_body,
    font_h2,
    font_mono,
    font_small,
)


class DetailPanel(ctk.CTkFrame):
    """Animated 360px right-hand detail drawer displaying full telemetry and XAI explanations."""

    STATUS_BAR_HEIGHT = 32

    def __init__(
        self,
        root: tk.Misc,
        on_copy_toast: Optional[Callable[[str], None]] = None,
    ) -> None:
        super().__init__(
            root,
            width=DETAIL_PANEL_WIDTH,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=0,
        )
        self.pack_propagate(False)
        self._host = root
        self._on_copy_toast = on_copy_toast
        self._is_open = False
        self._current_payload: dict[str, Any] = {}

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent", height=1)
        header.pack(fill="x", padx=SPACE_2, pady=(SPACE_2, SPACE_1))

        title_wrap = ctk.CTkFrame(header, fg_color="transparent", height=1)
        title_wrap.pack(side="left", fill="x", expand=True)

        self._title_lbl = ctk.CTkLabel(
            title_wrap,
            text="Inspector",
            font=font_h2(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        )
        self._title_lbl.pack(fill="x")

        self._subtitle_lbl = ctk.CTkLabel(
            title_wrap,
            text="",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            height=0,
        )
        self._subtitle_lbl.pack(fill="x")
        bind_wrap_to_parent(self._subtitle_lbl, title_wrap, padding=12)

        self._close_btn = IconButton(
            header,
            icon=get_icon("close", color_token="muted", size=(16, 16)),
            size=32,
            command=self.close,
        )
        self._close_btn.pack(side="right", anchor="n")

        # Badge bar
        self._badge_row = ctk.CTkFrame(self, fg_color="transparent", height=1)
        self._badge_row.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1))

        self._badge_frame = ctk.CTkFrame(self._badge_row, corner_radius=RADIUS_BADGE, fg_color=COLOR_SURFACE_ALT, height=1)
        self._badge_lbl = ctk.CTkLabel(
            self._badge_frame,
            text="",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
            height=0,
            padx=SPACE_1,
            pady=3,
        )
        self._badge_lbl.pack()

        ctk.CTkFrame(self, height=1, fg_color=COLOR_BORDER).pack(fill="x", padx=SPACE_2)

        # Lightweight canvas scroll frame
        self._scroll = ScrollFrame(self, bg_token="surface", fg_color=COLOR_SURFACE)
        self._scroll.pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        # Footer action bar
        self._footer = ctk.CTkFrame(self, fg_color="transparent", height=1)
        self._footer.pack(fill="x", padx=SPACE_2, pady=SPACE_2, side="bottom")

        self._copy_btn = HoverButton(
            self._footer,
            text="Copy Summary",
            variant="secondary",
            image=get_icon("copy", color_token="text", size=(14, 14)),
            compound="left",
            command=self._copy_current,
        )
        self._copy_btn.pack(side="left", fill="x", expand=True)

        self._action_btn: Optional[HoverButton] = None

    @property
    def is_open(self) -> bool:
        return self._is_open

    def open_details(
        self,
        title: str,
        subtitle: str = "",
        badge_text: str = "",
        severity: Optional[str] = None,
        metadata: Optional[list[tuple[str, str]]] = None,
        evidence: Optional[dict[str, Any]] = None,
        explanation: str = "",
        action_label: Optional[str] = None,
        action_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        self._current_payload = {
            "title": title,
            "subtitle": subtitle,
            "metadata": metadata or [],
            "evidence": evidence or {},
            "explanation": explanation,
        }

        self._title_lbl.configure(text=title)
        self._subtitle_lbl.configure(text=subtitle)

        if badge_text:
            fg = SEVERITY_COLORS.get(severity or "", COLOR_ACCENT)
            bg = SEVERITY_BG_COLORS.get(severity or "", COLOR_SURFACE_ALT)
            self._badge_frame.configure(fg_color=bg)
            self._badge_lbl.configure(text=badge_text, text_color=fg)
            self._badge_frame.pack(side="left")
        else:
            self._badge_frame.pack_forget()

        self._scroll.clear_children()
        container = self._scroll.inner

        if metadata:
            self._add_section_header(container, "DETAILS")
            meta_card = ctk.CTkFrame(
                container,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BUTTON,
                height=1,
            )
            meta_card.pack(fill="x", padx=SPACE_1, pady=(0, SPACE_2))
            for k, v in metadata:
                self._add_kv_row(meta_card, k, str(v), value_color=COLOR_TEXT)

        if evidence:
            self._add_section_header(container, "QUANTITATIVE EVIDENCE")
            ev_card = ctk.CTkFrame(
                container,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BUTTON,
                height=1,
            )
            ev_card.pack(fill="x", padx=SPACE_1, pady=(0, SPACE_2))
            for k, v in evidence.items():
                self._add_kv_row(ev_card, k.replace("_", " ").title(), str(v), value_color=COLOR_ACCENT)

        if explanation:
            self._add_section_header(container, "PLAIN-LANGUAGE EXPLANATION")
            exp_card = ctk.CTkFrame(
                container,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BUTTON,
                height=1,
            )
            exp_card.pack(fill="x", padx=SPACE_1, pady=(0, SPACE_2))
            exp_lbl = ctk.CTkLabel(
                exp_card,
                text=explanation,
                font=font_body(),
                text_color=COLOR_TEXT,
                justify="left",
                anchor="w",
                height=0,
            )
            exp_lbl.pack(fill="x", padx=SPACE_1 + 4, pady=SPACE_1 + 4)
            bind_wrap_to_parent(exp_lbl, exp_card, padding=28)

        if self._action_btn is not None:
            self._action_btn.destroy()
            self._action_btn = None

        if action_label and action_cb:
            self._action_btn = HoverButton(
                self._footer,
                text=action_label,
                variant="primary",
                command=action_cb,
            )
            self._action_btn.pack(side="right", padx=(SPACE_1, 0))

        self._slide_in()

    def _add_section_header(self, parent: tk.Misc, title: str) -> None:
        ctk.CTkLabel(
            parent,
            text=title,
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_1, pady=(SPACE_1, SPACE_XS))

    def _add_kv_row(self, parent: tk.Misc, key: str, full_val: str, value_color: Any) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent", height=1)
        row.pack(fill="x", padx=SPACE_1 + 2, pady=SPACE_XS)
        ctk.CTkLabel(
            row,
            text=key,
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(side="left")

        shown_val = ellipsize_text(full_val, 24)
        val_lbl = ctk.CTkLabel(
            row,
            text=shown_val,
            font=font_mono(11, bold=True),
            text_color=value_color,
            anchor="e",
            height=0,
        )
        val_lbl.pack(side="right")
        if len(full_val) > 24:
            Tooltip(val_lbl, full_val, delay_ms=350, position="bottom", enabled=True)

    def _host_dims(self) -> tuple[int, int]:
        w = self._host.winfo_width()
        h = self._host.winfo_height()
        return (
            w if w > 200 else config.WINDOW_WIDTH,
            h if h > 200 else config.WINDOW_HEIGHT,
        )

    def _slide_in(self) -> None:
        if not self._host.winfo_exists():
            return
        root_w, root_h = self._host_dims()
        panel_h = root_h - self.STATUS_BAR_HEIGHT
        end_x = root_w - DETAIL_PANEL_WIDTH

        if self._is_open:
            self.configure(width=DETAIL_PANEL_WIDTH, height=panel_h)
            self.place(x=end_x, y=0)
            self.lift()
            return

        self._is_open = True
        start_x = root_w + 16
        self.configure(width=DETAIL_PANEL_WIDTH, height=panel_h)
        self.place(x=start_x, y=0)
        self.lift()

        def _step(t: float) -> None:
            if not self.winfo_exists():
                return
            cur_x = round(start_x + (end_x - start_x) * t)
            self.place(x=cur_x, y=0)

        animate(self, ms=240, on_step=_step, easing=ease_out_cubic, key="detail_slide")

    def relayout(self) -> None:
        if not self._is_open or not self._host.winfo_exists() or not self.winfo_exists():
            return
        root_w, root_h = self._host_dims()
        panel_h = root_h - self.STATUS_BAR_HEIGHT
        self.configure(width=DETAIL_PANEL_WIDTH, height=panel_h)
        self.place(x=root_w - DETAIL_PANEL_WIDTH, y=0)
        self.lift()

    def restyle_theme(self) -> None:
        self._scroll.restyle_theme()
        self._close_btn.restyle_theme()
        self._copy_btn.restyle_theme()
        if self._action_btn is not None:
            self._action_btn.restyle_theme()

    def close(self) -> None:
        if not self._is_open:
            return
        self._is_open = False
        if not self.winfo_exists() or not self._host.winfo_exists():
            return

        root_w, _ = self._host_dims()
        start_x = self.winfo_x()
        end_x = root_w + 20

        def _step(t: float) -> None:
            if not self.winfo_exists():
                return
            cur_x = round(start_x + (end_x - start_x) * t)
            self.place(x=cur_x, y=0)

        def _hide() -> None:
            if self.winfo_exists():
                self.place_forget()

        animate(self, ms=200, on_step=_step, easing=ease_out_cubic, on_done=_hide, key="detail_slide")

    def _copy_current(self) -> None:
        lines = [
            f"{self._current_payload.get('title', '')}",
            f"{self._current_payload.get('subtitle', '')}",
            "",
        ]
        for k, v in self._current_payload.get("metadata", []):
            lines.append(f"{k}: {v}")
        if self._current_payload.get("evidence"):
            lines.append("\nEvidence:")
            for k, v in self._current_payload["evidence"].items():
                lines.append(f"  {k}: {v}")
        if self._current_payload.get("explanation"):
            lines.append(f"\nExplanation:\n{self._current_payload['explanation']}")

        text = "\n".join(lines).strip()
        try:
            self._host.clipboard_clear()
            self._host.clipboard_append(text)
            if self._on_copy_toast:
                self._on_copy_toast("Details copied to clipboard")
        except tk.TclError:
            pass

    def destroy(self) -> None:
        cancel_widget_animations(self)
        super().destroy()
