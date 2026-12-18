import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""KPI summary card inheriting Card with icon badge, hover lift, and live theming.

Owner: Talha
"""

from collections.abc import Callable
import tkinter as tk
from tkinter import font as tkfont
from typing import Optional, Union
import customtkinter as ctk

from presentation.animations import count_up
from presentation.assets import get_icon
from presentation.components.card import Card
from presentation.components.tooltip import Tooltip
from presentation.theme import (
    COLOR_MUTED,
    COLOR_TEXT,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    ellipsize_text,
    font_kpi,
    font_small,
    token,
)


class StatCard(Card):
    """Commercial-grade KPI card with icon badge, hover accent border, and numeric count-up."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        title: str,
        initial_value: str = "0",
        subtitle: Optional[str] = None,
        accent_token: str = "accent",
        badge_bg_token: str = "accent_bg",
        icon_name: Optional[str] = None,
        on_click: Optional[Callable[[], None]] = None,
        **kwargs,
    ) -> None:
        super().__init__(
            master=master,
            fg_token="surface",
            hover_border_token=accent_token,
            hover_lift=True,
            on_click=on_click,
            **kwargs,
        )
        self._has_counted_up = False
        self._full_value = initial_value
        self._is_animating_value = False
        try:
            self._kpi_font_obj = tkfont.Font(font=font_kpi())
        except tk.TclError:
            self._kpi_font_obj = None

        header = ctk.CTkFrame(self, fg_color="transparent", height=1)
        header.pack(fill="x", padx=SPACE_2, pady=(SPACE_2, SPACE_1))

        self._title_label = ctk.CTkLabel(
            header,
            text=title.upper(),
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        )
        self._title_label.pack(side="left", fill="x", expand=True)

        if icon_name:
            badge = ctk.CTkFrame(
                header,
                width=28,
                height=28,
                corner_radius=RADIUS_BUTTON,
                fg_color=token(badge_bg_token),
            )
            badge.pack(side="right", padx=(SPACE_XS, 0))
            badge.pack_propagate(False)
            icon_lbl = ctk.CTkLabel(
                badge,
                text="",
                image=get_icon(icon_name, color_token=accent_token, size=(15, 15)),
            )
            icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

        self._val_label = ctk.CTkLabel(
            self,
            text=initial_value,
            font=font_kpi(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        )
        self._val_label.pack(fill="x", padx=SPACE_2, pady=0)
        self._val_tooltip = Tooltip(self._val_label, initial_value, delay_ms=400, position="bottom", enabled=False)

        footer = ctk.CTkFrame(self, fg_color="transparent", height=1)
        footer.pack(fill="x", padx=SPACE_2, pady=(SPACE_XS, SPACE_2))

        self._sub_label = ctk.CTkLabel(
            footer,
            text=subtitle or "",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        )
        self._sub_label.pack(side="left", fill="x", expand=True)

        self.bind("<Configure>", self._on_card_configure, add=True)
        self.refresh_hover_bindings()

    def _fit_value_text(self) -> None:
        if self._is_animating_value or not self.winfo_exists() or not self._val_label.winfo_exists():
            return
        card_w = self.winfo_width()
        if card_w <= 40 or self._kpi_font_obj is None:
            return
        avail_w = max(60, card_w - (SPACE_2 * 2) - 8)
        text = self._full_value
        if self._kpi_font_obj.measure(text) <= avail_w:
            self._val_label.configure(text=text)
            self._val_tooltip.enabled = False
            return
        # Binary-search / shrink to fit cleanly with ellipsis
        lo, hi = 1, len(text)
        best = text[:1] + "…"
        while lo <= hi:
            mid = (lo + hi) // 2
            cand = text[:mid].rstrip() + "…"
            if self._kpi_font_obj.measure(cand) <= avail_w:
                best = cand
                lo = mid + 1
            else:
                hi = mid - 1
        self._val_label.configure(text=best)
        self._val_tooltip.set_text(text)
        self._val_tooltip.enabled = True

    def _on_card_configure(self, _event: Optional[tk.Event] = None) -> None:
        self._fit_value_text()

    def update_value(
        self,
        value: str,
        subtitle: Optional[str] = None,
        max_chars: int = 24,
    ) -> None:
        """Set text value and subtitle immediately, ellipsizing long values to fit card width."""
        self._is_animating_value = False
        self._full_value = value
        if self.winfo_width() > 40 and self._kpi_font_obj is not None:
            self._fit_value_text()
        elif len(value) > max_chars:
            self._val_label.configure(text=ellipsize_text(value, max_chars))
            self._val_tooltip.set_text(value)
            self._val_tooltip.enabled = True
        else:
            self._val_label.configure(text=value)
            self._val_tooltip.enabled = False

        if subtitle is not None:
            self._sub_label.configure(text=subtitle)

    def animate_value(
        self,
        target: Union[int, float],
        fmt: Union[str, Callable[[Union[int, float]], str]] = "{:,}",
        subtitle: Optional[str] = None,
        ms: int = 520,
        only_first_time: bool = False,
    ) -> None:
        if subtitle is not None:
            self._sub_label.configure(text=subtitle)
        self._val_tooltip.enabled = False

        final_text = fmt(target) if callable(fmt) else fmt.format(target)
        self._full_value = final_text

        if only_first_time and self._has_counted_up:
            self._is_animating_value = False
            self._val_label.configure(text=final_text)
            self._fit_value_text()
            return

        self._has_counted_up = True
        self._is_animating_value = True

        def _done() -> None:
            self._is_animating_value = False
            self._fit_value_text()

        count_up(self._val_label, target=target, ms=ms, fmt=fmt, on_done=_done)
