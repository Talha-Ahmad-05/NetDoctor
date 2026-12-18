import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Base page class providing consistent header layout, text wrapping, and lifecycle hooks.

Owner: Talha
"""

from collections.abc import Callable
import tkinter as tk
from typing import Optional
import customtkinter as ctk

from engine.models import AnalysisResult
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.theme import (
    COLOR_ACCENT_BG,
    COLOR_BG,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_TEXT,
    RADIUS_BUTTON,
    RADIUS_CARD,
    SPACE_1,
    SPACE_2,
    SPACE_3,
    SPACE_XS,
    bind_wrap_to_parent,
    current_mode,
    font_body,
    font_h2,
    font_title,
    sync_descendant_wraps,
)


class BasePage(ctk.CTkFrame):
    """Base page layout providing header, content area, empty capture state, and lifecycle hooks."""

    has_charts: bool = False

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        title: str,
        description: str,
        show_header: bool = True,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        empty_title: str = "No Capture Loaded",
        empty_subtitle: str = "Open a Wireshark .pcap/.pcapng file or run Demo Capture to inspect live diagnostics.",
        **kwargs,
    ) -> None:
        super().__init__(master, fg_color=COLOR_BG, corner_radius=0, **kwargs)
        self._title_text = title
        self._description_text = description
        self._is_active_page: bool = False
        self._theme_dirty: bool = False
        self._last_themed_mode: str = current_mode()
        self._has_result: bool = False
        self._empty_overlay: Optional[ctk.CTkFrame] = None
        self._empty_open_btn: Optional[HoverButton] = None
        self._empty_demo_btn: Optional[HoverButton] = None

        if show_header:
            self._header_frame = ctk.CTkFrame(self, fg_color="transparent", height=1)
            self._header_frame.pack(fill="x", padx=SPACE_3, pady=(SPACE_2 + 4, SPACE_2))

            title_col = ctk.CTkFrame(self._header_frame, fg_color="transparent", height=1)
            title_col.pack(side="left", fill="x", expand=True)

            self._title_label = ctk.CTkLabel(
                title_col,
                text=self._title_text,
                font=font_title(),
                text_color=COLOR_TEXT,
                anchor="w",
                justify="left",
                height=0,
            )
            self._title_label.pack(fill="x")
            bind_wrap_to_parent(self._title_label, title_col, padding=16, min_wrap=180)

            self._desc_label = ctk.CTkLabel(
                title_col,
                text=self._description_text,
                font=font_body(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                height=0,
            )
            self._desc_label.pack(fill="x", pady=(SPACE_XS, 0))
            bind_wrap_to_parent(self._desc_label, title_col, padding=16)

            # Start at 1x1 so empty header_actions never inflates header height to CTkFrame's 200px default
            self.header_actions = ctk.CTkFrame(self._header_frame, fg_color="transparent", width=1, height=1)
            self.header_actions.pack(side="right", anchor="center")
        else:
            self._header_frame = None
            self.header_actions = None

        self.content_frame = ctk.CTkFrame(self, fg_color="transparent", height=1)
        self.content_frame.pack(fill="both", expand=True, padx=SPACE_3, pady=(0, SPACE_2))

        if show_header and (on_open_pcap is not None or on_try_demo is not None):
            self._build_empty_capture_overlay(
                empty_title=empty_title,
                empty_subtitle=empty_subtitle,
                on_open_pcap=on_open_pcap,
                on_try_demo=on_try_demo,
            )

    def _build_empty_capture_overlay(
        self,
        empty_title: str,
        empty_subtitle: str,
        on_open_pcap: Optional[Callable[[], None]],
        on_try_demo: Optional[Callable[[], None]],
    ) -> None:
        overlay = ctk.CTkFrame(self.content_frame, fg_color=COLOR_BG, corner_radius=0)
        card = ctk.CTkFrame(
            overlay,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_CARD,
            width=480,
            height=1,
        )
        card.place(relx=0.5, rely=0.45, anchor="center")

        badge = ctk.CTkFrame(
            card,
            width=48,
            height=48,
            corner_radius=24,
            fg_color=COLOR_ACCENT_BG,
        )
        badge.pack(pady=(SPACE_3, SPACE_2))
        badge.pack_propagate(False)
        ctk.CTkLabel(
            badge,
            text="",
            image=get_icon("shield", color_token="accent_fg", size=(22, 22)),
        ).place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(
            card,
            text=empty_title,
            font=font_h2(),
            text_color=COLOR_TEXT,
            height=0,
        ).pack(padx=SPACE_3)

        ctk.CTkLabel(
            card,
            text=empty_subtitle,
            font=font_body(),
            text_color=COLOR_MUTED,
            justify="center",
            wraplength=400,
            height=0,
        ).pack(padx=SPACE_3, pady=(SPACE_XS, SPACE_2))

        btn_row = ctk.CTkFrame(card, fg_color="transparent", height=1)
        btn_row.pack(pady=(0, SPACE_3))

        if on_open_pcap is not None:
            self._empty_open_btn = HoverButton(
                btn_row,
                text="  Open PCAP",
                variant="primary",
                height=38,
                border_spacing=14,
                image=get_icon("open_file", color_token="text_on_accent", size=(15, 15)),
                compound="left",
                command=on_open_pcap,
            )
            self._empty_open_btn.pack(side="left", padx=(0, SPACE_1))

        if on_try_demo is not None:
            self._empty_demo_btn = HoverButton(
                btn_row,
                text="  Try Demo",
                variant="secondary",
                height=38,
                border_spacing=14,
                image=get_icon("play", color_token="text", size=(15, 15)),
                compound="left",
                command=on_try_demo,
            )
            self._empty_demo_btn.pack(side="left")

        overlay.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
        overlay.lift()
        self._empty_overlay = overlay

    def hide_empty_capture_state(self) -> None:
        """Dismiss the empty-capture overlay once an analysis result is available."""
        self._has_result = True
        if self._empty_overlay is not None and self._empty_overlay.winfo_exists():
            self._empty_overlay.place_forget()

    def set_load_enabled(self, enabled: bool) -> None:
        """Enable or disable page-level load buttons while analysis runs."""
        state = "normal" if enabled else "disabled"
        for btn in (self._empty_open_btn, self._empty_demo_btn):
            if btn is not None and btn.winfo_exists():
                btn.configure(state=state)
                if enabled:
                    btn.resync_hover()

    def on_show(self) -> None:
        """Optional hook called when this page becomes active in the viewport."""
        if not self._has_result and self._empty_overlay is not None and self._empty_overlay.winfo_exists():
            self._empty_overlay.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
            self._empty_overlay.lift()
        self.after_idle(lambda: sync_descendant_wraps(self, force=True))
        self.after(20, lambda: sync_descendant_wraps(self, force=True))
        self.after(45, lambda: sync_descendant_wraps(self, force=True))

    def on_result(self, result: AnalysisResult) -> None:
        """Called whenever a new AnalysisResult arrives from the service layer."""
        raise NotImplementedError("Subclasses of BasePage must implement on_result()")

    def on_resize(self) -> None:
        """Optional hook called after a debounced window resize event."""
        sync_descendant_wraps(self)

    def on_theme_change(self) -> None:
        """Restyle non-CTk widgets (ttk, tk.Canvas, Matplotlib) and HoverButtons on theme switch."""
        self._restyle_children(self)

    def resync_hover(self) -> None:
        """Recompute hover state and clear pressed state across interactive children."""
        self._resync_children(self)

    @classmethod
    def _restyle_children(cls, node: tk.Misc) -> None:
        for child in node.winfo_children():
            if hasattr(child, "restyle_theme") and callable(getattr(child, "restyle_theme")):
                child.restyle_theme()  # type: ignore[attr-defined]
            cls._restyle_children(child)

    @classmethod
    def _resync_children(cls, node: tk.Misc) -> None:
        import customtkinter as ctk_mod
        for child in node.winfo_children():
            if hasattr(child, "resync_hover") and callable(getattr(child, "resync_hover")):
                child.resync_hover()  # type: ignore[attr-defined]
                if not isinstance(child, ctk_mod.CTkFrame):
                    continue
            if isinstance(child, (ctk_mod.CTkFrame, tk.Frame)):
                cls._resync_children(child)
