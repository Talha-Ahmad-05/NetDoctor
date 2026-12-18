import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Collapsible sidebar with per-item 3px accent bars, hover resync, Exit button, and live theming.

Owner: Talha
"""

from collections.abc import Callable
from typing import Optional
import customtkinter as ctk

import config
from presentation.animations import AnimationHandle, animate, cancel_widget_animations, ease_out_cubic
from presentation.assets import get_icon, get_logo
from presentation.components.button import HoverButton, IconButton
from presentation.components.tooltip import Tooltip
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_TEXT,
    SIDEBAR_WIDTH_COLLAPSED,
    SIDEBAR_WIDTH_EXPANDED,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    font_body,
    font_h3,
    font_small,
)

NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("welcome", "Home", "home"),
    ("dashboard", "Dashboard", "dashboard"),
    ("connections", "Connections", "connections"),
    ("anomalies", "Anomalies", "anomalies"),
    ("security", "Security", "security"),
    ("acl", "ACL Advisor", "acl"),
    ("reports", "Reports", "reports"),
    ("model", "Model", "model"),
)


class Sidebar(ctk.CTkFrame):
    """Collapsible navigation rail with per-item accent bar, Exit trigger, and hover resync."""

    NAV_BTN_HEIGHT = 32

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_navigate: Callable[[str], None],
        on_load_pcap: Callable[[], None],
        on_load_demo: Callable[[], None],
        on_open_settings: Callable[[], None],
        on_exit: Callable[[], None],
        on_live_capture: Optional[Callable[[], None]] = None,
        on_open_shortcuts: Optional[Callable[[], None]] = None,
        on_open_about: Optional[Callable[[], None]] = None,
        **kwargs,
    ) -> None:
        super().__init__(
            master,
            width=SIDEBAR_WIDTH_EXPANDED,
            fg_color=COLOR_SURFACE,
            corner_radius=0,
            border_width=1,
            border_color=COLOR_BORDER,
            **kwargs,
        )
        self.pack_propagate(False)
        self.grid_propagate(False)
        self._theme_bg_token = "surface"

        self._on_navigate = on_navigate
        self._on_load_pcap = on_load_pcap
        self._on_load_demo = on_load_demo
        self._on_live_capture = on_live_capture
        self._on_open_settings = on_open_settings
        self._on_exit = on_exit
        self._on_open_shortcuts = on_open_shortcuts
        self._on_open_about = on_open_about

        self._collapsed = False
        self._active_key: Optional[str] = None
        self._icon_by_key: dict[str, str] = {k: icon_name for k, _, icon_name in NAV_ITEMS}
        self._width_handle: Optional[AnimationHandle] = None
        self._item_rows: dict[str, ctk.CTkFrame] = {}
        self._item_bars: dict[str, ctk.CTkFrame] = {}
        self._buttons: dict[str, HoverButton] = {}
        self._tooltips: dict[str, Tooltip] = {}

        self._build_header()
        self._build_nav()
        self._build_bottom()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent", height=60)
        header.pack(fill="x", padx=SPACE_1 + 4, pady=(SPACE_2, SPACE_1))
        header.pack_propagate(False)

        self._brand_wrap = ctk.CTkFrame(header, fg_color="transparent", height=1)
        self._brand_wrap.pack(side="left", fill="both", expand=True)

        self._logo_lbl = ctk.CTkLabel(
            self._brand_wrap,
            text="",
            image=get_logo(size=(28, 28)),
        )
        self._logo_lbl.pack(side="left", padx=(0, SPACE_1))

        self._title_col = ctk.CTkFrame(self._brand_wrap, fg_color="transparent", height=1)
        self._title_col.pack(side="left", fill="x", expand=True)

        self._brand_title = ctk.CTkLabel(
            self._title_col,
            text=config.APP_NAME,
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        )
        self._brand_title.pack(fill="x")

        self._brand_sub = ctk.CTkLabel(
            self._title_col,
            text="Traffic Analyzer",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        )
        self._brand_sub.pack(fill="x")

        self._burger_btn = IconButton(
            header,
            icon=get_icon("menu", color_token="muted", size=(18, 18)),
            size=34,
            command=self.toggle_collapse,
        )
        self._burger_btn.pack(side="right")
        self._burger_tooltip = Tooltip(self._burger_btn, "Toggle Sidebar (Ctrl+B)", position="right", enabled=True)

    def _build_nav(self) -> None:
        ctk.CTkFrame(self, height=1, fg_color=COLOR_BORDER).pack(fill="x", padx=SPACE_1 + 4, pady=(0, SPACE_1))

        self._nav_container = ctk.CTkFrame(self, fg_color="transparent", height=1)
        self._nav_container.pack(fill="both", expand=True, padx=SPACE_1, pady=SPACE_1)

        for key, label, icon_name in NAV_ITEMS:
            row = ctk.CTkFrame(self._nav_container, fg_color="transparent", height=self.NAV_BTN_HEIGHT)
            row.pack(fill="x", pady=2)
            row._theme_bg_token = "surface"  # type: ignore[attr-defined]

            btn = HoverButton(
                row,
                text=f"  {label}",
                variant="ghost",
                image=get_icon(icon_name, color_token="muted", size=(18, 18)),
                compound="left",
                anchor="w",
                border_spacing=10,
                height=self.NAV_BTN_HEIGHT,
                font=font_body(bold=True),
                command=lambda k=key: self._handle_nav_click(k),
            )
            btn.pack(fill="x", expand=True)

            # Per-item 3px accent bar inside the nav item row (shown only when active)
            bar = ctk.CTkFrame(
                row,
                width=3,
                height=22,
                corner_radius=2,
                fg_color=COLOR_ACCENT,
            )

            self._item_rows[key] = row
            self._item_bars[key] = bar
            self._buttons[key] = btn
            self._tooltips[key] = Tooltip(btn, label, position="right", enabled=False)

    def _build_bottom(self) -> None:
        bottom = ctk.CTkFrame(self, fg_color="transparent", height=1)
        bottom.pack(fill="x", side="bottom", padx=SPACE_1, pady=SPACE_1 + 2)
        bottom._theme_bg_token = "surface"  # type: ignore[attr-defined]

        ctk.CTkFrame(bottom, height=1, fg_color=COLOR_BORDER).pack(fill="x", padx=SPACE_XS, pady=(0, SPACE_1))

        self._open_btn = HoverButton(
            bottom,
            text="  Open PCAP",
            variant="primary",
            image=get_icon("open_file", color_token="text_on_accent", size=(17, 17)),
            compound="left",
            anchor="w",
            border_spacing=10,
            height=32,
            command=self._on_load_pcap,
        )
        self._open_btn.pack(fill="x", pady=(0, SPACE_XS))
        self._open_tooltip = Tooltip(self._open_btn, "Open PCAP File (Ctrl+O)", position="right", enabled=False)

        self._demo_btn = HoverButton(
            bottom,
            text="  Load Demo",
            variant="secondary",
            image=get_icon("play", color_token="text", size=(16, 16)),
            compound="left",
            anchor="w",
            border_spacing=10,
            height=32,
            command=self._on_load_demo,
        )
        self._demo_btn.pack(fill="x", pady=(0, SPACE_XS))
        self._demo_tooltip = Tooltip(self._demo_btn, "Run Demo Capture (Ctrl+D)", position="right", enabled=True)

        self._capture_btn = HoverButton(
            bottom,
            text="  Capture & Analyze",
            variant="secondary",
            image=get_icon("capture", color_token="text", size=(16, 16)),
            compound="left",
            anchor="w",
            border_spacing=10,
            height=32,
            command=self._handle_live_capture,
        )
        self._capture_btn.pack(fill="x", pady=(0, SPACE_1))
        self._capture_tooltip = Tooltip(self._capture_btn, "Capture & Analyze Live Traffic (Ctrl+L)", position="right", enabled=True)

        self._settings_btn = HoverButton(
            bottom,
            text="  Settings",
            variant="ghost",
            image=get_icon("settings", color_token="muted", size=(17, 17)),
            compound="left",
            anchor="w",
            border_spacing=10,
            height=32,
            command=self._on_open_settings,
        )
        self._settings_btn.pack(fill="x", pady=1)
        self._settings_tooltip = Tooltip(self._settings_btn, "Settings (Ctrl+,)", position="right", enabled=False)

        self._exit_btn = HoverButton(
            bottom,
            text="  Exit",
            variant="ghost",
            hover_token="danger_bg",
            press_token="danger_bg",
            hover_text_token="danger_fg",
            image=get_icon("power", color_token="muted", size=(17, 17)),
            compound="left",
            anchor="w",
            border_spacing=10,
            height=32,
            command=self._on_exit,
        )
        self._exit_btn.pack(fill="x", pady=1)
        self._exit_tooltip = Tooltip(self._exit_btn, "Exit NetDoctor (Ctrl+Q)", position="right", enabled=False)

        self._footer_row = ctk.CTkFrame(bottom, fg_color="transparent", height=1)
        self._footer_row.pack(fill="x", pady=(SPACE_1, 0), padx=SPACE_XS)
        self._footer_row._theme_bg_token = "surface"  # type: ignore[attr-defined]

        if self._on_open_shortcuts:
            self._shortcuts_btn = HoverButton(
                self._footer_row,
                text="Shortcuts",
                variant="ghost",
                height=26,
                border_spacing=4,
                font=font_small(),
                command=self._on_open_shortcuts,
            )
            self._shortcuts_btn.pack(side="left")
        else:
            self._shortcuts_btn = None

        if self._on_open_about:
            self._about_btn = HoverButton(
                self._footer_row,
                text="About",
                variant="ghost",
                height=26,
                border_spacing=4,
                font=font_small(),
                command=self._on_open_about,
            )
            self._about_btn.pack(side="left", padx=(2, 0))
        else:
            self._about_btn = None

        self._ver_lbl = ctk.CTkLabel(
            self._footer_row,
            text=f"v{config.APP_VERSION}",
            font=font_small(),
            text_color=COLOR_MUTED,
            height=0,
        )
        self._ver_lbl.pack(side="right", padx=SPACE_XS)

    def _handle_nav_click(self, key: str) -> None:
        self._on_navigate(key)

    def _handle_live_capture(self) -> None:
        if self._on_live_capture is not None:
            self._on_live_capture()

    def set_load_enabled(self, enabled: bool) -> None:
        """Enable or disable capture load triggers while analysis runs."""
        state = "normal" if enabled else "disabled"
        self._open_btn.configure(state=state)
        self._demo_btn.configure(state=state)
        self._capture_btn.configure(state=state)
        if enabled:
            self._open_btn.resync_hover()
            self._demo_btn.resync_hover()
            self._capture_btn.resync_hover()

    def set_active(self, key: Optional[str]) -> None:
        """Set exactly one active navigation item (or None on Welcome page)."""
        prev_key = self._active_key
        if prev_key == key:
            return
        self._active_key = key

        for item_key in (prev_key, key):
            if item_key is None or item_key not in self._buttons:
                continue
            btn = self._buttons[item_key]
            bar = self._item_bars[item_key]
            icon_name = self._icon_by_key[item_key]
            is_active = item_key == key
            if is_active:
                btn.set_token_colors(
                    fg_token="surface_alt",
                    hover_token="surface_hover",
                    press_token="surface_press",
                    text_token="text",
                    hover_text_token="text",
                    active=True,
                )
                btn.configure(image=get_icon(icon_name, color_token="accent", size=(18, 18)))
                bar.place(x=2, rely=0.5, anchor="w")
                bar.lift()
            else:
                btn.set_token_colors(
                    fg_token="transparent",
                    hover_token="surface_hover",
                    press_token="surface_press",
                    text_token="muted",
                    hover_text_token="text",
                    active=False,
                )
                btn.configure(image=get_icon(icon_name, color_token="muted", size=(18, 18)))
                bar.place_forget()

    def get_active_count(self) -> int:
        """Return count of currently active nav buttons and visible indicator bars."""
        active_btns = sum(1 for btn in self._buttons.values() if btn.active)
        visible_bars = sum(1 for bar in self._item_bars.values() if bar.winfo_ismapped())
        return active_btns if active_btns == visible_bars else -1

    @property
    def is_collapsed(self) -> bool:
        return self._collapsed

    def toggle_collapse(self) -> None:
        self.set_collapsed(not self._collapsed)

    def set_collapsed(self, collapsed: bool) -> None:
        if self._collapsed == collapsed:
            return
        self._collapsed = collapsed
        if self._width_handle is not None:
            self._width_handle.cancel()
            self._width_handle = None

        start_w = SIDEBAR_WIDTH_EXPANDED if collapsed else SIDEBAR_WIDTH_COLLAPSED
        end_w = SIDEBAR_WIDTH_COLLAPSED if collapsed else SIDEBAR_WIDTH_EXPANDED

        if collapsed:
            self._apply_collapsed_content(True)

        def _step(t: float) -> None:
            if not self.winfo_exists():
                return
            self.configure(width=round(start_w + (end_w - start_w) * t))

        def _done() -> None:
            if not self.winfo_exists():
                return
            if not collapsed:
                self._apply_collapsed_content(False)
            self.after_idle(self.resync_hover)

        self._width_handle = animate(
            self,
            ms=220,
            on_step=_step,
            easing=ease_out_cubic,
            on_done=_done,
            key="sidebar_width",
        )

    def _apply_collapsed_content(self, collapsed: bool) -> None:
        if collapsed:
            self._brand_wrap.pack_forget()
            self._burger_btn.pack_forget()
            self._burger_btn.pack(expand=True)
            for key, _, _ in NAV_ITEMS:
                self._buttons[key].configure(text="", anchor="center", border_spacing=0)
                self._tooltips[key].enabled = True
            self._open_btn.configure(text="", anchor="center", border_spacing=0)
            self._demo_btn.configure(text="", anchor="center", border_spacing=0)
            self._capture_btn.configure(text="", anchor="center", border_spacing=0)
            self._settings_btn.configure(text="", anchor="center", border_spacing=0)
            self._exit_btn.configure(text="", anchor="center", border_spacing=0)
            self._open_tooltip.enabled = True
            self._demo_tooltip.enabled = True
            self._capture_tooltip.enabled = True
            self._settings_tooltip.enabled = True
            self._exit_tooltip.enabled = True
            if self._shortcuts_btn:
                self._shortcuts_btn.pack_forget()
            if self._about_btn:
                self._about_btn.pack_forget()
            self._ver_lbl.pack_forget()
            self._ver_lbl.pack(expand=True)
        else:
            self._burger_btn.pack_forget()
            self._brand_wrap.pack(side="left", fill="both", expand=True)
            self._burger_btn.pack(side="right")
            for key, label, _ in NAV_ITEMS:
                self._buttons[key].configure(text=f"  {label}", anchor="w", border_spacing=10)
                self._tooltips[key].enabled = False
                self._tooltips[key].hide()
            self._open_btn.configure(text="  Open PCAP", anchor="w", border_spacing=10)
            self._demo_btn.configure(text="  Load Demo", anchor="w", border_spacing=10)
            self._capture_btn.configure(text="  Capture & Analyze", anchor="w", border_spacing=10)
            self._settings_btn.configure(text="  Settings", anchor="w", border_spacing=10)
            self._exit_btn.configure(text="  Exit", anchor="w", border_spacing=10)
            self._open_tooltip.enabled = False
            self._open_tooltip.hide()
            self._demo_tooltip.enabled = True
            self._capture_tooltip.enabled = True
            self._settings_tooltip.enabled = False
            self._settings_tooltip.hide()
            self._exit_tooltip.enabled = False
            self._exit_tooltip.hide()
            self._ver_lbl.pack_forget()
            if self._shortcuts_btn:
                self._shortcuts_btn.pack(side="left")
            if self._about_btn:
                self._about_btn.pack(side="left", padx=(2, 0))
            self._ver_lbl.pack(side="right", padx=SPACE_XS)

    def all_buttons(self) -> list[HoverButton]:
        """Return every HoverButton owned by the sidebar."""
        items: list[HoverButton] = [
            self._burger_btn,
            *self._buttons.values(),
            self._open_btn,
            self._demo_btn,
            self._capture_btn,
            self._settings_btn,
            self._exit_btn,
        ]
        if self._shortcuts_btn is not None:
            items.append(self._shortcuts_btn)
        if self._about_btn is not None:
            items.append(self._about_btn)
        return items

    def resync_hover(self) -> None:
        """Clear pressed state and recompute hover from live pointer coordinates."""
        if not self.winfo_exists():
            return
        for btn in self.all_buttons():
            btn.resync_hover()

    def restyle_theme(self) -> None:
        """Refresh sidebar button fills/borders for current appearance mode."""
        for btn in self.all_buttons():
            btn.restyle_theme()

    def destroy(self) -> None:
        if self._width_handle is not None:
            self._width_handle.cancel()
            self._width_handle = None
        cancel_widget_animations(self)
        super().destroy()
