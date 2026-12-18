import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Reference-style launcher page with 7 keyboard-navigated action cards and Recent Captures.

Owner: Talha
"""

from collections.abc import Callable
import os
import tkinter as tk
from typing import Any, Optional
import customtkinter as ctk
from PIL import ImageTk

from engine.models import AnalysisResult
from presentation.animations import animate, cancel_widget_animations, ease_out_back
from presentation.assets import bucket_size, get_background, get_icon
from presentation.components.button import HoverButton, IconButton
from presentation.components.card import Card
from presentation.components.tooltip import Tooltip
from presentation.pages.base_page import BasePage
from presentation.settings_store import get_recent_captures, remove_recent_capture
from presentation.theme import (
    COLOR_ACCENT_FG,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SUCCESS_BG,
    COLOR_SUCCESS_FG,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_TEXT_DISABLED,
    RADIUS_BADGE,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    color,
    current_mode,
    ellipsize_text,
    font_h3,
    font_mono,
    font_small,
    font_title,
    token,
)


class _MenuCard(Card):
    """54px tall interactive launcher menu card with circle icon, subtitle, and chevron."""

    def __init__(
        self,
        master: tk.Misc,
        key: str,
        title: str,
        subtitle: str,
        icon_name: str,
        accent_token: str,
        badge_bg_token: str,
        on_activate: Callable[[], None],
        enabled: bool = True,
    ) -> None:
        self.menu_key = key
        self._accent_token = accent_token
        self._badge_bg_token = badge_bg_token
        self._icon_name = icon_name
        self._enabled = enabled
        self._on_activate = on_activate

        super().__init__(
            master=master,
            fg_token="surface",
            border_token="border",
            hover_border_token=accent_token,
            hover_lift=enabled,
            on_click=self._invoke_if_enabled,
            width=450,
            height=50,
        )
        self.pack_propagate(False)
        self.grid_propagate(False)

        inner = tk.Frame(self, bg=color("surface"), highlightthickness=0, borderwidth=0)
        inner.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_XS)
        self._inner_tk = inner

        self._circle = ctk.CTkFrame(
            inner,
            width=32,
            height=32,
            corner_radius=16,
            fg_color=token(badge_bg_token if enabled else "surface_alt"),
        )
        self._circle.pack(side="left", padx=(0, SPACE_1 + 4))
        self._circle.pack_propagate(False)

        self._icon_lbl = ctk.CTkLabel(
            self._circle,
            text="",
            image=get_icon(icon_name, color_token=accent_token if enabled else "text_disabled", size=(16, 16)),
        )
        self._icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

        txt_col = tk.Frame(inner, bg=color("surface"), highlightthickness=0, borderwidth=0)
        txt_col.pack(side="left", fill="both", expand=True)
        self._txt_col = txt_col

        self._title_lbl = ctk.CTkLabel(
            txt_col,
            text=title,
            font=font_h3(),
            text_color=COLOR_TEXT if enabled else COLOR_TEXT_DISABLED,
            bg_color=COLOR_SURFACE,
            anchor="w",
            height=0,
        )
        self._title_lbl.pack(fill="x", pady=(1, 0))

        self._sub_lbl = ctk.CTkLabel(
            txt_col,
            text=subtitle,
            font=font_small(),
            text_color=COLOR_MUTED if enabled else COLOR_TEXT_DISABLED,
            bg_color=COLOR_SURFACE,
            anchor="w",
            height=0,
        )
        self._sub_lbl.pack(fill="x")

        self._chevron_lbl = ctk.CTkLabel(
            inner,
            text="",
            image=get_icon("chevron_right", color_token="muted" if enabled else "text_disabled", size=(15, 15)),
            bg_color=COLOR_SURFACE,
        )
        self._chevron_lbl.pack(side="right", padx=(SPACE_1, 0))

        self.refresh_hover_bindings()

    @property
    def is_enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self._hover_lift = enabled
        hand = "pointinghand" if sys.platform == "darwin" else "hand2"
        try:
            super().configure(cursor=hand if enabled else "arrow")
        except tk.TclError:
            pass
        self._circle.configure(fg_color=token(self._badge_bg_token if enabled else "surface_alt"))
        self._icon_lbl.configure(
            image=get_icon(
                self._icon_name,
                color_token=self._accent_token if enabled else "text_disabled",
                size=(16, 16),
            )
        )
        self._title_lbl.configure(text_color=COLOR_TEXT if enabled else COLOR_TEXT_DISABLED)
        self._sub_lbl.configure(text_color=COLOR_MUTED if enabled else COLOR_TEXT_DISABLED)
        self._chevron_lbl.configure(
            image=get_icon("chevron_right", color_token="muted" if enabled else "text_disabled", size=(15, 15))
        )
        if not enabled:
            self.set_selected(False)

    def set_selected(self, selected: bool) -> None:
        self.active = selected and self._enabled
        self._apply_border_hex(self._target_border_hex())

    def _invoke_if_enabled(self) -> None:
        if self._enabled:
            self._on_activate()

    def restyle_theme(self) -> None:
        super().restyle_theme()
        surf = color("surface")
        if self._inner_tk.winfo_exists():
            self._inner_tk.configure(bg=surf)
        if self._txt_col.winfo_exists():
            self._txt_col.configure(bg=surf)


class WelcomePage(BasePage):
    """Launcher page with procedural glow background, 7 action cards, and Recent Captures."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_open_pcap: Callable[[], None],
        on_try_demo: Callable[[], None],
        on_open_dashboard: Callable[[], None],
        on_open_model: Callable[[], None],
        on_open_settings: Callable[[], None],
        on_open_shortcuts_about: Callable[[], None],
        on_exit: Callable[[], None],
        on_toggle_theme: Callable[[], None],
        on_live_capture: Optional[Callable[[], None]] = None,
        on_open_recent: Optional[Callable[[str], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="",
            description="",
            show_header=False,
            **kwargs,
        )
        self.content_frame.pack_configure(padx=0, pady=0)

        self._on_open_pcap = on_open_pcap
        self._on_try_demo = on_try_demo
        self._on_live_capture = on_live_capture
        self._on_open_dashboard = on_open_dashboard
        self._on_open_model = on_open_model
        self._on_open_settings = on_open_settings
        self._on_open_shortcuts_about = on_open_shortcuts_about
        self._on_exit = on_exit
        self._on_toggle_theme = on_toggle_theme
        self._on_open_recent = on_open_recent

        self._entrance_played = False
        self._load_enabled = True
        self._bg_photo: Optional[ImageTk.PhotoImage] = None
        self._last_bg_key: Optional[tuple[int, int, str]] = None
        self._menu_cards: list[_MenuCard] = []
        self._selected_idx: int = 0
        self._recent_buttons: list[HoverButton] = []

        # Full-bleed procedural background label
        self._bg_label = tk.Label(self.content_frame, bg=color("bg"), borderwidth=0, highlightthickness=0)
        self._bg_label.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
        self._bg_label.lower()

        # Top-right bar: capture-status chip + sun/moon quick theme toggle
        top_bar = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        top_bar.pack(fill="x", padx=SPACE_2, pady=(SPACE_2, 0))

        self._theme_btn = IconButton(
            top_bar,
            icon=self._theme_icon(),
            size=34,
            variant="secondary",
            command=self._on_toggle_theme,
        )
        self._theme_btn.pack(side="right", padx=(SPACE_1, 0))

        self._status_chip = ctk.CTkFrame(
            top_bar,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BADGE,
            height=1,
        )
        self._status_chip.pack(side="right")
        self._status_chip_lbl = ctk.CTkLabel(
            self._status_chip,
            text="No Capture Loaded",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            height=0,
            padx=SPACE_1 + 4,
            pady=SPACE_XS + 2,
        )
        self._status_chip_lbl.pack()

        # Centered vertical column stage
        self._center_wrap = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        self._center_wrap.pack(expand=True, pady=(SPACE_XS, SPACE_XS))

        # Decorative Title Row
        title_box = ctk.CTkFrame(self._center_wrap, fg_color="transparent", height=1)
        title_box.pack(pady=(0, SPACE_1 + 4))

        ctk.CTkLabel(
            title_box,
            text="—◆ NETDOCTOR ◆—",
            font=font_title(),
            text_color=COLOR_TEXT,
            height=0,
        ).pack()

        ctk.CTkLabel(
            title_box,
            text="AI-ASSISTED NETWORK TRAFFIC ANALYZER",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT_FG,
            height=0,
        ).pack(pady=(SPACE_XS, 0))

        # Side-by-side main launcher columns: Menu Stack (left) + Recent Captures (right)
        columns = ctk.CTkFrame(self._center_wrap, fg_color="transparent", height=1)
        columns.pack()

        self._menu_col = ctk.CTkFrame(columns, fg_color="transparent", width=450, height=1)
        self._menu_col.pack(side="left", anchor="n")

        specs = (
            ("open_pcap", "Open PCAP File", "Select a saved Wireshark .pcap or .pcapng capture", "open_file", "accent_fg", "accent_bg", self._on_open_pcap, True),
            ("demo", "Try Demo Capture", "Simulate traffic with port scan, ARP spoof & anomalies", "play", "violet_fg", "violet_bg", self._on_try_demo, True),
            ("capture", "Capture & Analyze", "Sniff live network traffic via Npcap and analyze immediately", "capture", "accent_fg", "accent_bg", self._handle_live_capture, True),
            ("dashboard", "Dashboard", "Inspect KPIs, verdict banner, charts & findings", "dashboard", "success_fg", "success_bg", self._on_open_dashboard, False),
            ("model", "Model & Benchmark", "Inspect Isolation Forest evaluation, charts & retrain", "model", "accent_fg", "accent_bg", self._on_open_model, True),
            ("settings", "Settings & Theme", "Configure Dark/Light theme, animations & thresholds", "settings", "accent_fg", "accent_bg", self._on_open_settings, True),
            ("shortcuts_about", "Shortcuts & About", "Keyboard shortcuts, tech stack & project team", "info", "muted", "surface_alt", self._on_open_shortcuts_about, True),
            ("exit", "Exit", "Close NetDoctor and cancel running analysis", "power", "danger_fg", "danger_bg", self._on_exit, True),
        )
        for key, title, sub, icon_name, acc_tok, bg_tok, cb, enabled in specs:
            card = _MenuCard(
                self._menu_col,
                key=key,
                title=title,
                subtitle=sub,
                icon_name=icon_name,
                accent_token=acc_tok,
                badge_bg_token=bg_tok,
                on_activate=cb,
                enabled=enabled,
            )
            card.pack(pady=(0, SPACE_XS))
            self._menu_cards.append(card)

        self._apply_selection(0)

        # Right Column: Recent Captures Card (max 8)
        self._recent_card = Card(columns, hover_lift=False, width=320, height=428)
        self._recent_card.pack(side="left", anchor="n", padx=(SPACE_2, 0))
        self._recent_card.pack_propagate(False)

        rc_pad = ctk.CTkFrame(self._recent_card, fg_color="transparent", height=1)
        rc_pad.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)

        ctk.CTkLabel(
            rc_pad,
            text="Recent Captures",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x")

        ctk.CTkLabel(
            rc_pad,
            text="Click to analyze (last 8 files)",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(2, SPACE_1 + 2))

        self._recent_list_frame = ctk.CTkFrame(rc_pad, fg_color="transparent", height=1)
        self._recent_list_frame.pack(fill="both", expand=True)

        self.refresh_recent_captures()

        # Footer keycap pills
        footer = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        footer.pack(side="bottom", pady=(0, SPACE_1 + 4))

        for keycap, desc in (("Up/Down", "Select"), ("Enter", "Confirm"), ("Ctrl+7", "Model"), ("Esc", "Quit")):
            group = ctk.CTkFrame(footer, fg_color="transparent", height=1)
            group.pack(side="left", padx=SPACE_1)

            cap = ctk.CTkFrame(
                group,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BADGE,
                height=1,
            )
            cap.pack(side="left")
            ctk.CTkLabel(
                cap,
                text=keycap,
                font=font_mono(11, bold=True),
                text_color=COLOR_ACCENT_FG,
                height=0,
                padx=SPACE_1,
                pady=2,
            ).pack()
            ctk.CTkLabel(
                group,
                text=desc,
                font=font_small(),
                text_color=COLOR_MUTED,
                height=0,
                padx=SPACE_XS,
            ).pack(side="left")

        self.content_frame.bind("<Configure>", lambda _e: self._request_background(), add=True)

    def refresh_recent_captures(self) -> None:
        """Rebuild the Recent Captures list (max 8), marking missing files with Remove button."""
        for child in list(self._recent_list_frame.winfo_children()):
            child.destroy()
        self._recent_buttons.clear()

        paths = get_recent_captures()
        if not paths:
            empty_box = ctk.CTkFrame(
                self._recent_list_frame,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=8,
                height=1,
            )
            empty_box.pack(fill="x", pady=SPACE_1)
            ctk.CTkLabel(
                empty_box,
                text="No recent PCAPs yet.\nUse Open PCAP File to begin.",
                font=font_small(),
                text_color=COLOR_MUTED,
                justify="center",
                height=0,
                pady=SPACE_2,
            ).pack(fill="x", padx=SPACE_1)
            return

        for p_str in paths:
            p = pathlib.Path(p_str)
            exists = os.path.isfile(p_str)
            row = ctk.CTkFrame(
                self._recent_list_frame,
                fg_color=COLOR_SURFACE_ALT if exists else COLOR_SURFACE,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=8,
                height=36,
            )
            row.pack(fill="x", pady=(0, SPACE_XS + 1))
            row.pack_propagate(False)
            row._theme_bg_token = "surface_alt" if exists else "surface"  # type: ignore[attr-defined]

            if exists:
                lbl_text = ellipsize_text(p.name, 30)
                btn = HoverButton(
                    row,
                    text=f"  {lbl_text}",
                    variant="ghost",
                    fg_token="transparent",
                    hover_token="surface_hover",
                    text_token="text",
                    hover_text_token="accent_fg",
                    image=get_icon("open_file", color_token="accent_fg", size=(14, 14)),
                    compound="left",
                    anchor="w",
                    height=32,
                    border_spacing=8,
                    font=font_small(bold=True),
                    state="normal" if self._load_enabled else "disabled",
                    command=lambda path_arg=p_str: self._handle_open_recent(path_arg),
                )
                btn.pack(side="left", fill="both", expand=True, padx=2, pady=2)
                Tooltip(btn, p_str, position="left", enabled=True)
                self._recent_buttons.append(btn)
            else:
                lbl = ctk.CTkLabel(
                    row,
                    text=f"{ellipsize_text(p.name, 22)} (missing)",
                    font=font_small(),
                    text_color=COLOR_TEXT_DISABLED,
                    anchor="w",
                    height=0,
                )
                lbl.pack(side="left", fill="both", expand=True, padx=SPACE_1)
                Tooltip(lbl, f"Missing file: {p_str}", position="left", enabled=True)

                rm_btn = IconButton(
                    row,
                    icon=get_icon("close", color_token="danger_fg", size=(12, 12)),
                    size=26,
                    command=lambda path_arg=p_str: self._handle_remove_recent(path_arg),
                )
                rm_btn.pack(side="right", padx=SPACE_XS)
                Tooltip(rm_btn, "Remove from recent captures", position="left", enabled=True)

    def _handle_live_capture(self) -> None:
        if self._on_live_capture is not None:
            self._on_live_capture()

    def _handle_open_recent(self, path_str: str) -> None:
        if self._on_open_recent is not None:
            self._on_open_recent(path_str)

    def _handle_remove_recent(self, path_str: str) -> None:
        remove_recent_capture(path_str)
        self.refresh_recent_captures()

    def _theme_icon(self) -> ctk.CTkImage:
        icon_name = "sun" if current_mode() == "Dark" else "moon"
        return get_icon(icon_name, color_token="text", size=(18, 18))

    def _request_background(self) -> None:
        if not self.winfo_exists() or not self._is_active_page:
            return
        w = max(640, self.content_frame.winfo_width())
        h = max(480, self.content_frame.winfo_height())
        mode = current_mode()
        bw, bh = bucket_size((w, h))
        key = (bw, bh, mode)
        if key == self._last_bg_key and self._bg_photo is not None:
            return
        self._last_bg_key = key

        photo = get_background((bw, bh), mode=mode, host=self, on_ready=lambda p, k=key: self._apply_bg(p, k))
        if photo is not None:
            self._apply_bg(photo, key)

    def _apply_bg(self, photo: ImageTk.PhotoImage, key: tuple[int, int, str]) -> None:
        if key != self._last_bg_key or not self.winfo_exists() or not self._bg_label.winfo_exists():
            return
        self._bg_photo = photo
        self._bg_label.configure(image=photo)
        self._bg_label.lower()

    def _apply_selection(self, idx: int) -> None:
        self._selected_idx = idx
        for i, card in enumerate(self._menu_cards):
            card.set_selected(i == idx)

    def move_selection(self, delta: int) -> None:
        """Move glowing keyboard selection Up (-1) or Down (+1), skipping disabled items."""
        n = len(self._menu_cards)
        if n == 0:
            return
        idx = self._selected_idx
        for _ in range(n):
            idx = (idx + delta) % n
            if self._menu_cards[idx].is_enabled:
                self._apply_selection(idx)
                return

    def activate_selected(self) -> None:
        """Invoke the currently selected menu card."""
        if 0 <= self._selected_idx < len(self._menu_cards):
            card = self._menu_cards[self._selected_idx]
            if card.is_enabled:
                card._invoke_if_enabled()

    @property
    def selected_key(self) -> str:
        return self._menu_cards[self._selected_idx].menu_key

    def set_load_enabled(self, enabled: bool) -> None:
        """Enable or disable capture/training load cards & recent items while busy."""
        self._load_enabled = enabled
        for card in self._menu_cards:
            if card.menu_key in ("open_pcap", "demo", "capture"):
                card.set_enabled(enabled)
        state = "normal" if enabled else "disabled"
        for btn in self._recent_buttons:
            if btn.winfo_exists():
                btn.configure(state=state)
        if enabled:
            self._apply_selection(self._selected_idx)

    def on_show(self) -> None:
        self._request_background()
        self.refresh_recent_captures()
        if self._entrance_played:
            return
        self._entrance_played = True

        def _step(t: float) -> None:
            if not self._center_wrap.winfo_exists():
                return
            pad_top = max(0, round(16 * (1.0 - t)))
            self._center_wrap.pack_configure(pady=(SPACE_XS + pad_top, SPACE_XS))

        animate(self._center_wrap, ms=280, on_step=_step, easing=ease_out_back, key="welcome_rise")

    def on_resize(self) -> None:
        self._request_background()

    def on_theme_change(self) -> None:
        super().on_theme_change()
        if self._bg_label.winfo_exists():
            self._bg_label.configure(bg=color("bg"))
        self._theme_btn.configure(image=self._theme_icon())
        self._last_bg_key = None
        self._request_background()

    def on_result(self, result: AnalysisResult) -> None:
        """Enable Dashboard menu card, update status chip, and refresh recent captures."""
        src_name = pathlib.Path(result.source_file).name
        self._status_chip.configure(fg_color=COLOR_SUCCESS_BG, border_color=COLOR_SUCCESS_FG)
        self._status_chip_lbl.configure(
            text=f"Loaded: {src_name}  •  {result.packets_total:,} pkts",
            text_color=COLOR_SUCCESS_FG,
        )
        for card in self._menu_cards:
            if card.menu_key == "dashboard":
                card.set_enabled(True)
        self.refresh_recent_captures()

    def destroy(self) -> None:
        cancel_widget_animations(self._center_wrap)
        super().destroy()
