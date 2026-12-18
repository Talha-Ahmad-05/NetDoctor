import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""In-window modal sheet builders for Settings, Shortcuts, About, and Confirmations.

Owner: Talha
"""

import tkinter as tk
from typing import Callable, Optional
import customtkinter as ctk

import config
from presentation.assets import get_logo, list_missing_assets
from presentation.components.button import HoverButton
from presentation.components.sheet import ModalSheet, SheetManager
from presentation.settings_store import load_user_settings, save_user_settings
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_TEXT_ON_ACCENT,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    font_body,
    font_h3,
    font_mono,
    font_small,
)


def open_settings_sheet(
    sheet_manager: SheetManager,
    on_appearance_change: Optional[Callable[[str], None]] = None,
    on_saved: Optional[Callable[[], None]] = None,
) -> ModalSheet:
    """Open Settings sheet with live Dark/Light/System theme selector and persisted toggles."""
    saved = load_user_settings()

    def _build(sheet: ModalSheet) -> None:
        body = sheet.body

        mode_var = tk.StringVar(value=str(saved.get("appearance_mode", "Dark")))
        anim_var = tk.BooleanVar(value=bool(config.ANIMATIONS_ENABLED))
        win_var = tk.StringVar(value=str(config.WINDOW_SECONDS))
        scan_var = tk.StringVar(value=str(config.PORT_SCAN_MIN_PORTS))
        arp_var = tk.StringVar(value=str(config.ARP_SPOOF_WINDOW_S))
        acl_var = tk.DoubleVar(value=float(config.ACL_MIN_CONFIDENCE))

        # Appearance Mode Segmented Control (Live Apply)
        theme_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        theme_card.pack(fill="x", pady=(0, SPACE_1 + 4))

        theme_top = ctk.CTkFrame(theme_card, fg_color="transparent", height=1)
        theme_top.pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 2, SPACE_1))
        ctk.CTkLabel(
            theme_top,
            text="Appearance Theme",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(side="left")
        ctk.CTkLabel(
            theme_top,
            text="Applies live without restart",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="e",
            height=0,
        ).pack(side="right")

        def _on_mode_select(val: str) -> None:
            if on_appearance_change:
                on_appearance_change(val)
            save_user_settings(val, bool(anim_var.get()))

        seg = ctk.CTkSegmentedButton(
            theme_card,
            values=["Dark", "Light", "System"],
            variable=mode_var,
            selected_color=COLOR_ACCENT,
            selected_hover_color=COLOR_ACCENT,
            unselected_color=COLOR_SURFACE,
            unselected_hover_color=COLOR_BORDER,
            text_color=COLOR_TEXT,
            fg_color=COLOR_SURFACE,
            font=font_small(bold=True),
            command=_on_mode_select,
        )
        seg.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1 + 4))

        # Animation toggle row
        anim_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        anim_card.pack(fill="x", pady=(0, SPACE_1 + 4))

        anim_txt = ctk.CTkFrame(anim_card, fg_color="transparent", height=1)
        anim_txt.pack(side="left", fill="both", expand=True, padx=SPACE_2, pady=SPACE_1 + 2)
        ctk.CTkLabel(
            anim_txt,
            text="UI Animations",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x")
        ctk.CTkLabel(
            anim_txt,
            text="Smooth 60fps transitions, slides, and count-ups",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
            wraplength=310,
            justify="left",
        ).pack(fill="x")

        ctk.CTkSwitch(
            anim_card,
            text="",
            variable=anim_var,
            width=48,
            progress_color=COLOR_ACCENT,
            fg_color=COLOR_BORDER,
        ).pack(side="right", padx=SPACE_2)

        # Numeric parameter rows
        params_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        params_card.pack(fill="x", pady=(0, SPACE_1 + 4))

        def _add_entry_row(label: str, hint: str, var: tk.StringVar) -> None:
            row = ctk.CTkFrame(params_card, fg_color="transparent", height=1)
            row.pack(fill="x", padx=SPACE_2, pady=SPACE_1)
            lbl_col = ctk.CTkFrame(row, fg_color="transparent", height=1)
            lbl_col.pack(side="left", fill="x", expand=True, padx=(0, SPACE_1))
            ctk.CTkLabel(lbl_col, text=label, font=font_body(bold=True), text_color=COLOR_TEXT, anchor="w", height=0).pack(fill="x")
            ctk.CTkLabel(lbl_col, text=hint, font=font_small(), text_color=COLOR_MUTED, anchor="w", height=0, wraplength=320, justify="left").pack(fill="x")
            ctk.CTkEntry(
                row,
                textvariable=var,
                width=90,
                height=30,
                fg_color=COLOR_SURFACE,
                border_color=COLOR_BORDER,
                text_color=COLOR_TEXT,
                font=font_mono(12),
                justify="right",
            ).pack(side="right")

        _add_entry_row("Window Size (seconds)", "Aggregation interval for telemetry windows", win_var)
        _add_entry_row("Port-Scan Min Ports", "Distinct destination ports triggering alert", scan_var)
        _add_entry_row("ARP Spoof Window (s)", "Evaluation window for MAC conflict checks", arp_var)

        acl_row = ctk.CTkFrame(params_card, fg_color="transparent", height=1)
        acl_row.pack(fill="x", padx=SPACE_2, pady=(SPACE_1, SPACE_1 + 4))
        acl_top = ctk.CTkFrame(acl_row, fg_color="transparent", height=1)
        acl_top.pack(fill="x")
        ctk.CTkLabel(acl_top, text="ACL Min Confidence", font=font_body(bold=True), text_color=COLOR_TEXT, height=0).pack(side="left")
        acl_val_lbl = ctk.CTkLabel(acl_top, text=f"{acl_var.get():.2f}", font=font_mono(12, bold=True), text_color=COLOR_ACCENT, height=0)
        acl_val_lbl.pack(side="right")

        def _on_slider(val: float) -> None:
            acl_val_lbl.configure(text=f"{float(val):.2f}")

        ctk.CTkSlider(
            acl_row,
            from_=0.50,
            to=0.99,
            number_of_steps=49,
            variable=acl_var,
            progress_color=COLOR_ACCENT,
            button_color=COLOR_ACCENT,
            command=_on_slider,
        ).pack(fill="x", pady=(SPACE_XS, 0))

        # Footer action bar
        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom", pady=(SPACE_1, 0))

        def _apply() -> None:
            config.ANIMATIONS_ENABLED = bool(anim_var.get())
            try:
                config.WINDOW_SECONDS = max(1, int(win_var.get().strip()))
            except ValueError:
                pass
            try:
                config.PORT_SCAN_MIN_PORTS = max(2, int(scan_var.get().strip()))
            except ValueError:
                pass
            try:
                config.ARP_SPOOF_WINDOW_S = max(5, int(arp_var.get().strip()))
            except ValueError:
                pass
            config.ACL_MIN_CONFIDENCE = round(float(acl_var.get()), 2)
            save_user_settings(mode_var.get(), config.ANIMATIONS_ENABLED)
            sheet_manager.close_sheet(sheet)
            if on_saved:
                on_saved()

        HoverButton(footer, text="Cancel", variant="secondary", border_spacing=12, command=sheet.request_close).pack(side="right", padx=(SPACE_1, 0))
        HoverButton(footer, text="Save Changes", variant="primary", border_spacing=14, command=_apply).pack(side="right")

    return sheet_manager.open_sheet(
        title="Settings",
        subtitle="Appearance, animations, and runtime analysis thresholds",
        width=540,
        height=0,
        closeable=True,
        builder=_build,
    )


def open_shortcuts_sheet(sheet_manager: SheetManager) -> ModalSheet:
    """Open the keyboard shortcuts reference sheet."""
    shortcuts: tuple[tuple[str, str], ...] = (
        ("Ctrl + O", "Open Wireshark PCAP / PCAPNG capture"),
        ("Ctrl + D", "Run simulated Demo Capture"),
        ("Ctrl + L", "Capture & Analyze live network traffic"),
        ("Ctrl + 0", "Jump to Home (Welcome) page"),
        ("Ctrl + 1 .. 7", "Switch between Dashboard, Connections, Anomalies, Security, ACL, Reports, Model"),
        ("Alt + Left / Right", "Navigate back / forward in page history"),
        ("Ctrl + B", "Expand or collapse navigation sidebar"),
        ("Ctrl + ,", "Open Settings sheet"),
        ("Ctrl + Q", "Exit NetDoctor (with confirmation)"),
        ("F11", "Toggle fullscreen window mode"),
        ("Esc", "Close top sheet, cancel analysis, close panel, clear input, back, or exit"),
    )

    def _build(sheet: ModalSheet) -> None:
        body = sheet.body
        list_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        list_card.pack(fill="both", expand=True, pady=(0, SPACE_2))

        for idx, (keys, desc) in enumerate(shortcuts):
            row = ctk.CTkFrame(list_card, fg_color="transparent", height=1)
            row.pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 4 if idx == 0 else SPACE_1, SPACE_1))
            pill = ctk.CTkFrame(row, fg_color=COLOR_BORDER, corner_radius=RADIUS_BADGE, height=1)
            pill.pack(side="left")
            ctk.CTkLabel(
                pill,
                text=keys,
                font=font_mono(11, bold=True),
                text_color=COLOR_ACCENT,
                height=0,
                padx=SPACE_1 + 2,
                pady=3,
            ).pack()
            ctk.CTkLabel(
                row,
                text=desc,
                font=font_body(),
                text_color=COLOR_TEXT,
                anchor="w",
                justify="left",
                height=0,
                wraplength=340,
            ).pack(side="left", padx=(SPACE_2, 0), fill="x", expand=True)

        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom")
        HoverButton(footer, text="Done", variant="primary", border_spacing=14, command=sheet.request_close).pack(side="right")

    return sheet_manager.open_sheet(
        title="Keyboard Shortcuts",
        subtitle="Navigate and inspect captures without leaving your keyboard",
        width=560,
        height=0,
        closeable=True,
        builder=_build,
    )


def open_about_sheet(
    sheet_manager: SheetManager,
    on_open_shortcuts: Optional[Callable[[], None]] = None,
) -> ModalSheet:
    """Open the About NetDoctor sheet listing app metadata, tech stack, and project team."""

    def _build(sheet: ModalSheet) -> None:
        body = sheet.body
        hero = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        hero.pack(fill="x", pady=(0, SPACE_2))

        ctk.CTkLabel(hero, text="", image=get_logo(size=(56, 56))).pack(side="left", padx=SPACE_2, pady=SPACE_2)
        info_col = ctk.CTkFrame(hero, fg_color="transparent", height=1)
        info_col.pack(side="left", fill="both", expand=True, pady=SPACE_2, padx=(0, SPACE_2))
        ctk.CTkLabel(info_col, text=f"{config.APP_NAME}  v{config.APP_VERSION}", font=font_h3(), text_color=COLOR_TEXT, anchor="w", height=0).pack(fill="x")
        ctk.CTkLabel(
            info_col,
            text=config.APP_DESCRIPTION,
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            height=0,
            wraplength=360,
        ).pack(fill="x", pady=(2, 0))
        ctk.CTkLabel(
            info_col,
            text="BSCS-15C  •  Computer Networks Semester Project",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(4, 0))

        # Tech Stack Card
        stack_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        stack_card.pack(fill="x", pady=(0, SPACE_1 + 4))
        ctk.CTkLabel(
            stack_card,
            text="TECH STACK",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_1, 2))
        ctk.CTkLabel(
            stack_card,
            text="Python  •  customtkinter  •  scapy  •  scikit-learn  •  matplotlib",
            font=font_mono(11, bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            height=0,
            wraplength=460,
        ).pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1 + 2))

        # Project Team Card
        team_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        team_card.pack(fill="both", expand=True, pady=(0, SPACE_2))
        ctk.CTkLabel(
            team_card,
            text="PROJECT TEAM",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_1, SPACE_XS))

        team_rows = (
            ("Abdul Haseeb", "Network Metrics & Pipeline Lead"),
            ("Muhammad Abdul Wahid", "AI/ML & Evaluation Lead"),
            ("Talha Ahmad", "Security & Dashboard Lead"),
        )
        for member, role in team_rows:
            r = ctk.CTkFrame(team_card, fg_color="transparent", height=1)
            r.pack(fill="x", padx=SPACE_2, pady=SPACE_XS + 1)
            ctk.CTkLabel(r, text=member, font=font_small(bold=True), text_color=COLOR_TEXT, anchor="w", height=0).pack(side="left")
            ctk.CTkLabel(r, text=role, font=font_small(), text_color=COLOR_MUTED, anchor="e", height=0).pack(side="right")

        missing_count = len(list_missing_assets())
        ctk.CTkLabel(
            team_card,
            text=f"Optional fonts/extras using built-in fallbacks: {missing_count}",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=440,
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_XS, SPACE_1))

        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom")
        HoverButton(footer, text="Close", variant="primary", border_spacing=14, command=sheet.request_close).pack(side="right")
        if on_open_shortcuts is not None:
            def _jump_shortcuts() -> None:
                sheet_manager.close_sheet(sheet, immediate=True)
                on_open_shortcuts()

            HoverButton(
                footer,
                text="Keyboard Shortcuts",
                variant="secondary",
                border_spacing=12,
                command=_jump_shortcuts,
            ).pack(side="right", padx=(0, SPACE_1))

    return sheet_manager.open_sheet(
        title=f"About {config.APP_NAME}",
        subtitle="BSCS-15C • Computer Networks Semester Project",
        width=560,
        height=0,
        closeable=True,
        builder=_build,
    )


def open_confirm_sheet(
    sheet_manager: SheetManager,
    title: str,
    message: str,
    confirm_label: str = "Confirm",
    confirm_variant: str = "primary",
    on_confirm: Optional[Callable[[], None]] = None,
) -> ModalSheet:
    """Open an in-window confirmation dialog sheet."""

    def _build(sheet: ModalSheet) -> None:
        body = sheet.body
        ctk.CTkLabel(
            body,
            text=message,
            font=font_body(),
            text_color=COLOR_TEXT,
            wraplength=390,
            justify="left",
            anchor="w",
            height=0,
        ).pack(fill="x", pady=(SPACE_1, SPACE_2))

        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom")

        def _confirm() -> None:
            sheet_manager.close_sheet(sheet, immediate=True)
            if on_confirm:
                on_confirm()

        HoverButton(footer, text="Cancel", variant="secondary", border_spacing=12, command=sheet.request_close).pack(side="right", padx=(SPACE_1, 0))
        HoverButton(footer, text=confirm_label, variant=confirm_variant, border_spacing=14, command=_confirm).pack(side="right")

    return sheet_manager.open_sheet(
        title=title,
        subtitle="Please confirm action",
        width=460,
        height=0,
        closeable=True,
        builder=_build,
    )
