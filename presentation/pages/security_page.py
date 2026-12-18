import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Security findings card view (Port Scan, ARP Spoofing) with ScrollFrame and live theming.

Owner: Talha
"""

from collections.abc import Callable
import time
import tkinter as tk
from typing import Any, Optional
import customtkinter as ctk

from engine.models import AnalysisResult, Finding
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.scroll_frame import ScrollFrame
from presentation.components.stat_card import StatCard
from presentation.pages.base_page import BasePage
from presentation.theme import (
    CATEGORY_COLORS,
    COLOR_ACCENT_FG,
    COLOR_BG,
    COLOR_BORDER,
    COLOR_DANGER_BG,
    COLOR_DANGER_FG,
    COLOR_MUTED,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    SEVERITY_BG_COLORS,
    SEVERITY_COLORS,
    SEVERITY_TOKEN_MAP,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    color,
    font_body,
    font_h3,
    font_mono,
    font_small,
)


class SecurityPage(BasePage):
    """View presenting rich finding cards for port scans, ARP spoofing, and network faults."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_view_acl: Optional[Callable[[str], None]] = None,
        on_inspect_finding: Optional[Callable[[Finding], None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="Security Threats & Findings",
            description="Heuristic port-scan and ARP-spoof detections with forensic evidence and ACL links.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No Security Scan Loaded",
            empty_subtitle="Open a .pcap capture or run Demo Capture to inspect port-scan, ARP-spoof, and fault findings.",
            **kwargs,
        )
        self._on_view_acl = on_view_acl
        self._on_inspect_finding = on_inspect_finding
        self._acl_finding_ids: set[str] = set()
        self._tk_bg_frames: list[tuple[tk.Frame, str]] = []
        self._tk_styled_labels: list[tuple[tk.Label, str, str]] = []

        self.content_frame.grid_rowconfigure(0, weight=0)
        self.content_frame.grid_rowconfigure(1, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        kpi_row = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        kpi_row.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_2))
        for i in range(3):
            kpi_row.grid_columnconfigure(i, weight=1, uniform="sec_kpi")

        self.card_scans = StatCard(
            kpi_row,
            title="Port Scans",
            initial_value="0",
            subtitle="TCP SYN reconnaissance",
            accent_token="danger_fg",
            badge_bg_token="danger_bg",
            icon_name="security",
        )
        self.card_scans.grid(row=0, column=0, padx=(0, SPACE_1), sticky="nsew")

        self.card_arp = StatCard(
            kpi_row,
            title="ARP Spoofing",
            initial_value="0",
            subtitle="MAC/IP cache conflicts",
            accent_token="warning_fg",
            badge_bg_token="warning_bg",
            icon_name="warning",
        )
        self.card_arp.grid(row=0, column=1, padx=SPACE_1, sticky="nsew")

        self.card_conf = StatCard(
            kpi_row,
            title="Mean Confidence",
            initial_value="0.0%",
            subtitle="Detection certainty",
            accent_token="accent_fg",
            badge_bg_token="accent_bg",
            icon_name="shield",
        )
        self.card_conf.grid(row=0, column=2, padx=(SPACE_1, 0), sticky="nsew")

        self._scroll = ScrollFrame(self.content_frame, bg_token="bg", fg_color=COLOR_BG)
        self._scroll.grid(row=1, column=0, sticky="nsew")

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        prev_scroll_y = self._scroll.get_scroll_y()
        self._acl_finding_ids = {acl.finding_id for acl in result.acl_recommendations}

        scan_count = sum(1 for f in result.findings if f.category == "PORT_SCAN")
        arp_count = sum(1 for f in result.findings if f.category == "ARP_SPOOF")
        conf_mean = (
            sum(f.confidence for f in result.findings) / len(result.findings)
            if result.findings
            else 0.0
        )

        self.card_scans.update_value(str(scan_count))
        self.card_arp.update_value(str(arp_count))
        self.card_conf.update_value(f"{conf_mean * 100:.1f}%")

        self._scroll.clear_children(reset_scroll=False)
        self._tk_bg_frames.clear()
        self._tk_styled_labels.clear()
        container = self._scroll.inner

        if not result.findings:
            empty = Card(container, hover_lift=False, height=1)
            empty.pack(fill="x", pady=SPACE_2)
            empty_lbl = ctk.CTkLabel(
                empty,
                text="No security threats or anomalies detected in this capture.",
                font=font_body(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                wraplength=380,
                height=0,
                pady=SPACE_2,
            )
            empty_lbl.pack(fill="x", padx=SPACE_2)
            bind_wrap_to_parent(empty_lbl, empty, padding=32, min_wrap=180)
            return

        ordered = sorted(
            result.findings,
            key=lambda f: (0 if f.category in ("PORT_SCAN", "ARP_SPOOF") else 1, f.start_ts),
        )
        for finding in ordered:
            self._build_finding_card(container, finding)

        if prev_scroll_y > 0.0:
            self.after_idle(lambda y=prev_scroll_y: self._scroll.set_scroll_y(y))

    def _tk_box(self, parent: tk.Misc, bg_token: str = "surface") -> tk.Frame:
        f = tk.Frame(parent, bg=color(bg_token), highlightthickness=0, borderwidth=0)
        self._tk_bg_frames.append((f, bg_token))
        return f

    def _tk_badge(self, parent: tk.Misc, text: str, fg_token: str, bg_token: str, **grid_or_pack: Any) -> tk.Label:
        lbl = tk.Label(
            parent,
            text=text,
            font=font_small(bold=True),
            fg=color(fg_token),
            bg=color(bg_token),
            padx=SPACE_1,
            pady=2,
            borderwidth=0,
            highlightthickness=0,
        )
        self._tk_styled_labels.append((lbl, fg_token, bg_token))
        return lbl

    def on_theme_change(self) -> None:
        super().on_theme_change()
        for frame, bg_tok in self._tk_bg_frames:
            if frame.winfo_exists():
                frame.configure(bg=color(bg_tok))
        for lbl, fg_tok, bg_tok in self._tk_styled_labels:
            if lbl.winfo_exists():
                lbl.configure(fg=color(fg_tok), bg=color(bg_tok))

    def _build_finding_card(self, parent: ctk.CTkFrame, finding: Finding) -> None:
        sev_tok = SEVERITY_TOKEN_MAP.get(finding.severity, "accent")
        sev_fg_tok = f"{sev_tok}_fg"
        sev_bg_tok = f"{sev_tok}_bg"
        cat_fg = CATEGORY_COLORS.get(finding.category, COLOR_ACCENT_FG)

        card = Card(
            parent,
            fg_token="surface",
            hover_border_token=sev_tok,
            hover_lift=True,
            height=1,
        )
        card.pack(fill="x", pady=(0, SPACE_2), padx=(0, SPACE_XS))

        inner = self._tk_box(card, "surface")
        inner.pack(fill="both", expand=True, padx=SPACE_2, pady=SPACE_2)

        header = self._tk_box(inner, "surface")
        header.pack(fill="x", pady=(0, SPACE_1))

        left_hdr = self._tk_box(header, "surface")
        left_hdr.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            left_hdr,
            text=finding.category.replace("_", " "),
            font=font_h3(),
            text_color=cat_fg,
            bg_color=card._fg_color,
            height=0,
        ).pack(side="left")

        ctk.CTkLabel(
            left_hdr,
            text=f"  {finding.finding_id}  •  {finding.confidence * 100:.0f}% confidence",
            font=font_mono(11),
            text_color=COLOR_MUTED,
            bg_color=card._fg_color,
            height=0,
        ).pack(side="left", padx=(SPACE_1, SPACE_1))

        sev_pill = self._tk_badge(left_hdr, finding.severity, sev_fg_tok, sev_bg_tok)
        sev_pill.pack(side="left", padx=(0, SPACE_1))

        if finding.suspected:
            sus_pill = self._tk_badge(left_hdr, "SUSPECTED", "danger_fg", "danger_bg")
            sus_pill.pack(side="left", padx=(0, SPACE_1))

        btn_group = self._tk_box(header, "surface")
        btn_group.pack(side="right")

        if self._on_inspect_finding:
            HoverButton(
                btn_group,
                text="Inspect",
                variant="secondary",
                height=32,
                border_spacing=10,
                command=lambda f=finding: self._on_inspect_finding(f),
            ).pack(side="left")

        if finding.finding_id in self._acl_finding_ids and self._on_view_acl:
            HoverButton(
                btn_group,
                text="View ACL",
                variant="primary",
                height=32,
                border_spacing=10,
                image=get_icon("acl", color_token="text_on_accent", size=(14, 14)),
                compound="left",
                command=lambda fid=finding.finding_id: self._on_view_acl(fid),
            ).pack(side="left", padx=(SPACE_1, 0))

        ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(finding.start_ts)) if finding.start_ts else "N/A"
        dur = max(0.0, finding.end_ts - finding.start_ts)
        meta_strip = self._tk_box(inner, "surface_alt")
        meta_strip.pack(fill="x", pady=(0, SPACE_1))

        src_ip_disp = (
            "—"
            if (not finding.source_ip or finding.source_ip in ("capture-window", "n/a"))
            else finding.source_ip
        )
        for lbl, val in (
            ("Source IP", src_ip_disp),
            ("Source MAC", finding.source_mac or "—"),
            ("Incident Time", f"{ts_str} ({dur:.1f}s)"),
        ):
            cell = self._tk_box(meta_strip, "surface_alt")
            cell.pack(side="left", padx=SPACE_2, pady=SPACE_1)
            lbl_w = tk.Label(cell, text=lbl, font=font_small(), fg=color("muted"), bg=color("surface_alt"), anchor="w", borderwidth=0)
            lbl_w.pack(anchor="w")
            self._tk_styled_labels.append((lbl_w, "muted", "surface_alt"))
            val_w = tk.Label(cell, text=val, font=font_mono(11, bold=True), fg=color("text"), bg=color("surface_alt"), anchor="w", borderwidth=0)
            val_w.pack(anchor="w")
            self._tk_styled_labels.append((val_w, "text", "surface_alt"))

        exp_lbl = ctk.CTkLabel(
            inner,
            text=finding.explanation,
            font=font_body(),
            text_color=COLOR_TEXT,
            bg_color=card._fg_color,
            justify="left",
            anchor="w",
            wraplength=460,
            height=0,
        )
        exp_lbl.pack(fill="x", pady=(SPACE_XS, SPACE_1))
        bind_wrap_to_parent(exp_lbl, inner, padding=24, min_wrap=200, debounce_ms=80)

        if finding.evidence:
            ev_grid = self._tk_box(inner, "surface")
            ev_grid.pack(fill="x")
            items = list(finding.evidence.items())
            cols_per_row = 2 if len(items) > 2 else max(1, len(items))
            for c in range(cols_per_row):
                ev_grid.grid_columnconfigure(c, weight=1, uniform="ev_chips")

            for idx, (k, v) in enumerate(items):
                chip = tk.Label(
                    ev_grid,
                    text=f"{k.replace('_', ' ')}: {v}",
                    font=font_mono(11, bold=True),
                    fg=color("accent_fg"),
                    bg=color("surface_alt"),
                    anchor="w",
                    padx=SPACE_1,
                    pady=4,
                    borderwidth=0,
                )
                self._tk_styled_labels.append((chip, "accent_fg", "surface_alt"))
                chip.grid(
                    row=idx // cols_per_row,
                    column=idx % cols_per_row,
                    sticky="ew",
                    padx=(0, SPACE_1) if (idx % cols_per_row) == 0 else (0, 0),
                    pady=2,
                )

        card.refresh_hover_bindings()
