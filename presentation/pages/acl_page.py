import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""ACL Advisor view with non-overlapping headers, ScrollFrame selector, and safety checklist.

Owner: Talha
"""

from collections.abc import Callable
import tkinter as tk
from tkinter import ttk
from typing import Any, Optional
import customtkinter as ctk

from config import PROTECTED_HOSTS
from engine.models import AclRecommendation, AnalysisResult, Finding
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.scroll_frame import ScrollFrame
from presentation.components.tooltip import Tooltip
from presentation.pages.base_page import BasePage
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_ACCENT_BG,
    COLOR_ACCENT_FG,
    COLOR_BORDER,
    COLOR_CODE_BG,
    COLOR_CODE_FG,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_TEXT,
    COLOR_WARNING,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    color,
    ellipsize_text,
    font_body,
    font_h3,
    font_mono,
    font_small,
    sync_descendant_wraps,
)

SAFETY_CHECKLIST_ITEMS: tuple[str, ...] = (
    "Check the current DHCP lease before applying to verify IP ownership.",
    "Confirm the target address is not an authorized scanner or protected host.",
    "Verify explicit 'permit ip any any' line remains at the end of the ACL.",
    "Ensure out-of-band management access before committing to interface.",
)


class AclPage(BasePage):
    """Advisory Cisco ACL synthesizer view displaying rules, warnings, and safety checklist."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_toast: Optional[Callable[[str, str], None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="ACL Advisor",
            description="Synthesized Cisco access-list mitigations guarded against blocking critical infrastructure.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No ACL Recommendations Yet",
            empty_subtitle="Open a .pcap capture or run Demo Capture to generate advisory Cisco firewall rules.",
            **kwargs,
        )
        self._on_toast = on_toast
        self._acls_by_id: dict[str, AclRecommendation] = {}
        self._findings_by_id: dict[str, Finding] = {}
        self._selected_id: Optional[str] = None
        self._last_checklist_finding_id: Optional[str] = None
        self._selector_buttons: dict[str, HoverButton] = {}
        self._check_vars: list[tk.BooleanVar] = []
        self._check_rows: list[ctk.CTkFrame] = []
        self._checks_grid: Optional[ctk.CTkFrame] = None
        self._checklist_cols: int = 0
        self._checklist_relayout_after: Optional[str] = None

        if self.header_actions is not None:
            badge = ctk.CTkFrame(
                self.header_actions,
                fg_color=COLOR_ACCENT_BG,
                border_color=COLOR_ACCENT,
                border_width=1,
                corner_radius=RADIUS_BADGE,
                height=1,
            )
            badge.pack(side="right")
            ctk.CTkLabel(
                badge,
                text="Recommends only, never enforces",
                font=font_small(bold=True),
                text_color=COLOR_ACCENT_FG,
                height=0,
                padx=SPACE_1 + 4,
                pady=SPACE_XS + 2,
            ).pack()

        self.content_frame.grid_rowconfigure(0, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=0, minsize=270)
        self.content_frame.grid_columnconfigure(1, weight=1)

        # Left column: Finding selector card
        self._selector_card = Card(self.content_frame, width=270, hover_lift=False)
        self._selector_card.grid(row=0, column=0, sticky="nsew", padx=(0, SPACE_2))
        self._selector_card.pack_propagate(False)

        ctk.CTkLabel(
            self._selector_card,
            text="Actionable Findings",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_2, SPACE_XS))

        ctk.CTkLabel(
            self._selector_card,
            text=f"Protected hosts exempt: {len(PROTECTED_HOSTS)}",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1))

        self._selector_scroll = ScrollFrame(self._selector_card, bg_token="surface", fg_color=COLOR_SURFACE)
        self._selector_scroll.pack(fill="both", expand=True, padx=SPACE_1, pady=(0, SPACE_1))

        # Right column: Warning Banner + Code Card + Safety Checklist
        right_col = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        right_col.grid(row=0, column=1, sticky="nsew")
        right_col.grid_rowconfigure(0, weight=0)
        right_col.grid_rowconfigure(1, weight=1)
        right_col.grid_rowconfigure(2, weight=0)
        right_col.grid_columnconfigure(0, weight=1)

        # 1. Prominent Warning Banner
        self._warning_banner = ctk.CTkFrame(
            right_col,
            fg_color=COLOR_WARNING_BG,
            border_color=COLOR_WARNING,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        self._warning_banner.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_2))

        warn_row = ctk.CTkFrame(self._warning_banner, fg_color="transparent", height=1)
        warn_row.pack(fill="x", padx=SPACE_2, pady=SPACE_1 + 4)

        ctk.CTkLabel(
            warn_row,
            text="",
            image=get_icon("warning", color_token="warning_fg", size=(20, 20)),
        ).pack(side="left", padx=(0, SPACE_1 + 2), anchor="n")

        warn_txt_col = ctk.CTkFrame(warn_row, fg_color="transparent", height=1)
        warn_txt_col.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            warn_txt_col,
            text="Caution: Check the current DHCP lease before applying any rule",
            font=font_body(bold=True),
            text_color=COLOR_WARNING_FG,
            anchor="w",
            justify="left",
            wraplength=440,
            height=0,
        ).pack(fill="x")
        bind_wrap_to_parent(warn_txt_col.winfo_children()[-1], warn_txt_col, padding=16, min_wrap=160, debounce_ms=80)

        self._warn_detail_lbl = ctk.CTkLabel(
            warn_txt_col,
            text="Select a finding on the left to inspect its mitigation snippet and collateral impact notes.",
            font=font_small(),
            text_color=COLOR_TEXT,
            justify="left",
            anchor="w",
            wraplength=440,
            height=0,
        )
        self._warn_detail_lbl.pack(fill="x", pady=(2, 0))
        bind_wrap_to_parent(self._warn_detail_lbl, warn_txt_col, padding=16, min_wrap=160, debounce_ms=80)

        # 2. Monospaced Cisco ACL Code Card (distinct rows 0, 1, 2 — no overlap!)
        code_card = Card(right_col, hover_lift=True, height=1)
        code_card.grid(row=1, column=0, sticky="nsew", pady=(0, SPACE_2))
        code_card.grid_rowconfigure(0, weight=0)
        code_card.grid_rowconfigure(1, weight=0)
        code_card.grid_rowconfigure(2, weight=1)
        code_card.grid_columnconfigure(0, weight=1)

        code_header = ctk.CTkFrame(code_card, fg_color="transparent", height=1)
        code_header.grid(row=0, column=0, sticky="ew", padx=SPACE_2, pady=(SPACE_2, SPACE_XS))
        code_header.grid_columnconfigure(0, weight=1)
        code_header.grid_columnconfigure(1, weight=0)

        self._rule_title_lbl = ctk.CTkLabel(
            code_header,
            text="Cisco Extended ACL Snippet",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            wraplength=360,
            height=0,
        )
        self._rule_title_lbl.grid(row=0, column=0, sticky="ew", padx=(0, SPACE_2))
        bind_wrap_to_parent(self._rule_title_lbl, code_header, padding=170, min_wrap=160, debounce_ms=80)

        self._copy_btn = HoverButton(
            code_header,
            text="Copy Rules",
            variant="primary",
            height=34,
            border_spacing=12,
            image=get_icon("copy", color_token="text_on_accent", size=(14, 14)),
            compound="left",
            command=self._copy_rules,
        )
        self._copy_btn.grid(row=0, column=1, sticky="e")

        self._note_lbl = ctk.CTkLabel(
            code_card,
            text="",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=440,
            height=0,
        )
        self._note_lbl.grid(row=1, column=0, sticky="ew", padx=SPACE_2, pady=(0, SPACE_1))
        bind_wrap_to_parent(self._note_lbl, code_card, padding=36, min_wrap=160, debounce_ms=80)

        code_wrap = ctk.CTkFrame(
            code_card,
            fg_color=COLOR_CODE_BG,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
        )
        code_wrap.grid(row=2, column=0, sticky="nsew", padx=SPACE_2, pady=(0, SPACE_2))
        code_wrap.grid_rowconfigure(0, weight=1)
        code_wrap.grid_columnconfigure(0, weight=1)

        self._code_box = tk.Text(
            code_wrap,
            bg=color("code_bg"),
            fg=color("code_fg"),
            insertbackground=color("accent"),
            selectbackground=color("table_select"),
            font=font_mono(12),
            borderwidth=0,
            highlightthickness=0,
            wrap="none",
            padx=SPACE_2,
            pady=SPACE_2,
            state="disabled",
        )
        code_sb = ttk.Scrollbar(
            code_wrap,
            orient="vertical",
            command=self._code_box.yview,
            style="NetDoctor.Vertical.TScrollbar",
        )
        self._code_box.configure(yscrollcommand=code_sb.set)
        self._code_box.grid(row=0, column=0, sticky="nsew", padx=(SPACE_XS, 0), pady=SPACE_XS)
        code_sb.grid(row=0, column=1, sticky="ns", padx=(0, SPACE_XS), pady=SPACE_XS)

        # 3. Pre-Apply Safety Checklist Card
        checklist_card = Card(right_col, hover_lift=False, height=1)
        checklist_card.grid(row=2, column=0, sticky="ew")

        ctk.CTkLabel(
            checklist_card,
            text="Pre-Deployment Safety Checklist",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_2, SPACE_1))

        checks_grid = ctk.CTkFrame(checklist_card, fg_color="transparent", height=1)
        checks_grid.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_2))
        self._checks_grid = checks_grid

        for item_text in SAFETY_CHECKLIST_ITEMS:
            var = tk.BooleanVar(value=False)
            self._check_vars.append(var)

            item_row = ctk.CTkFrame(checks_grid, fg_color="transparent", height=1)
            cb = ctk.CTkCheckBox(
                item_row,
                text="",
                width=22,
                height=22,
                checkbox_width=18,
                checkbox_height=18,
                variable=var,
                fg_color=COLOR_ACCENT,
                hover_color=COLOR_ACCENT,
                border_color=COLOR_BORDER,
                checkmark_color=COLOR_SURFACE,
            )
            cb.pack(side="left", anchor="nw", pady=(1, 0))

            item_lbl = ctk.CTkLabel(
                item_row,
                text=item_text,
                font=font_small(),
                text_color=COLOR_TEXT,
                anchor="w",
                justify="left",
                wraplength=280,
                height=0,
                cursor="hand2",
            )
            item_lbl.pack(side="left", fill="x", expand=True, padx=(SPACE_XS, 0))
            item_lbl.bind("<Button-1>", lambda _e, v=var: v.set(not v.get()), add=True)
            bind_wrap_to_parent(item_lbl, item_row, padding=34, min_wrap=140, debounce_ms=80)
            self._check_rows.append(item_row)

        self._relayout_checklist(force=True)
        self.content_frame.bind("<Configure>", self._schedule_checklist_relayout, add=True)

    def _schedule_checklist_relayout(self, _event: Optional[tk.Event] = None) -> None:
        if not self.winfo_exists():
            return
        if self._checklist_relayout_after is not None:
            try:
                self.after_cancel(self._checklist_relayout_after)
            except tk.TclError:
                pass
        self._checklist_relayout_after = self.after(80, self._relayout_checklist)

    def _relayout_checklist(self, force: bool = False) -> None:
        self._checklist_relayout_after = None
        if self._checks_grid is None or not self._checks_grid.winfo_exists():
            return
        avail_w = self.content_frame.winfo_width()
        if avail_w <= 20:
            avail_w = self.winfo_width()
        cols = 2 if avail_w >= 1300 else 1
        if not force and cols == self._checklist_cols:
            return
        self._checklist_cols = cols

        self._checks_grid.grid_columnconfigure(0, weight=1, uniform="chk_col")
        if cols == 2:
            self._checks_grid.grid_columnconfigure(1, weight=1, uniform="chk_col")
        else:
            self._checks_grid.grid_columnconfigure(1, weight=0, minsize=0, uniform="")

        for idx, row_frame in enumerate(self._check_rows):
            r = idx // cols
            c = idx % cols
            px = (0, SPACE_2) if (cols == 2 and c == 0) else (0, 0)
            row_frame.grid(row=r, column=c, sticky="ew", padx=px, pady=SPACE_XS)

        self.after(15, lambda: sync_descendant_wraps(self._checks_grid))

    def on_show(self) -> None:
        self._relayout_checklist(force=True)
        super().on_show()
        self.after(20, lambda: self._relayout_checklist(force=True))

    def on_resize(self) -> None:
        self._relayout_checklist()
        super().on_resize()

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        prev_selected = self._selected_id
        prev_scroll_y = self._selector_scroll.get_scroll_y()

        self._acls_by_id = {acl.finding_id: acl for acl in result.acl_recommendations}
        self._findings_by_id = {f.finding_id: f for f in result.findings}

        self._selector_scroll.clear_children(reset_scroll=False)
        self._selector_buttons.clear()

        if not result.acl_recommendations:
            self._selected_id = None
            if self._last_checklist_finding_id is not None:
                for var in self._check_vars:
                    var.set(False)
                self._last_checklist_finding_id = None
            self._set_code_text("! No ACL recommendations generated for this capture.")
            self._note_lbl.configure(text="")
            return

        container = self._selector_scroll.inner
        container._theme_bg_token = "surface"  # type: ignore[attr-defined]

        for acl in result.acl_recommendations:
            f = self._findings_by_id.get(acl.finding_id)
            cat = f.category if f else "THREAT"
            ip = f.source_ip if f and f.source_ip else "Unknown"
            full_label = f"{acl.finding_id}  •  {cat}\n{ip}"
            shown_label = f"{ellipsize_text(acl.finding_id, 14)} • {cat}\n{ellipsize_text(ip, 22)}"
            btn = HoverButton(
                container,
                text=shown_label,
                variant="ghost",
                height=52,
                border_spacing=10,
                anchor="w",
                font=font_small(bold=True),
                command=lambda fid=acl.finding_id: self.select_finding(fid),
            )
            btn.pack(fill="x", pady=SPACE_XS)
            if shown_label != full_label:
                Tooltip(btn, full_label.replace("\n", " — "), position="right", enabled=True)
            self._selector_buttons[acl.finding_id] = btn

        target_id = (
            prev_selected
            if prev_selected is not None and prev_selected in self._acls_by_id
            else result.acl_recommendations[0].finding_id
        )
        self.select_finding(target_id)
        if prev_scroll_y > 0.0:
            self.after_idle(lambda y=prev_scroll_y: self._selector_scroll.set_scroll_y(y))

    def select_finding(self, finding_id: str) -> None:
        if finding_id not in self._acls_by_id:
            return
        if self._last_checklist_finding_id != finding_id:
            for var in self._check_vars:
                var.set(False)
            self._last_checklist_finding_id = finding_id
        self._selected_id = finding_id

        for fid, btn in self._selector_buttons.items():
            if fid == finding_id:
                btn.set_token_colors(
                    fg_token="surface_alt",
                    hover_token="surface_hover",
                    press_token="surface_press",
                    text_token="accent_fg",
                    hover_text_token="accent_fg",
                    active=True,
                )
            else:
                btn.set_token_colors(
                    fg_token="transparent",
                    hover_token="surface_hover",
                    press_token="surface_press",
                    text_token="muted",
                    hover_text_token="text",
                    active=False,
                )

        acl = self._acls_by_id[finding_id]
        finding = self._findings_by_id.get(finding_id)
        cat = finding.category if finding else "MITIGATION"

        self._rule_title_lbl.configure(text=f"Cisco ACL for {finding_id} ({cat})")
        self._note_lbl.configure(text=acl.note)
        self._warn_detail_lbl.configure(text=acl.warning)
        self._set_code_text("\n".join(acl.rules))
        self.after(15, lambda: sync_descendant_wraps(self))

    def on_theme_change(self) -> None:
        super().on_theme_change()
        if self._code_box.winfo_exists():
            self._code_box.configure(
                bg=color("code_bg"),
                fg=color("code_fg"),
                insertbackground=color("accent"),
                selectbackground=color("table_select"),
            )

    def _set_code_text(self, content: str) -> None:
        self._code_box.configure(state="normal")
        self._code_box.delete("1.0", "end")
        self._code_box.insert("1.0", content)
        self._code_box.configure(state="disabled")

    def _copy_rules(self) -> None:
        if not self._selected_id or self._selected_id not in self._acls_by_id:
            return
        rules_txt = "\n".join(self._acls_by_id[self._selected_id].rules)
        try:
            root = self.winfo_toplevel()
            root.clipboard_clear()
            root.clipboard_append(rules_txt)
            if self._on_toast:
                self._on_toast(f"Copied ACL rules for {self._selected_id}", "success")
        except tk.TclError:
            pass

    def destroy(self) -> None:
        if self._checklist_relayout_after is not None:
            try:
                self.after_cancel(self._checklist_relayout_after)
            except tk.TclError:
                pass
            self._checklist_relayout_after = None
        super().destroy()
