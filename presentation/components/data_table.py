import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Theme-aware ttk.Treeview with zero borders, 10px scrollbars, sorting, search, and cell tooltips.

Owner: Talha
"""

import re
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk
from typing import Any, Callable, Optional, Sequence
import customtkinter as ctk

from presentation.assets import get_icon
from presentation.components.button import IconButton
from presentation.theme import (
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    RADIUS_CARD,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    color,
    font_body,
    font_small,
)

_NUM_RE = re.compile(r"^[-+]?[\d,]+(?:\.\d+)?")


def _sort_key(val: Any) -> tuple[int, Any]:
    s = str(val).strip()
    m = _NUM_RE.match(s.lstrip("+"))
    if m:
        try:
            return (0, float(m.group(0).replace(",", "")))
        except ValueError:
            pass
    return (1, s.lower())


def configure_ttk_styles() -> None:
    """Configure or refresh ttk.Treeview and 10px thin ttk.Scrollbar styles for active theme."""
    style = ttk.Style()
    try:
        if style.theme_use() != "clam":
            style.theme_use("clam")
    except tk.TclError:
        pass

    surface_hex = color("surface")
    surface_alt_hex = color("surface_alt")
    text_hex = color("text")
    muted_hex = color("muted")
    hover_hex = color("table_hover")
    select_hex = color("table_select")
    trough_hex = color("scroll_trough")
    thumb_hex = color("scroll_thumb")
    thumb_hover_hex = color("scroll_thumb_hover")

    # Remove white border & focus ring from Treeview completely
    try:
        style.layout(
            "NetDoctor.Treeview",
            [("NetDoctor.Treeview.treearea", {"sticky": "nswe"})],
        )
        style.layout(
            "NetDoctor.Treeview.Heading",
            [
                (
                    "Treeheading.cell",
                    {
                        "sticky": "nswe",
                        "children": [
                            (
                                "Treeheading.padding",
                                {
                                    "sticky": "nswe",
                                    "children": [
                                        ("Treeheading.image", {"side": "right", "sticky": ""}),
                                        ("Treeheading.text", {"sticky": "we"}),
                                    ],
                                },
                            )
                        ],
                    },
                )
            ],
        )
    except tk.TclError:
        pass

    style.configure(
        "NetDoctor.Treeview",
        background=surface_hex,
        foreground=text_hex,
        fieldbackground=surface_hex,
        rowheight=32,
        font=font_body(),
        borderwidth=0,
        relief="flat",
    )
    style.configure(
        "NetDoctor.Treeview.Heading",
        background=surface_alt_hex,
        foreground=muted_hex,
        font=font_small(bold=True),
        borderwidth=0,
        relief="flat",
        padding=(8, 6),
    )
    style.map(
        "NetDoctor.Treeview",
        background=[("selected", select_hex)],
        foreground=[("selected", text_hex)],
    )
    style.map(
        "NetDoctor.Treeview.Heading",
        background=[("active", hover_hex)],
        foreground=[("active", text_hex)],
    )

    # 10px thin modern clam Scrollbars (trough + thumb only, no arrow caps)
    try:
        style.layout(
            "NetDoctor.Vertical.TScrollbar",
            [
                (
                    "Vertical.Scrollbar.trough",
                    {
                        "sticky": "ns",
                        "children": [
                            ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})
                        ],
                    },
                )
            ],
        )
        style.layout(
            "NetDoctor.Horizontal.TScrollbar",
            [
                (
                    "Horizontal.Scrollbar.trough",
                    {
                        "sticky": "ew",
                        "children": [
                            ("Horizontal.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})
                        ],
                    },
                )
            ],
        )
    except tk.TclError:
        pass

    for sb_style in ("NetDoctor.Vertical.TScrollbar", "NetDoctor.Horizontal.TScrollbar"):
        style.configure(
            sb_style,
            troughcolor=trough_hex,
            background=thumb_hex,
            bordercolor=trough_hex,
            lightcolor=thumb_hex,
            darkcolor=thumb_hex,
            borderwidth=0,
            relief="flat",
            width=10,
            gripcount=0,
        )
        style.map(
            sb_style,
            background=[("active", thumb_hover_hex), ("pressed", thumb_hover_hex)],
        )


class DataTable(ctk.CTkFrame):
    """Searchable, sortable table with zero borders, thin scrollbars, and cell tooltips."""

    _STYLE_INITIALIZED = False

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        columns: Sequence[tuple[str, str, int]],
        searchable: bool = True,
        search_placeholder: str = "Filter records...",
        severity_column: Optional[str] = None,
        on_row_select: Optional[Callable[[Sequence[Any], Any], None]] = None,
        on_copy_toast: Optional[Callable[[str], None]] = None,
        empty_title: str = "No records found",
        empty_subtitle: str = "Load a PCAP capture or adjust your search filter.",
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master,
            fg_color=COLOR_SURFACE,
            border_width=1,
            border_color=COLOR_BORDER,
            corner_radius=RADIUS_CARD,
            **kwargs,
        )

        self._columns = list(columns)
        self._col_ids = [c[0] for c in columns]
        self._col_headings = {c[0]: c[1] for c in columns}
        self._severity_col_idx = self._col_ids.index(severity_column) if severity_column in self._col_ids else None
        self._on_row_select = on_row_select
        self._on_copy_toast = on_copy_toast
        self._empty_title = empty_title
        self._empty_subtitle = empty_subtitle

        self._raw_rows: list[tuple[Sequence[Any], Any]] = []
        self._filtered_rows: list[tuple[Sequence[Any], Any]] = []
        self._item_payloads: dict[str, tuple[Sequence[Any], Any]] = {}
        self._item_key: dict[str, str] = {}
        self._item_base_tag: dict[str, str] = {}
        self._hovered_iid: Optional[str] = None
        self._sort_col: Optional[str] = None
        self._sort_desc: bool = False
        self._search_after_id: Optional[str] = None
        self._cell_tip_after_id: Optional[str] = None
        self._cell_tip_key: Optional[tuple[str, str]] = None
        self._cell_tip_frame: Optional[ctk.CTkFrame] = None
        self._search_var = tk.StringVar(value="")
        self._search_trace_id: Optional[str] = None

        if not DataTable._STYLE_INITIALIZED:
            configure_ttk_styles()
            DataTable._STYLE_INITIALIZED = True

        try:
            self._measure_font = tkfont.Font(font=font_body())
        except tk.TclError:
            self._measure_font = None

        if searchable:
            toolbar = ctk.CTkFrame(self, fg_color="transparent", height=1)
            toolbar.pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 2, SPACE_1))

            search_box = ctk.CTkFrame(
                toolbar,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BUTTON,
                height=34,
            )
            search_box.pack(side="left", fill="x", expand=True)
            search_box.pack_propagate(False)

            ctk.CTkLabel(
                search_box,
                text="",
                image=get_icon("search", color_token="muted", size=(15, 15)),
            ).pack(side="left", padx=(SPACE_1 + 2, SPACE_XS))

            self._search_entry = ctk.CTkEntry(
                search_box,
                textvariable=self._search_var,
                placeholder_text=search_placeholder,
                fg_color="transparent",
                border_width=0,
                text_color=COLOR_TEXT,
                placeholder_text_color=COLOR_MUTED,
                font=font_body(),
            )
            self._search_entry.pack(side="left", fill="both", expand=True)
            self._search_entry.bind("<KeyRelease>", self._on_search_key, add=True)
            self._search_trace_id = self._search_var.trace_add("write", self._on_search_var_written)

            self._clear_btn = IconButton(
                search_box,
                icon=get_icon("close", color_token="muted", size=(12, 12)),
                size=26,
                command=self._clear_search,
            )
            self._clear_btn.pack(side="right", padx=SPACE_XS)

            self._count_lbl = ctk.CTkLabel(
                toolbar,
                text="0 rows",
                font=font_small(),
                text_color=COLOR_MUTED,
                height=0,
            )
            self._count_lbl.pack(side="right", padx=(SPACE_2, 0))
        else:
            self._clear_btn = None
            self._count_lbl = None

        tree_wrap = ctk.CTkFrame(self, fg_color="transparent", height=1)
        tree_wrap.pack(fill="both", expand=True, padx=SPACE_1, pady=(0, SPACE_1))
        tree_wrap.grid_rowconfigure(0, weight=1)
        tree_wrap.grid_columnconfigure(0, weight=1)

        self._tree = ttk.Treeview(
            tree_wrap,
            columns=self._col_ids,
            show="headings",
            selectmode="browse",
            style="NetDoctor.Treeview",
            takefocus=0,
        )
        self._v_scroll = ttk.Scrollbar(
            tree_wrap,
            orient="vertical",
            command=self._tree.yview,
            style="NetDoctor.Vertical.TScrollbar",
        )
        self._h_scroll = ttk.Scrollbar(
            tree_wrap,
            orient="horizontal",
            command=self._tree.xview,
            style="NetDoctor.Horizontal.TScrollbar",
        )
        self._tree.configure(yscrollcommand=self._v_scroll.set, xscrollcommand=self._h_scroll.set)

        last_idx = len(self._columns) - 1
        for idx, (col_id, heading, width) in enumerate(self._columns):
            self._tree.heading(
                col_id,
                text=heading,
                anchor="w",
                command=lambda c=col_id: self._sort_by(c),
            )
            min_w = max(56, min(width, 96))
            self._tree.column(
                col_id,
                width=width,
                minwidth=min_w,
                anchor="w",
                stretch=(idx == last_idx),
            )

        self._tree.grid(row=0, column=0, sticky="nsew")
        self._v_scroll.grid(row=0, column=1, sticky="ns")
        self._h_scroll.grid(row=1, column=0, sticky="ew")

        self._apply_row_tags()

        self._empty_frame = ctk.CTkFrame(tree_wrap, fg_color=COLOR_SURFACE, corner_radius=0)
        empty_inner = ctk.CTkFrame(self._empty_frame, fg_color="transparent", height=1)
        empty_inner.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(
            empty_inner,
            text="",
            image=get_icon("info", color_token="muted", size=(32, 32)),
        ).pack(pady=(0, SPACE_1))
        ctk.CTkLabel(
            empty_inner,
            text=self._empty_title,
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            justify="center",
            wraplength=320,
            height=0,
        ).pack()
        ctk.CTkLabel(
            empty_inner,
            text=self._empty_subtitle,
            font=font_small(),
            text_color=COLOR_MUTED,
            justify="center",
            wraplength=340,
            height=0,
        ).pack(pady=(2, 0))

        self._tree.bind("<Motion>", self._on_motion, add=True)
        self._tree.bind("<Leave>", self._on_leave, add=True)
        self._tree.bind("<ButtonRelease-1>", self._on_left_release, add=True)
        self._tree.bind("<Double-1>", self._on_double_click, add=True)

        right_click_seq = "<Button-2>" if sys.platform == "darwin" else "<Button-3>"
        self._tree.bind(right_click_seq, self._on_right_click, add=True)

        self._context_menu = tk.Menu(
            self._tree,
            tearoff=0,
            background=color("surface_alt"),
            foreground=color("text"),
            activebackground=color("accent"),
            activeforeground=color("text_on_accent"),
            borderwidth=0,
            font=font_small(),
        )
        self._context_menu.add_command(label="View details", command=self._context_view_details)
        self._context_menu.add_command(label="Copy row", command=self._context_copy_row)
        self._context_target_iid: Optional[str] = None

        self._update_empty_state()

    def _apply_row_tags(self) -> None:
        self._tree.tag_configure("even", background=color("surface"), foreground=color("text"))
        self._tree.tag_configure("odd", background=color("table_stripe"), foreground=color("text"))
        self._tree.tag_configure("sev_HIGH", background=color("danger_bg"), foreground=color("danger_fg"))
        self._tree.tag_configure("sev_MEDIUM", background=color("warning_bg"), foreground=color("warning_fg"))
        self._tree.tag_configure("sev_LOW", background=color("success_bg"), foreground=color("success_fg"))
        self._tree.tag_configure("hover", background=color("table_hover"))

    def restyle_theme(self, configure_styles: bool = False) -> None:
        """Reapply ttk styles, row tags, and context menu colors for the active mode."""
        if configure_styles:
            configure_ttk_styles()
        if self._tree.winfo_exists():
            self._apply_row_tags()
        if self._clear_btn is not None:
            self._clear_btn.restyle_theme()
        try:
            self._context_menu.configure(
                background=color("surface_alt"),
                foreground=color("text"),
                activebackground=color("accent"),
                activeforeground=color("text_on_accent"),
            )
        except tk.TclError:
            pass

    @staticmethod
    def _row_key(row_vals: Sequence[Any]) -> str:
        return "|".join(str(row_vals[0]) if row_vals else "")

    def get_selected_key(self) -> Optional[str]:
        """Return stable row key of the currently selected row, or None."""
        sel = self._tree.selection()
        if not sel:
            return None
        return self._item_key.get(sel[0])

    def get_search_text(self) -> str:
        return self._search_var.get()

    def set_search_text(self, text: str) -> None:
        self._search_var.set(text)
        self._apply_filter_and_sort(preserve_selection=False, preserve_scroll=False)

    def _on_search_var_written(self, *_args: Any) -> None:
        # When cleared externally (e.g., Esc key deleting entry text), immediately refresh if empty
        if self._search_var.get() == "" and self._search_after_id is None and len(self._filtered_rows) != len(self._raw_rows):
            self._apply_filter_and_sort(preserve_selection=True, preserve_scroll=False)

    def set_rows(
        self,
        rows: Sequence[Sequence[Any]],
        payloads: Optional[Sequence[Any]] = None,
    ) -> None:
        if payloads is not None and len(payloads) == len(rows):
            self._raw_rows = [(list(r), p) for r, p in zip(rows, payloads)]
        else:
            self._raw_rows = [(list(r), None) for r in rows]

        self._apply_filter_and_sort(preserve_selection=True, preserve_scroll=True)

    def _on_search_key(self, _event: Optional[tk.Event] = None) -> None:
        if self._search_after_id is not None:
            try:
                self.after_cancel(self._search_after_id)
            except tk.TclError:
                pass
        self._search_after_id = self.after(250, self._debounced_filter)

    def _debounced_filter(self) -> None:
        self._search_after_id = None
        self._apply_filter_and_sort(preserve_selection=True, preserve_scroll=False)

    def _clear_search(self) -> None:
        self._search_var.set("")
        self._apply_filter_and_sort(preserve_selection=True, preserve_scroll=False)

    def _sort_by(self, col_id: str) -> None:
        if self._sort_col == col_id:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col_id
            self._sort_desc = False

        for cid in self._col_ids:
            base = self._col_headings[cid]
            if cid == self._sort_col:
                arrow = " ▼" if self._sort_desc else " ▲"
                self._tree.heading(cid, text=f"{base}{arrow}")
            else:
                self._tree.heading(cid, text=base)

        self._apply_filter_and_sort(preserve_selection=True, preserve_scroll=False)

    def _apply_filter_and_sort(
        self,
        preserve_selection: bool = True,
        preserve_scroll: bool = True,
    ) -> None:
        query = self._search_var.get().strip().lower()
        if query:
            filtered = [
                (r, p)
                for (r, p) in self._raw_rows
                if any(query in str(cell).lower() for cell in r)
            ]
        else:
            filtered = list(self._raw_rows)

        if self._sort_col is not None and self._sort_col in self._col_ids:
            idx = self._col_ids.index(self._sort_col)
            filtered.sort(key=lambda pair: _sort_key(pair[0][idx]), reverse=self._sort_desc)

        self._filtered_rows = filtered
        self._render_rows(preserve_selection=preserve_selection, preserve_scroll=preserve_scroll)

    def _render_rows(
        self,
        preserve_selection: bool = True,
        preserve_scroll: bool = True,
    ) -> None:
        prev_selected_key = self.get_selected_key() if preserve_selection else None
        try:
            prev_scroll_y = float(self._tree.yview()[0]) if preserve_scroll else 0.0
        except tk.TclError:
            prev_scroll_y = 0.0

        self._hovered_iid = None
        self._hide_cell_tip()
        self._item_payloads.clear()
        self._item_key.clear()
        self._item_base_tag.clear()

        children = self._tree.get_children()
        if children:
            self._tree.delete(*children)

        sev_idx = self._severity_col_idx
        insert = self._tree.insert
        restored_iid: Optional[str] = None
        for idx, (row_vals, payload) in enumerate(self._filtered_rows):
            base_tag = "even" if idx % 2 == 0 else "odd"
            if sev_idx is not None and sev_idx < len(row_vals):
                sev = str(row_vals[sev_idx]).strip().upper()
                if sev in ("HIGH", "MEDIUM", "LOW"):
                    base_tag = f"sev_{sev}"

            iid = insert("", "end", values=list(row_vals), tags=(base_tag,))
            r_key = self._row_key(row_vals)
            self._item_payloads[iid] = (row_vals, payload)
            self._item_key[iid] = r_key
            self._item_base_tag[iid] = base_tag
            if prev_selected_key is not None and r_key == prev_selected_key:
                restored_iid = iid

        if restored_iid is not None:
            self._tree.selection_set(restored_iid)
            self._tree.focus(restored_iid)
        else:
            sel = self._tree.selection()
            if sel:
                self._tree.selection_remove(*sel)

        if preserve_scroll and prev_scroll_y > 0.0 and self._filtered_rows:
            try:
                self._tree.yview_moveto(prev_scroll_y)
            except tk.TclError:
                pass

        if self._count_lbl is not None:
            total = len(self._raw_rows)
            shown = len(self._filtered_rows)
            txt = f"{shown} of {total} rows" if shown != total else f"{total} rows"
            self._count_lbl.configure(text=txt)

        self._update_empty_state()

    def _update_empty_state(self) -> None:
        if len(self._filtered_rows) == 0:
            self._empty_frame.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
            self._empty_frame.lift()
        else:
            self._empty_frame.place_forget()

    def _on_motion(self, event: tk.Event) -> None:
        iid = self._tree.identify_row(event.y)
        if iid != self._hovered_iid:
            if self._hovered_iid and self._tree.exists(self._hovered_iid):
                base = self._item_base_tag.get(self._hovered_iid, "even")
                self._tree.item(self._hovered_iid, tags=(base,))
            self._hovered_iid = iid or None
            if self._hovered_iid and self._tree.exists(self._hovered_iid):
                self._tree.item(self._hovered_iid, tags=("hover",))

        col_ref = self._tree.identify_column(event.x)
        if iid and col_ref and col_ref.startswith("#") and iid in self._item_payloads:
            key = (iid, col_ref)
            if key != self._cell_tip_key:
                self._hide_cell_tip()
                self._cell_tip_key = key
                self._schedule_cell_tip(iid, col_ref, event.x_root, event.y_root)
        else:
            self._hide_cell_tip()

    def _schedule_cell_tip(self, iid: str, col_ref: str, x_root: int, y_root: int) -> None:
        try:
            col_idx = int(col_ref[1:]) - 1
            if not (0 <= col_idx < len(self._col_ids)):
                return
            row_vals, _ = self._item_payloads[iid]
            text = str(row_vals[col_idx])
            if not text:
                return
            col_w = int(self._tree.column(self._col_ids[col_idx], "width"))
            text_w = self._measure_font.measure(text) if self._measure_font else len(text) * 7
            if text_w <= max(20, col_w - 20):
                return
            self._cell_tip_after_id = self.after(
                380, lambda: self._show_cell_tip(text, x_root, y_root)
            )
        except Exception:
            pass

    def _show_cell_tip(self, text: str, x_root: int, y_root: int) -> None:
        self._cell_tip_after_id = None
        if not self.winfo_exists():
            return
        try:
            root = self.winfo_toplevel()
            if not root.winfo_exists():
                return
            self._destroy_cell_tip_widget()

            frame = ctk.CTkFrame(
                root,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BADGE,
                width=1,
                height=1,
            )
            lbl = ctk.CTkLabel(
                frame,
                text=text,
                font=font_small(),
                text_color=COLOR_TEXT,
                height=0,
                wraplength=360,
                justify="left",
                padx=SPACE_1,
                pady=SPACE_XS,
            )
            lbl.pack()

            tip_w = max(80, lbl.winfo_reqwidth() + SPACE_1 * 2)
            tip_h = max(28, lbl.winfo_reqheight() + SPACE_XS * 2)
            root_w = max(200, root.winfo_width())
            root_h = max(200, root.winfo_height())

            px = x_root - root.winfo_rootx() + 12
            py = y_root - root.winfo_rooty() + 18
            px = max(SPACE_1, min(px, max(SPACE_1, root_w - tip_w - SPACE_1)))
            py = max(SPACE_1, min(py, max(SPACE_1, root_h - tip_h - SPACE_1)))
            frame.place(x=px, y=py)
            frame.lift()
            self._cell_tip_frame = frame
        except tk.TclError:
            pass

    def _destroy_cell_tip_widget(self) -> None:
        if self._cell_tip_frame is not None:
            try:
                if self._cell_tip_frame.winfo_exists():
                    self._cell_tip_frame.destroy()
            except tk.TclError:
                pass
            self._cell_tip_frame = None

    def _hide_cell_tip(self) -> None:
        self._cell_tip_key = None
        if self._cell_tip_after_id is not None:
            try:
                self.after_cancel(self._cell_tip_after_id)
            except tk.TclError:
                pass
            self._cell_tip_after_id = None
        self._destroy_cell_tip_widget()

    def _on_leave(self, _event: Optional[tk.Event] = None) -> None:
        if self._hovered_iid and self._tree.exists(self._hovered_iid):
            base = self._item_base_tag.get(self._hovered_iid, "even")
            self._tree.item(self._hovered_iid, tags=(base,))
        self._hovered_iid = None
        self._hide_cell_tip()

    def _on_left_release(self, event: tk.Event) -> None:
        iid = self._tree.identify_row(event.y)
        if iid and iid in self._item_payloads and self._on_row_select is not None:
            row_vals, payload = self._item_payloads[iid]
            self._on_row_select(row_vals, payload)

    def _on_double_click(self, event: tk.Event) -> None:
        iid = self._tree.identify_row(event.y)
        if iid and iid in self._item_payloads and self._on_row_select is not None:
            row_vals, payload = self._item_payloads[iid]
            self._on_row_select(row_vals, payload)

    def _on_right_click(self, event: tk.Event) -> None:
        iid = self._tree.identify_row(event.y)
        if not iid:
            return
        self._tree.selection_set(iid)
        self._context_target_iid = iid
        try:
            self._context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._context_menu.grab_release()

    def _context_view_details(self) -> None:
        iid = self._context_target_iid
        if iid and iid in self._item_payloads and self._on_row_select is not None:
            row_vals, payload = self._item_payloads[iid]
            self._on_row_select(row_vals, payload)

    def _context_copy_row(self) -> None:
        iid = self._context_target_iid
        if not iid or iid not in self._item_payloads:
            return
        row_vals, _ = self._item_payloads[iid]
        formatted = " | ".join(
            f"{self._col_headings[cid]}: {val}"
            for cid, val in zip(self._col_ids, row_vals)
        )
        try:
            root = self.winfo_toplevel()
            root.clipboard_clear()
            root.clipboard_append(formatted)
            if self._on_copy_toast:
                self._on_copy_toast("Row copied to clipboard")
        except tk.TclError:
            pass

    def select_first_row(self) -> bool:
        children = self._tree.get_children()
        if not children:
            return False
        first_iid = children[0]
        self._tree.selection_set(first_iid)
        if first_iid in self._item_payloads and self._on_row_select is not None:
            row_vals, payload = self._item_payloads[first_iid]
            self._on_row_select(row_vals, payload)
        return True

    def destroy(self) -> None:
        self._hide_cell_tip()
        if self._search_trace_id is not None:
            try:
                self._search_var.trace_remove("write", self._search_trace_id)
            except tk.TclError:
                pass
            self._search_trace_id = None
        if self._search_after_id is not None:
            try:
                self.after_cancel(self._search_after_id)
            except tk.TclError:
                pass
            self._search_after_id = None
        super().destroy()
