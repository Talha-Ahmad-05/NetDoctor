import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""HTML report preview, background threaded export, and recent exports manager.

Owner: Wahid
"""

from collections.abc import Callable
import os
import queue
import subprocess
import threading
import time
from tkinter import filedialog
from typing import Any, Optional
import customtkinter as ctk

import config
from engine.models import AnalysisResult
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.card import Card
from presentation.components.data_table import DataTable
from presentation.components.stat_card import StatCard
from presentation.pages.base_page import BasePage
from presentation.theme import (
    COLOR_ACCENT_FG,
    COLOR_MUTED,
    COLOR_TEXT,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    bind_wrap_to_parent,
    font_body,
    font_h3,
    font_small,
)
from service.report_service import export_html_report


def _open_in_file_manager(path: pathlib.Path) -> None:
    target = path if path.is_dir() else path.parent
    try:
        if sys.platform.startswith("win"):
            os.startfile(str(target))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(target)])
        else:
            subprocess.Popen(["xdg-open", str(target)])
    except Exception:
        pass


class ReportsPage(BasePage):
    """View managing HTML audit report previews, threaded exports, and export history."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        on_toast: Optional[Callable[..., None]] = None,
        on_open_pcap: Optional[Callable[[], None]] = None,
        on_try_demo: Optional[Callable[[], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            title="Reports & Export",
            description="Generate standalone HTML forensic reports in a background thread and manage recent exports.",
            on_open_pcap=on_open_pcap,
            on_try_demo=on_try_demo,
            empty_title="No Capture Ready for Report",
            empty_subtitle="Open a .pcap capture or run Demo Capture to preview and export a standalone HTML report.",
            **kwargs,
        )
        self._on_toast = on_toast
        self._result: Optional[AnalysisResult] = None
        self._export_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._poll_after_id: Optional[str] = None
        self._is_exporting = False
        self._stop_event = threading.Event()
        self._active_worker: Optional[threading.Thread] = None

        self.content_frame.grid_rowconfigure(0, weight=0)
        self.content_frame.grid_rowconfigure(1, weight=0)
        self.content_frame.grid_rowconfigure(2, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        cards_grid = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        cards_grid.grid(row=0, column=0, sticky="ew", pady=(0, SPACE_2))
        for i in range(3):
            cards_grid.grid_columnconfigure(i, weight=1, uniform="rep_kpi")

        self.card_source = StatCard(
            cards_grid,
            title="Capture Source",
            initial_value="None",
            subtitle="Ready for export",
            accent_token="accent_fg",
            badge_bg_token="accent_bg",
            icon_name="open_file",
        )
        self.card_source.grid(row=0, column=0, padx=(0, SPACE_1), sticky="nsew")

        self.card_findings = StatCard(
            cards_grid,
            title="Findings Included",
            initial_value="0",
            subtitle="Threats, faults & ACLs",
            accent_token="violet_fg",
            badge_bg_token="violet_bg",
            icon_name="security",
        )
        self.card_findings.grid(row=0, column=1, padx=SPACE_1, sticky="nsew")

        self.card_exports = StatCard(
            cards_grid,
            title="Saved Reports",
            initial_value="0",
            subtitle=f"In {config.REPORTS_DIR.name}/",
            accent_token="success_fg",
            badge_bg_token="success_bg",
            icon_name="reports",
        )
        self.card_exports.grid(row=0, column=2, padx=(SPACE_1, 0), sticky="nsew")

        preview_card = Card(self.content_frame, hover_lift=True, height=1)
        preview_card.grid(row=1, column=0, sticky="ew", pady=(0, SPACE_2))

        prev_inner = ctk.CTkFrame(preview_card, fg_color="transparent", height=1)
        prev_inner.pack(fill="x", padx=SPACE_2, pady=SPACE_2)
        prev_inner.grid_columnconfigure(0, weight=1)
        prev_inner.grid_columnconfigure(1, weight=0)

        left_prev = ctk.CTkFrame(prev_inner, fg_color="transparent", height=1)
        left_prev.grid(row=0, column=0, sticky="nsew", padx=(0, SPACE_2))

        ctk.CTkLabel(
            left_prev,
            text="HTML Report Preview",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(fill="x")

        self._preview_lbl = ctk.CTkLabel(
            left_prev,
            text="Load or run an analysis to preview executive telemetry, diagnostic tables, and ACL snippets.",
            font=font_body(),
            text_color=COLOR_MUTED,
            justify="left",
            anchor="w",
            wraplength=360,
            height=0,
        )
        self._preview_lbl.pack(fill="x", pady=(SPACE_XS, SPACE_1))
        bind_wrap_to_parent(self._preview_lbl, left_prev, padding=16, min_wrap=180)

        self._meta_chip = ctk.CTkLabel(
            left_prev,
            text="Sections: Executive Summary • Telemetry Overview • Findings & XAI • Cisco ACL Rules",
            font=font_small(),
            text_color=COLOR_ACCENT_FG,
            justify="left",
            anchor="w",
            wraplength=360,
            height=0,
        )
        self._meta_chip.pack(fill="x")
        bind_wrap_to_parent(self._meta_chip, left_prev, padding=16, min_wrap=180)

        btn_col = ctk.CTkFrame(prev_inner, fg_color="transparent", height=1)
        btn_col.grid(row=0, column=1, sticky="e")

        self._export_btn = HoverButton(
            btn_col,
            text="  Export HTML Report",
            variant="primary",
            height=40,
            border_spacing=14,
            image=get_icon("reports", color_token="text_on_accent", size=(16, 16)),
            compound="left",
            command=self._handle_export_clicked,
        )
        self._export_btn.pack(fill="x", pady=(0, SPACE_XS))

        self._folder_btn = HoverButton(
            btn_col,
            text="  Open Reports Folder",
            variant="secondary",
            height=34,
            border_spacing=14,
            image=get_icon("folder", color_token="text", size=(15, 15)),
            compound="left",
            command=lambda: _open_in_file_manager(config.REPORTS_DIR),
        )
        self._folder_btn.pack(fill="x")

        recent_wrap = ctk.CTkFrame(self.content_frame, fg_color="transparent", height=1)
        recent_wrap.grid(row=2, column=0, sticky="nsew")
        recent_wrap.grid_rowconfigure(1, weight=1)
        recent_wrap.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            recent_wrap,
            text="Recent Exports",
            font=font_h3(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).grid(row=0, column=0, sticky="w", pady=(0, SPACE_XS))

        self._table = DataTable(
            recent_wrap,
            searchable=False,
            on_row_select=self._on_export_row_selected,
            on_copy_toast=lambda m: self._on_toast(m, "info") if self._on_toast else None,
            empty_title="No exported reports yet",
            empty_subtitle="Click 'Export HTML Report' above to generate your first audit document.",
            columns=[
                ("filename", "Report Filename", 280),
                ("size", "Size", 100),
                ("modified", "Generated", 170),
                ("path", "Full Path", 420),
            ],
        )
        self._table.grid(row=1, column=0, sticky="nsew")

        self.refresh_recent_exports()

    def on_result(self, result: AnalysisResult) -> None:
        self.hide_empty_capture_state()
        self._result = result
        src_name = pathlib.Path(result.source_file).name
        self.card_source.update_value(src_name, f"{result.packets_total:,} packets", max_chars=12)
        self.card_findings.update_value(
            f"{len(result.findings):,}",
            f"{len(result.acl_recommendations)} ACL recommendations",
        )
        self._preview_lbl.configure(
            text=(
                f"Capture '{src_name}' ({result.packets_total:,} packets, {len(result.flows)} flows, "
                f"{len(result.windows)} windows) ready to compile into a self-contained HTML audit report."
            )
        )
        self.refresh_recent_exports()

    def refresh_recent_exports(self) -> None:
        config.ensure_dirs()
        files = sorted(
            config.REPORTS_DIR.glob("*.html"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        self.card_exports.update_value(str(len(files)))
        rows = []
        for p in files:
            st = p.stat()
            size_kb = max(1, round(st.st_size / 1024))
            mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
            rows.append((p.name, f"{size_kb:,} KB", mtime, str(p)))
        self._table.set_rows(rows, payloads=files)

    def _on_export_row_selected(self, _row: Any, payload: Any) -> None:
        if isinstance(payload, pathlib.Path) and payload.exists():
            _open_in_file_manager(payload)

    def _handle_export_clicked(self) -> None:
        if not self._result:
            if self._on_toast:
                self._on_toast("Analyze a capture before exporting a report", "warning")
            return
        if self._is_exporting:
            return

        config.ensure_dirs()
        default_name = f"{pathlib.Path(self._result.source_file).stem}_report.html"
        chosen = filedialog.asksaveasfilename(
            initialdir=str(config.REPORTS_DIR),
            initialfile=default_name,
            defaultextension=".html",
            filetypes=[("HTML Document", "*.html"), ("All Files", "*.*")],
        )
        if not chosen:
            return

        self.start_export(pathlib.Path(chosen))

    def start_export(self, out_path: pathlib.Path) -> None:
        if not self._result or self._is_exporting:
            return

        self._is_exporting = True
        self._stop_event.clear()
        self._export_btn.configure(state="disabled", text="  Exporting...")
        result_snapshot = self._result

        def _worker() -> None:
            try:
                saved = export_html_report(result_snapshot, out_path)
                if not self._stop_event.is_set():
                    self._export_queue.put(("ok", saved))
            except Exception as exc:
                if not self._stop_event.is_set():
                    self._export_queue.put(("err", str(exc)))

        self._active_worker = threading.Thread(target=_worker, daemon=True, name="ReportExportWorker")
        self._active_worker.start()
        self._poll_export_queue()

    def _poll_export_queue(self) -> None:
        if self._stop_event.is_set() or not self.winfo_exists():
            return
        try:
            while not self._export_queue.empty():
                kind, payload = self._export_queue.get_nowait()
                self._is_exporting = False
                self._export_btn.configure(state="normal", text="  Export HTML Report")
                if kind == "ok":
                    saved_path: pathlib.Path = payload
                    self.refresh_recent_exports()
                    if self._on_toast:
                        self._on_toast(
                            f"Report exported: {saved_path.name}",
                            "success",
                            action_text="Show in folder",
                            action_cb=lambda p=saved_path: _open_in_file_manager(p),
                        )
                    return
                if kind == "err":
                    if self._on_toast:
                        self._on_toast(f"Report export failed: {payload}", "error")
                    return
        except queue.Empty:
            pass

        if self._is_exporting and self.winfo_exists():
            self._poll_after_id = self.after(60, self._poll_export_queue)

    def stop_workers(self) -> None:
        """Signal any background report export worker to stop and cancel polling."""
        self._stop_event.set()
        if self._poll_after_id is not None:
            try:
                self.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None
        if self._active_worker is not None and self._active_worker.is_alive():
            self._active_worker.join(timeout=1.0)

    def destroy(self) -> None:
        self.stop_workers()
        super().destroy()
