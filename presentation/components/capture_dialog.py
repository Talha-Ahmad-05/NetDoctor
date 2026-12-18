import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Modal sheets for live packet capture configuration, progress, and friendly errors.

Owner: Talha
"""

import queue
import threading
import tkinter as tk
from typing import Any, Callable, Optional
import customtkinter as ctk

import config
from presentation.assets import get_icon
from presentation.components.button import HoverButton
from presentation.components.sheet import ModalSheet, SheetManager
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_ACCENT_FG,
    COLOR_BORDER,
    COLOR_DANGER,
    COLOR_DANGER_BG,
    COLOR_DANGER_FG,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    COLOR_WARNING,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    RADIUS_BADGE,
    RADIUS_BUTTON,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    font_body,
    font_h2,
    font_h3,
    font_mono,
    font_small,
)
from service.capture_service import (
    ALLOWED_CAPTURE_DURATIONS,
    CaptureError,
    CaptureInterface,
    capture_live,
    list_interfaces,
)

logger = config.get_logger(__name__)


class LiveCaptureController:
    """Manages one open live capture modal sheet, its worker thread, and timer cleanup."""

    def __init__(
        self,
        sheet_manager: SheetManager,
        interfaces: list[CaptureInterface],
        on_capture_ready: Callable[[str], None],
        on_toast: Optional[Callable[[str, str], None]] = None,
        on_closed: Optional[Callable[[], None]] = None,
    ) -> None:
        self.sheet_manager = sheet_manager
        self.interfaces = interfaces
        self.on_capture_ready = on_capture_ready
        self.on_toast = on_toast
        self.on_closed = on_closed

        self.sheet: Optional[ModalSheet] = None
        self._iface_by_label: dict[str, CaptureInterface] = {
            iface.display_label: iface for iface in interfaces
        }
        self._stop_event = threading.Event()
        self._msg_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._worker: Optional[threading.Thread] = None
        self._poll_after_id: Optional[str] = None
        self._capturing: bool = False
        self._closed: bool = False
        self._selected_duration: int = ALLOWED_CAPTURE_DURATIONS[0]

        # Widget refs for tests & dynamic updates
        self._iface_var: Optional[tk.StringVar] = None
        self._dur_var: Optional[tk.StringVar] = None
        self._iface_menu: Optional[ctk.CTkOptionMenu] = None
        self._dur_seg: Optional[ctk.CTkSegmentedButton] = None
        self._iface_meta_lbl: Optional[ctk.CTkLabel] = None
        self._packets_lbl: Optional[ctk.CTkLabel] = None
        self._remaining_lbl: Optional[ctk.CTkLabel] = None
        self._status_lbl: Optional[ctk.CTkLabel] = None
        self._progress_bar: Optional[ctk.CTkProgressBar] = None
        self._start_btn: Optional[HoverButton] = None
        self._cancel_btn: Optional[HoverButton] = None

    @property
    def is_capturing(self) -> bool:
        return self._capturing

    def open(self) -> ModalSheet:
        self.sheet = self.sheet_manager.open_sheet(
            title="Capture & Analyze",
            subtitle="Sniff live network traffic directly into a Wireshark PCAP and analyze immediately",
            width=560,
            height=0,
            closeable=True,
            builder=self._build,
        )
        return self.sheet

    def _build(self, sheet: ModalSheet) -> None:
        body = sheet.body
        sheet.bind("<Destroy>", lambda _e: self.cleanup(), add=True)

        # Wrap close handler so closing via X / Esc stops any active sniff cleanly
        orig_on_close = sheet._on_close  # noqa: SLF001

        def _guarded_close() -> None:
            if self._capturing:
                self.cancel_capture()
                return
            self.cleanup()
            if orig_on_close is not None:
                orig_on_close()

        sheet._on_close = _guarded_close  # noqa: SLF001

        labels = [iface.display_label for iface in self.interfaces]
        self._iface_var = tk.StringVar(value=labels[0])
        self._dur_var = tk.StringVar(value=f"{ALLOWED_CAPTURE_DURATIONS[0]} s")

        # Interface Selection Card
        cfg_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        cfg_card.pack(fill="x", pady=(0, SPACE_1 + 4))

        ctk.CTkLabel(
            cfg_card,
            text="NETWORK INTERFACE",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 2, SPACE_XS))

        self._iface_menu = ctk.CTkOptionMenu(
            cfg_card,
            values=labels,
            variable=self._iface_var,
            height=34,
            corner_radius=RADIUS_BUTTON,
            fg_color=COLOR_SURFACE,
            button_color=COLOR_ACCENT,
            button_hover_color=COLOR_ACCENT,
            text_color=COLOR_TEXT,
            dropdown_fg_color=COLOR_SURFACE,
            dropdown_hover_color=COLOR_SURFACE_ALT,
            dropdown_text_color=COLOR_TEXT,
            font=font_body(),
            dropdown_font=font_small(),
            dynamic_resizing=False,
            anchor="w",
            command=lambda _val: self._update_iface_meta(),
        )
        self._iface_menu.pack(fill="x", padx=SPACE_2)

        self._iface_meta_lbl = ctk.CTkLabel(
            cfg_card,
            text="",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=480,
            height=0,
        )
        self._iface_meta_lbl.pack(fill="x", padx=SPACE_2, pady=(SPACE_XS + 2, SPACE_1 + 2))
        self._update_iface_meta()

        # Duration Selection
        dur_row = ctk.CTkFrame(cfg_card, fg_color="transparent", height=1)
        dur_row.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1 + 4))
        ctk.CTkLabel(
            dur_row,
            text="Capture Duration",
            font=font_body(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(side="left")

        self._dur_seg = ctk.CTkSegmentedButton(
            dur_row,
            values=[f"{d} s" for d in ALLOWED_CAPTURE_DURATIONS],
            variable=self._dur_var,
            selected_color=COLOR_ACCENT,
            selected_hover_color=COLOR_ACCENT,
            unselected_color=COLOR_SURFACE,
            unselected_hover_color=COLOR_BORDER,
            text_color=COLOR_TEXT,
            fg_color=COLOR_SURFACE,
            font=font_small(bold=True),
        )
        self._dur_seg.pack(side="right")

        # Live Counters Card
        live_card = ctk.CTkFrame(
            body,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        live_card.pack(fill="x", pady=(0, SPACE_2))

        counters_row = ctk.CTkFrame(live_card, fg_color="transparent", height=1)
        counters_row.pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 4, SPACE_1))
        counters_row.grid_columnconfigure(0, weight=1)
        counters_row.grid_columnconfigure(1, weight=1)

        pkt_col = ctk.CTkFrame(counters_row, fg_color="transparent", height=1)
        pkt_col.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            pkt_col,
            text="PACKETS CAPTURED",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        ).pack(anchor="w")
        self._packets_lbl = ctk.CTkLabel(
            pkt_col,
            text="0",
            font=font_h2(),
            text_color=COLOR_ACCENT_FG,
            anchor="w",
            height=0,
        )
        self._packets_lbl.pack(anchor="w")

        rem_col = ctk.CTkFrame(counters_row, fg_color="transparent", height=1)
        rem_col.grid(row=0, column=1, sticky="e")
        ctk.CTkLabel(
            rem_col,
            text="SECONDS LEFT",
            font=font_small(bold=True),
            text_color=COLOR_MUTED,
            anchor="e",
            height=0,
        ).pack(anchor="e")
        self._remaining_lbl = ctk.CTkLabel(
            rem_col,
            text=f"{ALLOWED_CAPTURE_DURATIONS[0]}s",
            font=font_h2(),
            text_color=COLOR_TEXT,
            anchor="e",
            height=0,
        )
        self._remaining_lbl.pack(anchor="e")

        self._progress_bar = ctk.CTkProgressBar(
            live_card,
            height=8,
            corner_radius=4,
            fg_color=COLOR_SURFACE,
            progress_color=COLOR_ACCENT,
        )
        self._progress_bar.set(0.0)
        self._progress_bar.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1))

        self._status_lbl = ctk.CTkLabel(
            live_card,
            text="Ready — packets stream into data/captures/live_<timestamp>.pcap",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
            wraplength=480,
            height=0,
        )
        self._status_lbl.pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1 + 4))

        # Action Buttons
        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom")

        self._cancel_btn = HoverButton(
            footer,
            text="Cancel",
            variant="secondary",
            border_spacing=14,
            command=self._on_cancel_clicked,
        )
        self._cancel_btn.pack(side="right", padx=(SPACE_1, 0))

        self._start_btn = HoverButton(
            footer,
            text="  Start Capture",
            variant="primary",
            border_spacing=14,
            image=get_icon("capture", color_token="text_on_accent", size=(15, 15)),
            compound="left",
            command=self.start_capture,
        )
        self._start_btn.pack(side="right")

    def _update_iface_meta(self) -> None:
        if self._iface_var is None or self._iface_meta_lbl is None:
            return
        iface = self._iface_by_label.get(self._iface_var.get())
        if iface is None:
            self._iface_meta_lbl.configure(text="")
            return
        ip_str = iface.ip if iface.ip else "No IPv4 assigned"
        self._iface_meta_lbl.configure(text=f"IP: {ip_str}  •  Device: {iface.id}")

    def _parse_selected_duration(self) -> int:
        if self._dur_var is None:
            return ALLOWED_CAPTURE_DURATIONS[0]
        raw = self._dur_var.get().replace("s", "").strip()
        try:
            val = int(raw)
            return val if val > 0 else ALLOWED_CAPTURE_DURATIONS[0]
        except ValueError:
            return ALLOWED_CAPTURE_DURATIONS[0]

    def _on_cancel_clicked(self) -> None:
        if self._capturing:
            self.cancel_capture()
        elif self.sheet is not None:
            self.sheet.request_close()

    def start_capture(self) -> None:
        """Start background packet sniffing into a timestamped capture file."""
        if self._capturing or self._closed or self._iface_var is None:
            return

        iface = self._iface_by_label.get(self._iface_var.get())
        if iface is None:
            return

        dur = self._parse_selected_duration()
        self._selected_duration = dur
        self._capturing = True
        self._stop_event.clear()

        if self._iface_menu is not None:
            self._iface_menu.configure(state="disabled")
        if self._dur_seg is not None:
            self._dur_seg.configure(state="disabled")
        if self._start_btn is not None:
            self._start_btn.configure(state="disabled", text="  Capturing...")
        if self._cancel_btn is not None:
            self._cancel_btn.configure(text="Stop & Cancel")
        if self._packets_lbl is not None:
            self._packets_lbl.configure(text="0")
        if self._remaining_lbl is not None:
            self._remaining_lbl.configure(text=f"{dur}s")
        if self._progress_bar is not None:
            self._progress_bar.set(0.0)
        if self._status_lbl is not None:
            self._status_lbl.configure(text=f"Sniffing on {iface.name} (timeout=1s chunks, store=False)...")

        def _worker() -> None:
            try:
                def _on_prog(pkts: int, rem_s: float) -> None:
                    if not self._stop_event.is_set():
                        self._msg_queue.put(("progress", (pkts, rem_s)))

                saved_path = capture_live(
                    interface_id=iface.id,
                    duration_s=dur,
                    stop_event=self._stop_event,
                    progress_cb=_on_prog,
                )
                if saved_path is None or self._stop_event.is_set():
                    self._msg_queue.put(("cancelled", None))
                else:
                    self._msg_queue.put(("done", str(saved_path)))
            except Exception as exc:
                if not self._stop_event.is_set():
                    logger.warning("Live capture error: %s", exc)
                    self._msg_queue.put(("error", exc))
                else:
                    self._msg_queue.put(("cancelled", None))

        self._worker = threading.Thread(target=_worker, daemon=True, name="NetDoctorLiveCapture")
        self._worker.start()
        self._schedule_poll()

    def cancel_capture(self) -> None:
        """Signal stop_event, join worker briefly, close sheet, and restore clean UI."""
        self._stop_event.set()
        if self._cancel_btn is not None and self._cancel_btn.winfo_exists():
            self._cancel_btn.configure(state="disabled", text="Stopping...")
        if self._status_lbl is not None and self._status_lbl.winfo_exists():
            self._status_lbl.configure(text="Stopping capture thread cleanly...")

        if not self._capturing:
            self._close_sheet()
            return

        # Poll/wait briefly via after() rather than blocking UI for up to 1s
        if self.sheet is not None and self.sheet.winfo_exists():
            self._finish_cancel_check(deadline_ms=1300)

    def _finish_cancel_check(self, deadline_ms: int) -> None:
        if self._closed:
            return
        if self._worker is None or not self._worker.is_alive() or deadline_ms <= 0:
            self._capturing = False
            self._close_sheet()
            if self.on_toast:
                self.on_toast("Live capture cancelled", "info")
            return
        if self.sheet is not None and self.sheet.winfo_exists():
            self._poll_after_id = self.sheet.after(60, lambda: self._finish_cancel_check(deadline_ms - 60))

    def _schedule_poll(self) -> None:
        if self._closed or self.sheet is None or not self.sheet.winfo_exists():
            return
        self._poll_after_id = self.sheet.after(60, self._poll_queue)

    def _poll_queue(self) -> None:
        self._poll_after_id = None
        if self._closed or self.sheet is None or not self.sheet.winfo_exists():
            return

        finished = False
        try:
            while not self._msg_queue.empty():
                kind, payload = self._msg_queue.get_nowait()
                if kind == "progress":
                    pkts, rem_s = payload
                    if self._packets_lbl is not None and self._packets_lbl.winfo_exists():
                        self._packets_lbl.configure(text=f"{int(pkts):,}")
                    if self._remaining_lbl is not None and self._remaining_lbl.winfo_exists():
                        sec_left = max(0, int(round(rem_s)))
                        self._remaining_lbl.configure(text=f"{sec_left}s")
                    if self._progress_bar is not None and self._progress_bar.winfo_exists():
                        frac = min(1.0, max(0.0, 1.0 - (float(rem_s) / max(1.0, float(self._selected_duration)))))
                        self._progress_bar.set(frac)
                elif kind == "cancelled":
                    self._capturing = False
                    finished = True
                    self._close_sheet()
                    if self.on_toast:
                        self.on_toast("Live capture cancelled", "info")
                    break
                elif kind == "done":
                    pcap_path = str(payload)
                    self._capturing = False
                    finished = True
                    self._close_sheet()
                    if self.on_toast:
                        self.on_toast("Live capture complete — analyzing packets...", "success")
                    self.on_capture_ready(pcap_path)
                    break
                elif kind == "error":
                    self._capturing = False
                    finished = True
                    self._close_sheet()
                    open_capture_error_sheet(
                        self.sheet_manager,
                        error=payload,
                        on_retry=lambda: open_live_capture_sheet(
                            self.sheet_manager,
                            on_capture_ready=self.on_capture_ready,
                            on_toast=self.on_toast,
                        ),
                    )
                    break
        except queue.Empty:
            pass

        if not finished and self._capturing and not self._stop_event.is_set():
            self._schedule_poll()

    def _close_sheet(self) -> None:
        target = self.sheet
        self.cleanup()
        if target is not None:
            try:
                if target.winfo_exists():
                    self.sheet_manager.close_sheet(target, immediate=True)
            except tk.TclError:
                pass

    def cleanup(self) -> None:
        """Stop worker thread and cancel any pending after() timer cleanly."""
        if self._closed:
            return
        self._closed = True
        self._capturing = False
        self._stop_event.set()
        if self._poll_after_id is not None and self.sheet is not None:
            try:
                if self.sheet.winfo_exists():
                    self.sheet.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=1.1)
        if self.on_closed is not None:
            cb = self.on_closed
            self.on_closed = None
            cb()


def open_capture_error_sheet(
    sheet_manager: SheetManager,
    error: Exception,
    on_retry: Optional[Callable[[], None]] = None,
) -> ModalSheet:
    """Open a friendly diagnostic modal sheet for live-capture errors."""
    if isinstance(error, CaptureError):
        title = error.title
        message = error.message
        hint = error.hint
        is_warn = error.code in ("empty_capture", "interface_unavailable")
    else:
        title = "Live Capture Error"
        message = str(error) or "Live capture failed unexpectedly."
        hint = "Check interface permissions and Npcap installation, then retry."
        is_warn = False

    badge_fg = COLOR_WARNING_FG if is_warn else COLOR_DANGER_FG
    badge_bg = COLOR_WARNING_BG if is_warn else COLOR_DANGER_BG
    badge_border = COLOR_WARNING if is_warn else COLOR_DANGER

    def _build(sheet: ModalSheet) -> None:
        body = sheet.body

        msg_card = ctk.CTkFrame(
            body,
            fg_color=badge_bg,
            border_color=badge_border,
            border_width=1,
            corner_radius=RADIUS_BUTTON,
            height=1,
        )
        msg_card.pack(fill="x", pady=(0, SPACE_1 + 4))

        row = ctk.CTkFrame(msg_card, fg_color="transparent", height=1)
        row.pack(fill="x", padx=SPACE_2, pady=SPACE_2)
        ctk.CTkLabel(
            row,
            text="",
            image=get_icon("warning" if is_warn else "close", color_token="warning_fg" if is_warn else "danger_fg", size=(22, 22)),
        ).pack(side="left", anchor="n", padx=(0, SPACE_1 + 2))

        ctk.CTkLabel(
            row,
            text=message,
            font=font_body(bold=True),
            text_color=badge_fg,
            anchor="w",
            justify="left",
            wraplength=400,
            height=0,
        ).pack(side="left", fill="x", expand=True)

        if hint:
            hint_card = ctk.CTkFrame(
                body,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BUTTON,
                height=1,
            )
            hint_card.pack(fill="x", pady=(0, SPACE_2))

            pill_row = ctk.CTkFrame(hint_card, fg_color="transparent", height=1)
            pill_row.pack(fill="x", padx=SPACE_2, pady=(SPACE_1 + 2, SPACE_XS))
            pill = ctk.CTkFrame(pill_row, fg_color=COLOR_BORDER, corner_radius=RADIUS_BADGE, height=1)
            pill.pack(side="left")
            ctk.CTkLabel(
                pill,
                text="HOW TO FIX",
                font=font_small(bold=True),
                text_color=COLOR_TEXT,
                padx=SPACE_1,
                pady=2,
                height=0,
            ).pack()

            ctk.CTkLabel(
                hint_card,
                text=hint,
                font=font_body(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                wraplength=460,
                height=0,
            ).pack(fill="x", padx=SPACE_2, pady=(0, SPACE_1 + 4))

        footer = ctk.CTkFrame(body, fg_color="transparent", height=1)
        footer.pack(fill="x", side="bottom")
        HoverButton(footer, text="Close", variant="secondary", border_spacing=12, command=sheet.request_close).pack(side="right")
        if on_retry is not None:
            def _retry() -> None:
                sheet_manager.close_sheet(sheet, immediate=True)
                on_retry()

            HoverButton(footer, text="Try Again", variant="primary", border_spacing=14, command=_retry).pack(
                side="right", padx=(0, SPACE_1)
            )

    return sheet_manager.open_sheet(
        title=title,
        subtitle="Live packet capture could not be completed",
        width=520,
        height=0,
        closeable=True,
        builder=_build,
    )


def open_live_capture_sheet(
    sheet_manager: SheetManager,
    on_capture_ready: Callable[[str], None],
    on_toast: Optional[Callable[[str, str], None]] = None,
    on_controller_created: Optional[Callable[[LiveCaptureController], None]] = None,
    on_closed: Optional[Callable[[], None]] = None,
) -> Optional[LiveCaptureController]:
    """Discover capture interfaces and open the live capture sheet or a friendly error sheet."""
    try:
        interfaces = list_interfaces()
    except Exception as exc:
        logger.warning("Failed to list capture interfaces: %s", exc)
        open_capture_error_sheet(
            sheet_manager,
            error=exc,
            on_retry=lambda: open_live_capture_sheet(
                sheet_manager,
                on_capture_ready=on_capture_ready,
                on_toast=on_toast,
                on_controller_created=on_controller_created,
                on_closed=on_closed,
            ),
        )
        return None

    controller = LiveCaptureController(
        sheet_manager=sheet_manager,
        interfaces=interfaces,
        on_capture_ready=on_capture_ready,
        on_toast=on_toast,
        on_closed=on_closed,
    )
    if on_controller_created is not None:
        on_controller_created(controller)
    controller.open()
    return controller
