import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Main NetDoctor desktop shell, lazy page loader, live theme switcher, and clean exit.

Owner: Talha
"""

import ctypes
import math
import pathlib
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog
import traceback
from typing import Any, Optional
import customtkinter as ctk
from PIL import ImageTk

import config
from engine.models import AnalysisResult, Finding, Flow, WindowMetrics
from presentation.animations import (
    AppState,
    animate,
    cancel_all_animations,
    ease_out_cubic,
    finish_active_animations,
    lerp_color,
)
from presentation.assets import ensure_app_ico, get_logo_pil, init_fonts
from presentation.components.capture_dialog import (
    LiveCaptureController,
    open_live_capture_sheet,
)
from presentation.components.data_table import configure_ttk_styles
from presentation.components.detail_panel import DetailPanel
from presentation.components.dialogs import (
    open_about_sheet,
    open_confirm_sheet,
    open_settings_sheet,
    open_shortcuts_sheet,
)
from presentation.components.progress_overlay import AnalysisProgressOverlay
from presentation.components.sheet import SheetManager
from presentation.components.sidebar import NAV_ITEMS, Sidebar
from presentation.components.toast import ToastManager
from presentation.navigation import NavigationController
from presentation.pages.acl_page import AclPage
from presentation.pages.anomalies_page import AnomaliesPage
from presentation.pages.base_page import BasePage
from presentation.pages.connections_page import ConnectionsPage
from presentation.pages.dashboard_page import DashboardPage
from presentation.pages.model_page import ModelPage
from presentation.pages.reports_page import ReportsPage
from presentation.pages.security_page import SecurityPage
from presentation.pages.welcome_page import WelcomePage
from presentation.settings_store import (
    get_last_pcap_dir,
    load_user_settings,
    record_recent_capture,
    save_user_settings,
    set_last_pcap_dir,
)
from presentation.splash import SplashScreen
from presentation.theme import (
    COLOR_BG,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_TEXT,
    COLOR_WARNING,
    COLOR_WARNING_BG,
    COLOR_WARNING_FG,
    RADIUS_BADGE,
    SPACE_1,
    SPACE_2,
    color,
    current_mode,
    font_mono,
    font_small,
)
from service.analysis_service import run_analysis, run_demo
from service.training_service import train_and_evaluate

logger = config.get_logger(__name__)

RETRAIN_STEPS: tuple[tuple[float, str], ...] = (
    (0.10, "Dataset"),
    (0.30, "Features"),
    (0.50, "Training"),
    (0.75, "Evaluation"),
    (0.90, "Saving"),
)

LAZY_PAGE_ORDER: tuple[str, ...] = (
    "dashboard",
    "connections",
    "anomalies",
    "security",
    "acl",
    "reports",
    "model",
)


class NetDoctorApp(ctk.CTk):
    """Commercial-grade desktop application shell for NetDoctor."""

    def __init__(
        self,
        fast_splash: bool = False,
        skip_splash: bool = False,
        start_maximized: bool = True,
    ) -> None:
        if sys.platform.startswith("win"):
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("NetDoctor.TrafficAnalyzer.0.1")
            except Exception:
                pass
        super().__init__(fg_color=COLOR_BG)

        # Apply persisted appearance & animations settings before constructing widgets
        saved_settings = load_user_settings()
        config.ANIMATIONS_ENABLED = bool(saved_settings.get("animations_enabled", True))
        self._appearance_mode: str = str(saved_settings.get("appearance_mode", "Dark"))
        ctk.set_appearance_mode(self._appearance_mode)
        ctk.set_default_color_theme("blue")
        init_fonts()
        configure_ttk_styles()

        self.title(config.APP_NAME)
        self._center_geometry(config.WINDOW_WIDTH, config.WINDOW_HEIGHT)
        self.minsize(config.MIN_WINDOW_WIDTH, config.MIN_WINDOW_HEIGHT)
        self._start_maximized = start_maximized
        self._shutting_down = False
        self._icon_after_id: Optional[str] = None

        self._set_window_icon()

        # Runtime state
        self._is_analyzing = False
        self._is_fullscreen = False
        self._active_page_key: str = "welcome"
        self._last_result: Optional[AnalysisResult] = None
        self._last_elapsed_s: float = 0.0
        self._analysis_start_ts: float = 0.0
        self._last_root_size: tuple[int, int] = (config.WINDOW_WIDTH, config.WINDOW_HEIGHT)
        self._last_resolved_mode: str = current_mode()

        # Threading & timer handles
        self._stop_event = threading.Event()
        self._current_cancel_event: Optional[threading.Event] = None
        self._pending_load_path: Optional[str] = None
        self._run_seq: int = 0
        self._active_run_id: int = 0
        self._analysis_thread: Optional[threading.Thread] = None
        self._msg_queue: queue.Queue[tuple[int, str, Any]] = queue.Queue()
        self._poll_after_id: Optional[str] = None
        self._resize_after_id: Optional[str] = None
        self._dot_after_id: Optional[str] = None
        self._lazy_after_id: Optional[str] = None
        self._maximize_after_id: Optional[str] = None
        self._lazy_queue: list[str] = list(LAZY_PAGE_ORDER)
        self._dot_phase: float = 0.0
        self._dot_state: str = "idle"
        self._quit_sheet: Any = None
        self._cancel_sheet: Any = None
        self._capture_controller: Optional[LiveCaptureController] = None
        self._splash: Optional[SplashScreen] = None

        # Hook Tk callback exception reporter
        self._external_exception_hook: Optional[Any] = None
        self.report_callback_exception = self._on_tk_callback_exception  # type: ignore[method-assign]

        # Build main shell (Welcome built immediately; remaining pages pre-built tight via after(1))
        self._build_layout()
        self._bind_shortcuts()
        self.protocol("WM_DELETE_WINDOW", self.request_quit)
        self.bind("<Configure>", self._on_window_configure, add=True)
        self.bind("<FocusIn>", self._on_focus_in, add=True)

        self._poll_after_id = self.after(50, self._poll_queue)
        self._dot_after_id = self.after(120, self._tick_status_dot)

        self._show_page_direct("welcome")

        if skip_splash:
            self.ensure_all_pages()
            self._reveal_main_window(animate_fade=False)
        else:
            # Keep splash animation silky-smooth; lazy pages start right after _reveal_main_window maps Welcome.
            self.withdraw()
            self._splash = SplashScreen(
                master=self,
                on_complete=lambda: self._reveal_main_window(animate_fade=True),
                fast_mode=fast_splash,
            )

    def _on_tk_callback_exception(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        tb_str = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
        logger.error("Unhandled Tk callback exception:\n%s", tb_str)
        if self._external_exception_hook is not None:
            self._external_exception_hook(exc_type, exc_val, exc_tb)
        if not self._shutting_down and hasattr(self, "toast_manager"):
            try:
                self.toast_manager.show("Unexpected UI error occurred", "error")
            except Exception:
                pass

    def _center_geometry(self, width: int, height: int) -> None:
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        px = max(0, (sw - width) // 2)
        py = max(0, (sh - height) // 2)
        self.geometry(f"{width}x{height}+{px}+{py}")

    def _set_window_icon(self) -> None:
        try:
            self._tk_icon = ImageTk.PhotoImage(get_logo_pil().resize((64, 64)))
            self.wm_iconphoto(True, self._tk_icon)
        except Exception:
            pass
        # CustomTkinter overrides Windows icon at after(200); apply generated Icon.ico at after(250).
        if self._icon_after_id is None:
            self._icon_after_id = self.after(250, self._apply_window_ico)

    def _apply_window_ico(self) -> None:
        self._icon_after_id = None
        if self._shutting_down or not self.winfo_exists():
            return
        try:
            ico_path = ensure_app_ico()
            if ico_path.is_file():
                self.iconbitmap(str(ico_path))
        except Exception:
            pass

    def _apply_maximized(self) -> None:
        self._maximize_after_id = None
        if self._shutting_down or not self.winfo_exists():
            return
        try:
            if sys.platform.startswith("win"):
                self.state("zoomed")
            else:
                try:
                    self.attributes("-zoomed", True)
                except tk.TclError:
                    sw = self.winfo_screenwidth()
                    sh = max(700, self.winfo_screenheight() - 80)
                    self.geometry(f"{sw}x{sh}+0+0")
        except tk.TclError:
            pass

    def _reveal_main_window(self, animate_fade: bool = True) -> None:
        if self._shutting_down or not self.winfo_exists():
            return
        self._center_geometry(config.WINDOW_WIDTH, config.WINDOW_HEIGHT)
        try:
            self.state("normal")
        except tk.TclError:
            pass
        self.deiconify()
        self.lift()
        self.update_idletasks()

        if self._start_maximized:
            self._maximize_after_id = self.after(10, self._apply_maximized)

        def _schedule_lazy_after_reveal() -> None:
            if not self._shutting_down and self.winfo_exists():
                self.pages["welcome"].on_show()
                if self._lazy_queue and self._lazy_after_id is None:
                    self._lazy_after_id = self.after(250, self._build_next_lazy_page)

        def _set_alpha(val: float) -> None:
            if not self.winfo_exists():
                return
            try:
                self.attributes("-alpha", max(0.0, min(1.0, val)))
            except tk.TclError:
                pass

        if not animate_fade or not config.ANIMATIONS_ENABLED:
            _set_alpha(1.0)
            _schedule_lazy_after_reveal()
            return

        _set_alpha(0.0)
        animate(
            self,
            ms=350,
            on_step=_set_alpha,
            easing=ease_out_cubic,
            on_done=_schedule_lazy_after_reveal,
            key="main_fade_in",
        )

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)

        self.sheet_manager = SheetManager(self)
        self.toast_manager = ToastManager(self)
        self.progress_overlay = AnalysisProgressOverlay(self.sheet_manager)
        self.detail_panel = DetailPanel(
            self,
            on_copy_toast=lambda msg: self.toast_manager.show(msg, "info"),
        )

        self.nav = NavigationController(on_show=self._show_page_direct, initial_key="welcome")
        self.sidebar = Sidebar(
            self,
            on_navigate=self.navigate,
            on_load_pcap=self.prompt_open_pcap,
            on_load_demo=self.run_demo_capture,
            on_live_capture=self.open_live_capture,
            on_open_settings=self.open_settings,
            on_exit=self.request_quit,
            on_open_shortcuts=self.open_shortcuts,
            on_open_about=self.open_about,
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        self.viewport = ctk.CTkFrame(self, fg_color=COLOR_BG, corner_radius=0)
        self.viewport.grid(row=0, column=1, sticky="nsew")
        self.viewport.grid_propagate(False)
        self.viewport.grid_rowconfigure(0, weight=1)
        self.viewport.grid_columnconfigure(0, weight=1)

        # Build Welcome page immediately; remaining pages are constructed lazily
        self.pages: dict[str, BasePage] = {
            "welcome": self._create_page("welcome"),
        }

        # Slim Status Bar
        self._status_bar = ctk.CTkFrame(
            self,
            height=32,
            fg_color=COLOR_SURFACE,
            corner_radius=0,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self._status_bar.grid(row=1, column=0, columnspan=2, sticky="ew")
        self._status_bar.pack_propagate(False)

        self._dot_canvas = tk.Canvas(
            self._status_bar,
            width=14,
            height=14,
            bg=color("surface"),
            highlightthickness=0,
        )
        self._dot_canvas.pack(side="left", padx=(SPACE_2, SPACE_1))
        self._dot_item = self._dot_canvas.create_oval(3, 3, 11, 11, fill=color("success"), outline="")

        self._status_file_lbl = ctk.CTkLabel(
            self._status_bar,
            text="No capture loaded",
            font=font_small(bold=True),
            text_color=COLOR_TEXT,
            height=0,
        )
        self._status_file_lbl.pack(side="left")

        self._status_msg_lbl = ctk.CTkLabel(
            self._status_bar,
            text="  •  Ready",
            font=font_small(),
            text_color=COLOR_MUTED,
            height=0,
        )
        self._status_msg_lbl.pack(side="left")

        # DEMO DATA chip (shown only when current result has summary["is_demo"] == True)
        self._demo_badge = ctk.CTkFrame(
            self._status_bar,
            fg_color=COLOR_WARNING_BG,
            border_color=COLOR_WARNING,
            border_width=1,
            corner_radius=RADIUS_BADGE,
            height=1,
        )
        ctk.CTkLabel(
            self._demo_badge,
            text="DEMO DATA",
            font=font_small(bold=True),
            text_color=COLOR_WARNING_FG,
            height=0,
            padx=SPACE_1,
            pady=1,
        ).pack()

        self._status_time_lbl = ctk.CTkLabel(
            self._status_bar,
            text="Analysis: —",
            font=font_mono(11),
            text_color=COLOR_MUTED,
            height=0,
        )
        self._status_time_lbl.pack(side="right", padx=SPACE_2)

        self._status_pkts_lbl = ctk.CTkLabel(
            self._status_bar,
            text="Packets: 0",
            font=font_mono(11),
            text_color=COLOR_MUTED,
            height=0,
        )
        self._status_pkts_lbl.pack(side="right", padx=(0, SPACE_2))

    def _create_page(self, key: str) -> BasePage:
        """Instantiate a single page on demand."""
        if key == "welcome":
            return WelcomePage(
                self.viewport,
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
                on_live_capture=self.open_live_capture,
                on_open_dashboard=lambda: self.navigate("dashboard"),
                on_open_model=lambda: self.navigate("model"),
                on_open_settings=self.open_settings,
                on_open_shortcuts_about=lambda: open_about_sheet(
                    self.sheet_manager, on_open_shortcuts=self.open_shortcuts
                ),
                on_exit=self.request_quit,
                on_toggle_theme=self.toggle_quick_theme,
                on_open_recent=self.open_recent_capture,
            )
        if key == "dashboard":
            return DashboardPage(
                self.viewport,
                on_inspect_finding=self.inspect_finding,
                on_copy_toast=lambda m: self.toast_manager.show(m, "info"),
                on_navigate=self.navigate,
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
            )
        if key == "connections":
            return ConnectionsPage(
                self.viewport,
                on_inspect_flow=self.inspect_flow,
                on_copy_toast=lambda m: self.toast_manager.show(m, "info"),
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
            )
        if key == "anomalies":
            return AnomaliesPage(
                self.viewport,
                on_inspect_window=self.inspect_window,
                on_copy_toast=lambda m: self.toast_manager.show(m, "info"),
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
                on_open_model=lambda: self.navigate("model"),
            )
        if key == "security":
            return SecurityPage(
                self.viewport,
                on_view_acl=self.jump_to_acl,
                on_inspect_finding=self.inspect_finding,
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
            )
        if key == "acl":
            return AclPage(
                self.viewport,
                on_toast=lambda msg, kind: self.toast_manager.show(msg, kind),
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
            )
        if key == "reports":
            return ReportsPage(
                self.viewport,
                on_toast=self.toast_manager.show,
                on_open_pcap=self.prompt_open_pcap,
                on_try_demo=self.run_demo_capture,
            )
        if key == "model":
            return ModelPage(
                self.viewport,
                on_retrain=self.start_retraining,
            )
        raise KeyError(f"Unknown page key: {key}")

    def ensure_page(self, key: str) -> BasePage:
        """Return cached page or build it immediately on demand (populating cached result)."""
        if key in self.pages:
            return self.pages[key]
        if key in self._lazy_queue:
            self._lazy_queue.remove(key)
        page = self._create_page(key)
        self.pages[key] = page
        if key != "welcome":
            # Pre-grid and hide immediately so tab switching needs zero layout setup on click
            page.grid(row=0, column=0, sticky="nsew")
            page.grid_remove()
        if self._last_result is not None:
            page.on_result(self._last_result)
        return page

    def ensure_all_pages(self) -> None:
        """Ensure every navigation page is constructed and pre-gridded."""
        while self._lazy_queue:
            next_key = self._lazy_queue.pop(0)
            if next_key not in self.pages:
                self.ensure_page(next_key)

    def _build_next_lazy_page(self) -> None:
        self._lazy_after_id = None
        if self._shutting_down or not self.winfo_exists():
            return
        while self._lazy_queue:
            next_key = self._lazy_queue.pop(0)
            if next_key not in self.pages:
                self.ensure_page(next_key)
                break
        if self._lazy_queue:
            self._lazy_after_id = self.after(120, self._build_next_lazy_page)

    def _bind_shortcuts(self) -> None:
        self.bind_all("<Control-o>", lambda _e: self._on_load_shortcut("pcap"), add=True)
        self.bind_all("<Control-O>", lambda _e: self._on_load_shortcut("pcap"), add=True)
        self.bind_all("<Control-d>", lambda _e: self._on_load_shortcut("demo"), add=True)
        self.bind_all("<Control-D>", lambda _e: self._on_load_shortcut("demo"), add=True)
        self.bind_all("<Control-l>", lambda _e: self._on_load_shortcut("capture"), add=True)
        self.bind_all("<Control-L>", lambda _e: self._on_load_shortcut("capture"), add=True)
        self.bind_all("<Control-b>", lambda _e: self.sidebar.toggle_collapse(), add=True)
        self.bind_all("<Control-B>", lambda _e: self.sidebar.toggle_collapse(), add=True)
        self.bind_all("<Control-comma>", lambda _e: self.open_settings(), add=True)
        self.bind_all("<Control-q>", lambda _e: self.request_quit(), add=True)
        self.bind_all("<Control-Q>", lambda _e: self.request_quit(), add=True)
        self.bind_all("<F11>", lambda _e: self.toggle_fullscreen(), add=True)
        self.bind_all("<Escape>", self._on_escape, add=True)
        self.bind_all("<Alt-Left>", lambda _e: self._on_history_shortcut("back"), add=True)
        self.bind_all("<Alt-Right>", lambda _e: self._on_history_shortcut("forward"), add=True)
        self.bind_all("<Up>", lambda _e: self._on_welcome_nav(-1), add=True)
        self.bind_all("<Down>", lambda _e: self._on_welcome_nav(1), add=True)
        self.bind_all("<Return>", lambda _e: self._on_welcome_activate(), add=True)

        self.bind_all("<Control-Key-0>", lambda _e: self._on_page_shortcut("welcome"), add=True)
        for idx, page_key in enumerate(LAZY_PAGE_ORDER, start=1):
            self.bind_all(
                f"<Control-Key-{idx}>",
                lambda _e, pk=page_key: self._on_page_shortcut(pk),
                add=True,
            )

    def _on_load_shortcut(self, kind: str) -> None:
        if self._is_analyzing or self.sheet_manager.has_open_sheet:
            return
        if kind == "demo":
            self.run_demo_capture()
        elif kind == "capture":
            self.open_live_capture()
        else:
            self.prompt_open_pcap()

    def _on_page_shortcut(self, page_key: str) -> None:
        if self._is_analyzing or self.sheet_manager.has_open_sheet:
            return
        self.navigate(page_key)

    def _on_history_shortcut(self, direction: str) -> None:
        if self._is_analyzing or self.sheet_manager.has_open_sheet:
            return
        if direction == "back":
            self.nav.back()
        else:
            self.nav.forward()

    def _on_welcome_nav(self, delta: int) -> None:
        if (
            self._active_page_key != "welcome"
            or self.sheet_manager.has_open_sheet
            or self.detail_panel.is_open
            or self._is_analyzing
        ):
            return
        welcome = self.pages.get("welcome")
        if isinstance(welcome, WelcomePage):
            welcome.move_selection(delta)

    def _on_welcome_activate(self) -> None:
        if (
            self._active_page_key != "welcome"
            or self.sheet_manager.has_open_sheet
            or self.detail_panel.is_open
            or self._is_analyzing
        ):
            return
        welcome = self.pages.get("welcome")
        if isinstance(welcome, WelcomePage):
            welcome.activate_selected()

    def _on_escape(self, _event: Optional[tk.Event] = None) -> None:
        # Priority:
        # (a) Topmost closeable sheet or confirm closes
        if self.sheet_manager.has_open_sheet:
            top = self.sheet_manager.top_sheet
            # (b) Analysis overlay running -> prompt "Cancel analysis?"
            if top is not None and top is self.progress_overlay.sheet:
                self._prompt_cancel_analysis()
                return
            if self._capture_controller is not None and top is self._capture_controller.sheet and self._capture_controller.is_capturing:
                self._capture_controller.cancel_capture()
                return
            if self.sheet_manager.close_top():
                return
            return

        # (b) Fallback if analysis is running without overlay sheet
        if self._is_analyzing:
            self._prompt_cancel_analysis()
            return

        # (c) Open detail panel closes
        if self.detail_panel.is_open:
            self.detail_panel.close()
            return

        # (d) Focused text entry: clear if non-empty, else release focus to window
        if self._handle_entry_escape():
            return

        # (e) History back if possible
        if self.nav.back():
            return

        # (f) Welcome page with no history -> open Exit confirm
        if self.nav.current_key == "welcome" and not self.nav.can_back():
            self.request_quit()

    def _handle_entry_escape(self) -> bool:
        try:
            focus_w = self.focus_get()
        except tk.TclError:
            return False
        if focus_w is None:
            return False

        parent = getattr(focus_w, "master", None)
        if isinstance(parent, ctk.CTkEntry):
            if parent.get():
                parent.delete(0, "end")
            else:
                self.focus_set()
            return True

        if isinstance(focus_w, ctk.CTkEntry):
            if focus_w.get():
                focus_w.delete(0, "end")
            else:
                self.focus_set()
            return True

        if isinstance(focus_w, tk.Entry):
            if focus_w.get():
                focus_w.delete(0, "end")
            else:
                self.focus_set()
            return True

        if isinstance(focus_w, tk.Text) and str(focus_w.cget("state")) == "normal":
            if focus_w.get("1.0", "end-1c"):
                focus_w.delete("1.0", "end")
            else:
                self.focus_set()
            return True

        return False

    def toggle_fullscreen(self) -> None:
        self._is_fullscreen = not self._is_fullscreen
        try:
            self.attributes("-fullscreen", self._is_fullscreen)
        except tk.TclError:
            pass

    def _hide_page(self, page: BasePage) -> None:
        try:
            page.grid_remove()
        except tk.TclError:
            pass

    def navigate(self, page_key: str) -> bool:
        """Navigate via NavigationController so history/forward stacks stay consistent."""
        if page_key == self.nav.current_key:
            self._show_page_direct(page_key)
            return False
        return self.nav.navigate(page_key)

    def show_page(self, page_key: str, animate_slide: bool = True) -> None:
        """Route page transitions through NavigationController."""
        _ = animate_slide
        self.navigate(page_key)

    def _show_page_direct(self, page_key: str) -> None:
        """Instant page switch using pre-built pages + grid/lift (preserves page state)."""
        if page_key not in ("welcome", *LAZY_PAGE_ORDER):
            return

        if self.detail_panel.is_open:
            self.detail_panel.close()

        prev_key = self._active_page_key
        self._active_page_key = page_key

        prev_page = self.pages.get(prev_key) if prev_key != page_key else None
        if prev_page is not None:
            prev_page._is_active_page = False

        self.sidebar.set_active(page_key)

        target_page = self.ensure_page(page_key)
        target_page._is_active_page = True
        if target_page._theme_dirty:
            target_page._theme_dirty = False
            if getattr(target_page, "_last_themed_mode", "") != self._last_resolved_mode:
                target_page._last_themed_mode = self._last_resolved_mode
                target_page.on_theme_change()

        if prev_page is not None:
            self._hide_page(prev_page)
        target_page.grid(row=0, column=0, sticky="nsew")
        target_page.lift()
        target_page.on_show()
        self.after_idle(self.resync_hover)

    # -------------------------------------------------------------------------
    # Live Appearance Theme Switching (Dark / Light / System)
    # -------------------------------------------------------------------------
    def apply_appearance_mode(self, mode: str) -> None:
        """Apply Dark / Light / System theme live across CTk, ttk, Matplotlib, and tk.Canvas."""
        if mode not in ("Dark", "Light", "System"):
            return
        self._appearance_mode = mode
        ctk.set_appearance_mode(mode)
        resolved = current_mode()
        if resolved == self._last_resolved_mode:
            return
        self._last_resolved_mode = resolved
        self._restyle_non_ctk_layers()

    def _on_focus_in(self, _event: Optional[tk.Event] = None) -> None:
        if self._shutting_down:
            return
        if self._appearance_mode == "System":
            resolved = current_mode()
            if resolved != self._last_resolved_mode:
                self._last_resolved_mode = resolved
                self._restyle_non_ctk_layers()

    def _restyle_non_ctk_layers(self) -> None:
        configure_ttk_styles()
        if self._dot_canvas.winfo_exists():
            self._dot_canvas.configure(bg=color("surface"))
        self.sidebar.restyle_theme()
        self.detail_panel.restyle_theme()
        self.progress_overlay.restyle_theme()
        self.sheet_manager.restyle_theme()
        for page in self.pages.values():
            if page._is_active_page:
                page._theme_dirty = False
                page._last_themed_mode = self._last_resolved_mode
                page.on_theme_change()
            else:
                page._theme_dirty = getattr(page, "_last_themed_mode", "") != self._last_resolved_mode

    # -------------------------------------------------------------------------
    # Modal Sheets & Overlays
    # -------------------------------------------------------------------------
    def open_settings(self) -> None:
        open_settings_sheet(
            self.sheet_manager,
            on_appearance_change=self.apply_appearance_mode,
            on_saved=lambda: self.toast_manager.show("Settings saved", "success"),
        )

    def open_shortcuts(self) -> None:
        open_shortcuts_sheet(self.sheet_manager)

    def toggle_quick_theme(self) -> None:
        """Toggle quickly between Dark and Light modes and persist preference."""
        next_mode = "Light" if current_mode() == "Dark" else "Dark"
        self.apply_appearance_mode(next_mode)
        save_user_settings(next_mode, config.ANIMATIONS_ENABLED)

    def open_about(self) -> None:
        open_about_sheet(self.sheet_manager, on_open_shortcuts=self.open_shortcuts)

    def open_confirm_demo(self, on_confirm: Any) -> None:
        open_confirm_sheet(
            self.sheet_manager,
            title="Run Demo Capture",
            message="Load simulated corporate capture with port scan, ARP spoof, fault, and ML anomalies?",
            confirm_label="Analyze",
            on_confirm=on_confirm,
        )

    def request_quit(self) -> None:
        """Show exit confirmation modal sheet; confirms cleanly exit and cancel workers."""
        if self._shutting_down:
            return
        if self._quit_sheet is not None and self._quit_sheet.winfo_exists():
            return
        self._quit_sheet = open_confirm_sheet(
            self.sheet_manager,
            title="Exit NetDoctor?",
            message="Exit NetDoctor? Any running analysis will be cancelled.",
            confirm_label="Exit",
            confirm_variant="danger",
            on_confirm=self.shutdown,
        )

    def _prompt_cancel_analysis(self) -> None:
        if not self._is_analyzing:
            return
        if self._cancel_sheet is not None and self._cancel_sheet.winfo_exists():
            return
        self._cancel_sheet = open_confirm_sheet(
            self.sheet_manager,
            title="Cancel analysis?",
            message="Stop the running traffic analysis and discard partial progress?",
            confirm_label="Cancel Analysis",
            confirm_variant="danger",
            on_confirm=self._cancel_running_analysis,
        )

    def _cancel_running_analysis(self) -> None:
        if not self._is_analyzing:
            return
        if self._current_cancel_event is not None:
            self._current_cancel_event.set()
        self._active_run_id += 1  # Invalidate any late worker messages from cancelled run
        self._is_analyzing = False
        self._dot_state = "idle"
        self._status_msg_lbl.configure(text="  •  Analysis cancelled")
        if self._last_result is not None:
            self._status_file_lbl.configure(text=pathlib.Path(self._last_result.source_file).name)
        else:
            self._status_file_lbl.configure(text="No capture loaded")
        self._set_load_triggers_enabled(True)
        self._close_cancel_sheet()
        self.progress_overlay.close()
        self.toast_manager.show("Analysis cancelled", "info")

    def _close_cancel_sheet(self) -> None:
        if self._cancel_sheet is not None:
            try:
                if self._cancel_sheet.winfo_exists():
                    self.sheet_manager.close_sheet(self._cancel_sheet, immediate=True)
            except tk.TclError:
                pass
            self._cancel_sheet = None

    def _set_load_triggers_enabled(self, enabled: bool) -> None:
        self.sidebar.set_load_enabled(enabled)
        for page in self.pages.values():
            page.set_load_enabled(enabled)

    # -------------------------------------------------------------------------
    # Analysis Execution & Queue Polling
    # -------------------------------------------------------------------------
    def prompt_open_pcap(self) -> None:
        if self._is_analyzing:
            self.toast_manager.show("Analysis already in progress", "warning")
            return

        config.ensure_dirs()
        initial_dir = get_last_pcap_dir()
        selected = filedialog.askopenfilename(
            initialdir=str(initial_dir),
            title="Select Wireshark PCAP Capture",
            filetypes=[
                ("PCAP Captures", "*.pcap;*.pcapng;*.cap"),
                ("All Files", "*.*"),
            ],
        )
        if selected:
            parent_dir = str(pathlib.Path(selected).parent)
            if parent_dir:
                set_last_pcap_dir(parent_dir)
            self.start_analysis(selected, is_demo=False)

    def open_recent_capture(self, path_str: str) -> None:
        if self._is_analyzing:
            self.toast_manager.show("Task already in progress", "warning")
            return
        if not pathlib.Path(path_str).is_file():
            fname = pathlib.Path(path_str).name
            self._status_msg_lbl.configure(text=f"  •  Error: Capture file missing ({fname})")
            self.toast_manager.show(f"Could not open {fname}: File no longer exists on disk", "error")
            welcome = self.pages.get("welcome")
            if isinstance(welcome, WelcomePage):
                welcome.refresh_recent_captures()
            return
        self.start_analysis(path_str, is_demo=False)

    def open_live_capture(self) -> Optional[LiveCaptureController]:
        """Open the live capture configuration/progress sheet cleanly."""
        if self._is_analyzing or self._shutting_down:
            self.toast_manager.show("Analysis already in progress", "warning")
            return None
        if self.sheet_manager.has_open_sheet:
            return None
        if self._capture_controller is not None and self._capture_controller.is_capturing:
            return self._capture_controller

        def _on_captured(pcap_path: str) -> None:
            parent_dir = str(pathlib.Path(pcap_path).parent)
            if parent_dir:
                set_last_pcap_dir(parent_dir)
            self.start_analysis(pcap_path, is_demo=False)

        def _set_ctrl(ctrl: LiveCaptureController) -> None:
            self._capture_controller = ctrl

        def _clear_ctrl() -> None:
            self._capture_controller = None

        return open_live_capture_sheet(
            self.sheet_manager,
            on_capture_ready=_on_captured,
            on_toast=self.toast_manager.show,
            on_controller_created=_set_ctrl,
            on_closed=_clear_ctrl,
        )

    def start_retraining(self) -> None:
        """Launch dataset generation + 5-seed evaluation + model training in a worker thread."""
        if self._is_analyzing or self._shutting_down:
            return

        self._is_analyzing = True
        self._dot_state = "busy"
        self._stop_event.clear()
        self._pending_load_path = None
        cancel_ev = threading.Event()
        self._current_cancel_event = cancel_ev
        self._run_seq += 1
        run_id = self._run_seq
        self._active_run_id = run_id
        self._analysis_start_ts = time.perf_counter()

        self._set_load_triggers_enabled(False)
        self._status_msg_lbl.configure(text="  •  Retraining ML model...")
        self.progress_overlay.open(
            filename="Isolation Forest Pipeline",
            title="Training & Evaluating ML Model",
            subtitle="5-seed session benchmark & production fit (seed 42)",
            steps=RETRAIN_STEPS,
        )

        def _worker() -> None:
            try:
                def _cb(pct: float, msg: str) -> None:
                    if not self._stop_event.is_set() and not cancel_ev.is_set():
                        self._msg_queue.put((run_id, "progress", (pct, msg)))

                summary = train_and_evaluate(progress_cb=_cb, cancel_event=cancel_ev)
                if self._stop_event.is_set() or cancel_ev.is_set():
                    return
                elapsed = time.perf_counter() - self._analysis_start_ts
                self._msg_queue.put((run_id, "retrain_done", (summary, elapsed)))
            except InterruptedError:
                return
            except Exception as exc:
                if not self._stop_event.is_set() and not cancel_ev.is_set():
                    logger.exception("Training worker error")
                    self._msg_queue.put((run_id, "error", str(exc)))

        self._analysis_thread = threading.Thread(
            target=_worker, daemon=True, name=f"NetDoctorTrainWorker-{run_id}"
        )
        self._analysis_thread.start()

    def run_demo_capture(self) -> None:
        if self._is_analyzing:
            self.toast_manager.show("Analysis already in progress", "warning")
            return
        self.start_analysis("demo_corporate_capture.pcap", is_demo=True)

    def start_analysis(self, pcap_path: str, is_demo: bool = False) -> None:
        if self._is_analyzing or self._shutting_down:
            return

        self._is_analyzing = True
        self._dot_state = "busy"
        self._stop_event.clear()
        self._pending_load_path = None if is_demo else str(pcap_path)
        cancel_ev = threading.Event()
        self._current_cancel_event = cancel_ev
        self._run_seq += 1
        run_id = self._run_seq
        self._active_run_id = run_id
        self._analysis_start_ts = time.perf_counter()
        filename = pathlib.Path(pcap_path).name

        self._set_load_triggers_enabled(False)
        self._status_file_lbl.configure(text=filename)
        self._status_msg_lbl.configure(text="  •  Analyzing...")
        self.progress_overlay.open(filename)

        def _worker() -> None:
            try:
                def _cb(pct: float, msg: str) -> None:
                    if not self._stop_event.is_set() and not cancel_ev.is_set():
                        self._msg_queue.put((run_id, "progress", (pct, msg)))

                if is_demo:
                    result = run_demo(progress_cb=_cb, cancel_event=cancel_ev)
                else:
                    result = run_analysis(pcap_path, progress_cb=_cb, cancel_event=cancel_ev)
                if self._stop_event.is_set() or cancel_ev.is_set():
                    return
                elapsed = time.perf_counter() - self._analysis_start_ts
                self._msg_queue.put((run_id, "result", (result, elapsed)))
            except InterruptedError:
                return
            except Exception as exc:
                if not self._stop_event.is_set() and not cancel_ev.is_set():
                    logger.exception("Analysis worker error")
                    self._msg_queue.put((run_id, "error", str(exc)))

        self._analysis_thread = threading.Thread(
            target=_worker, daemon=True, name=f"NetDoctorAnalysisWorker-{run_id}"
        )
        self._analysis_thread.start()

    def _poll_queue(self) -> None:
        if self._shutting_down or not self.winfo_exists():
            return

        try:
            while not self._msg_queue.empty():
                run_id, kind, payload = self._msg_queue.get_nowait()
                if run_id != self._active_run_id:
                    continue
                if kind == "progress":
                    pct, msg = payload
                    self.progress_overlay.update_progress(pct, msg)
                    self._status_msg_lbl.configure(text=f"  •  {msg}")
                elif kind == "result":
                    result, elapsed = payload
                    self._handle_analysis_success(result, elapsed)
                elif kind == "retrain_done":
                    summary, elapsed = payload
                    self._handle_retrain_success(summary, elapsed)
                elif kind == "error":
                    self._handle_analysis_error(str(payload))
        except queue.Empty:
            pass
        finally:
            if not self._shutting_down and self.winfo_exists():
                self._poll_after_id = self.after(50, self._poll_queue)

    def _handle_analysis_success(self, result: AnalysisResult, elapsed_s: float) -> None:
        was_loaded = self._last_result is not None
        self._is_analyzing = False
        self._current_cancel_event = None
        self._dot_state = "idle"
        self._last_result = result
        self._last_elapsed_s = elapsed_s

        src_name = pathlib.Path(result.source_file).name
        self._status_file_lbl.configure(text=src_name)
        self._status_msg_lbl.configure(text=f"  •  Ready ({len(result.findings)} findings)")
        self._status_pkts_lbl.configure(text=f"Packets: {result.packets_total:,}")
        self._status_time_lbl.configure(text=f"Analysis: {elapsed_s:.2f}s")

        if bool(result.summary.get("is_demo", False)):
            self._pending_load_path = None
            if not self._demo_badge.winfo_ismapped():
                self._demo_badge.pack(side="left", padx=(SPACE_2, 0))
        else:
            loaded_path = self._pending_load_path
            self._pending_load_path = None
            if loaded_path and pathlib.Path(loaded_path).is_file():
                record_recent_capture(loaded_path)
                welcome = self.pages.get("welcome")
                if isinstance(welcome, WelcomePage):
                    welcome.refresh_recent_captures()
            if self._demo_badge.winfo_ismapped():
                self._demo_badge.pack_forget()

        # Ensure every page is already built and refreshed before switching
        self.ensure_all_pages()
        for page in list(self.pages.values()):
            page.on_result(result)

        self._set_load_triggers_enabled(True)
        self._close_cancel_sheet()
        self.progress_overlay.close()
        self.navigate("dashboard")

        toast_msg = (
            "Capture replaced"
            if was_loaded
            else f"Analyzed {result.packets_total:,} packets in {elapsed_s:.2f}s"
        )
        self.toast_manager.show(toast_msg, "success")

    def _handle_retrain_success(self, summary: dict[str, Any], elapsed_s: float) -> None:
        self._is_analyzing = False
        self._current_cancel_event = None
        self._dot_state = "idle"
        self._status_msg_lbl.configure(text="  •  Model training complete")
        self._status_time_lbl.configure(text=f"Train: {elapsed_s:.2f}s")

        model_page = self.ensure_page("model")
        if isinstance(model_page, ModelPage):
            model_page.refresh_summary(summary)

        self._set_load_triggers_enabled(True)
        self._close_cancel_sheet()
        self.progress_overlay.close()
        self.navigate("model")
        self.toast_manager.show(
            f"ML model retrained in {elapsed_s:.1f}s (threshold={summary.get('threshold', 0):.4f})",
            "success",
        )

    def _handle_analysis_error(self, err_msg: str) -> None:
        self._is_analyzing = False
        self._current_cancel_event = None
        pending = self._pending_load_path
        self._pending_load_path = None
        self._dot_state = "error"
        self._status_msg_lbl.configure(text=f"  •  Error: {err_msg}")
        self._set_load_triggers_enabled(True)
        self._close_cancel_sheet()
        self.progress_overlay.close()
        if pending:
            fname = pathlib.Path(pending).name
            self.toast_manager.show(f"Could not open {fname}: {err_msg}", "error")
        else:
            self.toast_manager.show(f"Analysis failed: {err_msg}", "error")

    # -------------------------------------------------------------------------
    # Detail Panel Inspectors & Cross-Page Navigation
    # -------------------------------------------------------------------------
    def inspect_finding(self, finding: Finding) -> None:
        ts_str = time.strftime("%H:%M:%S", time.localtime(finding.start_ts)) if finding.start_ts else "N/A"
        has_acl = self._last_result is not None and any(
            acl.finding_id == finding.finding_id for acl in self._last_result.acl_recommendations
        )
        self.detail_panel.open_details(
            title=finding.finding_id,
            subtitle=f"{finding.category.replace('_', ' ')} • {finding.confidence * 100:.0f}% confidence",
            badge_text=f"{finding.severity} SEVERITY" + (" • SUSPECTED" if finding.suspected else ""),
            severity=finding.severity,
            metadata=[
                (
                    "Source IP",
                    "—"
                    if (not finding.source_ip or finding.source_ip in ("capture-window", "n/a"))
                    else finding.source_ip,
                ),
                ("Source MAC", finding.source_mac or "—"),
                ("Detected At", ts_str),
                ("Duration", f"{max(0.0, finding.end_ts - finding.start_ts):.1f}s"),
            ],
            evidence=finding.evidence,
            explanation=finding.explanation,
            action_label="View ACL" if has_acl else None,
            action_cb=(lambda fid=finding.finding_id: self.jump_to_acl(fid)) if has_acl else None,
        )

    def inspect_flow(self, flow: Flow) -> None:
        duration = max(0.0, flow.end_ts - flow.start_ts)
        retrans_pct = (flow.retransmissions / max(1, flow.packets)) * 100.0
        self.detail_panel.open_details(
            title=f"{flow.proto} Conversation",
            subtitle=flow.flow_id,
            badge_text="ELEVATED LOSS" if retrans_pct > 5.0 else "HEALTHY FLOW",
            severity="MEDIUM" if retrans_pct > 5.0 else "LOW",
            metadata=[
                ("Source", f"{flow.src_ip}:{flow.src_port}"),
                ("Destination", f"{flow.dst_ip}:{flow.dst_port}"),
                ("Protocol", flow.proto),
                ("Duration", f"{duration:.2f}s"),
                ("Packets", f"{flow.packets:,}"),
                ("Total Bytes", f"{flow.bytes:,} B"),
                ("Retransmissions", f"{flow.retransmissions} ({retrans_pct:.1f}%)"),
                ("Handshake RTT", f"{flow.handshake_rtt_ms:.1f} ms" if flow.handshake_rtt_ms is not None else "N/A"),
            ],
            explanation=(
                f"Bidirectional {flow.proto} flow transferring {flow.bytes:,} bytes across {flow.packets:,} packets. "
                + (
                    f"Elevated retransmission ratio ({retrans_pct:.1f}%) suggests congestion or packet loss."
                    if retrans_pct > 5.0
                    else "Packet delivery and latency fall within normal operating bounds."
                )
            ),
        )

    def inspect_window(self, window: WindowMetrics, t0: float) -> None:
        rel_start = window.window_start - t0
        rel_end = window.window_end - t0
        self.detail_panel.open_details(
            title=f"Window +{rel_start:.0f}s to +{rel_end:.0f}s",
            subtitle=f"Isolation Forest Score: {window.anomaly_score:+.3f}" if window.anomaly_score is not None else "",
            badge_text="ANOMALOUS WINDOW" if window.is_anomaly else "NORMAL WINDOW",
            severity="HIGH" if window.is_anomaly else "LOW",
            metadata=[
                ("Active Flows", str(window.flow_count)),
                ("Packets", f"{window.packets:,}"),
                ("Throughput", f"{window.throughput_bps / 1000.0:,.1f} kbps"),
                ("Retrans Rate", f"{window.retrans_rate * 100:.2f}%"),
                ("Handshake RTT", f"{window.avg_handshake_rtt_ms:.1f} ms" if window.avg_handshake_rtt_ms is not None else "N/A"),
                ("DNS Latency", f"{window.avg_dns_response_ms:.1f} ms" if window.avg_dns_response_ms is not None else "N/A"),
                ("Max Dst Ports", str(window.max_distinct_dst_ports)),
            ],
            explanation=(
                "Flagged as a multivariate statistical outlier by Isolation Forest due to elevated throughput, "
                "retransmission spikes, or unusual destination port fan-out."
                if window.is_anomaly
                else "Traffic volume, port diversity, and round-trip latency match baseline expectations."
            ),
        )

    def jump_to_acl(self, finding_id: str) -> None:
        self.navigate("acl")
        acl_page = self.ensure_page("acl")
        if isinstance(acl_page, AclPage):
            acl_page.select_finding(finding_id)

    # -------------------------------------------------------------------------
    # Resize Debounce, Hover Resync & Animated Status Dot
    # -------------------------------------------------------------------------
    def resync_hover(self) -> None:
        """Recompute hover state and clear pressed across sidebar and active page."""
        if self._shutting_down or not self.winfo_exists():
            return
        self.sidebar.resync_hover()
        active = self.pages.get(self._active_page_key)
        if active is not None:
            active.resync_hover()

    def _on_window_configure(self, event: Optional[tk.Event] = None) -> None:
        if self._shutting_down or event is None or event.widget is not self:
            return
        new_size = (event.width, event.height)
        if new_size != self._last_root_size:
            self._last_root_size = new_size
            AppState.resizing = True
            finish_active_animations()

        if self._resize_after_id is not None:
            try:
                self.after_cancel(self._resize_after_id)
            except tk.TclError:
                pass
        self._resize_after_id = self.after(180, self._handle_debounced_resize)

    def _handle_debounced_resize(self) -> None:
        self._resize_after_id = None
        AppState.resizing = False
        if self._shutting_down or not self.winfo_exists():
            return
        self.detail_panel.relayout()
        self.toast_manager.relayout()
        active = self.pages.get(self._active_page_key)
        if active is not None:
            active.on_resize()
        self.after_idle(self.resync_hover)

    def _tick_status_dot(self) -> None:
        if self._shutting_down or not self.winfo_exists() or not self._dot_canvas.winfo_exists():
            return

        if self._dot_state == "busy":
            base_c, pulse_c = color("accent"), color("bg")
            speed = 0.25
        elif self._dot_state == "error":
            base_c, pulse_c = color("danger"), color("surface")
            speed = 0.15
        else:
            base_c, pulse_c = color("success"), color("surface")
            speed = 0.09

        if config.ANIMATIONS_ENABLED and not AppState.resizing:
            self._dot_phase = (self._dot_phase + speed) % (2.0 * math.pi)
            t = 0.5 + 0.5 * math.sin(self._dot_phase)
            col = lerp_color(pulse_c, base_c, 0.45 + 0.55 * t)
        else:
            col = base_c

        try:
            self._dot_canvas.itemconfig(self._dot_item, fill=col)
        except tk.TclError:
            return

        self._dot_after_id = self.after(60, self._tick_status_dot)

    # -------------------------------------------------------------------------
    # Clean Shutdown (cancels Ticker, timers, threads, zero after() errors)
    # -------------------------------------------------------------------------
    def shutdown(self) -> None:
        """Cancel all timers, animations, and threads cleanly before destroying root."""
        if self._shutting_down:
            return
        self._shutting_down = True
        self._stop_event.set()
        if self._current_cancel_event is not None:
            self._current_cancel_event.set()
        AppState.resizing = True

        try:
            self.withdraw()
        except tk.TclError:
            pass

        for attr in (
            "_poll_after_id",
            "_resize_after_id",
            "_dot_after_id",
            "_lazy_after_id",
            "_maximize_after_id",
            "_icon_after_id",
        ):
            after_id = getattr(self, attr, None)
            if after_id is not None:
                try:
                    self.after_cancel(after_id)
                except tk.TclError:
                    pass
                setattr(self, attr, None)

        cancel_all_animations()

        reports_page = self.pages.get("reports")
        if isinstance(reports_page, ReportsPage):
            reports_page.stop_workers()

        if self._capture_controller is not None:
            self._capture_controller.cleanup()
            self._capture_controller = None

        if self._analysis_thread is not None and self._analysis_thread.is_alive():
            self._analysis_thread.join(timeout=1.0)

        try:
            self.progress_overlay.close(immediate=True)
            self.sheet_manager.close_all()
            self.toast_manager.clear_all()
            if self._splash is not None and self._splash.winfo_exists():
                self._splash.destroy()
        except tk.TclError:
            pass

        try:
            for pending_id in self.tk.splitlist(self.tk.call("after", "info")):
                try:
                    self.after_cancel(pending_id)
                except tk.TclError:
                    pass
        except tk.TclError:
            pass

        try:
            self.quit()
            self.destroy()
        except tk.TclError:
            pass
