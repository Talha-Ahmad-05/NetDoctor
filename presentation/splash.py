import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Borderless animated splash screen with procedural background and project metadata.

Owner: Talha
"""

import tkinter as tk
from typing import Callable, Optional
import customtkinter as ctk
from PIL import ImageTk

import config
from presentation.animations import animate, cancel_widget_animations, ease_in_out_cubic, ease_out_cubic
from presentation.assets import get_background, get_logo
from presentation.theme import (
    COLOR_ACCENT,
    COLOR_BG,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_CARD,
    SPACE_1,
    SPACE_2,
    SPACE_3,
    SPACE_XS,
    color,
    font_body,
    font_small,
    font_title,
)

SPLASH_MESSAGES: tuple[tuple[float, str], ...] = (
    (0.0, "Loading engine modules..."),
    (0.42, "Preparing analysis pipeline..."),
    (0.78, "Starting interface..."),
)


class SplashScreen(ctk.CTkToplevel):
    """Borderless centered 520x300 splash window fading in and out before main window reveal."""

    WIDTH = 520
    HEIGHT = 300

    def __init__(
        self,
        master: tk.Misc,
        on_complete: Callable[[], None],
        fast_mode: bool = False,
    ) -> None:
        super().__init__(master, fg_color=COLOR_BG)
        self._on_complete = on_complete
        self._fast_mode = fast_mode
        self._closed = False
        self._bg_photo: Optional[ImageTk.PhotoImage] = None

        self.overrideredirect(True)
        self.resizable(False, False)

        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        px = max(0, (sw - self.WIDTH) // 2)
        py = max(0, (sh - self.HEIGHT) // 2)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{px}+{py}")

        try:
            self.attributes("-alpha", 0.0 if config.ANIMATIONS_ENABLED else 1.0)
            self.attributes("-topmost", True)
        except tk.TclError:
            pass

        self._build_ui()
        self.after(20, self._run_sequence)

    def _build_ui(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_CARD,
        )
        card.pack(fill="both", expand=True, padx=2, pady=2)

        # Soft procedural background image inside card
        self._bg_label = tk.Label(card, bg=color("surface"), borderwidth=0, highlightthickness=0)
        self._bg_label.place(x=4, y=4, relwidth=1.0, relheight=1.0, width=-8, height=-8)
        bg = get_background(
            (self.WIDTH, self.HEIGHT),
            host=self,
            on_ready=self._apply_bg,
        )
        if bg is not None:
            self._apply_bg(bg)

        center = ctk.CTkFrame(card, fg_color="transparent")
        center.pack(fill="both", expand=True, padx=SPACE_3, pady=SPACE_3)

        brand_row = ctk.CTkFrame(center, fg_color="transparent", height=1)
        brand_row.pack(pady=(SPACE_1, SPACE_XS))

        ctk.CTkLabel(
            brand_row,
            text="",
            image=get_logo(size=(64, 64)),
        ).pack(side="left", padx=(0, SPACE_2))

        title_col = ctk.CTkFrame(brand_row, fg_color="transparent", height=1)
        title_col.pack(side="left")

        ctk.CTkLabel(
            title_col,
            text=config.APP_NAME,
            font=font_title(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_col,
            text=config.APP_DESCRIPTION,
            font=font_body(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
            wraplength=340,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        ctk.CTkLabel(
            center,
            text="BSCS-15C  •  Computer Networks Semester Project",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
            height=0,
        ).pack(pady=(SPACE_1, 0))

        prog_wrap = ctk.CTkFrame(center, fg_color="transparent", height=1)
        prog_wrap.pack(fill="x", side="bottom", pady=(SPACE_2, 0))

        status_row = ctk.CTkFrame(prog_wrap, fg_color="transparent", height=1)
        status_row.pack(fill="x", pady=(0, SPACE_1))

        self._status_lbl = ctk.CTkLabel(
            status_row,
            text="Loading engine modules...",
            font=font_small(),
            text_color=COLOR_MUTED,
            anchor="w",
            height=0,
        )
        self._status_lbl.pack(side="left")

        self._ver_lbl = ctk.CTkLabel(
            status_row,
            text=f"v{config.APP_VERSION}",
            font=font_small(bold=True),
            text_color=COLOR_ACCENT,
            anchor="e",
            height=0,
        )
        self._ver_lbl.pack(side="right")

        self._progress = ctk.CTkProgressBar(
            prog_wrap,
            height=6,
            corner_radius=3,
            fg_color=COLOR_SURFACE_ALT,
            progress_color=COLOR_ACCENT,
        )
        self._progress.set(0.0)
        self._progress.pack(fill="x")

    def _apply_bg(self, photo: ImageTk.PhotoImage) -> None:
        if self._closed or not self.winfo_exists() or not self._bg_label.winfo_exists():
            return
        self._bg_photo = photo
        self._bg_label.configure(image=photo)
        self._bg_label.lower()

    def _set_alpha(self, alpha: float) -> None:
        if not self.winfo_exists():
            return
        try:
            self.attributes("-alpha", max(0.0, min(1.0, alpha)))
        except tk.TclError:
            pass

    def _run_sequence(self) -> None:
        if not self.winfo_exists():
            return

        fade_in_ms = 32 if self._fast_mode else 240
        load_ms = 80 if self._fast_mode else 950
        fade_out_ms = 32 if self._fast_mode else 220

        def _fade_in(t: float) -> None:
            self._set_alpha(t)

        def _start_loading() -> None:
            if not self.winfo_exists():
                return

            def _load_step(t: float) -> None:
                if not self.winfo_exists():
                    return
                self._progress.set(t)
                msg = SPLASH_MESSAGES[0][1]
                for threshold, label in SPLASH_MESSAGES:
                    if t >= threshold:
                        msg = label
                self._status_lbl.configure(text=msg)

            def _fade_out() -> None:
                if not self.winfo_exists():
                    self._finish()
                    return

                def _out_step(t: float) -> None:
                    self._set_alpha(1.0 - t)

                animate(
                    self,
                    ms=fade_out_ms,
                    on_step=_out_step,
                    easing=ease_out_cubic,
                    on_done=self._finish,
                    key="splash_alpha",
                )

            animate(
                self,
                ms=load_ms,
                on_step=_load_step,
                easing=ease_in_out_cubic,
                on_done=_fade_out,
                key="splash_load",
            )

        animate(
            self,
            ms=fade_in_ms,
            on_step=_fade_in,
            easing=ease_out_cubic,
            on_done=_start_loading,
            key="splash_alpha",
        )

    def _finish(self) -> None:
        if self._closed:
            return
        self._closed = True
        cancel_widget_animations(self)
        # Reveal main window before destroying splash so PID always owns a visible mapped window on Windows
        self._on_complete()
        try:
            if self.winfo_exists():
                self.destroy()
        except tk.TclError:
            pass

    def _windows_set_titlebar_color(self, mode_string: str) -> None:
        # Borderless overrideredirect(True) splash has no Windows titlebar;
        # skipping CTkToplevel's withdraw/update/DWM call avoids ".!splashscreen" Tcl errors.
        return

    def _windows_set_titlebar_icon(self) -> None:
        return

    def _set_appearance_mode(self, mode_string: str) -> None:
        if getattr(self, "_closed", False) or not self.winfo_exists():
            return
        try:
            super()._set_appearance_mode(mode_string)  # type: ignore[misc]
        except Exception:
            pass

    def _revert_withdraw_after_windows_set_titlebar_color(self) -> None:
        return

    def destroy(self) -> None:
        self._closed = True
        cancel_widget_animations(self)
        super().destroy()
