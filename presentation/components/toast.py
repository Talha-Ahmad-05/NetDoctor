import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Bottom-right stacked toast notifications with slide-in, timer bar, and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Callable, Optional
import customtkinter as ctk

import config
from presentation.animations import animate, cancel_widget_animations, ease_out_cubic, linear
from presentation.assets import get_icon
from presentation.theme import (
    COLOR_BORDER,
    COLOR_SURFACE,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_BUTTON,
    RADIUS_CARD,
    SPACE_1,
    SPACE_2,
    SPACE_XS,
    TOAST_TOKEN_MAP,
    font_small,
    token,
)


class _ToastItem(ctk.CTkFrame):
    """Individual toast notification card with icon, message, optional action, and timer bar."""

    WIDTH = 360
    HEIGHT = 72

    def __init__(
        self,
        master: tk.Misc,
        message: str,
        toast_type: str,
        duration_ms: int,
        on_dismiss: Callable[["_ToastItem"], None],
        action_text: Optional[str] = None,
        action_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        fg_tok, bg_tok = TOAST_TOKEN_MAP.get(toast_type, TOAST_TOKEN_MAP["info"])
        accent_pair = token(fg_tok)
        badge_pair = token(bg_tok)

        super().__init__(
            master,
            width=self.WIDTH,
            height=self.HEIGHT,
            fg_color=COLOR_SURFACE_ALT,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_CARD,
        )
        self.pack_propagate(False)
        self.grid_propagate(False)

        self._on_dismiss = on_dismiss
        self._dismissed = False
        self._duration_ms = duration_ms
        self._target_y = 0
        self.message = message

        icon_name = {
            "info": "info",
            "success": "check",
            "warning": "warning",
            "error": "warning",
        }.get(toast_type, "info")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=SPACE_1 + 4, pady=(SPACE_1, SPACE_XS))

        icon_badge = ctk.CTkFrame(
            body,
            width=28,
            height=28,
            corner_radius=RADIUS_BUTTON,
            fg_color=badge_pair,
        )
        icon_badge.pack(side="left", padx=(0, SPACE_1))
        icon_badge.pack_propagate(False)

        icon_lbl = ctk.CTkLabel(
            icon_badge,
            text="",
            image=get_icon(icon_name, color_token=fg_tok, size=(16, 16)),
        )
        icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

        msg_lbl = ctk.CTkLabel(
            body,
            text=message,
            font=font_small(bold=True),
            text_color=COLOR_TEXT,
            anchor="w",
            justify="left",
            height=0,
            wraplength=175 if action_text else 255,
        )
        msg_lbl.pack(side="left", fill="both", expand=True)

        if action_text and action_cb:
            act_btn = ctk.CTkButton(
                body,
                text=action_text,
                font=font_small(bold=True),
                fg_color=COLOR_SURFACE,
                hover_color=COLOR_BORDER,
                text_color=accent_pair,
                width=0,
                height=26,
                border_spacing=6,
                corner_radius=6,
                command=lambda: self._invoke_action(action_cb),
            )
            act_btn.pack(side="right", padx=(SPACE_XS, SPACE_XS))

        close_lbl = ctk.CTkLabel(
            body,
            text="",
            image=get_icon("close", color_token="muted", size=(12, 12)),
            width=20,
        )
        close_lbl.pack(side="right")

        track = ctk.CTkFrame(self, height=3, fg_color=COLOR_BORDER, corner_radius=2)
        track.pack(fill="x", side="bottom", padx=SPACE_1, pady=(0, SPACE_XS))
        track.pack_propagate(False)

        self._progress_fill = ctk.CTkFrame(
            track,
            height=3,
            width=self.WIDTH - SPACE_2,
            fg_color=accent_pair,
            corner_radius=2,
        )
        self._progress_fill.place(x=0, y=0, relheight=1.0)

        hand = "pointinghand" if sys.platform == "darwin" else "hand2"
        for w in (self, body, icon_badge, icon_lbl, msg_lbl, close_lbl):
            w.bind("<ButtonRelease-1>", lambda _e: self.dismiss(), add=True)
            try:
                w.configure(cursor=hand)
            except tk.TclError:
                pass

    def _invoke_action(self, cb: Callable[[], None]) -> None:
        try:
            cb()
        finally:
            self.dismiss()

    def start_lifecycle(self, root_w: int, target_y: int) -> None:
        self._target_y = target_y
        end_x = root_w - self.WIDTH - SPACE_2
        start_x = root_w + 24

        def _slide(t: float) -> None:
            if not self.winfo_exists():
                return
            cur_x = round(start_x + (end_x - start_x) * t)
            self.place(x=cur_x, y=self._target_y)
            self.lift()

        animate(self, ms=220, on_step=_slide, easing=ease_out_cubic, key="toast_in")

        max_bar_w = self.WIDTH - SPACE_2

        def _shrink(t: float) -> None:
            if not self._progress_fill.winfo_exists():
                return
            rem_w = max(0, round(max_bar_w * (1.0 - t)))
            self._progress_fill.configure(width=rem_w)

        animate(
            self._progress_fill,
            ms=self._duration_ms,
            on_step=_shrink,
            easing=linear,
            on_done=self.dismiss,
            key="toast_timer",
        )

    def reposition(self, root_w: int, target_y: int) -> None:
        if self._dismissed or not self.winfo_exists():
            return
        start_y = self._target_y
        self._target_y = target_y
        end_x = root_w - self.WIDTH - SPACE_2

        def _move(t: float) -> None:
            if not self.winfo_exists():
                return
            cur_y = round(start_y + (target_y - start_y) * t)
            self.place(x=end_x, y=cur_y)

        animate(self, ms=160, on_step=_move, easing=ease_out_cubic, key="toast_reposition")

    def dismiss(self) -> None:
        if self._dismissed:
            return
        self._dismissed = True
        cancel_widget_animations(self._progress_fill)

        if not self.winfo_exists():
            self._on_dismiss(self)
            return

        root = self.winfo_toplevel()
        root_w = root.winfo_width() if root.winfo_exists() and root.winfo_width() > 200 else config.WINDOW_WIDTH
        start_x = self.winfo_x()
        end_x = root_w + 30

        def _slide_out(t: float) -> None:
            if not self.winfo_exists():
                return
            cur_x = round(start_x + (end_x - start_x) * t)
            self.place(x=cur_x, y=self._target_y)

        def _cleanup() -> None:
            self._on_dismiss(self)
            if self.winfo_exists():
                self.destroy()

        animate(self, ms=170, on_step=_slide_out, easing=ease_out_cubic, on_done=_cleanup, key="toast_out")


class ToastManager:
    """Manages stacked bottom-right notifications on the main window."""

    BOTTOM_MARGIN = 46
    GAP = 10

    def __init__(self, host: tk.Misc) -> None:
        self._host = host
        self._active: list[_ToastItem] = []

    def _host_dims(self) -> tuple[int, int]:
        w = self._host.winfo_width()
        h = self._host.winfo_height()
        return (
            w if w > 200 else config.WINDOW_WIDTH,
            h if h > 200 else config.WINDOW_HEIGHT,
        )

    def show(
        self,
        message: str,
        toast_type: str = "info",
        duration_ms: int = 3500,
        action_text: Optional[str] = None,
        action_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        if not self._host.winfo_exists():
            return
        root_w, root_h = self._host_dims()

        if len(self._active) >= 4:
            self._active[0].dismiss()

        toast = _ToastItem(
            master=self._host,
            message=message,
            toast_type=toast_type,
            duration_ms=duration_ms,
            on_dismiss=self._handle_dismiss,
            action_text=action_text,
            action_cb=action_cb,
        )
        self._active.append(toast)
        target_y = self._compute_y(len(self._active) - 1, root_h)
        toast.start_lifecycle(root_w, target_y)

    def _compute_y(self, stack_index: int, root_h: int) -> int:
        rev_idx = (len(self._active) - 1) - stack_index
        return root_h - self.BOTTOM_MARGIN - ((rev_idx + 1) * _ToastItem.HEIGHT) - (rev_idx * self.GAP)

    def _handle_dismiss(self, toast: _ToastItem) -> None:
        if toast in self._active:
            self._active.remove(toast)
        self.relayout()

    def relayout(self) -> None:
        if not self._host.winfo_exists():
            return
        root_w, root_h = self._host_dims()
        for idx, item in enumerate(list(self._active)):
            if item.winfo_exists():
                item.reposition(root_w, self._compute_y(idx, root_h))

    def clear_all(self) -> None:
        for item in list(self._active):
            try:
                cancel_widget_animations(item)
                if hasattr(item, "_progress_fill"):
                    cancel_widget_animations(item._progress_fill)
                if item.winfo_exists():
                    item.destroy()
            except tk.TclError:
                pass
        self._active.clear()
