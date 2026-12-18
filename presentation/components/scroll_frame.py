import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Lightweight canvas-based scroll container with themed 10px ttk.Scrollbar.

Owner: Talha
"""

import tkinter as tk
from tkinter import ttk
from typing import Any, Optional
import customtkinter as ctk

from presentation.theme import COLOR_BG, color, sync_descendant_wraps


class ScrollFrame(ctk.CTkFrame):
    """High-performance scrollable frame using a native tk.Canvas and thin ttk.Scrollbar."""

    def __init__(
        self,
        master: Any,
        bg_token: str = "bg",
        fg_color: Any = None,
        **kwargs: Any,
    ) -> None:
        resolved_fg = fg_color if fg_color is not None else COLOR_BG
        super().__init__(master, fg_color=resolved_fg, corner_radius=0, border_width=0, **kwargs)
        self._bg_token = bg_token
        self._wheel_bound = False
        self._last_canvas_w: int = -1

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        bg_hex = color(self._bg_token)
        self._scroll_canvas = tk.Canvas(
            self,
            bg=bg_hex,
            highlightthickness=0,
            borderwidth=0,
        )
        self._scrollbar = ttk.Scrollbar(
            self,
            orient="vertical",
            command=self._scroll_canvas.yview,
            style="NetDoctor.Vertical.TScrollbar",
        )
        self._scroll_canvas.configure(yscrollcommand=self._scrollbar.set)

        self._scroll_canvas.grid(row=0, column=0, sticky="nsew")
        self._scrollbar.grid(row=0, column=1, sticky="ns")

        self.inner = ctk.CTkFrame(
            self._scroll_canvas,
            fg_color=resolved_fg,
            corner_radius=0,
            border_width=0,
        )
        self._win_id = self._scroll_canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.inner.bind("<Configure>", self._on_inner_configure, add=True)
        self._scroll_canvas.bind("<Configure>", self._on_canvas_configure, add=True)
        self._scroll_canvas.bind("<Enter>", self._bind_wheel, add=True)
        self._scroll_canvas.bind("<Leave>", self._unbind_wheel, add=True)

    def _on_inner_configure(self, _event: Optional[tk.Event] = None) -> None:
        if not self._scroll_canvas.winfo_exists():
            return
        bbox = self._scroll_canvas.bbox("all")
        if bbox is not None:
            self._scroll_canvas.configure(scrollregion=bbox)

    def _on_canvas_configure(self, event: tk.Event) -> None:
        if not self._scroll_canvas.winfo_exists():
            return
        w = max(1, int(event.width))
        self._scroll_canvas.itemconfigure(self._win_id, width=w)
        if w != self._last_canvas_w:
            self._last_canvas_w = w
            self.after_idle(lambda: sync_descendant_wraps(self.inner, force=True))
            self.after(25, lambda: sync_descendant_wraps(self.inner, force=True))

    def _bind_wheel(self, _event: Optional[tk.Event] = None) -> None:
        if self._wheel_bound:
            return
        self._wheel_bound = True
        if sys.platform.startswith("linux"):
            self._scroll_canvas.bind_all("<Button-4>", self._on_mousewheel, add=True)
            self._scroll_canvas.bind_all("<Button-5>", self._on_mousewheel, add=True)
        else:
            self._scroll_canvas.bind_all("<MouseWheel>", self._on_mousewheel, add=True)

    def _unbind_wheel(self, event: Optional[tk.Event] = None) -> None:
        if event is not None and self.winfo_exists():
            try:
                rx, ry = self.winfo_rootx(), self.winfo_rooty()
                rw, rh = self.winfo_width(), self.winfo_height()
                if rx <= event.x_root < rx + rw and ry <= event.y_root < ry + rh:
                    return
            except tk.TclError:
                pass
        if not self._wheel_bound:
            return
        self._wheel_bound = False
        try:
            if sys.platform.startswith("linux"):
                self._scroll_canvas.unbind_all("<Button-4>")
                self._scroll_canvas.unbind_all("<Button-5>")
            else:
                self._scroll_canvas.unbind_all("<MouseWheel>")
        except tk.TclError:
            pass

    def _on_mousewheel(self, event: tk.Event) -> None:
        if not self._scroll_canvas.winfo_exists():
            return
        bbox = self._scroll_canvas.bbox("all")
        if bbox is None:
            return
        content_h = bbox[3] - bbox[1]
        if content_h <= self._scroll_canvas.winfo_height():
            return
        if sys.platform == "darwin":
            delta = -int(event.delta)
        elif sys.platform.startswith("linux"):
            delta = -1 if event.num == 4 else 1
        else:
            delta = -int(event.delta / 120) if abs(event.delta) >= 120 else (-1 if event.delta > 0 else 1)
        self._scroll_canvas.yview_scroll(delta, "units")

    def restyle_theme(self) -> None:
        """Update canvas background on Light/Dark/System theme switches."""
        if self._scroll_canvas.winfo_exists():
            self._scroll_canvas.configure(bg=color(self._bg_token))

    def get_scroll_y(self) -> float:
        """Return current top vertical scroll fraction in [0.0, 1.0]."""
        if not self._scroll_canvas.winfo_exists():
            return 0.0
        try:
            return float(self._scroll_canvas.yview()[0])
        except tk.TclError:
            return 0.0

    def set_scroll_y(self, fraction: float) -> None:
        """Restore vertical scroll position clamped to [0.0, 1.0]."""
        if not self._scroll_canvas.winfo_exists():
            return
        try:
            self._scroll_canvas.yview_moveto(max(0.0, min(1.0, float(fraction))))
        except tk.TclError:
            pass

    def clear_children(self, reset_scroll: bool = True) -> None:
        """Remove all child widgets inside the scrollable container."""
        for child in list(self.inner.winfo_children()):
            child.destroy()
        if reset_scroll and self._scroll_canvas.winfo_exists():
            self._scroll_canvas.yview_moveto(0.0)

    def destroy(self) -> None:
        self._unbind_wheel()
        super().destroy()
