import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Reusable Card container with per-instance hover/press state, border lift, and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Any, Callable, Optional
import customtkinter as ctk

from presentation.animations import AnimationHandle, animate, cancel_widget_animations, ease_out_cubic, lerp_color
from presentation.theme import (
    RADIUS_CARD,
    color,
    token,
)


class Card(ctk.CTkFrame):
    """Elevated surface card with 12px corner radius, per-instance state, and accent border lift."""

    def __init__(
        self,
        master: Any,
        fg_token: str = "surface",
        border_token: str = "border",
        hover_border_token: str = "accent",
        border_width: int = 1,
        corner_radius: int = RADIUS_CARD,
        hover_lift: bool = True,
        on_click: Optional[Callable[[], Any]] = None,
        **kwargs: Any,
    ) -> None:
        self._fg_token = fg_token
        self._border_token = border_token
        self._hover_border_token = hover_border_token
        self._theme_bg_token = fg_token
        self._hover_lift = hover_lift
        self._on_click = on_click

        # Per-instance state
        self.hovered: bool = False
        self.pressed: bool = False
        self.active: bool = False
        self._hover_bound_once: bool = False
        self._anim_handle: Optional[AnimationHandle] = None
        self._current_border: str = color(border_token)

        super().__init__(
            master=master,
            fg_color=token(fg_token),
            border_color=token(border_token),
            border_width=border_width,
            corner_radius=corner_radius,
            **kwargs,
        )

        if self._on_click is not None:
            hand = "pointinghand" if sys.platform == "darwin" else "hand2"
            try:
                super().configure(cursor=hand)
            except tk.TclError:
                pass

        self.bind("<Map>", self._on_first_map, add=True)
        self._bind_widget_events(self)
        if hasattr(self, "_canvas"):
            self._bind_widget_events(self._canvas)

    def _on_first_map(self, _event: Optional[tk.Event] = None) -> None:
        if not self._hover_bound_once:
            self._hover_bound_once = True
            self.refresh_hover_bindings()

    def _bind_widget_events(self, widget: tk.Misc) -> None:
        if getattr(widget, "_nd_card_bound", False):
            return
        setattr(widget, "_nd_card_bound", True)
        if self._hover_lift:
            widget.bind("<Enter>", self._handle_enter, add=True)
            widget.bind("<Leave>", self._handle_leave, add=True)
        if self._on_click is not None:
            widget.bind("<ButtonPress-1>", self._handle_press, add=True)
            widget.bind("<ButtonRelease-1>", self._handle_release, add=True)

    def refresh_hover_bindings(self) -> None:
        """Bind unified hover/click listeners to child widgets inside the card."""
        if not self.winfo_exists():
            return

        def _walk(node: tk.Misc) -> None:
            for child in node.winfo_children():
                self._bind_widget_events(child)
                _walk(child)

        _walk(self)

    def _point_in_bounds(self, x_root: int, y_root: int) -> bool:
        if not self.winfo_exists() or not self.winfo_ismapped():
            return False
        try:
            rx, ry = self.winfo_rootx(), self.winfo_rooty()
            rw, rh = self.winfo_width(), self.winfo_height()
            return rw > 0 and rh > 0 and rx <= x_root < rx + rw and ry <= y_root < ry + rh
        except tk.TclError:
            return False

    def _apply_border_hex(self, hex_color: str) -> None:
        if not self.winfo_exists():
            return
        self._current_border = hex_color
        try:
            self._canvas.itemconfig("border_parts", outline=hex_color, fill=hex_color)
        except tk.TclError:
            pass

    def _tween_border(self, target_hex: str, ms: int = 120) -> None:
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None

        start_hex = self._current_border
        if start_hex.upper() == target_hex.upper() or ms <= 0:
            self._apply_border_hex(target_hex)
            return

        def _step(t: float) -> None:
            self._apply_border_hex(lerp_color(start_hex, target_hex, t))

        self._anim_handle = animate(self, ms=ms, on_step=_step, easing=ease_out_cubic, key="card_border")

    def _target_border_hex(self) -> str:
        if self.hovered or self.active:
            return color(self._hover_border_token)
        return color(self._border_token)

    def _handle_enter(self, _event: Optional[tk.Event] = None) -> None:
        if not self._hover_lift or self.hovered:
            return
        self.hovered = True
        self._tween_border(self._target_border_hex(), ms=120)

    def _handle_leave(self, event: Optional[tk.Event] = None) -> None:
        if event is not None and self._point_in_bounds(event.x_root, event.y_root):
            return
        self.hovered = False
        self.pressed = False
        self._tween_border(self._target_border_hex(), ms=120)

    def _handle_press(self, event: Optional[tk.Event] = None) -> None:
        if self._on_click is None:
            return
        if event is not None and not self._point_in_bounds(event.x_root, event.y_root):
            return
        self.pressed = True

    def _handle_release(self, event: Optional[tk.Event] = None) -> None:
        was_pressed = self.pressed
        self.pressed = False
        if self._on_click is not None and was_pressed and event is not None:
            if self._point_in_bounds(event.x_root, event.y_root):
                self._on_click()

    def resync_hover(self) -> None:
        """Recompute hover state from pointer coordinates and clear pressed state."""
        if not self.winfo_exists():
            return
        was_hovered = self.hovered
        was_pressed = self.pressed
        self.pressed = False
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        if not self._hover_lift or not self.winfo_ismapped():
            self.hovered = False
        else:
            try:
                px, py = self.winfo_pointerxy()
                self.hovered = self._point_in_bounds(px, py)
            except tk.TclError:
                self.hovered = False
        target = self._target_border_hex()
        if was_hovered != self.hovered or was_pressed or self._current_border.upper() != target.upper():
            self._apply_border_hex(target)

    def restyle_theme(self) -> None:
        """Snap card border color to current theme mode."""
        if not self.winfo_exists():
            return
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        self._apply_border_hex(self._target_border_hex())

    def destroy(self) -> None:
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        cancel_widget_animations(self)
        super().destroy()
