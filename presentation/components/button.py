import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Interactive button primitives with per-instance state, single-handler forwarding, and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Any, Callable, Optional
import customtkinter as ctk

from presentation.animations import AnimationHandle, animate, cancel_widget_animations, ease_out_cubic, lerp_color
from presentation.theme import (
    COLOR_TEXT_DISABLED,
    RADIUS_BUTTON,
    color,
    font_body,
    token,
)


class HoverButton(ctk.CTkButton):
    """Button with per-instance hover/pressed/active state, 120ms tween, focus ring, and live theme sync.

    Variants: 'primary', 'secondary', 'ghost', 'danger'.
    """

    def __init__(
        self,
        master: Any,
        variant: str = "secondary",
        fg_token: Optional[str] = None,
        hover_token: Optional[str] = None,
        press_token: Optional[str] = None,
        border_token: Optional[str] = None,
        text_token: Optional[str] = None,
        hover_text_token: Optional[str] = None,
        focus_token: str = "accent",
        border_width: Optional[int] = None,
        border_spacing: int = 8,
        corner_radius: int = RADIUS_BUTTON,
        width: int = 0,
        height: int = 36,
        font: Optional[tuple[str, int, str]] = None,
        **kwargs: Any,
    ) -> None:
        preset = self._preset_for(variant)
        self._variant = variant
        self._fg_token = fg_token if fg_token is not None else preset["fg"]
        self._hover_token = hover_token if hover_token is not None else preset["hover"]
        self._press_token = press_token if press_token is not None else preset["press"]
        self._border_token = border_token if border_token is not None else preset["border"]
        self._text_token = text_token if text_token is not None else preset["text"]
        self._hover_text_token = hover_text_token if hover_text_token is not None else preset["hover_text"]
        self._focus_token = focus_token
        self._base_border_width = border_width if border_width is not None else preset["border_width"]

        # Strict per-instance state booleans & animation handle
        self.hovered: bool = False
        self.pressed: bool = False
        self.active: bool = False
        self._anim_handle: Optional[AnimationHandle] = None
        self._has_focus: bool = False
        self._transparent_base: bool = self._fg_token == "transparent"
        self._master_bg_token: str = getattr(master, "_theme_bg_token", "surface")
        self._current_fill: str = self._resolved_base_hex()

        fg_arg: Any = "transparent" if self._transparent_base else token(self._fg_token)
        super().__init__(
            master=master,
            fg_color=fg_arg,
            hover_color=token(self._hover_token),
            border_color=token(self._border_token),
            border_width=self._base_border_width,
            border_spacing=border_spacing,
            text_color=token(self._text_token),
            text_color_disabled=COLOR_TEXT_DISABLED,
            corner_radius=corner_radius,
            width=width,
            height=height,
            font=font or font_body(bold=(variant == "primary")),
            hover=False,
            **kwargs,
        )

        self._sync_cursor()
        self._bind_focus_and_keys()

    @staticmethod
    def _preset_for(variant: str) -> dict[str, Any]:
        if variant == "primary":
            return {
                "fg": "accent",
                "hover": "accent_hover",
                "press": "accent_press",
                "border": "accent",
                "text": "text_on_accent",
                "hover_text": "text_on_accent",
                "border_width": 0,
            }
        if variant == "ghost":
            return {
                "fg": "transparent",
                "hover": "surface_hover",
                "press": "surface_press",
                "border": "surface_alt",
                "text": "muted",
                "hover_text": "text",
                "border_width": 0,
            }
        if variant == "danger":
            return {
                "fg": "surface_alt",
                "hover": "danger_bg",
                "press": "danger_bg",
                "border": "border",
                "text": "text",
                "hover_text": "danger_fg",
                "border_width": 1,
            }
        return {
            "fg": "surface_alt",
            "hover": "surface_hover",
            "press": "surface_press",
            "border": "border",
            "text": "text",
            "hover_text": "text",
            "border_width": 1,
        }

    def _create_bindings(self, sequence: Optional[str] = None) -> None:
        """Override CTkButton bindings so child widgets forward through ONE unified handler."""
        targets: list[tk.Misc] = [self, self._canvas]
        if self._text_label is not None:
            targets.append(self._text_label)
        if self._image_label is not None:
            targets.append(self._image_label)

        for target in targets:
            if getattr(target, "_nd_btn_bound", False):
                continue
            setattr(target, "_nd_btn_bound", True)
            target.bind("<Enter>", self._handle_enter, add=True)
            target.bind("<Leave>", self._handle_leave, add=True)
            target.bind("<ButtonPress-1>", self._handle_press, add=True)
            target.bind("<ButtonRelease-1>", self._handle_release, add=True)

    def _bind_focus_and_keys(self) -> None:
        self._canvas.configure(takefocus=1)
        for target in (self, self._canvas):
            if getattr(target, "_nd_key_bound", False):
                continue
            setattr(target, "_nd_key_bound", True)
            target.bind("<FocusIn>", self._handle_focus_in, add=True)
            target.bind("<FocusOut>", self._handle_focus_out, add=True)
            target.bind("<Return>", self._handle_key_activate, add=True)
            target.bind("<space>", self._handle_key_activate, add=True)

    def _sync_cursor(self) -> None:
        hand = "pointinghand" if sys.platform == "darwin" else "hand2"
        cursor = "arrow" if self._state == tk.DISABLED else hand
        try:
            super().configure(cursor=cursor)
        except tk.TclError:
            pass

    def _point_in_bounds(self, x_root: int, y_root: int) -> bool:
        if not self.winfo_exists() or not self.winfo_ismapped():
            return False
        try:
            rx, ry = self.winfo_rootx(), self.winfo_rooty()
            rw, rh = self.winfo_width(), self.winfo_height()
            return rw > 0 and rh > 0 and rx <= x_root < rx + rw and ry <= y_root < ry + rh
        except tk.TclError:
            return False

    def _resolved_base_hex(self) -> str:
        if self._transparent_base:
            return color(self._master_bg_token)
        return color(self._fg_token)

    def _target_text_hex(self) -> str:
        if self._state == tk.DISABLED:
            return color("text_disabled")
        if self.hovered or self.active:
            return color(self._hover_text_token)
        return color(self._text_token)

    def _target_fill_hex(self) -> str:
        if self.pressed:
            return color(self._press_token)
        if self.hovered:
            return color(self._hover_token)
        return self._resolved_base_hex()

    def _apply_fill_hex(self, hex_color: str) -> None:
        if not self.winfo_exists():
            return
        self._current_fill = hex_color
        try:
            self._canvas.itemconfig("inner_parts", outline=hex_color, fill=hex_color)
            if self._text_label is not None and self._text_label.winfo_exists():
                self._text_label.configure(bg=hex_color)
            if self._image_label is not None and self._image_label.winfo_exists():
                self._image_label.configure(bg=hex_color)
        except tk.TclError:
            pass

    def _apply_text_hex(self, hex_color: str) -> None:
        if self._text_label is not None and self._text_label.winfo_exists():
            try:
                self._text_label.configure(fg=hex_color)
            except tk.TclError:
                pass

    def _tween_to(self, target_hex: str, ms: int = 120) -> None:
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None

        start_hex = self._current_fill
        if start_hex.upper() == target_hex.upper() or ms <= 0:
            self._apply_fill_hex(target_hex)
            return

        def _step(t: float) -> None:
            self._apply_fill_hex(lerp_color(start_hex, target_hex, t))

        self._anim_handle = animate(
            self,
            ms=ms,
            on_step=_step,
            easing=ease_out_cubic,
            key="btn_fill",
        )

    # -------------------------------------------------------------------------
    # Unified Per-Instance Event Handlers
    # -------------------------------------------------------------------------
    def _handle_enter(self, _event: Optional[tk.Event] = None) -> None:
        if self._state == tk.DISABLED or self.hovered:
            return
        self.hovered = True
        self._apply_text_hex(self._target_text_hex())
        self._tween_to(self._target_fill_hex(), ms=120)

    def _handle_leave(self, event: Optional[tk.Event] = None) -> None:
        if event is not None and self._point_in_bounds(event.x_root, event.y_root):
            return
        self.hovered = False
        self.pressed = False
        if self._state == tk.DISABLED:
            return
        self._apply_text_hex(self._target_text_hex())
        self._tween_to(self._target_fill_hex(), ms=120)

    def _handle_press(self, event: Optional[tk.Event] = None) -> None:
        if self._state == tk.DISABLED:
            return
        if event is not None and not self._point_in_bounds(event.x_root, event.y_root):
            return
        self.pressed = True
        self._tween_to(color(self._press_token), ms=60)

    def _handle_release(self, event: Optional[tk.Event] = None) -> None:
        was_pressed = self.pressed
        self.pressed = False
        if self._state == tk.DISABLED:
            return
        inside = event is not None and self._point_in_bounds(event.x_root, event.y_root)
        self.hovered = inside
        self._apply_text_hex(self._target_text_hex())
        self._tween_to(self._target_fill_hex(), ms=90)
        if was_pressed and inside and self._command is not None:
            self._command()

    def _handle_focus_in(self, _event: Optional[tk.Event] = None) -> None:
        if self._state == tk.DISABLED:
            return
        self._has_focus = True
        focus_hex = color(self._focus_token)
        try:
            if self._base_border_width == 0:
                super().configure(border_width=1, border_color=token(self._focus_token))
            else:
                self._canvas.itemconfig("border_parts", outline=focus_hex, fill=focus_hex)
        except tk.TclError:
            pass

    def _handle_focus_out(self, _event: Optional[tk.Event] = None) -> None:
        self._has_focus = False
        self.pressed = False
        border_hex = color(self._border_token)
        try:
            if self._base_border_width == 0:
                super().configure(border_width=0, border_color=token(self._border_token))
            else:
                self._canvas.itemconfig("border_parts", outline=border_hex, fill=border_hex)
        except tk.TclError:
            pass

    def _handle_key_activate(self, _event: Optional[tk.Event] = None) -> None:
        if self._state != tk.DISABLED and self._command is not None:
            self._command()

    # -------------------------------------------------------------------------
    # State Sync & Live Theme Restyling
    # -------------------------------------------------------------------------
    def resync_hover(self) -> None:
        """Recompute hover from current pointer coords vs widget bbox and clear pressed."""
        if not self.winfo_exists():
            return
        was_hovered = self.hovered
        was_pressed = self.pressed
        self.pressed = False
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        if self._state == tk.DISABLED or not self.winfo_ismapped():
            self.hovered = False
        else:
            try:
                px, py = self.winfo_pointerxy()
                self.hovered = self._point_in_bounds(px, py)
            except tk.TclError:
                self.hovered = False
        target_fill = self._target_fill_hex()
        if was_hovered != self.hovered or was_pressed or self._current_fill.upper() != target_fill.upper():
            self._apply_text_hex(self._target_text_hex())
            self._apply_fill_hex(target_fill)

    def set_token_colors(
        self,
        fg_token: Optional[str] = None,
        hover_token: Optional[str] = None,
        press_token: Optional[str] = None,
        text_token: Optional[str] = None,
        hover_text_token: Optional[str] = None,
        active: Optional[bool] = None,
    ) -> None:
        """Update theme token bindings and immediately apply resolved colors."""
        if fg_token is not None:
            self._fg_token = fg_token
            self._transparent_base = fg_token == "transparent"
            self._fg_color = "transparent" if self._transparent_base else token(fg_token)
        if hover_token is not None:
            self._hover_token = hover_token
            self._hover_color = token(hover_token)
        if press_token is not None:
            self._press_token = press_token
        if text_token is not None:
            self._text_token = text_token
            self._text_color = token(text_token)
        if hover_text_token is not None:
            self._hover_text_token = hover_text_token
        if active is not None:
            self.active = active

        self._apply_fill_hex(self._target_fill_hex())
        self._apply_text_hex(self._target_text_hex())

    def restyle_theme(self) -> None:
        """Snap button surface, border, and text colors to the active theme mode."""
        if not self.winfo_exists():
            return
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        self._apply_fill_hex(self._target_fill_hex())
        self._apply_text_hex(self._target_text_hex())
        border_hex = color(self._focus_token if self._has_focus else self._border_token)
        try:
            self._canvas.itemconfig("border_parts", outline=border_hex, fill=border_hex)
        except tk.TclError:
            pass

    def configure(self, require_redraw: bool = False, **kwargs: Any) -> None:
        super().configure(require_redraw=require_redraw, **kwargs)
        if "text" in kwargs or "image" in kwargs:
            self._create_bindings()
            self._bind_focus_and_keys()
        if "state" in kwargs or "command" in kwargs:
            self._sync_cursor()
        if "state" in kwargs:
            if self._state == tk.DISABLED:
                self.hovered = False
                self.pressed = False
            self._apply_text_hex(self._target_text_hex())
            self._apply_fill_hex(self._target_fill_hex())

    def focus(self) -> None:
        if self._text_label is not None:
            self._text_label.focus()
        else:
            self._canvas.focus()

    def focus_set(self) -> None:
        if self._text_label is not None:
            self._text_label.focus_set()
        else:
            self._canvas.focus_set()

    def focus_force(self) -> None:
        if self._text_label is not None:
            self._text_label.focus_force()
        else:
            self._canvas.focus_force()

    def destroy(self) -> None:
        if self._anim_handle is not None:
            self._anim_handle.cancel()
            self._anim_handle = None
        cancel_widget_animations(self)
        super().destroy()


class IconButton(HoverButton):
    """Compact icon-only button with ghost/surface styling and hover tween."""

    def __init__(
        self,
        master: Any,
        icon: ctk.CTkImage,
        size: int = 34,
        command: Optional[Callable[[], Any]] = None,
        variant: str = "ghost",
        **kwargs: Any,
    ) -> None:
        super().__init__(
            master=master,
            variant=variant,
            text="",
            image=icon,
            width=size,
            height=size,
            corner_radius=RADIUS_BUTTON,
            border_spacing=0,
            command=command,
            **kwargs,
        )
