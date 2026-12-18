import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""In-window animated tooltip component with 500ms hover delay, fade-in, and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Optional
import customtkinter as ctk

from presentation.animations import animate, cancel_widget_animations, ease_out_cubic, lerp_color
from presentation.theme import (
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE_ALT,
    COLOR_TEXT,
    RADIUS_BADGE,
    SPACE_1,
    SPACE_XS,
    color,
    font_small,
)


class Tooltip:
    """Attaches an in-window hover tooltip with 500ms delay and smooth fade-in."""

    def __init__(
        self,
        widget: tk.Misc,
        text: str,
        delay_ms: int = 500,
        position: str = "right",
        enabled: bool = True,
    ) -> None:
        self._widget = widget
        self._text = text
        self._delay_ms = delay_ms
        self._position = position
        self.enabled = enabled

        self._delay_after_id: Optional[str] = None
        self._tip_frame: Optional[ctk.CTkFrame] = None
        self._tip_label: Optional[ctk.CTkLabel] = None

        targets: list[tk.Misc] = [widget]
        for attr in ("_canvas", "_text_label", "_image_label"):
            sub = getattr(widget, attr, None)
            if sub is not None:
                targets.append(sub)

        for tgt in targets:
            tgt.bind("<Enter>", self._on_enter, add=True)
            tgt.bind("<Leave>", self._on_leave, add=True)
            tgt.bind("<ButtonPress-1>", self._on_leave_immediate, add=True)
        widget.bind("<Destroy>", self._on_destroy, add=True)

    def set_text(self, text: str) -> None:
        self._text = text
        if self._tip_label is not None and self._tip_label.winfo_exists():
            self._tip_label.configure(text=text)

    def _cancel_delay(self) -> None:
        if self._delay_after_id is not None:
            try:
                if self._widget.winfo_exists():
                    self._widget.after_cancel(self._delay_after_id)
            except tk.TclError:
                pass
            self._delay_after_id = None

    def _on_enter(self, _event: Optional[tk.Event] = None) -> None:
        if not self.enabled or not self._text:
            return
        self._cancel_delay()
        if self._widget.winfo_exists():
            self._delay_after_id = self._widget.after(self._delay_ms, self._show)

    def _on_leave(self, event: Optional[tk.Event] = None) -> None:
        if event is not None and self._widget.winfo_exists():
            try:
                rx, ry = self._widget.winfo_rootx(), self._widget.winfo_rooty()
                rw, rh = self._widget.winfo_width(), self._widget.winfo_height()
                if rx <= event.x_root < rx + rw and ry <= event.y_root < ry + rh:
                    return
            except tk.TclError:
                pass
        self._on_leave_immediate()

    def _on_leave_immediate(self, _event: Optional[tk.Event] = None) -> None:
        self._cancel_delay()
        self.hide()

    def _on_destroy(self, _event: Optional[tk.Event] = None) -> None:
        self._cancel_delay()
        self.hide()

    def _show(self) -> None:
        self._delay_after_id = None
        if not self.enabled or not self._widget.winfo_exists():
            return
        try:
            root = self._widget.winfo_toplevel()
            if not root.winfo_exists():
                return

            self.hide()

            bg_start = color("bg")
            bg_end = color("surface_alt")
            bd_end = color("border")
            fg_end = color("text")

            self._tip_frame = ctk.CTkFrame(
                root,
                fg_color=COLOR_SURFACE_ALT,
                border_color=COLOR_BORDER,
                border_width=1,
                corner_radius=RADIUS_BADGE,
            )
            self._tip_label = ctk.CTkLabel(
                self._tip_frame,
                text=self._text,
                font=font_small(bold=True),
                text_color=COLOR_TEXT,
                height=0,
                padx=SPACE_1 + 2,
                pady=SPACE_XS,
                wraplength=340,
                justify="left",
            )
            self._tip_label.pack()

            tip_w = max(40, self._tip_frame.winfo_reqwidth())
            tip_h = max(24, self._tip_frame.winfo_reqheight())

            wx = self._widget.winfo_rootx() - root.winfo_rootx()
            wy = self._widget.winfo_rooty() - root.winfo_rooty()
            ww = self._widget.winfo_width()
            wh = self._widget.winfo_height()
            root_w = max(200, root.winfo_width())
            root_h = max(200, root.winfo_height())

            if self._position == "right":
                px = wx + ww + SPACE_1
                py = wy + (wh - tip_h) // 2
            elif self._position == "top":
                px = wx + (ww - tip_w) // 2
                py = wy - tip_h - SPACE_XS
            else:
                px = wx + (ww - tip_w) // 2
                py = wy + wh + SPACE_XS

            px = max(SPACE_1, min(px, max(SPACE_1, root_w - tip_w - SPACE_1)))
            py = max(SPACE_1, min(py, max(SPACE_1, root_h - tip_h - SPACE_1)))

            self._tip_frame.place(x=px, y=py)
            self._tip_frame.lift()

            frame_ref = self._tip_frame
            label_ref = self._tip_label

            def _step(t: float) -> None:
                if not frame_ref.winfo_exists():
                    return
                bg = lerp_color(bg_start, bg_end, t)
                bd = lerp_color(bg_start, bd_end, t)
                fg = lerp_color(bg_start, fg_end, t)
                frame_ref.configure(fg_color=bg, border_color=bd)
                if label_ref.winfo_exists():
                    label_ref.configure(text_color=fg)

            def _restore_tuples() -> None:
                if frame_ref.winfo_exists():
                    frame_ref.configure(fg_color=COLOR_SURFACE_ALT, border_color=COLOR_BORDER)
                if label_ref.winfo_exists():
                    label_ref.configure(text_color=COLOR_TEXT)

            animate(frame_ref, ms=140, on_step=_step, easing=ease_out_cubic, on_done=_restore_tuples, key="tooltip_fade")
        except tk.TclError:
            self.hide()

    def hide(self) -> None:
        if self._tip_frame is not None:
            try:
                cancel_widget_animations(self._tip_frame)
                if self._tip_frame.winfo_exists():
                    self._tip_frame.destroy()
            except tk.TclError:
                pass
            self._tip_frame = None
            self._tip_label = None
