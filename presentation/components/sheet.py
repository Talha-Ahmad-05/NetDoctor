import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""In-window modal sheet overlay manager with content-driven sizing and live theming.

Owner: Talha
"""

import tkinter as tk
from typing import Callable, Optional
import customtkinter as ctk

from presentation.animations import animate, cancel_widget_animations, ease_out_cubic, lerp_color
from presentation.assets import get_icon
from presentation.components.button import IconButton
from presentation.theme import (
    COLOR_BACKDROP,
    COLOR_BORDER,
    COLOR_MUTED,
    COLOR_SURFACE,
    COLOR_TEXT,
    RADIUS_CARD,
    SPACE_2,
    SPACE_3,
    color,
    font_h2,
    font_small,
)


class ModalSheet(ctk.CTkFrame):
    """Centered modal card rendered inside an in-window backdrop overlay."""

    def __init__(
        self,
        backdrop: tk.Misc,
        title: str,
        subtitle: str = "",
        width: int = 520,
        height: int = 0,
        closeable: bool = True,
        on_close: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(
            backdrop,
            width=width,
            height=height,
            fg_color=COLOR_SURFACE,
            border_color=COLOR_BORDER,
            border_width=1,
            corner_radius=RADIUS_CARD,
        )
        # Keep natural vertical expansion unless explicit height > 0 requested
        if height > 0:
            self.pack_propagate(False)
            self.grid_propagate(False)
        else:
            self.pack_propagate(True)
            self.grid_propagate(True)

        self.closeable = closeable
        self._on_close = on_close
        self._sheet_width = width

        header = ctk.CTkFrame(self, fg_color="transparent", width=width, height=1)
        header.pack(fill="x", padx=SPACE_3, pady=(SPACE_3, SPACE_2))

        title_col = ctk.CTkFrame(header, fg_color="transparent", height=1)
        title_col.pack(side="left", fill="x", expand=True)

        self._title_lbl = ctk.CTkLabel(
            title_col,
            text=title,
            font=font_h2(),
            text_color=COLOR_TEXT,
            anchor="w",
            height=0,
        )
        self._title_lbl.pack(fill="x")

        if subtitle:
            self._sub_lbl = ctk.CTkLabel(
                title_col,
                text=subtitle,
                font=font_small(),
                text_color=COLOR_MUTED,
                anchor="w",
                justify="left",
                height=0,
                wraplength=max(240, width - 100),
            )
            self._sub_lbl.pack(fill="x", pady=(2, 0))

        if closeable:
            self._close_btn = IconButton(
                header,
                icon=get_icon("close", color_token="muted", size=(16, 16)),
                size=32,
                command=self.request_close,
            )
            self._close_btn.pack(side="right", anchor="n")

        ctk.CTkFrame(self, height=1, fg_color=COLOR_BORDER).pack(fill="x", padx=SPACE_3)

        self.body = ctk.CTkFrame(self, fg_color="transparent", width=max(200, width - SPACE_3 * 2), height=1)
        self.body.pack(fill="both", expand=True, padx=SPACE_3, pady=SPACE_2)

    def request_close(self) -> None:
        if self.closeable and self._on_close is not None:
            self._on_close()

    def restyle_theme(self) -> None:
        """Recursively restyle HoverButtons inside this modal sheet."""
        def _walk(node: tk.Misc) -> None:
            for child in node.winfo_children():
                if hasattr(child, "restyle_theme") and callable(getattr(child, "restyle_theme")):
                    child.restyle_theme()  # type: ignore[attr-defined]
                _walk(child)

        if self.winfo_exists():
            _walk(self)


class SheetManager:
    """Stacking manager for in-window modal overlays with backdrop and rise/fade transitions."""

    def __init__(self, host: tk.Misc) -> None:
        self._host = host
        self._stack: list[tuple[ctk.CTkFrame, ModalSheet]] = []

    @property
    def has_open_sheet(self) -> bool:
        return len(self._stack) > 0

    @property
    def top_sheet(self) -> Optional[ModalSheet]:
        return self._stack[-1][1] if self._stack else None

    def open_sheet(
        self,
        title: str,
        subtitle: str = "",
        width: int = 520,
        height: int = 0,
        closeable: bool = True,
        builder: Optional[Callable[[ModalSheet], None]] = None,
    ) -> ModalSheet:
        backdrop = ctk.CTkFrame(
            self._host,
            fg_color=COLOR_BACKDROP,
            corner_radius=0,
        )
        backdrop.place(relx=0, rely=0, relwidth=1.0, relheight=1.0)
        backdrop.lift()

        sheet_holder: list[ModalSheet] = []

        def _close_this() -> None:
            if sheet_holder:
                self.close_sheet(sheet_holder[0])

        sheet = ModalSheet(
            backdrop=backdrop,
            title=title,
            subtitle=subtitle,
            width=width,
            height=height,
            closeable=closeable,
            on_close=_close_this,
        )
        sheet_holder.append(sheet)
        self._stack.append((backdrop, sheet))

        if builder is not None:
            builder(sheet)

        if closeable:
            backdrop.bind("<ButtonRelease-1>", lambda e: _close_this() if e.widget is backdrop else None, add=True)

        bg_start = color("bg")
        bd_end = color("backdrop")
        surf_end = color("surface")
        border_end = color("border")

        def _step(t: float) -> None:
            if not backdrop.winfo_exists() or not sheet.winfo_exists():
                return
            backdrop.configure(fg_color=lerp_color(bg_start, bd_end, t))
            sheet.configure(
                fg_color=lerp_color(bd_end, surf_end, t),
                border_color=lerp_color(bd_end, border_end, t),
            )
            y_offset = round(24 * (1.0 - t))
            sheet.place(relx=0.5, rely=0.5, y=y_offset, anchor="center")

        def _restore_tuples() -> None:
            if backdrop.winfo_exists():
                backdrop.configure(fg_color=COLOR_BACKDROP)
            if sheet.winfo_exists():
                sheet.configure(fg_color=COLOR_SURFACE, border_color=COLOR_BORDER)

        sheet.place(relx=0.5, rely=0.5, y=24, anchor="center")
        sheet.lift()
        animate(sheet, ms=220, on_step=_step, easing=ease_out_cubic, on_done=_restore_tuples, key="sheet_open")
        return sheet

    def close_top(self) -> bool:
        if not self._stack:
            return False
        _, top_sheet = self._stack[-1]
        if not top_sheet.closeable:
            return False
        top_sheet.request_close()
        return True

    def close_sheet(self, sheet: ModalSheet, immediate: bool = False) -> None:
        entry = next(((b, s) for (b, s) in self._stack if s is sheet), None)
        if entry is None:
            return
        backdrop, target_sheet = entry
        self._stack.remove(entry)

        cancel_widget_animations(target_sheet)

        if immediate or not target_sheet.winfo_exists() or not backdrop.winfo_exists():
            try:
                if backdrop.winfo_exists():
                    backdrop.destroy()
            except tk.TclError:
                pass
            return

        bd_start = color("backdrop")
        surf_start = color("surface")
        border_start = color("border")
        bg_end = color("bg")

        def _step_out(t: float) -> None:
            if not backdrop.winfo_exists() or not target_sheet.winfo_exists():
                return
            y_offset = round(18 * t)
            backdrop.configure(fg_color=lerp_color(bd_start, bg_end, t))
            target_sheet.configure(
                fg_color=lerp_color(surf_start, bg_end, t),
                border_color=lerp_color(border_start, bg_end, t),
            )
            target_sheet.place(relx=0.5, rely=0.5, y=y_offset, anchor="center")

        def _destroy() -> None:
            try:
                if backdrop.winfo_exists():
                    backdrop.destroy()
            except tk.TclError:
                pass

        animate(target_sheet, ms=160, on_step=_step_out, easing=ease_out_cubic, on_done=_destroy, key="sheet_close")

    def restyle_theme(self) -> None:
        """Update open sheets on Light/Dark/System theme switches."""
        for backdrop, sheet in self._stack:
            if backdrop.winfo_exists():
                backdrop.configure(fg_color=COLOR_BACKDROP)
            if sheet.winfo_exists():
                sheet.configure(fg_color=COLOR_SURFACE, border_color=COLOR_BORDER)
                sheet.restyle_theme()

    def close_all(self) -> None:
        for backdrop, sheet in list(self._stack):
            try:
                cancel_widget_animations(sheet)
                if backdrop.winfo_exists():
                    backdrop.destroy()
            except tk.TclError:
                pass
        self._stack.clear()
