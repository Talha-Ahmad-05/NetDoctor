import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Dual-palette (Dark/Light/System) design tokens, typography, and Matplotlib styling.

All presentation colors live exclusively in this module. CustomTkinter widgets
consume `(light, dark)` tuple tokens so appearance mode switches update live
without rebuilding pages. Non-CTk widgets (ttk, tk.Canvas, Matplotlib, PIL)
resolve concrete hex values via `color(token)`.

Owner: Talha
"""

import platform
import tkinter as tk
from typing import Any, Final, Optional
import weakref
import customtkinter as ctk

# -----------------------------------------------------------------------------
# Dual Color Palettes (Dark & Light)
# -----------------------------------------------------------------------------
DARK_PALETTE: Final[dict[str, str]] = {
    "bg": "#0B0F14",
    "surface": "#121821",
    "surface_alt": "#18202B",
    "border": "#243040",
    "text": "#E6EDF3",
    "muted": "#8B98A9",
    "accent": "#38BDF8",
    "accent_hover": "#7DD3FC",
    "accent_press": "#0EA5E9",
    "violet": "#8B5CF6",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    # Derived semantic & state tokens
    "backdrop": "#06090D",
    "surface_hover": "#1E2735",
    "surface_press": "#151C26",
    "border_subtle": "#1B2431",
    "text_on_accent": "#08111A",
    "text_disabled": "#536071",
    "code_bg": "#080C10",
    "code_fg": "#38BDF8",
    "table_stripe": "#0F151D",
    "table_hover": "#1C2634",
    "table_select": "#17344A",
    "success_bg": "#11261B",
    "success_fg": "#4ADE80",
    "warning_bg": "#291E0D",
    "warning_fg": "#FBBF24",
    "danger_bg": "#2B1519",
    "danger_fg": "#F87171",
    "accent_bg": "#112432",
    "accent_fg": "#38BDF8",
    "violet_bg": "#1F1936",
    "violet_fg": "#A78BFA",
    "chart_grid": "#1C2634",
    "chart_fill": "#162A39",
    "scroll_trough": "#0E131A",
    "scroll_thumb": "#2A3749",
    "scroll_thumb_hover": "#3D4F68",
    "bg_grad_top": "#0B0F14",
    "bg_grad_bot": "#101A2B",
    "bg_spark": "#7DD3FC",
    "bg_spark_alt": "#A78BFA",
}

LIGHT_PALETTE: Final[dict[str, str]] = {
    "bg": "#F4F6FA",
    "surface": "#FFFFFF",
    "surface_alt": "#EEF2F7",
    "border": "#D5DCE6",
    "text": "#0F172A",
    "muted": "#5B6B80",
    "accent": "#0284C7",
    "accent_hover": "#0369A1",
    "accent_press": "#075985",
    "violet": "#7C3AED",
    "success": "#16A34A",
    "warning": "#D97706",
    "danger": "#DC2626",
    # Derived semantic & state tokens (>= 4.5:1 text contrast)
    "backdrop": "#CBD5E1",
    "surface_hover": "#E2E8F0",
    "surface_press": "#CBD5E1",
    "border_subtle": "#E2E8F0",
    "text_on_accent": "#FFFFFF",
    "text_disabled": "#94A3B8",
    "code_bg": "#F1F5F9",
    "code_fg": "#0369A1",
    "table_stripe": "#F8FAFC",
    "table_hover": "#E2E8F0",
    "table_select": "#DBEAFE",
    "success_bg": "#DCFCE7",
    "success_fg": "#15803D",
    "warning_bg": "#FEF3C7",
    "warning_fg": "#92400E",
    "danger_bg": "#FEE2E2",
    "danger_fg": "#B91C1C",
    "accent_bg": "#E0F2FE",
    "accent_fg": "#0369A1",
    "violet_bg": "#EDE9FE",
    "violet_fg": "#6D28D9",
    "chart_grid": "#E2E8F0",
    "chart_fill": "#BAE6FD",
    "scroll_trough": "#EEF2F7",
    "scroll_thumb": "#CBD5E1",
    "scroll_thumb_hover": "#94A3B8",
    "bg_grad_top": "#FFFFFF",
    "bg_grad_bot": "#E8EEF7",
    "bg_spark": "#0284C7",
    "bg_spark_alt": "#7C3AED",
}


def token(name: str) -> tuple[str, str]:
    """Return a `(light_hex, dark_hex)` tuple for CustomTkinter widgets."""
    return (LIGHT_PALETTE[name], DARK_PALETTE[name])


def current_mode() -> str:
    """Return 'Light' or 'Dark' for the active CustomTkinter appearance mode."""
    try:
        mode = ctk.get_appearance_mode()
        return "Light" if mode == "Light" else "Dark"
    except Exception:
        return "Dark"


def color(name: str, mode: Optional[str] = None) -> str:
    """Resolve a design token name to a concrete '#RRGGBB' hex for the active mode.

    Args:
        name: Token key from DARK_PALETTE / LIGHT_PALETTE.
        mode: Optional explicit mode ('Light' or 'Dark'); defaults to current CTk mode.

    Returns:
        Hex color string '#RRGGBB'.
    """
    resolved_mode = mode if mode in ("Light", "Dark") else current_mode()
    palette = LIGHT_PALETTE if resolved_mode == "Light" else DARK_PALETTE
    return palette[name]


# -----------------------------------------------------------------------------
# Tuple Tokens for CustomTkinter Widgets (auto-react to Light/Dark/System)
# -----------------------------------------------------------------------------
COLOR_BG: Final[tuple[str, str]] = token("bg")
COLOR_SURFACE: Final[tuple[str, str]] = token("surface")
COLOR_SURFACE_ALT: Final[tuple[str, str]] = token("surface_alt")
COLOR_BORDER: Final[tuple[str, str]] = token("border")
COLOR_TEXT: Final[tuple[str, str]] = token("text")
COLOR_MUTED: Final[tuple[str, str]] = token("muted")

COLOR_ACCENT: Final[tuple[str, str]] = token("accent")
COLOR_ACCENT_HOVER: Final[tuple[str, str]] = token("accent_hover")
COLOR_ACCENT_PRESS: Final[tuple[str, str]] = token("accent_press")
COLOR_VIOLET: Final[tuple[str, str]] = token("violet")

COLOR_SUCCESS: Final[tuple[str, str]] = token("success")
COLOR_WARNING: Final[tuple[str, str]] = token("warning")
COLOR_DANGER: Final[tuple[str, str]] = token("danger")

COLOR_BACKDROP: Final[tuple[str, str]] = token("backdrop")
COLOR_SURFACE_HOVER: Final[tuple[str, str]] = token("surface_hover")
COLOR_SURFACE_PRESS: Final[tuple[str, str]] = token("surface_press")
COLOR_BORDER_SUBTLE: Final[tuple[str, str]] = token("border_subtle")
COLOR_TEXT_ON_ACCENT: Final[tuple[str, str]] = token("text_on_accent")
COLOR_TEXT_DISABLED: Final[tuple[str, str]] = token("text_disabled")
COLOR_CODE_BG: Final[tuple[str, str]] = token("code_bg")
COLOR_CODE_FG: Final[tuple[str, str]] = token("code_fg")

COLOR_TABLE_STRIPE: Final[tuple[str, str]] = token("table_stripe")
COLOR_TABLE_HOVER: Final[tuple[str, str]] = token("table_hover")
COLOR_TABLE_SELECT: Final[tuple[str, str]] = token("table_select")

COLOR_SUCCESS_BG: Final[tuple[str, str]] = token("success_bg")
COLOR_SUCCESS_FG: Final[tuple[str, str]] = token("success_fg")
COLOR_WARNING_BG: Final[tuple[str, str]] = token("warning_bg")
COLOR_WARNING_FG: Final[tuple[str, str]] = token("warning_fg")
COLOR_DANGER_BG: Final[tuple[str, str]] = token("danger_bg")
COLOR_DANGER_FG: Final[tuple[str, str]] = token("danger_fg")
COLOR_ACCENT_BG: Final[tuple[str, str]] = token("accent_bg")
COLOR_ACCENT_FG: Final[tuple[str, str]] = token("accent_fg")
COLOR_VIOLET_BG: Final[tuple[str, str]] = token("violet_bg")
COLOR_VIOLET_FG: Final[tuple[str, str]] = token("violet_fg")

# -----------------------------------------------------------------------------
# Semantic Token Maps (token names + CTk pairs)
# -----------------------------------------------------------------------------
SEVERITY_TOKEN_MAP: Final[dict[str, str]] = {
    "LOW": "success",
    "MEDIUM": "warning",
    "HIGH": "danger",
}

SEVERITY_COLORS: Final[dict[str, tuple[str, str]]] = {
    "LOW": COLOR_SUCCESS_FG,
    "MEDIUM": COLOR_WARNING_FG,
    "HIGH": COLOR_DANGER_FG,
}

SEVERITY_BG_COLORS: Final[dict[str, tuple[str, str]]] = {
    "LOW": COLOR_SUCCESS_BG,
    "MEDIUM": COLOR_WARNING_BG,
    "HIGH": COLOR_DANGER_BG,
}

CATEGORY_COLORS: Final[dict[str, tuple[str, str]]] = {
    "PORT_SCAN": COLOR_DANGER_FG,
    "ARP_SPOOF": COLOR_DANGER_FG,
    "FAULT": COLOR_WARNING_FG,
    "ANOMALY": COLOR_VIOLET_FG,
}

TOAST_TOKEN_MAP: Final[dict[str, tuple[str, str]]] = {
    "info": ("accent_fg", "accent_bg"),
    "success": ("success_fg", "success_bg"),
    "warning": ("warning_fg", "warning_bg"),
    "error": ("danger_fg", "danger_bg"),
}

# -----------------------------------------------------------------------------
# 8px Spacing Grid & Geometry Constants
# -----------------------------------------------------------------------------
SPACE_XS: Final[int] = 4
SPACE_1: Final[int] = 8
SPACE_2: Final[int] = 16
SPACE_3: Final[int] = 24
SPACE_4: Final[int] = 32

RADIUS_CARD: Final[int] = 12
RADIUS_BUTTON: Final[int] = 8
RADIUS_BADGE: Final[int] = 6

SIDEBAR_WIDTH_EXPANDED: Final[int] = 240
SIDEBAR_WIDTH_COLLAPSED: Final[int] = 72
DETAIL_PANEL_WIDTH: Final[int] = 360

# -----------------------------------------------------------------------------
# Typography Scale & Runtime Font Resolution
# -----------------------------------------------------------------------------
FONT_SIZE_TITLE: Final[int] = 26
FONT_SIZE_KPI: Final[int] = 26
FONT_SIZE_H2: Final[int] = 18
FONT_SIZE_H3: Final[int] = 15
FONT_SIZE_BODY: Final[int] = 13
FONT_SIZE_SMALL: Final[int] = 11

_ACTIVE_UI_FONT: str = "Helvetica Neue" if platform.system() == "Darwin" else "Segoe UI"
_ACTIVE_MONO_FONT: str = "Menlo" if platform.system() == "Darwin" else "Consolas"


def set_ui_font_family(family: str) -> None:
    """Set the active UI font family after optional custom font registration."""
    global _ACTIVE_UI_FONT
    _ACTIVE_UI_FONT = family


def get_ui_font_family() -> str:
    """Return the currently active UI font family name."""
    return _ACTIVE_UI_FONT


def get_mono_font_family() -> str:
    """Return the platform-appropriate monospace font family name."""
    return _ACTIVE_MONO_FONT


def font_tuple(size: int, weight: str = "normal", mono: bool = False) -> tuple[str, int, str]:
    """Return a Tk-compatible font tuple using active theme font families."""
    family = _ACTIVE_MONO_FONT if mono else _ACTIVE_UI_FONT
    return (family, size, weight)


def font_title() -> tuple[str, int, str]:
    """Primary page title font (26px bold)."""
    return font_tuple(FONT_SIZE_TITLE, "bold")


def font_kpi() -> tuple[str, int, str]:
    """Large KPI metric value font (26px bold)."""
    return font_tuple(FONT_SIZE_KPI, "bold")


def font_h2() -> tuple[str, int, str]:
    """Section heading font (18px bold)."""
    return font_tuple(FONT_SIZE_H2, "bold")


def font_h3() -> tuple[str, int, str]:
    """Card heading font (15px bold)."""
    return font_tuple(FONT_SIZE_H3, "bold")


def font_body(bold: bool = False) -> tuple[str, int, str]:
    """Standard body copy font (13px)."""
    return font_tuple(FONT_SIZE_BODY, "bold" if bold else "normal")


def font_small(bold: bool = False) -> tuple[str, int, str]:
    """Metadata, badge, and caption font (11px)."""
    return font_tuple(FONT_SIZE_SMALL, "bold" if bold else "normal")


def font_mono(size: int = FONT_SIZE_SMALL, bold: bool = False) -> tuple[str, int, str]:
    """Monospaced font for IP addresses, MACs, and Cisco ACL blocks."""
    return font_tuple(size, "bold" if bold else "normal", mono=True)


# -----------------------------------------------------------------------------
# Dynamic Text Wrapping & Ellipsis Helpers (DPI-aware)
# -----------------------------------------------------------------------------
_WRAPPED_LABELS: "weakref.WeakSet[ctk.CTkLabel]" = weakref.WeakSet()


def bind_wrap_to_parent(
    label: ctk.CTkLabel,
    parent: tk.Misc,
    padding: int = 32,
    min_wrap: int = 140,
    debounce_ms: int = 80,
) -> None:
    """Keep a CTkLabel's wraplength synced to `parent` width (80ms debounced, DPI-safe).

    Args:
        label: Target CTkLabel whose wraplength should adapt to `parent`.
        parent: Container widget whose `<Configure>` width drives wraplength.
        padding: Horizontal padding in logical pixels subtracted before wrapping.
        min_wrap: Minimum wrap width floor when parent is wide enough.
        debounce_ms: Debounce window in milliseconds for `<Configure>` events.
    """
    state: dict[str, Any] = {"after_id": None, "last_pw": None, "last_wrap": None}

    def _apply_wrap(force: bool = False) -> None:
        state["after_id"] = None
        try:
            if not label.winfo_exists() or not parent.winfo_exists():
                return
            pw = parent.winfo_width()
            if pw <= 20:
                return
            if not force and pw == state["last_pw"]:
                return
            state["last_pw"] = pw
            # Convert physical pixels to CTk logical units before subtracting logical padding
            scaling = label._get_widget_scaling() if hasattr(label, "_get_widget_scaling") else 1.0
            raw_w = int(pw / max(0.5, scaling)) - padding
            logical_w = max(min(min_wrap, max(60, raw_w)), raw_w)
            if force or logical_w != state["last_wrap"]:
                state["last_wrap"] = logical_w
                label.configure(wraplength=logical_w)
        except tk.TclError:
            pass

    def _on_cfg(event: Optional[tk.Event] = None) -> None:
        try:
            if not parent.winfo_exists():
                return
            if state["after_id"] is not None:
                parent.after_cancel(state["after_id"])
                state["after_id"] = None
            # When shrinking tighter than the label's current requested width, apply
            # immediately so wrapped text never clips waiting for an 80 ms debounce.
            ev_w = getattr(event, "width", 0) or parent.winfo_width()
            if label.winfo_exists() and ev_w > 20 and label.winfo_reqwidth() > ev_w:
                _apply_wrap(force=True)
                return
            state["after_id"] = parent.after(debounce_ms, _apply_wrap)
        except tk.TclError:
            pass

    def _on_destroy(_event: Optional[tk.Event] = None) -> None:
        if state["after_id"] is not None:
            try:
                parent.after_cancel(state["after_id"])
            except tk.TclError:
                pass
            state["after_id"] = None

    def _on_map(_event: Optional[tk.Event] = None) -> None:
        try:
            if parent.winfo_exists():
                parent.after_idle(lambda: _apply_wrap(force=True))
        except tk.TclError:
            pass

    label._netdoctor_sync_wrap = _apply_wrap  # type: ignore[attr-defined]
    _WRAPPED_LABELS.add(label)
    parent.bind("<Configure>", _on_cfg, add=True)
    label.bind("<Map>", _on_map, add=True)
    label.bind("<Destroy>", _on_destroy, add=True)
    parent.after_idle(_apply_wrap)


def sync_descendant_wraps(node: tk.Misc, force: bool = False) -> None:
    """Sync all descendant labels registered via `bind_wrap_to_parent` after map/resize."""
    try:
        if not node.winfo_exists():
            return
        prefix = f"{str(node)}."
        root_str = str(node)
        for lbl in list(_WRAPPED_LABELS):
            try:
                if not lbl.winfo_exists():
                    continue
                lbl_path = str(lbl)
                if lbl_path == root_str or lbl_path.startswith(prefix):
                    sync_fn = getattr(lbl, "_netdoctor_sync_wrap", None)
                    if callable(sync_fn):
                        sync_fn(force=force)
            except tk.TclError:
                pass
    except tk.TclError:
        pass


def ellipsize_text(text: str, max_chars: int = 48) -> str:
    """Truncate long strings cleanly with an ellipsis."""
    if len(text) <= max_chars:
        return text
    return text[: max(1, max_chars - 1)].rstrip() + "…"


# -----------------------------------------------------------------------------
# Matplotlib Theme Styling Helpers (Object-Oriented Figure API)
# -----------------------------------------------------------------------------
def style_figure(fig: Any, bg_token: str = "surface") -> None:
    """Apply active Light/Dark surface styling to a Matplotlib Figure."""
    bg_hex = color(bg_token)
    fig.patch.set_facecolor(bg_hex)
    fig.patch.set_alpha(1.0)


def style_axes(
    ax: Any,
    title: str = "",
    xlabel: str = "",
    ylabel: str = "",
    show_grid: bool = True,
) -> None:
    """Apply active theme tokens, gridlines, and typography to a Matplotlib Axes."""
    surface_hex = color("surface")
    border_hex = color("border")
    muted_hex = color("muted")
    text_hex = color("text")
    grid_hex = color("chart_grid")

    ax.set_facecolor(surface_hex)
    for spine_name in ("top", "right"):
        ax.spines[spine_name].set_visible(False)
    for spine_name in ("left", "bottom"):
        ax.spines[spine_name].set_color(border_hex)
        ax.spines[spine_name].set_linewidth(0.8)

    ax.tick_params(
        axis="both",
        colors=muted_hex,
        labelsize=9,
        length=3,
        width=0.6,
    )

    if show_grid:
        ax.grid(
            True,
            which="major",
            linestyle="--",
            linewidth=0.6,
            color=grid_hex,
            alpha=0.9,
        )
        ax.set_axisbelow(True)
    else:
        ax.grid(False)

    if title:
        ax.set_title(
            title,
            color=text_hex,
            fontsize=11,
            fontweight="bold",
            loc="left",
            pad=10,
        )
    if xlabel:
        ax.set_xlabel(xlabel, color=muted_hex, fontsize=9, labelpad=6)
    if ylabel:
        ax.set_ylabel(ylabel, color=muted_hex, fontsize=9, labelpad=6)
