import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""Reusable presentation widgets and overlay components.

Owner: Talha
"""

from presentation.components.button import HoverButton, IconButton
from presentation.components.card import Card
from presentation.components.data_table import DataTable, configure_ttk_styles
from presentation.components.detail_panel import DetailPanel
from presentation.components.dialogs import (
    open_about_sheet,
    open_confirm_sheet,
    open_settings_sheet,
    open_shortcuts_sheet,
)
from presentation.components.progress_overlay import AnalysisProgressOverlay
from presentation.components.scroll_frame import ScrollFrame
from presentation.components.sheet import ModalSheet, SheetManager
from presentation.components.sidebar import Sidebar
from presentation.components.stat_card import StatCard
from presentation.components.toast import ToastManager
from presentation.components.tooltip import Tooltip

__all__ = [
    "AnalysisProgressOverlay",
    "Card",
    "DataTable",
    "DetailPanel",
    "HoverButton",
    "IconButton",
    "ModalSheet",
    "ScrollFrame",
    "SheetManager",
    "Sidebar",
    "StatCard",
    "ToastManager",
    "Tooltip",
    "configure_ttk_styles",
    "open_about_sheet",
    "open_confirm_sheet",
    "open_settings_sheet",
    "open_shortcuts_sheet",
]
