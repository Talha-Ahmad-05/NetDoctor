import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Service orchestration and application services layer for NetDoctor.

Owner: Shared (Haseeb, Wahid, Talha)
"""

from service.analysis_service import run_analysis
from service.report_service import export_html_report
from service.dataset_service import label_windows, load_training_dataset
from service.mock_data import build_mock_result

__all__ = [
    "run_analysis",
    "export_html_report",
    "label_windows",
    "load_training_dataset",
    "build_mock_result",
]
