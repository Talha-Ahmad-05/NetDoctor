"""Global configuration, path management, and logging setup for NetDoctor.

Owner: Shared (Haseeb, Wahid, Talha)
"""

import logging
import os
import pathlib
from typing import Dict, Final, Optional, Sequence
import warnings

# -----------------------------------------------------------------------------
# Base Directories (Pathlib anchored to this file's directory)
# -----------------------------------------------------------------------------
ROOT: Final[pathlib.Path] = pathlib.Path(__file__).resolve().parent
DATA_DIR: Final[pathlib.Path] = ROOT / "data"
CAPTURES_DIR: Final[pathlib.Path] = DATA_DIR / "captures"
MODELS_DIR: Final[pathlib.Path] = DATA_DIR / "models"
REPORTS_DIR: Final[pathlib.Path] = DATA_DIR / "reports"
EVAL_REPORTS_DIR: Final[pathlib.Path] = REPORTS_DIR / "evaluation"
DATASET_DIR: Final[pathlib.Path] = DATA_DIR / "dataset"
DATASET_SESSIONS_DIR: Final[pathlib.Path] = DATASET_DIR / "sessions"
DATASET_EXTERNAL_DIR: Final[pathlib.Path] = DATASET_DIR / "external_normal"
MODEL_PATH: Final[pathlib.Path] = MODELS_DIR / "isolation_forest.joblib"

ASSETS_DIR: Final[pathlib.Path] = ROOT / "assets"
ICONS_DIR: Final[pathlib.Path] = ASSETS_DIR / "icons"
IMAGES_DIR: Final[pathlib.Path] = ASSETS_DIR / "images"
FONTS_DIR: Final[pathlib.Path] = ASSETS_DIR / "fonts"

# -----------------------------------------------------------------------------
# Application Metadata
# -----------------------------------------------------------------------------
APP_NAME: Final[str] = "NetDoctor"
APP_VERSION: Final[str] = "0.1.0"
APP_DESCRIPTION: Final[str] = "Explainable AI-Assisted Network Traffic Analyzer"

# -----------------------------------------------------------------------------
# Execution & Analysis Parameters (runtime-adjustable via Settings)
# -----------------------------------------------------------------------------
USE_MOCK_DATA: bool = False
ANIMATIONS_ENABLED: bool = True
WINDOW_SECONDS: int = 5
MAX_PACKETS: Optional[int] = None
ANALYSIS_BATCH_SIZE: int = 500

# Flow & Window Aggregation Parameters
FLOW_IDLE_TIMEOUT_S: int = 120
FLOW_EVICT_EVERY_PACKETS: int = 10000
TCP_RETRANS_SEQ_WINDOW: int = 4096
DNS_MATCH_TIMEOUT_S: int = 5
MAX_FINDINGS: int = 200

# Deterministic Fault Detection Thresholds
FAULT_RETRANS_RATE: float = 0.05
FAULT_MIN_RETRANS: int = 5
FAULT_RTT_MS: float = 200.0
FAULT_DNS_MS: float = 300.0

# Dataset Generation, Labeling & ML Parameters
DATASET_SEED: int = 42
DATASET_SESSION_S: int = 180
DATASET_MAX_PACKETS_PER_SESSION: int = 60000
LABEL_MIN_OVERLAP_S: float = 2.0
ML_TARGET_FPR: float = 0.02
EXTERNAL_CHUNK_S: int = 120
MIN_EXTERNAL_CHUNK_WINDOWS: int = 6
REAL_WEIGHT: int = 3
ML_SHIFT_GUARD_FRACTION: float = 0.35
ML_MERGE_GAP_WINDOWS: int = 2
ML_MIN_CONSECUTIVE: int = 2
ML_STRONG_RATIO: float = 1.25

# Explainer Materiality Floors & Relative Deviation Thresholds
EXPLAINER_REL_MIN: float = 0.25
EXPLAINER_DECREASE_REL_MIN: float = 0.50
EXPLAINER_DECREASE_METRICS: Final[tuple[str, ...]] = ("throughput_bps", "packets", "flow_count")
EXPLAINER_ABS_FLOORS: Final[Dict[str, float]] = {
    "packets": 100.0,
    "flow_count": 10.0,
    "retrans_rate": 0.01,
    "avg_handshake_rtt_ms": 20.0,
    "avg_dns_response_ms": 20.0,
    "max_distinct_dst_ports": 5.0,
    "throughput_bps": 50000.0,
}

# Security Rule Parameters
PORT_SCAN_MIN_PORTS: int = 20
PORT_SCAN_WINDOW_S: int = 5
ARP_SPOOF_WINDOW_S: int = 60

# ACL Advisor Parameters
ACL_MIN_CONFIDENCE: float = 0.7
PROTECTED_HOSTS: Final[Sequence[str]] = (
    "192.168.1.1",    # Default Gateway
    "192.168.1.254",  # Secondary Gateway / Router
    "8.8.8.8",        # Public DNS (Google)
    "1.1.1.1",        # Public DNS (Cloudflare)
    "127.0.0.1",      # Local Loopback
)

# -----------------------------------------------------------------------------
# GUI Layout Settings
# -----------------------------------------------------------------------------
WINDOW_WIDTH: Final[int] = 1280
WINDOW_HEIGHT: Final[int] = 780
MIN_WINDOW_WIDTH: Final[int] = 1100
MIN_WINDOW_HEIGHT: Final[int] = 700

_LOGGING_CONFIGURED: bool = False


def ensure_dirs() -> None:
    """Create essential runtime directories if they do not exist.

    Ensures that capture uploads, saved ML models, generated HTML reports,
    and optional asset folders have their designated directories available.
    """
    for directory in (
        CAPTURES_DIR,
        MODELS_DIR,
        REPORTS_DIR,
        EVAL_REPORTS_DIR,
        DATASET_DIR,
        DATASET_SESSIONS_DIR,
        DATASET_EXTERNAL_DIR,
        ICONS_DIR,
        IMAGES_DIR,
        FONTS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)


def get_log_level() -> int:
    """Return configured console log level (ERROR by default, INFO when NETDOCTOR_VERBOSE=1)."""
    return logging.INFO if os.environ.get("NETDOCTOR_VERBOSE") == "1" else logging.ERROR


def configure_logging() -> None:
    """Configure quiet console logging and silence noisy third-party library warnings."""
    global _LOGGING_CONFIGURED
    level = get_log_level()

    # Silence non-critical warnings scoped strictly to matplotlib, customtkinter, PIL, scapy
    warnings.filterwarnings("ignore", module=r"^(matplotlib|customtkinter|PIL|scapy)(\..*)?$")

    for noisy_logger in ("scapy", "scapy.runtime", "matplotlib", "PIL", "customtkinter"):
        logging.getLogger(noisy_logger).setLevel(logging.ERROR)

    if not _LOGGING_CONFIGURED:
        _LOGGING_CONFIGURED = True
        try:
            from scapy.config import conf  # type: ignore[import-untyped]
            conf.verb = 0
        except Exception:
            pass

    for existing in logging.Logger.manager.loggerDict.values():
        if isinstance(existing, logging.Logger) and not existing.name.startswith(
            ("scapy", "matplotlib", "PIL", "customtkinter")
        ):
            existing.setLevel(level)


def get_logger(name: str) -> logging.Logger:
    """Configure and return a standardized logger instance.

    Args:
        name: Name of the subsystem or module requesting the logger.

    Returns:
        logging.Logger configured with standard format and level.
    """
    configure_logging()
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [%(name)s]: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(get_log_level())
    logger.propagate = False
    return logger


configure_logging()
