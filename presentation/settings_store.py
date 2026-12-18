import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Persistent user preferences store (appearance, animations, recent captures, last folder).

Owner: Talha
"""

import json
import os
from typing import Any, Optional

import config

USER_SETTINGS_PATH: pathlib.Path = config.DATA_DIR / "user_settings.json"
VALID_APPEARANCE_MODES: tuple[str, ...] = ("Dark", "Light", "System")
MAX_RECENT_CAPTURES: int = 8

DEFAULT_SETTINGS: dict[str, Any] = {
    "appearance_mode": "Dark",
    "animations_enabled": True,
    "recent_captures": [],
    "last_pcap_dir": "",
}


def load_user_settings() -> dict[str, Any]:
    """Load persisted presentation settings from JSON with safe fallback defaults."""
    settings = dict(DEFAULT_SETTINGS)
    settings["recent_captures"] = []
    try:
        if USER_SETTINGS_PATH.is_file():
            raw = json.loads(USER_SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                mode = raw.get("appearance_mode")
                if isinstance(mode, str) and mode in VALID_APPEARANCE_MODES:
                    settings["appearance_mode"] = mode
                anim = raw.get("animations_enabled")
                if isinstance(anim, bool):
                    settings["animations_enabled"] = anim
                recent = raw.get("recent_captures")
                if isinstance(recent, list):
                    cleaned: list[str] = []
                    for item in recent:
                        if isinstance(item, str) and item.strip():
                            cleaned.append(item.strip())
                    settings["recent_captures"] = cleaned[:MAX_RECENT_CAPTURES]
                last_dir = raw.get("last_pcap_dir")
                if isinstance(last_dir, str):
                    settings["last_pcap_dir"] = last_dir
    except Exception:
        return {
            "appearance_mode": "Dark",
            "animations_enabled": True,
            "recent_captures": [],
            "last_pcap_dir": "",
        }
    return settings


def _write_settings(payload: dict[str, Any]) -> None:
    try:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        USER_SETTINGS_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception:
        pass


def save_user_settings(appearance_mode: str, animations_enabled: bool) -> None:
    """Persist user appearance mode and animations toggle while keeping capture history."""
    current = load_user_settings()
    current["appearance_mode"] = appearance_mode if appearance_mode in VALID_APPEARANCE_MODES else "Dark"
    current["animations_enabled"] = bool(animations_enabled)
    _write_settings(current)


def get_recent_captures() -> list[str]:
    """Return persisted list of up to 8 most recent PCAP file paths."""
    return list(load_user_settings().get("recent_captures", []))


def record_recent_capture(file_path: str) -> list[str]:
    """Prepend `file_path` to recent captures (max 8) and save parent folder as last_pcap_dir."""
    norm = os.path.normpath(str(file_path))
    current = load_user_settings()
    existing: list[str] = list(current.get("recent_captures", []))
    dedup = [p for p in existing if os.path.normcase(os.path.normpath(p)) != os.path.normcase(norm)]
    updated = [norm, *dedup][:MAX_RECENT_CAPTURES]
    current["recent_captures"] = updated
    parent = str(pathlib.Path(norm).parent)
    if parent:
        current["last_pcap_dir"] = parent
    _write_settings(current)
    return updated


def remove_recent_capture(file_path: str) -> list[str]:
    """Remove `file_path` from recent captures list and persist immediately."""
    norm = os.path.normcase(os.path.normpath(str(file_path)))
    current = load_user_settings()
    existing: list[str] = list(current.get("recent_captures", []))
    updated = [p for p in existing if os.path.normcase(os.path.normpath(p)) != norm]
    current["recent_captures"] = updated
    _write_settings(current)
    return updated


def get_last_pcap_dir() -> pathlib.Path:
    """Return remembered folder for PCAP selection, falling back to `config.CAPTURES_DIR`."""
    saved = str(load_user_settings().get("last_pcap_dir", "")).strip()
    if saved:
        p = pathlib.Path(saved)
        if p.is_dir():
            return p
    return config.CAPTURES_DIR


def set_last_pcap_dir(folder_path: str) -> None:
    """Persist the last folder used to open a PCAP capture."""
    current = load_user_settings()
    current["last_pcap_dir"] = str(folder_path)
    _write_settings(current)
