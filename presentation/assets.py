import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Runtime asset loader, procedural backgrounds (PIL+numpy), Icon.ico, and font matching.

Owner: Talha
"""

import platform
import re
import threading
import tkinter as tk
from typing import Callable, Optional
import customtkinter as ctk
import numpy as np
from PIL import Image, ImageDraw, ImageTk

import config
from presentation.theme import (
    DARK_PALETTE,
    LIGHT_PALETTE,
    current_mode,
    set_ui_font_family,
)

logger = config.get_logger(__name__)

EXPECTED_ICON_NAMES: tuple[str, ...] = (
    "dashboard",
    "connections",
    "anomalies",
    "security",
    "acl",
    "reports",
    "open_file",
    "settings",
    "search",
    "copy",
    "check",
    "warning",
    "info",
    "close",
    "menu",
    "folder",
    "play",
    "shield",
    "power",
)

OPTIONAL_EXTRA_ICONS: tuple[str, ...] = ("sun", "moon", "chevron_right", "home", "model", "capture")

EXPECTED_FONT_WEIGHTS: tuple[str, ...] = ("Regular", "Medium", "SemiBold", "Bold")
_WEIGHT_PATTERNS: dict[str, re.Pattern[str]] = {
    weight: re.compile(rf"inter.*{weight}.*\.ttf$", re.IGNORECASE)
    for weight in EXPECTED_FONT_WEIGHTS
}

_RAW_ICON_CACHE: dict[str, Image.Image] = {}
_CTK_IMAGE_CACHE: dict[tuple[str, str, str, tuple[int, int]], ctk.CTkImage] = {}
_LOGO_PIL_CACHE: Optional[Image.Image] = None
_LOGO_CTK_CACHE: dict[tuple[int, int], ctk.CTkImage] = {}
_FONTS_INITIALIZED: bool = False

# Procedural background cache & async worker sync
_BG_BASE_CACHE: dict[str, Image.Image] = {}
_BG_PIL_CACHE: dict[tuple[int, int, str], Image.Image] = {}
_BG_TK_CACHE: dict[tuple[int, int, str], ImageTk.PhotoImage] = {}
_BG_INFLIGHT: set[tuple[int, int, str]] = set()
_BG_LOCK = threading.Lock()
_BG_BASE_LOCK = threading.Lock()


def find_inter_font_files() -> dict[str, pathlib.Path]:
    """Discover matching Inter static TTF files in `assets/fonts/`.

    Matches `*Inter*(Regular|Medium|SemiBold|Bold)*.ttf`, ignores variable fonts
    containing `[` in the filename, and prefers `18pt` or `24pt` optical variants.
    """
    matched: dict[str, pathlib.Path] = {}
    if not config.FONTS_DIR.is_dir():
        return matched

    candidates = [
        p for p in config.FONTS_DIR.glob("*.ttf")
        if p.is_file() and "[" not in p.name
    ]

    for weight, pattern in _WEIGHT_PATTERNS.items():
        weight_matches = [p for p in candidates if pattern.search(p.name)]
        if not weight_matches:
            continue
        weight_matches.sort(
            key=lambda p: (
                0 if ("18pt" in p.name.lower() or "24pt" in p.name.lower()) else 1,
                len(p.name),
                p.name.lower(),
            )
        )
        matched[weight] = weight_matches[0]

    return matched


def init_fonts() -> str:
    """Attempt to register optional Inter static fonts via CTk FontManager on Windows."""
    global _FONTS_INITIALIZED
    if _FONTS_INITIALIZED:
        from presentation.theme import get_ui_font_family
        return get_ui_font_family()

    _FONTS_INITIALIZED = True
    fallback = "Helvetica Neue" if platform.system() == "Darwin" else "Segoe UI"

    if sys.platform.startswith("win"):
        loaded_any = False
        try:
            ctk.FontManager.init_font_manager()
            for font_path in find_inter_font_files().values():
                if ctk.FontManager.load_font(str(font_path)):
                    loaded_any = True
        except Exception as exc:
            logger.warning("FontManager load fallback triggered: %s", exc)
            loaded_any = False

        if loaded_any:
            set_ui_font_family("Inter")
            return "Inter"

    set_ui_font_family(fallback)
    return fallback


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    clean = hex_color.strip().lstrip("#")
    if len(clean) == 3:
        clean = "".join(c * 2 for c in clean)
    if len(clean) != 6:
        return (230, 237, 243)
    return (int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16))


def _tint_rgba(base_img: Image.Image, hex_color: str) -> Image.Image:
    r, g, b = _hex_to_rgb(hex_color)
    rgba = base_img.convert("RGBA")
    _, _, _, alpha = rgba.split()
    tinted = Image.new("RGBA", rgba.size, (r, g, b, 255))
    tinted.putalpha(alpha)
    return tinted


def _draw_fallback_icon(name: str) -> Image.Image:
    """Render a crisp 64x64 white monochrome RGBA icon using 2x supersampled PIL."""
    size = 128
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    white = (255, 255, 255, 255)
    w = 10

    if name == "dashboard":
        draw.rounded_rectangle([16, 16, 56, 56], radius=8, outline=white, width=w)
        draw.rounded_rectangle([72, 16, 112, 56], radius=8, outline=white, width=w)
        draw.rounded_rectangle([16, 72, 56, 112], radius=8, outline=white, width=w)
        draw.rounded_rectangle([72, 72, 112, 112], radius=8, outline=white, width=w)
    elif name == "connections":
        draw.ellipse([14, 48, 44, 78], outline=white, width=w)
        draw.ellipse([84, 18, 114, 48], outline=white, width=w)
        draw.ellipse([84, 80, 114, 110], outline=white, width=w)
        draw.line([42, 58, 86, 36], fill=white, width=w)
        draw.line([42, 68, 86, 92], fill=white, width=w)
    elif name == "anomalies":
        draw.line([14, 88, 36, 88, 50, 32, 68, 102, 86, 54, 100, 74, 116, 74], fill=white, width=w, joint="curve")
    elif name in ("security", "shield"):
        poly = [(64, 14), (108, 30), (104, 74), (64, 114), (24, 74), (20, 30)]
        draw.polygon(poly, outline=white, width=w)
        if name == "security":
            draw.line([64, 42, 64, 68], fill=white, width=w)
            draw.ellipse([58, 78, 70, 90], fill=white)
        else:
            draw.line([46, 66, 60, 80, 86, 48], fill=white, width=w, joint="curve")
    elif name == "acl":
        draw.rounded_rectangle([24, 52, 104, 110], radius=12, outline=white, width=w)
        draw.arc([38, 18, 90, 76], start=180, end=360, fill=white, width=w)
        draw.line([38, 46, 38, 56], fill=white, width=w)
        draw.line([90, 46, 90, 56], fill=white, width=w)
        draw.ellipse([57, 74, 71, 88], fill=white)
    elif name == "reports":
        draw.rounded_rectangle([24, 14, 104, 114], radius=10, outline=white, width=w)
        draw.line([42, 44, 86, 44], fill=white, width=w)
        draw.line([42, 68, 86, 68], fill=white, width=w)
        draw.line([42, 92, 70, 92], fill=white, width=w)
    elif name in ("open_file", "folder"):
        draw.polygon([(16, 26), (52, 26), (64, 40), (112, 40), (112, 102), (16, 102)], outline=white, width=w)
    elif name == "settings":
        draw.ellipse([42, 42, 86, 86], outline=white, width=w)
        draw.ellipse([20, 20, 108, 108], outline=white, width=w)
    elif name == "search":
        draw.ellipse([20, 20, 86, 86], outline=white, width=w)
        draw.line([78, 78, 110, 110], fill=white, width=w + 2)
    elif name == "copy":
        draw.rounded_rectangle([40, 40, 108, 112], radius=8, outline=white, width=w)
        draw.line([24, 86, 24, 24, 86, 24], fill=white, width=w, joint="curve")
    elif name == "check":
        draw.line([24, 68, 52, 96, 106, 34], fill=white, width=w + 2, joint="curve")
    elif name == "warning":
        draw.polygon([(64, 16), (114, 106), (14, 106)], outline=white, width=w)
        draw.line([64, 46, 64, 74], fill=white, width=w)
        draw.ellipse([58, 84, 70, 96], fill=white)
    elif name == "info":
        draw.ellipse([16, 16, 112, 112], outline=white, width=w)
        draw.line([64, 54, 64, 90], fill=white, width=w)
        draw.ellipse([58, 34, 70, 46], fill=white)
    elif name == "close":
        draw.line([28, 28, 100, 100], fill=white, width=w + 2)
        draw.line([100, 28, 28, 100], fill=white, width=w + 2)
    elif name == "menu":
        draw.line([20, 34, 108, 34], fill=white, width=w)
        draw.line([20, 64, 108, 64], fill=white, width=w)
        draw.line([20, 94, 108, 94], fill=white, width=w)
    elif name == "play":
        draw.polygon([(34, 22), (104, 64), (34, 106)], outline=white, fill=white, width=4)
    elif name == "power":
        draw.arc([24, 26, 104, 106], start=130, end=50, fill=white, width=w)
        draw.line([64, 16, 64, 58], fill=white, width=w)
    elif name == "sun":
        draw.ellipse([42, 42, 86, 86], outline=white, width=w)
        for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0), (-0.7, -0.7), (0.7, -0.7), (-0.7, 0.7), (0.7, 0.7)):
            draw.line([64 + dx * 34, 64 + dy * 34, 64 + dx * 48, 64 + dy * 48], fill=white, width=w - 2)
    elif name == "moon":
        draw.arc([24, 22, 104, 102], start=40, end=310, fill=white, width=w)
        draw.arc([42, 18, 114, 90], start=85, end=275, fill=white, width=w)
    elif name == "chevron_right":
        draw.line([48, 28, 84, 64, 48, 100], fill=white, width=w, joint="curve")
    elif name == "home":
        draw.polygon([(18, 62), (64, 22), (110, 62)], outline=white, width=w)
        draw.line([30, 56, 30, 108, 98, 108, 98, 56], fill=white, width=w, joint="curve")
        draw.rectangle([52, 76, 76, 108], outline=white, width=w - 2)
    elif name == "model":
        # Stylized brain / decision-node icon
        draw.ellipse([20, 48, 46, 74], outline=white, width=w - 2)
        draw.ellipse([82, 20, 108, 46], outline=white, width=w - 2)
        draw.ellipse([82, 78, 108, 104], outline=white, width=w - 2)
        draw.line([44, 56, 84, 34], fill=white, width=w - 2)
        draw.line([44, 66, 84, 90], fill=white, width=w - 2)
        draw.line([95, 46, 95, 78], fill=white, width=w - 2)
    elif name == "capture":
        # Stylized wireless broadcast / live packet sniffer icon
        draw.ellipse([54, 54, 74, 74], fill=white)
        draw.arc([34, 34, 94, 94], start=215, end=325, fill=white, width=w - 2)
        draw.arc([34, 34, 94, 94], start=35, end=145, fill=white, width=w - 2)
        draw.arc([16, 16, 112, 112], start=215, end=325, fill=white, width=w - 2)
        draw.arc([16, 16, 112, 112], start=35, end=145, fill=white, width=w - 2)
        draw.line([64, 72, 64, 108], fill=white, width=w - 2)
    else:
        draw.ellipse([24, 24, 104, 104], outline=white, width=w)

    return img.resize((64, 64), Image.Resampling.LANCZOS)


def _get_raw_icon(name: str) -> Image.Image:
    if name in _RAW_ICON_CACHE:
        return _RAW_ICON_CACHE[name]

    icon_path = config.ICONS_DIR / f"{name}.png"
    if icon_path.is_file():
        try:
            with Image.open(icon_path) as loaded:
                img = loaded.convert("RGBA")
                _RAW_ICON_CACHE[name] = img
                return img
        except Exception as exc:
            logger.warning("Failed to load icon '%s', using fallback: %s", icon_path, exc)

    img = _draw_fallback_icon(name)
    _RAW_ICON_CACHE[name] = img
    return img


def get_icon(
    name: str,
    color_token: str = "text",
    size: tuple[int, int] = (18, 18),
) -> ctk.CTkImage:
    """Return a cached dual-theme CTkImage tinted for both Light and Dark modes."""
    if color_token in DARK_PALETTE and color_token in LIGHT_PALETTE:
        light_hex = LIGHT_PALETTE[color_token]
        dark_hex = DARK_PALETTE[color_token]
    elif isinstance(color_token, (tuple, list)) and len(color_token) == 2:
        light_hex, dark_hex = str(color_token[0]), str(color_token[1])
    else:
        light_hex = dark_hex = str(color_token)

    cache_key = (name, light_hex.upper(), dark_hex.upper(), size)
    if cache_key in _CTK_IMAGE_CACHE:
        return _CTK_IMAGE_CACHE[cache_key]

    raw = _get_raw_icon(name)
    light_img = _tint_rgba(raw, light_hex)
    dark_img = _tint_rgba(raw, dark_hex)
    ctk_img = ctk.CTkImage(light_image=light_img, dark_image=dark_img, size=size)
    _CTK_IMAGE_CACHE[cache_key] = ctk_img
    return ctk_img


def _draw_fallback_logo() -> Image.Image:
    """Render a NetDoctor shield + pulse waveform logo via PIL."""
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    accent_rgb = _hex_to_rgb(DARK_PALETTE["accent"])
    violet_rgb = _hex_to_rgb(DARK_PALETTE["violet"])
    surface_rgb = _hex_to_rgb(DARK_PALETTE["surface"])
    text_rgb = _hex_to_rgb(DARK_PALETTE["text"])

    outer_poly = [(128, 16), (226, 54), (214, 154), (128, 240), (42, 154), (30, 54)]
    draw.polygon(outer_poly, fill=(*surface_rgb, 255), outline=(*accent_rgb, 255), width=10)

    inner_poly = [(128, 36), (206, 66), (196, 146), (128, 218), (60, 146), (50, 66)]
    draw.polygon(inner_poly, outline=(*violet_rgb, 180), width=4)

    pulse_pts = [(54, 134), (86, 134), (104, 82), (126, 174), (150, 102), (168, 134), (202, 134)]
    draw.line(pulse_pts, fill=(*accent_rgb, 255), width=10, joint="curve")

    for x, y in ((104, 82), (126, 174), (150, 102)):
        draw.ellipse([x - 7, y - 7, x + 7, y + 7], fill=(*text_rgb, 255))

    return img


def get_logo_pil() -> Image.Image:
    global _LOGO_PIL_CACHE
    if _LOGO_PIL_CACHE is not None:
        return _LOGO_PIL_CACHE

    logo_path = config.IMAGES_DIR / "logo.png"
    if logo_path.is_file():
        try:
            with Image.open(logo_path) as loaded:
                _LOGO_PIL_CACHE = loaded.convert("RGBA")
                return _LOGO_PIL_CACHE
        except Exception as exc:
            logger.warning("Failed to load logo.png, using fallback: %s", exc)

    _LOGO_PIL_CACHE = _draw_fallback_logo()
    return _LOGO_PIL_CACHE


def get_logo(size: tuple[int, int] = (48, 48)) -> ctk.CTkImage:
    if size in _LOGO_CTK_CACHE:
        return _LOGO_CTK_CACHE[size]
    pil_logo = get_logo_pil()
    ctk_img = ctk.CTkImage(light_image=pil_logo, dark_image=pil_logo, size=size)
    _LOGO_CTK_CACHE[size] = ctk_img
    return ctk_img


def ensure_app_ico() -> Optional[pathlib.Path]:
    """Ensure `assets/icons/Icon.ico` exists, generating a multi-size shield+pulse ICO if missing."""
    ico_path = config.ICONS_DIR / "Icon.ico"
    if ico_path.is_file():
        return ico_path
    try:
        config.ICONS_DIR.mkdir(parents=True, exist_ok=True)
        logo = get_logo_pil()
        logo.save(
            ico_path,
            format="ICO",
            sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
        return ico_path
    except Exception as exc:
        logger.warning("Failed to generate Icon.ico: %s", exc)
        return None


# -----------------------------------------------------------------------------
# Procedural Background Generator (1920x1080 cached PNG + 160px bucket cache)
# -----------------------------------------------------------------------------
def _generate_background_1080p(mode: str) -> Image.Image:
    """Render a 1920x1080 gradient + radial glow + spark particle background via PIL + numpy."""
    width, height = 1920, 1080
    palette = LIGHT_PALETTE if mode == "Light" else DARK_PALETTE

    top_rgb = np.array(_hex_to_rgb(palette["bg_grad_top"]), dtype=np.float32)
    bot_rgb = np.array(_hex_to_rgb(palette["bg_grad_bot"]), dtype=np.float32)
    accent_rgb = np.array(_hex_to_rgb(palette["accent"]), dtype=np.float32)
    violet_rgb = np.array(_hex_to_rgb(palette["violet"]), dtype=np.float32)
    spark_a_rgb = np.array(_hex_to_rgb(palette["bg_spark"]), dtype=np.float32)
    spark_b_rgb = np.array(_hex_to_rgb(palette["bg_spark_alt"]), dtype=np.float32)

    # Vertical gradient
    y_grad = np.linspace(0.0, 1.0, height, dtype=np.float32)[:, None, None]
    canvas = top_rgb[None, None, :] * (1.0 - y_grad) + bot_rgb[None, None, :] * y_grad
    canvas = np.broadcast_to(canvas, (height, width, 3)).copy()

    # Coordinate grids (downsampled 4x for fast smooth radial glows, then upsampled)
    gw, gh = 480, 270
    gx = np.linspace(0.0, 1.0, gw, dtype=np.float32)[None, :]
    gy = np.linspace(0.0, 1.0, gh, dtype=np.float32)[:, None]

    glow1 = np.exp(-(((gx - 0.22) ** 2) / 0.10 + ((gy - 0.18) ** 2) / 0.16))
    glow2 = np.exp(-(((gx - 0.78) ** 2) / 0.12 + ((gy - 0.76) ** 2) / 0.18))

    if mode == "Light":
        alpha1, alpha2 = 0.08, 0.04
    else:
        alpha1, alpha2 = 0.15, 0.12

    glow_layer = np.zeros((gh, gw, 3), dtype=np.float32)
    glow_layer += glow1[:, :, None] * alpha1 * accent_rgb[None, None, :]
    glow_layer += glow2[:, :, None] * alpha2 * violet_rgb[None, None, :]

    glow_img = Image.fromarray(np.clip(glow_layer, 0, 255).astype(np.uint8), mode="RGB").resize(
        (width, height), Image.Resampling.BILINEAR
    )
    canvas = np.clip(canvas + np.asarray(glow_img, dtype=np.float32), 0, 255)

    # ~60 tiny glowing "spark" particles
    rng = np.random.default_rng(42 if mode == "Dark" else 108)
    spark_count = 60
    sx = rng.integers(32, width - 32, size=spark_count)
    sy = rng.integers(24, height - 24, size=spark_count)
    sr = rng.uniform(1.4, 3.2, size=spark_count)
    sa = rng.uniform(0.35, 0.85, size=spark_count) if mode == "Dark" else rng.uniform(0.16, 0.36, size=spark_count)

    # Paint sparks cleanly into local patches
    for idx in range(spark_count):
        cx, cy = int(sx[idx]), int(sy[idx])
        radius = float(sr[idx])
        halo_r = int(radius * 4.5) + 2
        x0, x1 = max(0, cx - halo_r), min(width, cx + halo_r + 1)
        y0, y1 = max(0, cy - halo_r), min(height, cy + halo_r + 1)
        px = np.arange(x0, x1, dtype=np.float32)[None, :] - cx
        py = np.arange(y0, y1, dtype=np.float32)[:, None] - cy
        d2 = (px * px + py * py) / (radius * radius * 2.2)
        intensity = np.exp(-d2) * float(sa[idx])
        col = spark_a_rgb if (idx % 3 != 0) else spark_b_rgb
        patch = canvas[y0:y1, x0:x1]
        if mode == "Light":
            canvas[y0:y1, x0:x1] = patch * (1.0 - intensity[:, :, None] * 0.5) + col * (intensity[:, :, None] * 0.5)
        else:
            canvas[y0:y1, x0:x1] = np.clip(patch + col * intensity[:, :, None], 0, 255)

    return Image.fromarray(np.clip(canvas, 0, 255).astype(np.uint8), mode="RGB")


def _load_or_generate_base_bg(mode: str) -> Image.Image:
    with _BG_BASE_LOCK:
        if mode in _BG_BASE_CACHE:
            return _BG_BASE_CACHE[mode]

        filename = "bg_light.png" if mode == "Light" else "bg_dark.png"
        bg_path = config.IMAGES_DIR / filename

        if bg_path.is_file():
            try:
                with Image.open(bg_path) as loaded:
                    base = loaded.convert("RGB")
                    _BG_BASE_CACHE[mode] = base
                    return base
            except Exception as exc:
                logger.warning("Failed to load %s, regenerating: %s", bg_path, exc)

        base = _generate_background_1080p(mode)
        try:
            config.IMAGES_DIR.mkdir(parents=True, exist_ok=True)
            tmp_path = config.IMAGES_DIR / f".{filename}.tmp"
            base.save(tmp_path, format="PNG")
            tmp_path.replace(bg_path)
        except Exception as exc:
            logger.warning("Could not cache %s: %s", bg_path, exc)

        _BG_BASE_CACHE[mode] = base
        return base


def _cover_resize(img: Image.Image, target_w: int, target_h: int) -> Image.Image:
    """Resize `img` using cover-crop to fill `(target_w, target_h)` cleanly."""
    src_w, src_h = img.size
    scale = max(target_w / src_w, target_h / src_h)
    new_w = max(target_w, int(round(src_w * scale)))
    new_h = max(target_h, int(round(src_h * scale)))
    resized = img.resize((new_w, new_h), Image.Resampling.BILINEAR)
    left = max(0, (new_w - target_w) // 2)
    top = max(0, (new_h - target_h) // 2)
    return resized.crop((left, top, left + target_w, top + target_h))


def bucket_size(size: tuple[int, int]) -> tuple[int, int]:
    """Round `(w, h)` up to 160px size buckets to prevent repeated background resizes."""
    w, h = max(160, int(size[0])), max(160, int(size[1]))
    bw = min(2560, ((w + 159) // 160) * 160)
    bh = min(1600, ((h + 159) // 160) * 160)
    return (bw, bh)


def get_background(
    size: tuple[int, int],
    mode: Optional[str] = None,
    host: Optional[tk.Misc] = None,
    on_ready: Optional[Callable[[ImageTk.PhotoImage], None]] = None,
) -> Optional[ImageTk.PhotoImage]:
    """Return a bucket-cached PhotoImage background or generate/resize off the UI thread.

    Returns immediately if cached; otherwise returns None (caller shows flat bg color)
    and polls on the UI thread via `host.after(...)` until ready without calling Tk from worker threads.
    """
    resolved_mode = mode if mode in ("Light", "Dark") else current_mode()
    bw, bh = bucket_size(size)
    cache_key = (bw, bh, resolved_mode)

    cached_tk = _BG_TK_CACHE.get(cache_key)
    if cached_tk is not None:
        return cached_tk

    with _BG_LOCK:
        cached_pil = _BG_PIL_CACHE.get(cache_key)
    if cached_pil is not None:
        photo = ImageTk.PhotoImage(cached_pil)
        _BG_TK_CACHE[cache_key] = photo
        return photo

    if on_ready is None or host is None:
        return None

    should_spawn = False
    with _BG_LOCK:
        if cache_key not in _BG_PIL_CACHE and cache_key not in _BG_INFLIGHT:
            _BG_INFLIGHT.add(cache_key)
            should_spawn = True

    if should_spawn:
        def _worker() -> None:
            try:
                base = _load_or_generate_base_bg(resolved_mode)
                cropped = _cover_resize(base, bw, bh)
                with _BG_LOCK:
                    _BG_PIL_CACHE[cache_key] = cropped
            except Exception as exc:
                logger.warning("Background worker failed: %s", exc)
            finally:
                with _BG_LOCK:
                    _BG_INFLIGHT.discard(cache_key)

        threading.Thread(target=_worker, daemon=True, name=f"BgGen-{resolved_mode}").start()

    def _poll_ready(attempts: int = 0) -> None:
        try:
            if not host.winfo_exists():
                return
        except tk.TclError:
            return

        tk_hit = _BG_TK_CACHE.get(cache_key)
        if tk_hit is not None:
            try:
                on_ready(tk_hit)
            except tk.TclError:
                pass
            return

        with _BG_LOCK:
            pil_hit = _BG_PIL_CACHE.get(cache_key)
            still_running = cache_key in _BG_INFLIGHT

        if pil_hit is not None:
            try:
                photo = _BG_TK_CACHE.get(cache_key)
                if photo is None:
                    photo = ImageTk.PhotoImage(pil_hit)
                    _BG_TK_CACHE[cache_key] = photo
                on_ready(photo)
            except tk.TclError:
                pass
            return

        if still_running and attempts < 180:
            try:
                host.after(35, lambda: _poll_ready(attempts + 1))
            except tk.TclError:
                pass

    try:
        if host.winfo_exists():
            host.after(35, _poll_ready)
    except tk.TclError:
        pass
    return None


def list_missing_assets() -> list[dict[str, str]]:
    """Return metadata for optional asset files not yet present on disk."""
    missing: list[dict[str, str]] = []
    for name in EXPECTED_ICON_NAMES:
        p = config.ICONS_DIR / f"{name}.png"
        if not p.is_file():
            missing.append({
                "kind": "icon",
                "filename": f"{name}.png",
                "spec": "64x64 transparent white monochrome PNG",
                "path": str(p),
            })
    for extra in OPTIONAL_EXTRA_ICONS:
        p = config.ICONS_DIR / f"{extra}.png"
        if not p.is_file():
            missing.append({
                "kind": "icon (optional extra)",
                "filename": f"{extra}.png",
                "spec": "64x64 transparent white monochrome PNG",
                "path": str(p),
            })
    logo_p = config.IMAGES_DIR / "logo.png"
    if not logo_p.is_file():
        missing.append({
            "kind": "image",
            "filename": "logo.png",
            "spec": "512x512 transparent PNG",
            "path": str(logo_p),
        })
    found_fonts = find_inter_font_files()
    for weight in EXPECTED_FONT_WEIGHTS:
        if weight not in found_fonts:
            fname = f"Inter-{weight}.ttf"
            missing.append({
                "kind": "font",
                "filename": fname,
                "spec": "Static TrueType font (.ttf, non-variable)",
                "path": str(config.FONTS_DIR / fname),
            })
    return missing
