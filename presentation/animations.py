import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Single-ticker 60fps Tk animation engine with concurrency cap and resize awareness.

Owner: Talha
"""

from collections.abc import Callable
import time
import tkinter as tk
from typing import Any, Optional, Union

import config

FRAME_INTERVAL_MS: int = 16  # ~60 FPS
MAX_CONCURRENT_TWEENS: int = 12


class AppState:
    """Shared presentation runtime flags controlling resize freeze and animations."""

    resizing: bool = False


def linear(t: float) -> float:
    """Linear interpolation curve clamped to [0, 1]."""
    return max(0.0, min(1.0, t))


def ease_out_cubic(t: float) -> float:
    """Cubic ease-out curve for crisp deceleration."""
    t = max(0.0, min(1.0, t))
    return 1.0 - (1.0 - t) ** 3


def ease_in_out_cubic(t: float) -> float:
    """Symmetric cubic ease-in-out curve for smooth state transitions."""
    t = max(0.0, min(1.0, t))
    if t < 0.5:
        return 4.0 * (t ** 3)
    return 1.0 - ((-2.0 * t + 2.0) ** 3) / 2.0


def ease_out_back(t: float) -> float:
    """Overshoot ease-out curve for lively card entrances."""
    t = max(0.0, min(1.0, t))
    c1 = 1.70158
    c3 = c1 + 1.0
    return 1.0 + c3 * ((t - 1.0) ** 3) + c1 * ((t - 1.0) ** 2)


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    clean = hex_color.strip().lstrip("#")
    if len(clean) == 3:
        clean = "".join(ch * 2 for ch in clean)
    if len(clean) != 6:
        return (0, 0, 0)
    return (int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16))


def lerp_color(c1: str, c2: str, t: float) -> str:
    """Linearly interpolate between two '#RRGGBB' hex colors."""
    t = max(0.0, min(1.0, float(t)))
    r1, g1, b1 = _hex_to_rgb(c1)
    r2, g2, b2 = _hex_to_rgb(c2)
    r = round(r1 + (r2 - r1) * t)
    g = round(g1 + (g2 - g1) * t)
    b = round(b1 + (b2 - b1) * t)
    return f"#{r:02X}{g:02X}{b:02X}"


def _widget_alive(widget: Any) -> bool:
    try:
        return bool(widget is not None and widget.winfo_exists())
    except tk.TclError:
        return False


class AnimationHandle:
    """Cancellable handle representing a single tween registered with the shared Ticker."""

    def __init__(
        self,
        widget: tk.Misc,
        registry_key: tuple[int, str],
        on_step: Callable[[float], None],
        easing: Callable[[float], float],
        on_done: Optional[Callable[[], None]],
        duration_ns: int,
    ) -> None:
        self.widget = widget
        self.registry_key = registry_key
        self.on_step = on_step
        self.easing = easing
        self.on_done = on_done
        self.duration_ns = duration_ns
        self.start_ns = time.perf_counter_ns()
        self._cancelled = False
        self._finished = False

    @property
    def is_running(self) -> bool:
        return not self._cancelled and not self._finished

    def cancel(self) -> None:
        """Cancel this tween and remove it from the shared ticker."""
        if self._cancelled or self._finished:
            return
        self._cancelled = True
        _TICKER.remove(self.registry_key)

    def finish_immediately(self) -> None:
        """Jump this tween to t=1.0 and invoke on_done if widget still exists."""
        if self._cancelled or self._finished:
            return
        self._finished = True
        _TICKER.remove(self.registry_key)
        if _widget_alive(self.widget):
            try:
                self.on_step(1.0)
                if self.on_done is not None and _widget_alive(self.widget):
                    self.on_done()
            except tk.TclError:
                pass


class Ticker:
    """Single shared Tk after(16) loop driving all active tweens."""

    def __init__(self) -> None:
        self._tweens: dict[tuple[int, str], AnimationHandle] = {}
        self._after_id: Optional[str] = None
        self._host: Optional[tk.Misc] = None

    def _ensure_host(self, widget: tk.Misc) -> Optional[tk.Misc]:
        try:
            top = widget.winfo_toplevel()
            if _widget_alive(top):
                self._host = top
                return top
        except tk.TclError:
            pass
        if _widget_alive(self._host):
            return self._host
        return None

    def add(self, handle: AnimationHandle) -> None:
        existing = self._tweens.get(handle.registry_key)
        if existing is not None:
            existing._cancelled = True

        # Cap concurrent tweens at MAX_CONCURRENT_TWEENS: finish instantaneously beyond cap
        if len(self._tweens) >= MAX_CONCURRENT_TWEENS:
            handle.finish_immediately()
            return

        self._tweens[handle.registry_key] = handle
        try:
            handle.on_step(handle.easing(0.0))
        except tk.TclError:
            handle._cancelled = True
            self._tweens.pop(handle.registry_key, None)
            return

        self._schedule_tick(handle.widget)

    def remove(self, key: tuple[int, str]) -> None:
        self._tweens.pop(key, None)

    def cancel_widget(self, widget: tk.Misc, key: Optional[str] = None) -> None:
        wid = id(widget)
        if key is not None:
            h = self._tweens.pop((wid, key), None)
            if h is not None:
                h._cancelled = True
            return
        for k in [k for k in list(self._tweens.keys()) if k[0] == wid]:
            h = self._tweens.pop(k, None)
            if h is not None:
                h._cancelled = True

    def cancel_all(self) -> None:
        for h in list(self._tweens.values()):
            h._cancelled = True
        self._tweens.clear()
        if self._after_id is not None and _widget_alive(self._host):
            try:
                assert self._host is not None
                self._host.after_cancel(self._after_id)
            except tk.TclError:
                pass
        self._after_id = None

    def finish_all(self) -> None:
        for h in list(self._tweens.values()):
            h.finish_immediately()
        self._tweens.clear()

    def _schedule_tick(self, fallback_widget: Optional[tk.Misc] = None) -> None:
        if self._after_id is not None or not self._tweens:
            return
        host = self._ensure_host(fallback_widget) if fallback_widget is not None else self._host
        if not _widget_alive(host):
            return
        assert host is not None
        try:
            self._after_id = host.after(FRAME_INTERVAL_MS, self._tick)
        except tk.TclError:
            self._after_id = None

    def _tick(self) -> None:
        self._after_id = None
        if not self._tweens:
            return

        now_ns = time.perf_counter_ns()
        items = list(self._tweens.items())
        for reg_key, handle in items:
            if handle._cancelled or not _widget_alive(handle.widget):
                handle._cancelled = True
                self._tweens.pop(reg_key, None)
                continue

            if AppState.resizing or not config.ANIMATIONS_ENABLED:
                handle.finish_immediately()
                continue

            raw_t = min(1.0, (now_ns - handle.start_ns) / handle.duration_ns)
            eased_t = handle.easing(raw_t)
            try:
                handle.on_step(eased_t)
            except tk.TclError:
                handle._cancelled = True
                self._tweens.pop(reg_key, None)
                continue

            if raw_t >= 1.0:
                handle._finished = True
                self._tweens.pop(reg_key, None)
                if handle.on_done is not None and _widget_alive(handle.widget):
                    try:
                        handle.on_done()
                    except tk.TclError:
                        pass

        if self._tweens:
            any_widget = next(iter(self._tweens.values())).widget
            self._schedule_tick(any_widget)


_TICKER = Ticker()


def cancel_widget_animations(widget: tk.Misc, key: Optional[str] = None) -> None:
    """Cancel running animations associated with a widget."""
    _TICKER.cancel_widget(widget, key=key)


def cancel_all_animations() -> None:
    """Cancel all active animations and stop the shared Ticker (used on shutdown)."""
    _TICKER.cancel_all()


def finish_active_animations() -> None:
    """Immediately snap all currently active tweens to t=1.0 (e.g., on resize start)."""
    _TICKER.finish_all()


def animate(
    widget: tk.Misc,
    ms: int,
    on_step: Callable[[float], None],
    easing: Callable[[float], float] = ease_out_cubic,
    on_done: Optional[Callable[[], None]] = None,
    key: str = "default",
) -> AnimationHandle:
    """Register a tween with the single shared Ticker (~60fps).

    Immediately jumps to final state if animations are disabled, `ms <= 0`,
    `AppState.resizing` is True, or concurrent tweens exceed the cap.
    """
    reg_key = (id(widget), key)
    _TICKER.cancel_widget(widget, key=key)

    duration_ns = max(1, int(ms) * 1_000_000)
    handle = AnimationHandle(
        widget=widget,
        registry_key=reg_key,
        on_step=on_step,
        easing=easing,
        on_done=on_done,
        duration_ns=duration_ns,
    )

    if not _widget_alive(widget):
        handle._cancelled = True
        return handle

    if not config.ANIMATIONS_ENABLED or AppState.resizing or ms <= 0:
        handle.finish_immediately()
        return handle

    _TICKER.add(handle)
    return handle


def count_up(
    label: Any,
    target: Union[int, float],
    ms: int = 500,
    fmt: Union[str, Callable[[Union[int, float]], str]] = "{:,}",
    easing: Callable[[float], float] = ease_out_cubic,
    on_done: Optional[Callable[[], None]] = None,
    key: str = "count_up",
) -> AnimationHandle:
    """Animate a label's numeric text counting smoothly from 0 up to `target`."""
    is_int = isinstance(target, int)

    def _format_value(val: Union[int, float]) -> str:
        if callable(fmt):
            return fmt(val)
        return fmt.format(val)

    def _step(t: float) -> None:
        if not _widget_alive(label):
            return
        clamped_t = max(0.0, min(1.0, t))
        current: Union[int, float] = round(target * clamped_t) if is_int else (target * clamped_t)
        if clamped_t >= 1.0:
            current = target
        label.configure(text=_format_value(current))

    return animate(
        widget=label,
        ms=ms,
        on_step=_step,
        easing=easing,
        on_done=on_done,
        key=key,
    )
