import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Browser-style navigation controller managing page history and forward stacks.

Owner: Talha
"""

from collections.abc import Callable, Sequence


DEFAULT_VALID_PAGES: tuple[str, ...] = (
    "welcome",
    "dashboard",
    "connections",
    "anomalies",
    "security",
    "acl",
    "reports",
    "model",
)


class NavigationController:
    """Single source of truth for active page transitions, history, and forward stacks."""

    def __init__(
        self,
        on_show: Callable[[str], None],
        initial_key: str = "welcome",
        valid_pages: Sequence[str] = DEFAULT_VALID_PAGES,
        max_history: int = 100,
    ) -> None:
        self._on_show = on_show
        self._valid_pages: tuple[str, ...] = tuple(valid_pages)
        self._max_history = max(1, int(max_history))
        self._current_key: str = initial_key if initial_key in self._valid_pages else self._valid_pages[0]
        self._history: list[str] = []
        self._forward: list[str] = []

    @property
    def current_key(self) -> str:
        """Currently active page key."""
        return self._current_key

    @property
    def history(self) -> list[str]:
        """Copy of the back-navigation history stack (oldest to newest)."""
        return list(self._history)

    @property
    def forward_stack(self) -> list[str]:
        """Copy of the forward-navigation stack."""
        return list(self._forward)

    def can_back(self) -> bool:
        """Return True if at least one previous page exists in history."""
        return len(self._history) > 0

    def can_forward(self) -> bool:
        """Return True if at least one forward page exists on the forward stack."""
        return len(self._forward) > 0

    def navigate(self, key: str) -> bool:
        """Transition to `key`, pushing history (without duplicate consecutive entries)."""
        if key not in self._valid_pages:
            return False
        if key == self._current_key:
            return False

        self._history.append(self._current_key)
        if len(self._history) > self._max_history:
            del self._history[:-self._max_history]
        self._forward.clear()
        self._current_key = key
        self._on_show(key)
        return True

    def back(self) -> bool:
        """Navigate back to the previous page in history, pushing current to forward."""
        if not self._history:
            return False
        target = self._history.pop()
        self._forward.append(self._current_key)
        self._current_key = target
        self._on_show(target)
        return True

    def forward(self) -> bool:
        """Navigate forward to the most recently backed-out page."""
        if not self._forward:
            return False
        target = self._forward.pop()
        self._history.append(self._current_key)
        self._current_key = target
        self._on_show(target)
        return True
