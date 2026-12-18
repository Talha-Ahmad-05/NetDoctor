import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Live packet capture service streaming packets directly to PCAP via Scapy.

Owner: Talha
"""

from dataclasses import dataclass
import errno as errno_mod
import threading
import time
from typing import Any, Callable, Optional

from scapy.all import PcapWriter, conf, get_if_list, sniff  # type: ignore[attr-defined]
from scapy.error import Scapy_Exception

import config
from engine.exceptions import NetDoctorError

logger = config.get_logger(__name__)

ALLOWED_CAPTURE_DURATIONS: tuple[int, ...] = (10, 30, 60)


class CaptureError(NetDoctorError):
    """Structured live capture failure carrying a user-friendly title and recovery hint."""

    def __init__(self, code: str, title: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.title = title
        self.message = message
        self.hint = hint


class MissingNpcapError(CaptureError):
    """Raised when Npcap / WinPcap / libpcap live capture provider is unavailable."""

    def __init__(self, message: str = "Packet capture driver (Npcap / libpcap) is missing or disabled.") -> None:
        super().__init__(
            code="npcap_missing",
            title="Packet Capture Driver Missing",
            message=message,
            hint=(
                "Install Npcap from npcap.com with 'WinPcap API-compatible Mode' enabled, "
                "then restart NetDoctor."
            )
            if sys.platform.startswith("win")
            else "Ensure libpcap is installed on your system and restart NetDoctor.",
        )


class CapturePermissionError(CaptureError):
    """Raised when the current user lacks privileges to sniff raw packets."""

    def __init__(self, message: str = "Permission denied while opening live network interface.") -> None:
        super().__init__(
            code="permission_denied",
            title="Administrator Permissions Required",
            message=message,
            hint=(
                "Run VS Code as administrator (or launch NetDoctor elevated) to capture live traffic."
                if sys.platform.startswith("win")
                else "Grant BPF device / capture permissions (e.g. ChmodBPF or sudo) and retry."
            ),
        )


class UnavailableInterfaceError(CaptureError):
    """Raised when the requested network interface cannot be opened or is offline."""

    def __init__(
        self,
        interface_id: str,
        message: str = "The selected network interface is unavailable or disconnected.",
    ) -> None:
        super().__init__(
            code="interface_unavailable",
            title="Interface Unavailable",
            message=f"{message} ({interface_id})" if interface_id else message,
            hint="Select another active adapter from the interface dropdown and verify your network connection.",
        )


class EmptyLiveCaptureError(CaptureError):
    """Raised when live capture completes with zero captured packets."""

    def __init__(self, duration_s: int) -> None:
        super().__init__(
            code="empty_capture",
            title="Empty Live Capture",
            message=f"No packets were observed during the {duration_s}s capture window.",
            hint="Verify traffic is flowing through the chosen adapter or try a longer duration (30s / 60s).",
        )


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    """Descriptor for an available Scapy live capture interface."""

    id: str
    name: str
    description: str
    ip: str
    display_label: str


def is_npcap_available() -> bool:
    """Return True when Scapy reports an active libpcap/Npcap live capture provider."""
    if sys.platform.startswith("win"):
        if not bool(getattr(conf, "use_pcap", False)):
            return False
    try:
        ifaces = get_if_list()
    except Exception as exc:
        msg = str(exc).lower()
        if any(tok in msg for tok in ("npcap", "winpcap", "wpcap", "libpcap", "provider")):
            return False
        raise
    if sys.platform.startswith("win") and not ifaces:
        return False
    return True


def _ellipsize(text: str, max_len: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= max_len:
        return clean
    return clean[: max(4, max_len - 3)].rstrip() + "..."


def _resolve_iface_meta(raw_id: str) -> tuple[str, str, str]:
    """Resolve friendly (name, description, ip) for a raw interface ID via conf.ifaces."""
    iface_obj = None
    try:
        iface_obj = conf.ifaces.get(raw_id)
        if iface_obj is None:
            for candidate in conf.ifaces.values():
                if raw_id in (
                    getattr(candidate, "network_name", None),
                    getattr(candidate, "name", None),
                    getattr(candidate, "description", None),
                ):
                    iface_obj = candidate
                    break
    except Exception:
        iface_obj = None

    if iface_obj is None:
        return raw_id, "", ""

    name = str(getattr(iface_obj, "name", "") or getattr(iface_obj, "description", "") or raw_id).strip()
    desc = str(getattr(iface_obj, "description", "") or "").strip()
    ip = str(getattr(iface_obj, "ip", "") or "").strip()
    if ip in ("0.0.0.0", "None"):
        ip = ""
    return name, desc, ip


def _interface_sort_key(item: tuple[str, str, str, str]) -> tuple[int, int, str]:
    raw_id, name, desc, ip = item
    low_name = f"{name} {desc}".lower()
    is_loopback = "loopback" in low_name or ip == "127.0.0.1"
    is_virtual = any(tok in low_name for tok in ("wan miniport", "wi-fi direct", "virtual", "bluetooth", "vmware", "virtualbox"))
    has_routable_ip = bool(ip and not ip.startswith("169.254.") and not is_loopback)

    if has_routable_ip and not is_virtual:
        tier = 0
    elif has_routable_ip:
        tier = 1
    elif bool(ip) and not is_loopback:
        tier = 2
    elif not is_virtual and not is_loopback:
        tier = 3
    elif is_loopback:
        tier = 4
    else:
        tier = 5
    return (tier, len(name), name.lower() + raw_id.lower())


def list_interfaces() -> list[CaptureInterface]:
    """Return capture interfaces ordered with active adapters first and friendly Windows names.

    Raises:
        MissingNpcapError: If Npcap / libpcap provider is unavailable.
        UnavailableInterfaceError: If zero interfaces are returned by Scapy.
    """
    if not is_npcap_available():
        raise MissingNpcapError()

    try:
        raw_ids = list(get_if_list())
    except Exception as exc:
        raise classify_capture_exception(exc, "") from exc

    if not raw_ids:
        raise UnavailableInterfaceError("", "No network interfaces were discovered on this host.")

    resolved: list[tuple[str, str, str, str]] = []
    for raw_id in raw_ids:
        name, desc, ip = _resolve_iface_meta(str(raw_id))
        resolved.append((str(raw_id), name, desc, ip))

    resolved.sort(key=_interface_sort_key)

    interfaces: list[CaptureInterface] = []
    seen_labels: dict[str, int] = {}
    for raw_id, name, desc, ip in resolved:
        parts = [_ellipsize(name, 26)]
        if desc and desc.lower() != name.lower():
            parts.append(_ellipsize(desc, 30))
        base_label = " — ".join(parts)
        if ip:
            base_label = f"{base_label} ({ip})"

        count = seen_labels.get(base_label, 0) + 1
        seen_labels[base_label] = count
        display = base_label if count == 1 else f"{base_label} #{count}"

        interfaces.append(
            CaptureInterface(
                id=raw_id,
                name=name,
                description=desc,
                ip=ip,
                display_label=display,
            )
        )

    return interfaces


def classify_capture_exception(exc: Exception, interface_id: str) -> CaptureError:
    """Map low-level Scapy / OS capture exceptions into friendly CaptureError subclasses."""
    if isinstance(exc, CaptureError):
        return exc

    msg = str(exc).strip()
    low = msg.lower()

    npcap_tokens = (
        "npcap",
        "winpcap",
        "wpcap",
        "no libpcap",
        "libpcap provider",
        "pcap is not available",
        "sniffer is not available",
        "layer 2 is not available",
        "packetgetadapternames",
    )
    if any(tok in low for tok in npcap_tokens):
        return MissingNpcapError(msg or "Packet capture driver (Npcap / libpcap) is unavailable.")

    perm_errno = getattr(exc, "errno", None) in (errno_mod.EACCES, errno_mod.EPERM)
    win_err = getattr(exc, "winerror", None) == 5
    perm_tokens = (
        "permission",
        "access is denied",
        "operation not permitted",
        "administrator",
        "privileges",
        "not permitted",
        "/dev/bpf",
        "bpf",
    )
    if isinstance(exc, PermissionError) or perm_errno or win_err or any(tok in low for tok in perm_tokens):
        return CapturePermissionError(msg or "Permission denied while opening the capture adapter.")

    iface_tokens = (
        "no such device",
        "not found",
        "does not exist",
        "unknown interface",
        "invalid interface",
        "error opening adapter",
        "cannot open",
        "interface is down",
        "network is down",
        "no interface",
        "adapter",
    )
    if any(tok in low for tok in iface_tokens):
        return UnavailableInterfaceError(interface_id, msg or "Selected network interface could not be opened.")

    if sys.platform.startswith("win") and not is_npcap_available():
        return MissingNpcapError(msg or "Npcap driver is not active on this Windows host.")

    if isinstance(exc, (Scapy_Exception, OSError)):
        return UnavailableInterfaceError(interface_id, msg or "Failed to open capture interface.")

    return CaptureError(
        code="capture_failed",
        title="Live Capture Failed",
        message=msg or "An unexpected error occurred during live packet capture.",
        hint="Verify your network interface selection and capture permissions, then try again.",
    )


def _now() -> float:
    return time.monotonic()


def build_live_capture_path() -> pathlib.Path:
    """Return a timestamped `.pcap` destination inside `config.CAPTURES_DIR`."""
    config.ensure_dirs()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    return config.CAPTURES_DIR / f"live_{stamp}.pcap"


def capture_live(
    interface_id: str,
    duration_s: int,
    stop_event: Optional[threading.Event] = None,
    progress_cb: Optional[Callable[[int, float], None]] = None,
    out_path: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Sniff live packets from `interface_id` for `duration_s` seconds and stream to PCAP.

    Args:
        interface_id: Scapy interface identifier (from `CaptureInterface.id`).
        duration_s: Capture window length in seconds (clamped >= 1).
        stop_event: Threading event honoured every <= 1 second via `sniff(..., timeout=1)`.
        progress_cb: Optional callback invoked with `(packets_captured, seconds_remaining)`.
        out_path: Optional explicit output PCAP path (defaults to `live_<YYYYMMDD_HHMMSS>.pcap`).

    Returns:
        Path to the saved non-empty PCAP file, or None if cancelled via `stop_event`.

    Raises:
        MissingNpcapError: When Npcap / libpcap capture provider is missing.
        CapturePermissionError: When sniffing requires administrator / elevated rights.
        UnavailableInterfaceError: When the chosen interface does not exist or fails to open.
        EmptyLiveCaptureError: When capture completes normally with zero packets.
    """
    if not interface_id:
        raise UnavailableInterfaceError("", "No network interface was selected.")

    if not is_npcap_available():
        raise MissingNpcapError()

    try:
        available = set(str(i) for i in get_if_list())
    except Exception as exc:
        raise classify_capture_exception(exc, interface_id) from exc

    # Verify requested adapter against live interface list (or friendly conf.ifaces match)
    if available and interface_id not in available:
        try:
            iface_entry = conf.ifaces.get(interface_id)
            net_name = getattr(iface_entry, "network_name", None) if iface_entry is not None else None
        except Exception:
            net_name = None
        if not net_name or str(net_name) not in available:
            raise UnavailableInterfaceError(interface_id, "Selected interface is not present.")

    ev = stop_event or threading.Event()
    dur = max(1, int(duration_s))
    target_path = pathlib.Path(out_path) if out_path is not None else build_live_capture_path()
    target_path.parent.mkdir(parents=True, exist_ok=True)

    packet_count = 0
    deadline = _now() + float(dur)
    last_emit = 0.0

    def _emit_progress(force: bool = False) -> None:
        nonlocal last_emit
        if progress_cb is None:
            return
        now = _now()
        if not force and (now - last_emit) < 0.10:
            return
        last_emit = now
        remaining = max(0.0, deadline - now)
        progress_cb(packet_count, remaining)

    logger.info("Starting live capture on %s for %ds -> %s", interface_id, dur, target_path.name)

    writer: Optional[PcapWriter] = None
    succeeded = False
    try:
        writer = PcapWriter(str(target_path), append=False, sync=True)

        def _handle_packet(pkt: Any) -> None:
            nonlocal packet_count
            assert writer is not None
            writer.write(pkt)
            packet_count += 1
            _emit_progress(force=False)

        _emit_progress(force=True)
        while not ev.is_set():
            remaining = deadline - _now()
            if remaining <= 0.0:
                break
            t_slice_start = _now()
            sniff(
                iface=interface_id,
                prn=_handle_packet,
                store=False,
                timeout=1,
                stop_filter=lambda _pkt: ev.is_set(),
            )
            _emit_progress(force=True)
            if ev.is_set():
                break
            # Guard against tight spin if a stubbed sniff() returns immediately without blocking
            elapsed_slice = _now() - t_slice_start
            if elapsed_slice < 0.05 and (deadline - _now()) > 0.0:
                ev.wait(timeout=min(0.25, max(0.0, deadline - _now())))

        if ev.is_set():
            logger.info("Live capture cancelled after %d packets.", packet_count)
            return None

        if packet_count == 0:
            raise EmptyLiveCaptureError(dur)

        succeeded = True
        logger.info("Live capture saved %d packets to %s.", packet_count, target_path)
        return target_path

    except CaptureError:
        raise
    except Exception as exc:
        raise classify_capture_exception(exc, interface_id) from exc
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
        if not succeeded:
            try:
                if target_path.exists():
                    target_path.unlink()
            except OSError:
                pass
