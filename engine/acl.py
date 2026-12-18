import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Advisory Cisco ACL and Layer-2 DAI recommendation synthesizer with strict safety guards.

Owner: Talha
"""

import ipaddress
import time
from typing import Optional, Sequence

from config import ACL_MIN_CONFIDENCE, PROTECTED_HOSTS
from engine.models import AclRecommendation, Finding, NetworkContext


def mac_to_cisco(mac: str) -> str:
    """Format a standard MAC string (e.g. 'aa:bb:cc:dd:ee:ff') as Cisco 'aabb.ccdd.eeff'."""
    hex_chars = "".join(ch for ch in str(mac).lower() if ch in "0123456789abcdef")
    if len(hex_chars) != 12:
        return str(mac).strip().lower()
    return f"{hex_chars[0:4]}.{hex_chars[4:8]}.{hex_chars[8:12]}"


def _safety_skip_reason(
    ip_str: Optional[str],
    context: Optional[NetworkContext],
    protected_hosts: Sequence[str],
    check_infrastructure: bool = True,
) -> Optional[str]:
    if not ip_str or ip_str == "n/a":
        return "Missing source IP"

    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return f"Invalid IP address '{ip_str}'"

    if addr.version == 6:
        return "IPv4 ACLs only"

    if addr.is_loopback:
        return "Protected loopback address"
    if addr.is_multicast:
        return "Protected multicast address"
    if addr.is_unspecified:
        return "Protected unspecified address"
    if addr.is_link_local:
        return "Protected link-local address"
    if str(addr) == "255.255.255.255":
        return "Protected broadcast address"

    if check_infrastructure:
        if str(addr) in set(protected_hosts):
            return f"Protected infrastructure host ({addr})"
        if context is not None:
            if context.capture_host and str(addr) == context.capture_host:
                return f"Protected capture host ({addr})"
            if str(addr) in context.gateway_ips:
                return f"Protected gateway IP ({addr})"
            if str(addr) in context.dns_servers:
                return f"Protected DNS server ({addr})"

    return None


def generate_acl(
    finding: Finding,
    context: Optional[NetworkContext] = None,
    min_confidence: float = ACL_MIN_CONFIDENCE,
    protected_hosts: Sequence[str] = PROTECTED_HOSTS,
) -> Optional[AclRecommendation]:
    """Synthesize an advisory mitigation snippet for `PORT_SCAN` or `ARP_SPOOF` findings.

    Recommends only; never applies or enforces rules. Returns `None` and records
    `finding.evidence["acl_skipped_reason"]` when inapplicable, low confidence, IPv6,
    or targeting a protected infrastructure/reserved address.
    """
    if finding.category in ("FAULT", "ANOMALY"):
        finding.evidence["acl_skipped_reason"] = f"ACL recommendations not applicable to {finding.category}"
        return None

    if finding.confidence < min_confidence:
        finding.evidence["acl_skipped_reason"] = (
            f"Confidence {finding.confidence:.2f} below ACL_MIN_CONFIDENCE ({min_confidence:.2f})"
        )
        return None

    incident_ts = (
        time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(finding.start_ts))
        if finding.start_ts
        else "unknown"
    )

    if finding.category == "PORT_SCAN":
        reason = _safety_skip_reason(
            finding.source_ip,
            context=context,
            protected_hosts=protected_hosts,
            check_infrastructure=True,
        )
        if reason is not None:
            finding.evidence["acl_skipped_reason"] = reason
            return None

        src_ip = str(finding.source_ip)
        mac_note = finding.source_mac or "unknown"
        dhcp_warning = (
            "Check the current DHCP lease before applying: this IP may now belong to another "
            "device. A standard IP ACL cannot match a MAC address."
        )
        rules = [
            f"! NetDoctor Advisory Mitigation for {finding.finding_id} (PORT_SCAN)",
            f"! Incident UTC: {incident_ts} | Observed MAC: {mac_note}",
            f"! WARNING: {dhcp_warning}",
            f"access-list 101 remark NetDoctor block suspected scanner {src_ip} ({finding.finding_id})",
            f"access-list 101 deny ip host {src_ip} any",
            "access-list 101 permit ip any any",
            "! Apply inbound on the ingress Layer-3 interface facing the host:",
            "! interface <INGRESS_IF>",
            "!   ip access-group 101 in",
        ]
        return AclRecommendation(
            finding_id=finding.finding_id,
            rules=rules,
            note=(
                f"Temporary ingress Cisco extended ACL blocking {src_ip} "
                f"(observed MAC {mac_note} at {incident_ts}) with trailing 'permit ip any any'."
            ),
            warning=dhcp_warning,
            temporary=True,
        )

    if finding.category == "ARP_SPOOF":
        # Do not block L2 infrastructure IPs; only skip invalid/reserved addresses
        reason = _safety_skip_reason(
            finding.source_ip,
            context=context,
            protected_hosts=protected_hosts,
            check_infrastructure=False,
        )
        if reason is not None:
            finding.evidence["acl_skipped_reason"] = reason
            return None

        target_ip = str(finding.source_ip)
        macs_dict = finding.evidence.get("macs", {})
        if isinstance(macs_dict, dict) and macs_dict:
            candidate_str = ", ".join(mac_to_cisco(m) for m in macs_dict.keys())
        else:
            candidate_str = mac_to_cisco(finding.source_mac or "unknown")

        rules = [
            f"! NetDoctor Advisory Layer-2 Mitigation for {finding.finding_id} (ARP_SPOOF)",
            f"! Incident UTC: {incident_ts} | Conflicting IP: {target_ip}",
            f"! Candidate MACs seen claiming {target_ip} (verify which is legitimate): {candidate_str}",
            "! Option 1 - Temporary Static ARP Binding (replace placeholder with verified MAC):",
            f"arp {target_ip} <VERIFIED-MAC xxxx.xxxx.xxxx> arpa",
            "! Option 2 - Cisco Dynamic ARP Inspection (DAI) & DHCP Snooping (recommended permanent fix):",
            "ip dhcp snooping",
            "ip dhcp snooping vlan <VLAN>",
            "ip arp inspection vlan <VLAN>",
            "interface <UPLINK>",
            "  ip arp inspection trust",
        ]
        return AclRecommendation(
            finding_id=finding.finding_id,
            rules=rules,
            note=(
                f"An IP ACL cannot stop a Layer 2 attack. Verify the legitimate MAC for {target_ip} "
                f"among candidates ({candidate_str}) from {incident_ts} and enable DAI."
            ),
            warning=(
                "Verify which candidate MAC is authoritative before binding static ARP; "
                "misconfiguring DAI trust on the wrong port can drop legitimate traffic."
            ),
            temporary=False,
        )

    finding.evidence["acl_skipped_reason"] = f"Unsupported finding category '{finding.category}'"
    return None
