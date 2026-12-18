import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Plain-assert tests for Cisco ACL and Layer-2 DAI recommendation generator.

Owner: Talha
"""

import traceback

from engine.acl import generate_acl, mac_to_cisco
from engine.models import Finding, NetworkContext


def test_port_scan_acl_generation() -> None:
    """Valid high-confidence external/client scanner produces extended ACL ending in permit ip any any."""
    f = Finding(
        finding_id="FND-2026-001",
        category="PORT_SCAN",
        severity="HIGH",
        confidence=0.92,
        source_ip="192.168.1.205",
        source_mac="de:ad:be:ef:00:01",
        start_ts=1700000010.0,
    )
    ctx = NetworkContext(capture_host="192.168.1.10", gateway_ips=["192.168.1.1"], dns_servers=["8.8.8.8"])
    rec = generate_acl(f, context=ctx)
    assert rec is not None
    assert rec.temporary is True
    assert "access-list 101 deny ip host 192.168.1.205 any" in rec.rules
    permit_idxs = [i for i, line in enumerate(rec.rules) if line.strip() == "access-list 101 permit ip any any"]
    deny_idxs = [i for i, line in enumerate(rec.rules) if line.strip() == "access-list 101 deny ip host 192.168.1.205 any"]
    assert permit_idxs and deny_idxs and permit_idxs[-1] > deny_idxs[0]


def test_protected_infrastructure_skipped_with_reason() -> None:
    """Gateway, DNS, capture host, loopback, link-local, and IPv6 return None with reason."""
    ctx = NetworkContext(
        capture_host="10.0.0.50",
        gateway_ips=["10.0.0.1"],
        dns_servers=["10.0.0.53"],
    )
    for bad_ip in ("10.0.0.1", "10.0.0.53", "10.0.0.50", "127.0.0.1", "169.254.1.20", "2001:db8::9"):
        f = Finding(
            finding_id="FND-2026-002",
            category="PORT_SCAN",
            severity="HIGH",
            confidence=0.95,
            source_ip=bad_ip,
        )
        assert generate_acl(f, context=ctx) is None, f"Must not block protected IP {bad_ip}"
        assert "acl_skipped_reason" in f.evidence


def test_low_confidence_fault_and_arp_dai() -> None:
    """Verify low confidence & FAULT return None, and ARP_SPOOF emits DAI commands."""
    low = Finding("FND-1", "PORT_SCAN", "LOW", confidence=0.55, source_ip="192.168.1.205")
    assert generate_acl(low) is None
    assert "acl_skipped_reason" in low.evidence

    flt = Finding("FND-2", "FAULT", "HIGH", confidence=0.90, source_ip="192.168.1.14")
    assert generate_acl(flt) is None
    assert "acl_skipped_reason" in flt.evidence

    arp = Finding(
        finding_id="FND-3",
        category="ARP_SPOOF",
        severity="HIGH",
        confidence=0.90,
        source_ip="192.168.1.1",
        source_mac="de:ad:be:ef:00:02",
        start_ts=1700000000.0,
        evidence={"macs": {"00:11:22:33:44:01": {"claims": 2}, "de:ad:be:ef:00:02": {"claims": 5}}},
    )
    arp_rec = generate_acl(arp)
    assert arp_rec is not None
    assert arp_rec.temporary is False
    assert any("ip arp inspection vlan" in r for r in arp_rec.rules)
    assert mac_to_cisco("00:11:22:33:44:01") == "0011.2233.4401"


def main() -> int:
    tests = [
        ("test_port_scan_acl_generation", test_port_scan_acl_generation),
        ("test_protected_infrastructure_skipped_with_reason", test_protected_infrastructure_skipped_with_reason),
        ("test_low_confidence_fault_and_arp_dai", test_low_confidence_fault_and_arp_dai),
    ]
    failures: list[str] = []
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failures.append(f"FAIL {name}:\n{traceback.format_exc()}")
    if failures:
        for msg in failures:
            print(msg, file=sys.stderr)
        return 1
    print(f"PASS {len(tests)}/{len(tests)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
