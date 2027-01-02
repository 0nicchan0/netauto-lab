"""Regression tests for audit_configs.py (13-rule Cisco IOS baseline)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from audit_configs import audit_config  # noqa: E402

COMPLIANT_ROUTER = """\
hostname TEST-R1
service password-encryption
ip ssh version 2
ntp server 10.0.0.10
logging host 10.0.0.20
banner motd ^C Authorized Access Only ^C
aaa new-model
radius server RADIUS-PRIMARY
 address ipv4 10.0.0.30 auth-port 1812 acct-port 1813
 key 0 TestKey123
aaa authentication login default group RADIUS-SERVERS local
snmp-server group NETOPS-RO v3 priv
snmp-server user netops-monitor NETOPS-RO v3 auth sha TestAuth priv aes 128 TestPriv
!
interface GigabitEthernet0/0
 description ISP Uplink
 ip address 203.0.113.2 255.255.255.252
 ip access-group WAN-IN in
!
ip access-list extended WAN-IN
 deny ip 10.0.0.0 0.255.255.255 any
 permit tcp any any established
!
router ospf 1
 passive-interface GigabitEthernet0/1
 network 10.0.0.0 0.0.0.255 area 0
!
line vty 0 4
 exec-timeout 10 0
 transport input ssh
!
"""

COMPLIANT_SWITCH = """\
hostname TEST-SW1
service password-encryption
ip ssh version 2
ntp server 10.0.0.10
logging host 10.0.0.20
banner motd ^C Authorized Access Only ^C
aaa new-model
radius server RADIUS-PRIMARY
 address ipv4 10.0.0.30 auth-port 1812 acct-port 1813
 key 0 TestKey123
aaa authentication login default group RADIUS-SERVERS local
snmp-server group NETOPS-RO v3 priv
snmp-server user netops-monitor NETOPS-RO v3 auth sha TestAuth priv aes 128 TestPriv
ip dhcp snooping
ip dhcp snooping vlan 10,20
!
interface GigabitEthernet0/1
 description Uplink to R2
 switchport mode trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,99
 switchport nonegotiate
 ip dhcp snooping trust
!
interface FastEthernet0/1
 description User Access Port
 switchport mode access
 switchport access vlan 10
 switchport port-security
 spanning-tree portfast
 spanning-tree bpduguard enable
!
line vty 0 4
 exec-timeout 5 0
 transport input ssh
!
"""


def run_audit(tmp_path: Path, filename: str, content: str) -> tuple[dict, dict[str, str]]:
    cfg = tmp_path / filename
    cfg.write_text(content, encoding="utf-8")
    result = audit_config(cfg, tmp_path)
    statuses = {c["id"]: c["status"] for c in result["checks"]}
    return result, statuses


def test_compliant_router_passes_all_applicable_rules(tmp_path: Path) -> None:
    result, statuses = run_audit(tmp_path, "TEST-R1.cfg", COMPLIANT_ROUTER)
    assert result["failed"] == 0
    assert result["passed"] == 10
    assert result["score_pct"] == 100.0
    assert statuses["L2-01"] == "N/A"
    assert statuses["L2-02"] == "N/A"
    assert statuses["L2-03"] == "N/A"


def test_compliant_switch_passes_all_applicable_rules(tmp_path: Path) -> None:
    result, statuses = run_audit(tmp_path, "TEST-SW1.cfg", COMPLIANT_SWITCH)
    assert result["failed"] == 0
    assert result["passed"] == 11
    assert result["score_pct"] == 100.0
    assert statuses["CTRL-01"] == "N/A"
    assert statuses["DATA-01"] == "N/A"


def test_mgmt03_fails_when_telnet_enabled(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace("transport input ssh", "transport input telnet ssh")
    _, statuses = run_audit(tmp_path, "bad_vty.cfg", broken)
    assert statuses["MGMT-03"] == "FAIL"


def test_mgmt04_fails_when_vty_timeout_exceeds_15_min(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace("exec-timeout 10 0", "exec-timeout 30 0")
    _, statuses = run_audit(tmp_path, "bad_timeout.cfg", broken)
    assert statuses["MGMT-04"] == "FAIL"


def test_mgmt07_fails_without_aaa_login_fallback(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace(
        "aaa authentication login default group RADIUS-SERVERS local\n", ""
    )
    _, statuses = run_audit(tmp_path, "bad_aaa.cfg", broken)
    assert statuses["MGMT-07"] == "FAIL"


def test_mgmt08_fails_on_legacy_snmp_community(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER + "\nsnmp-server community public RO\n"
    _, statuses = run_audit(tmp_path, "bad_snmp.cfg", broken)
    assert statuses["MGMT-08"] == "FAIL"


def test_ctrl01_fails_without_ospf_passive_interface(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace(" passive-interface GigabitEthernet0/1\n", "")
    _, statuses = run_audit(tmp_path, "bad_ospf.cfg", broken)
    assert statuses["CTRL-01"] == "FAIL"


def test_data01_fails_on_rfc1918_wan_permit(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace(
        "deny ip 10.0.0.0 0.255.255.255 any",
        "permit ip 10.0.0.0 0.255.255.255 any",
    )
    _, statuses = run_audit(tmp_path, "bad_acl.cfg", broken)
    assert statuses["DATA-01"] == "FAIL"


def test_data01_ignores_internal_wan_link_without_isp(tmp_path: Path) -> None:
    internal_wan = COMPLIANT_ROUTER.replace("description ISP Uplink", "description WAN Link to R1").replace(
        " ip access-group WAN-IN in\n", ""
    )
    result, statuses = run_audit(tmp_path, "internal_wan.cfg", internal_wan)
    assert statuses["DATA-01"] == "N/A"
    assert result["failed"] == 0


def test_l201_fails_without_dhcp_snooping_trust(tmp_path: Path) -> None:
    broken = COMPLIANT_SWITCH.replace(" ip dhcp snooping trust\n", "")
    _, statuses = run_audit(tmp_path, "bad_dhcp.cfg", broken)
    assert statuses["L2-01"] == "FAIL"


def test_l202_fails_when_access_port_missing_bpduguard(tmp_path: Path) -> None:
    broken = COMPLIANT_SWITCH.replace(" spanning-tree bpduguard enable\n", "")
    _, statuses = run_audit(tmp_path, "bad_access.cfg", broken)
    assert statuses["L2-02"] == "FAIL"


def test_l203_fails_when_trunk_uses_native_vlan_1(tmp_path: Path) -> None:
    broken = COMPLIANT_SWITCH.replace(
        "switchport trunk native vlan 99", "switchport trunk native vlan 1"
    )
    _, statuses = run_audit(tmp_path, "bad_trunk.cfg", broken)
    assert statuses["L2-03"] == "FAIL"
