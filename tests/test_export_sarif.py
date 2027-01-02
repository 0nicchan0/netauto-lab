"""Offline unit tests for export_sarif.py (SARIF v2.1.0 exporter)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import export_sarif  # noqa: E402

COMPLIANT_ROUTER = """\
hostname SARIF-R1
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
hostname SARIF-SW1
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


def test_compliant_config_exports_valid_sarif_with_zero_results(tmp_path: Path) -> None:
    cfg = tmp_path / "SARIF-R1.cfg"
    cfg.write_text(COMPLIANT_ROUTER, encoding="utf-8")

    sarif = export_sarif.build_sarif_report([cfg], tmp_path, repo_root=tmp_path)
    run = sarif["runs"][0]

    assert sarif["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == 13
    assert run["results"] == []


def test_non_compliant_router_exports_error_sarif_findings(tmp_path: Path) -> None:
    broken = (
        COMPLIANT_ROUTER.replace("transport input ssh", "transport input telnet ssh")
        .replace(" passive-interface GigabitEthernet0/1\n", "")
        + "\nsnmp-server community public RO\n"
    )
    cfg = tmp_path / "SARIF-R1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    sarif = export_sarif.build_sarif_report([cfg], tmp_path, repo_root=tmp_path)
    results = sarif["runs"][0]["results"]
    rule_ids = {r["ruleId"] for r in results}

    assert rule_ids == {"MGMT-03", "MGMT-08", "CTRL-01"}
    assert all(r["level"] == "error" for r in results)
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "SARIF-R1.cfg"
        for r in results
    )


def test_medium_severity_rule_maps_to_sarif_warning(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace("exec-timeout 10 0", "exec-timeout 30 0")
    cfg = tmp_path / "SARIF-R1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    sarif = export_sarif.build_sarif_report([cfg], tmp_path, repo_root=tmp_path)
    results = sarif["runs"][0]["results"]

    assert len(results) == 1
    assert results[0]["ruleId"] == "MGMT-04"
    assert results[0]["level"] == "warning"


def test_switch_l2_failures_appear_in_sarif_results(tmp_path: Path) -> None:
    broken = COMPLIANT_SWITCH.replace(" spanning-tree bpduguard enable\n", "").replace(
        "switchport trunk native vlan 99", "switchport trunk native vlan 1"
    )
    cfg = tmp_path / "SARIF-SW1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    sarif = export_sarif.build_sarif_report([cfg], tmp_path, repo_root=tmp_path)
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}

    assert rule_ids == {"L2-02", "L2-03"}


def test_main_writes_valid_sarif_file(tmp_path: Path, monkeypatch) -> None:
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    (cfg_dir / "SARIF-R1.cfg").write_text(
        COMPLIANT_ROUTER.replace("ip ssh version 2\n", ""), encoding="utf-8"
    )
    out_file = tmp_path / "reports" / "compliance.sarif"

    monkeypatch.setattr(
        sys,
        "argv",
        ["export_sarif.py", str(cfg_dir), "--output", str(out_file)],
    )
    rc = export_sarif.main()
    parsed = json.loads(out_file.read_text(encoding="utf-8"))

    assert rc == 0
    assert out_file.exists()
    assert parsed["version"] == "2.1.0"
    assert parsed["runs"][0]["results"][0]["ruleId"] == "MGMT-02"


def test_main_returns_1_when_target_missing(tmp_path: Path, monkeypatch) -> None:
    missing = tmp_path / "missing_dir"
    monkeypatch.setattr(sys, "argv", ["export_sarif.py", str(missing)])
    assert export_sarif.main() == 1
