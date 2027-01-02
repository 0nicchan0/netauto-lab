"""Offline unit tests for remediate_configs.py (auto-remediation CLI generator)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import remediate_configs  # noqa: E402

COMPLIANT_ROUTER = """\
hostname REM-R1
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
router ospf 10
 passive-interface GigabitEthernet0/1
 network 10.0.0.0 0.0.0.255 area 0
!
line vty 0 4
 exec-timeout 10 0
 transport input ssh
!
"""

COMPLIANT_SWITCH = """\
hostname REM-SW1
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
interface FastEthernet0/5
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


def test_compliant_router_requires_no_remediation(tmp_path: Path) -> None:
    cfg = tmp_path / "REM-R1.cfg"
    cfg.write_text(COMPLIANT_ROUTER, encoding="utf-8")

    plan = remediate_configs.generate_remediation(cfg, tmp_path)
    assert plan["failed_count"] == 0
    assert plan["findings"] == []
    assert plan["script"] == ""


def test_broken_router_generates_context_aware_mgmt_and_ospf_fixes(tmp_path: Path) -> None:
    broken = (
        COMPLIANT_ROUTER.replace("transport input ssh", "transport input telnet ssh")
        .replace(" passive-interface GigabitEthernet0/1\n", "")
        + "\nsnmp-server community public RO\n"
    )
    cfg = tmp_path / "REM-R1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    plan = remediate_configs.generate_remediation(cfg, tmp_path)
    ids = {f["id"] for f in plan["findings"]}
    assert ids == {"MGMT-03", "MGMT-08", "CTRL-01"}
    assert "transport input ssh" in plan["script"]
    assert "no snmp-server community public" in plan["script"]
    assert "router ospf 10" in plan["script"]


def test_broken_wan_acl_targets_detected_isp_interface(tmp_path: Path) -> None:
    broken = COMPLIANT_ROUTER.replace("interface GigabitEthernet0/0", "interface GigabitEthernet0/2").replace(
        " ip access-group WAN-IN in\n", ""
    )
    cfg = tmp_path / "REM-R1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    plan = remediate_configs.generate_remediation(cfg, tmp_path)
    assert [f["id"] for f in plan["findings"]] == ["DATA-01"]
    assert "interface GigabitEthernet0/2" in plan["script"]
    assert "ip access-group WAN-IN in" in plan["script"]


def test_broken_switch_generates_l2_remediations_for_detected_ports(tmp_path: Path) -> None:
    broken = (
        COMPLIANT_SWITCH.replace(" ip dhcp snooping trust\n", "")
        .replace(" spanning-tree bpduguard enable\n", "")
        .replace("switchport trunk native vlan 99", "switchport trunk native vlan 1")
    )
    cfg = tmp_path / "REM-SW1.cfg"
    cfg.write_text(broken, encoding="utf-8")

    plan = remediate_configs.generate_remediation(cfg, tmp_path)
    ids = {f["id"] for f in plan["findings"]}
    assert ids == {"L2-01", "L2-02", "L2-03"}
    assert "interface GigabitEthernet0/1" in plan["script"]
    assert "ip dhcp snooping trust" in plan["script"]
    assert "interface FastEthernet0/5" in plan["script"]
    assert "spanning-tree bpduguard enable" in plan["script"]
    assert "switchport trunk native vlan 99" in plan["script"]


def test_main_writes_remediation_cfg_file(tmp_path: Path, monkeypatch) -> None:
    cfg_dir = tmp_path / "configs"
    out_dir = tmp_path / "remediations"
    cfg_dir.mkdir()
    broken = COMPLIANT_ROUTER.replace("ip ssh version 2\n", "")
    (cfg_dir / "REM-R1.cfg").write_text(broken, encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        ["remediate_configs.py", str(cfg_dir), "--output-dir", str(out_dir)],
    )
    rc = remediate_configs.main()
    out_file = out_dir / "REM-R1_remediation.cfg"

    assert rc == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "configure terminal" in content
    assert "[CRITICAL] MGMT-02" in content
    assert "ip ssh version 2" in content
    assert "write memory" in content


def test_main_dry_run_previews_without_creating_files(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "REM-R1.cfg"
    cfg.write_text(COMPLIANT_ROUTER.replace("service password-encryption\n", ""), encoding="utf-8")
    out_dir = tmp_path / "remediations"

    monkeypatch.setattr(
        sys,
        "argv",
        ["remediate_configs.py", str(cfg), "--output-dir", str(out_dir), "--dry-run"],
    )
    rc = remediate_configs.main()
    captured = capsys.readouterr()

    assert rc == 0
    assert not out_dir.exists()
    assert "service password-encryption" in captured.out
    assert "[DRY-RUN]" in captured.out


def test_main_returns_0_and_skips_files_when_all_compliant(tmp_path: Path, monkeypatch) -> None:
    cfg_dir = tmp_path / "configs"
    out_dir = tmp_path / "remediations"
    cfg_dir.mkdir()
    (cfg_dir / "REM-R1.cfg").write_text(COMPLIANT_ROUTER, encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        ["remediate_configs.py", str(cfg_dir), "--output-dir", str(out_dir)],
    )
    rc = remediate_configs.main()
    assert rc == 0
    assert not out_dir.exists()


def test_main_returns_1_when_target_missing(tmp_path: Path, monkeypatch) -> None:
    missing = tmp_path / "does_not_exist"
    monkeypatch.setattr(sys, "argv", ["remediate_configs.py", str(missing)])
    assert remediate_configs.main() == 1
