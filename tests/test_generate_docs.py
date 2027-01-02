"""Offline unit tests for generate_docs.py (as-built Markdown & Mermaid topology generator)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import generate_docs  # noqa: E402

SAMPLE_R1 = """\
hostname R1-CORE
ntp server 10.0.0.10
logging host 10.0.0.20
aaa new-model
snmp-server group NETOPS-RO v3 priv
!
interface GigabitEthernet0/0
 description ISP Uplink
 ip address 203.0.113.2 255.255.255.252
 ip access-group WAN-IN in
 no shutdown
!
interface GigabitEthernet0/1
 description WAN Link to R2
 ip address 10.0.12.1 255.255.255.252
 no shutdown
!
router ospf 1
 passive-interface GigabitEthernet0/0
 network 10.0.12.0 0.0.0.3 area 0
!
"""

SAMPLE_R2 = """\
hostname R2-BRANCH
ntp server 10.0.0.10
logging host 10.0.0.20
aaa new-model
snmp-server group NETOPS-RO v3 priv
!
interface GigabitEthernet0/0
 description WAN Link to R1
 ip address 10.0.12.2 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 description LAN Gateway
 ip address 192.168.10.1 255.255.255.0
 no shutdown
!
router ospf 1
 passive-interface GigabitEthernet0/1
 network 10.0.12.0 0.0.0.3 area 0
!
"""

SAMPLE_SW1 = """\
hostname SW1-BRANCH
ntp server 10.0.0.10
logging host 10.0.0.20
aaa new-model
snmp-server group NETOPS-RO v3 priv
!
vlan 10
 name USERS
!
vlan 99
 name MGMT
!
interface GigabitEthernet0/1
 description Uplink to R2
 switchport mode trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,99
 no shutdown
!
interface FastEthernet0/1
 description User Access Port
 switchport mode access
 switchport access vlan 10
 no shutdown
!
interface FastEthernet0/24
 description Unused Port
 switchport mode access
 switchport access vlan 999
 shutdown
!
"""


def test_parse_router_config_extracts_ip_ospf_and_security(tmp_path: Path) -> None:
    cfg = tmp_path / "R1-CORE.cfg"
    cfg.write_text(SAMPLE_R1, encoding="utf-8")

    dev = generate_docs.parse_device_config(cfg)
    assert dev["hostname"] == "R1-CORE"
    assert dev["role"] == "L3 Router"
    assert dev["aaa_enabled"] is True
    assert dev["snmpv3_enabled"] is True
    assert dev["ospf"]["pid"] == "1"
    assert dev["interfaces"][0]["cidr"] == "203.0.113.2/30"
    assert dev["interfaces"][0]["acl_in"] == "WAN-IN"


def test_parse_switch_config_extracts_vlans_trunks_and_access_ports(tmp_path: Path) -> None:
    cfg = tmp_path / "SW1-BRANCH.cfg"
    cfg.write_text(SAMPLE_SW1, encoding="utf-8")

    dev = generate_docs.parse_device_config(cfg)
    assert dev["role"] == "L2 Switch"
    assert dev["vlans"] == {"10": "USERS", "99": "MGMT"}
    by_name = {i["name"]: i for i in dev["interfaces"]}
    assert by_name["GigabitEthernet0/1"]["mode"] == "trunk"
    assert by_name["GigabitEthernet0/1"]["native_vlan"] == "99"
    assert by_name["FastEthernet0/1"]["access_vlan"] == "10"
    assert by_name["FastEthernet0/24"]["shutdown"] is True


def test_infer_topology_links_discovers_l3_subnet_l2_uplink_and_isp(tmp_path: Path) -> None:
    devices = []
    for name, content in (
        ("R1-CORE.cfg", SAMPLE_R1),
        ("R2-BRANCH.cfg", SAMPLE_R2),
        ("SW1-BRANCH.cfg", SAMPLE_SW1),
    ):
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        devices.append(generate_docs.parse_device_config(p))

    links = generate_docs.infer_topology_links(devices)
    pairs = {tuple(sorted((lnk["src"], lnk["dst"]))) for lnk in links}

    assert ("ISP", "R1-CORE") in pairs
    assert ("R1-CORE", "R2-BRANCH") in pairs
    assert ("R2-BRANCH", "SW1-BRANCH") in pairs
    r1_r2 = next(lnk for lnk in links if {lnk["src"], lnk["dst"]} == {"R1-CORE", "R2-BRANCH"})
    assert "10.0.12.0/30" in r1_r2["label"]


def test_render_markdown_includes_mermaid_and_tables(tmp_path: Path) -> None:
    devices = []
    for name, content in (("R1-CORE.cfg", SAMPLE_R1), ("SW1-BRANCH.cfg", SAMPLE_SW1)):
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        devices.append(generate_docs.parse_device_config(p))

    links = generate_docs.infer_topology_links(devices)
    md = generate_docs.render_markdown(devices, links)

    assert "```mermaid" in md
    assert "graph TD" in md
    assert "## Device Inventory Summary" in md
    assert "## Interface & IP Addressing Matrix" in md
    assert "## VLAN Database" in md
    assert "## OSPF Routing Summary" in md
    assert "R1-CORE" in md
    assert "SW1-BRANCH" in md


def test_main_writes_as_built_markdown_file(tmp_path: Path, monkeypatch) -> None:
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    (cfg_dir / "R1-CORE.cfg").write_text(SAMPLE_R1, encoding="utf-8")
    (cfg_dir / "R2-BRANCH.cfg").write_text(SAMPLE_R2, encoding="utf-8")
    out_file = tmp_path / "reports" / "network_as_built.md"

    monkeypatch.setattr(
        sys,
        "argv",
        ["generate_docs.py", str(cfg_dir), "--output", str(out_file)],
    )
    rc = generate_docs.main()

    assert rc == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "10.0.12.0/30" in content
    assert "ISP" in content


def test_main_returns_1_when_target_missing(tmp_path: Path, monkeypatch) -> None:
    missing = tmp_path / "nope"
    monkeypatch.setattr(sys, "argv", ["generate_docs.py", str(missing)])
    assert generate_docs.main() == 1
