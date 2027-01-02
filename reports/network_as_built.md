# As-Built Network Topology & Configuration Documentation

_Auto-generated from rendered Cisco IOS configurations by `generate_docs.py`._

## Network Topology

```mermaid
graph TD
    ISP(("ISP / Internet"))
    R1_CORE(["R1-CORE<br/>L3 Router"])
    R2_BRANCH(["R2-BRANCH<br/>L3 Router"])
    SW1_BRANCH["SW1-BRANCH<br/>L2 Switch"]
    R1_CORE ---|"Gi0/2 ⟷ Gi0/0 (192.168.10.0/30)"| R2_BRANCH
    R1_CORE ---|"Gi0/0 (203.0.113.2/30)"| ISP
    SW1_BRANCH ---|"Gi0/1 (Trunk)"| R2_BRANCH
```

## Device Inventory Summary

| Device | Role | Interfaces | OSPF PID | AAA | SNMPv3 | NTP / Syslog |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`R1-CORE`** | L3 Router | 3 | 1 | Enabled | v3 authPriv | 10.0.0.10, 10.0.0.20 |
| **`R2-BRANCH`** | L3 Router | 4 | 1 | Enabled | v3 authPriv | 10.0.0.10, 10.0.0.20 |
| **`SW1-BRANCH`** | L2 Switch | 5 | — | Enabled | v3 authPriv | 10.0.0.10, 10.0.0.20 |

## Interface & IP Addressing Matrix

| Device | Interface | State | Mode | IP / VLAN Assignment | ACL | Description |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `R1-CORE` | `GigabitEthernet0/0` | UP | routed | 203.0.113.2/30 | WAN-EDGE-IN (in) | Uplink to ISP |
| `R1-CORE` | `GigabitEthernet0/1` | UP | routed | 10.10.10.1/24 | — | Internal LAN Gateway |
| `R1-CORE` | `GigabitEthernet0/2` | UP | routed | 192.168.10.1/30 | — | P2P Link to R2-BRANCH |
| `R2-BRANCH` | `GigabitEthernet0/0` | UP | routed | 192.168.10.2/30 | — | WAN Link to R1-CORE |
| `R2-BRANCH` | `GigabitEthernet0/1` | UP | unconfigured | — | — | Trunk to Branch Switch (Router-on-a-Stick) |
| `R2-BRANCH` | `GigabitEthernet0/1.10` | UP | routed | 10.20.10.1/24 | — | VLAN 10 - STAFF-VLAN |
| `R2-BRANCH` | `GigabitEthernet0/1.20` | UP | routed | 10.20.20.1/24 | GUEST-ISOLATION (in) | VLAN 20 - GUEST-VLAN |
| `SW1-BRANCH` | `GigabitEthernet0/1` | UP | trunk | Native 999 / Allowed 10,20,99 | — | Uplink Trunk to R2-BRANCH |
| `SW1-BRANCH` | `FastEthernet0/1` | UP | access | VLAN 10 | — | Staff Workstation |
| `SW1-BRANCH` | `FastEthernet0/2` | UP | access | VLAN 20 | — | Guest Port |
| `SW1-BRANCH` | `range FastEthernet0/3-24` | DOWN | access | VLAN 999 | — | Unused Ports (Quarantined) |
| `SW1-BRANCH` | `Vlan99` | UP | routed | 10.20.99.2/24 | — | Switch Management SVI |

## VLAN Database

| Switch | VLAN ID | Name |
| :--- | :---: | :--- |
| `SW1-BRANCH` | 10 | `STAFF-VLAN` |
| `SW1-BRANCH` | 20 | `GUEST-VLAN` |
| `SW1-BRANCH` | 99 | `MGMT-VLAN` |
| `SW1-BRANCH` | 999 | `BLACKHOLE` |

## OSPF Routing Summary

| Router | Process ID | Advertised Networks | Passive Interfaces |
| :--- | :---: | :--- | :--- |
| `R1-CORE` | 1 | `192.168.10.0 0.0.0.3 area 0`, `10.10.10.0 0.0.0.255 area 0` | `GigabitEthernet0/0`, `GigabitEthernet0/1` |
| `R2-BRANCH` | 1 | `192.168.10.0 0.0.0.3 area 0`, `10.20.10.0 0.0.0.255 area 0`, `10.20.20.0 0.0.0.255 area 0` | `GigabitEthernet0/1.10`, `GigabitEthernet0/1.20` |
