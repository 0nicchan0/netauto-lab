#!/usr/bin/env python3
"""Parse Cisco IOS configs and generate living as-built Markdown docs with a Mermaid topology diagram."""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path


def short_intf(name: str) -> str:
    """Abbreviate Cisco IOS interface names for clean topology labels."""
    replacements = (
        ("TenGigabitEthernet", "Te"),
        ("GigabitEthernet", "Gi"),
        ("FastEthernet", "Fa"),
        ("Ethernet", "Eth"),
        ("Port-channel", "Po"),
        ("Loopback", "Lo"),
        ("Vlan", "Vl"),
    )
    for prefix, short in replacements:
        if name.startswith(prefix):
            return short + name[len(prefix) :]
    return name


def sanitize_node_id(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def parse_device_config(cfg_path: Path) -> dict:
    """Extract structured inventory, interface, VLAN, routing, and security metadata from a Cisco IOS config."""
    text = cfg_path.read_text(encoding="utf-8")
    hostname_match = re.search(r"^hostname\s+(\S+)", text, re.MULTILINE)
    hostname = hostname_match.group(1) if hostname_match else cfg_path.stem

    interfaces: list[dict] = []
    vlans: dict[str, str] = {}
    ospf: dict[str, object] = {"pid": None, "networks": [], "passive_interfaces": []}
    ntp_servers = re.findall(r"^ntp server\s+(\S+)", text, re.MULTILINE)
    syslog_servers = re.findall(r"^logging (?:host\s+)?(\d+\.\d+\.\d+\.\d+)", text, re.MULTILINE)

    current_intf: dict | None = None
    current_vlan: str | None = None
    in_ospf = False

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped == "!":
            continue

        is_indented = line.startswith((" ", "\t"))

        if not is_indented:
            current_intf = None
            current_vlan = None
            in_ospf = False

            if line.startswith("interface "):
                intf_name = line.split("interface ", 1)[1].strip()
                current_intf = {
                    "name": intf_name,
                    "description": "",
                    "ip": "",
                    "mask": "",
                    "cidr": "",
                    "network": "",
                    "mode": "unconfigured",
                    "access_vlan": "",
                    "native_vlan": "",
                    "allowed_vlans": "",
                    "acl_in": "",
                    "acl_out": "",
                    "shutdown": False,
                }
                interfaces.append(current_intf)
                continue

            vlan_match = re.match(r"^vlan\s+(\d+)$", stripped)
            if vlan_match:
                current_vlan = vlan_match.group(1)
                vlans.setdefault(current_vlan, f"VLAN{current_vlan}")
                continue

            ospf_match = re.match(r"^router ospf\s+(\d+)$", stripped)
            if ospf_match:
                ospf["pid"] = ospf_match.group(1)
                in_ospf = True
                continue
            continue

        if current_intf is not None:
            if stripped.startswith("description "):
                current_intf["description"] = stripped.split("description ", 1)[1].strip()
            elif stripped.startswith("ip address "):
                parts = stripped.split()
                if len(parts) >= 4 and parts[2] not in {"dhcp", "negotiated"}:
                    ip_str, mask_str = parts[2], parts[3]
                    current_intf["ip"] = ip_str
                    current_intf["mask"] = mask_str
                    if current_intf["mode"] == "unconfigured":
                        current_intf["mode"] = "routed"
                    try:
                        iface = ipaddress.IPv4Interface(f"{ip_str}/{mask_str}")
                        current_intf["cidr"] = str(iface)
                        current_intf["network"] = str(iface.network)
                    except ValueError:
                        current_intf["cidr"] = f"{ip_str} {mask_str}"
            elif stripped == "switchport mode access":
                current_intf["mode"] = "access"
            elif stripped == "switchport mode trunk":
                current_intf["mode"] = "trunk"
            elif stripped.startswith("switchport access vlan "):
                current_intf["access_vlan"] = stripped.split()[-1]
            elif stripped.startswith("switchport trunk native vlan "):
                current_intf["native_vlan"] = stripped.split()[-1]
            elif stripped.startswith("switchport trunk allowed vlan "):
                current_intf["allowed_vlans"] = stripped.split("allowed vlan ", 1)[1].strip()
            elif stripped.startswith("ip access-group "):
                parts = stripped.split()
                if len(parts) >= 4:
                    if parts[3].lower() == "in":
                        current_intf["acl_in"] = parts[2]
                    elif parts[3].lower() == "out":
                        current_intf["acl_out"] = parts[2]
            elif stripped == "shutdown":
                current_intf["shutdown"] = True
        elif current_vlan is not None:
            if stripped.startswith("name "):
                vlans[current_vlan] = stripped.split("name ", 1)[1].strip()
        elif in_ospf:
            if stripped.startswith("network "):
                ospf["networks"].append(stripped.split("network ", 1)[1].strip())
            elif stripped.startswith("passive-interface "):
                ospf["passive_interfaces"].append(stripped.split("passive-interface ", 1)[1].strip())

    has_switchports = any(i["mode"] in {"access", "trunk"} for i in interfaces)
    role = "L2 Switch" if (has_switchports and not ospf["pid"]) else "L3 Router"

    return {
        "hostname": hostname,
        "source_file": cfg_path.name,
        "role": role,
        "interfaces": interfaces,
        "vlans": vlans,
        "ospf": ospf,
        "ntp_servers": ntp_servers,
        "syslog_servers": syslog_servers,
        "aaa_enabled": bool(re.search(r"^aaa new-model\b", text, re.MULTILINE)),
        "snmpv3_enabled": bool(re.search(r"^snmp-server group\s+\S+\s+v3\s+priv", text, re.MULTILINE)),
    }


def infer_topology_links(devices: list[dict]) -> list[dict]:
    """Discover L3 subnet peers, L2/description uplinks, and ISP edge connections."""
    links: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    subnet_map: dict[str, list[tuple[str, str]]] = {}

    for dev in devices:
        for intf in dev["interfaces"]:
            if intf["shutdown"] or not intf["network"]:
                continue
            subnet_map.setdefault(intf["network"], []).append((dev["hostname"], intf["name"]))

    for net, endpoints in sorted(subnet_map.items()):
        if len(endpoints) < 2:
            continue
        for idx in range(len(endpoints)):
            for jdx in range(idx + 1, len(endpoints)):
                h1, i1 = endpoints[idx]
                h2, i2 = endpoints[jdx]
                if h1 == h2:
                    continue
                pair = tuple(sorted((h1, h2)))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                links.append(
                    {
                        "src": h1,
                        "dst": h2,
                        "label": f"{short_intf(i1)} ⟷ {short_intf(i2)} ({net})",
                    }
                )

    for dev in devices:
        src = dev["hostname"]
        for intf in dev["interfaces"]:
            desc = intf["description"]
            if intf["shutdown"] or not desc:
                continue

            if re.search(r"\b(isp|outside|internet)\b", desc, re.IGNORECASE):
                pair = tuple(sorted((src, "ISP")))
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    detail = intf["cidr"] or "WAN"
                    links.append(
                        {
                            "src": src,
                            "dst": "ISP",
                            "label": f"{short_intf(intf['name'])} ({detail})",
                        }
                    )
                continue

            for other in devices:
                dst = other["hostname"]
                if dst == src:
                    continue
                tokens = [dst]
                prefix = dst.split("-", 1)[0]
                if len(prefix) >= 2 and prefix not in tokens:
                    tokens.append(prefix)

                if any(re.search(rf"\b{re.escape(tok)}\b", desc, re.IGNORECASE) for tok in tokens):
                    pair = tuple(sorted((src, dst)))
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        mode_tag = "Trunk" if intf["mode"] == "trunk" else (intf["cidr"] or intf["mode"])
                        links.append(
                            {
                                "src": src,
                                "dst": dst,
                                "label": f"{short_intf(intf['name'])} ({mode_tag})",
                            }
                        )

    return links


def render_mermaid(devices: list[dict], links: list[dict]) -> str:
    """Build a Mermaid graph TD diagram representing devices and inferred links."""
    lines = ["graph TD"]
    has_isp = any(link["dst"] == "ISP" or link["src"] == "ISP" for link in links)
    if has_isp:
        lines.append('    ISP(("ISP / Internet"))')

    for dev in devices:
        nid = sanitize_node_id(dev["hostname"])
        label = f"{dev['hostname']}<br/>{dev['role']}"
        if dev["role"] == "L2 Switch":
            lines.append(f'    {nid}["{label}"]')
        else:
            lines.append(f'    {nid}(["{label}"])')

    for link in links:
        src_id = "ISP" if link["src"] == "ISP" else sanitize_node_id(link["src"])
        dst_id = "ISP" if link["dst"] == "ISP" else sanitize_node_id(link["dst"])
        lines.append(f'    {src_id} ---|"{link["label"]}"| {dst_id}')

    return "\n".join(lines)


def render_markdown(devices: list[dict], links: list[dict]) -> str:
    """Render full as-built network documentation in Markdown."""
    sections: list[str] = [
        "# As-Built Network Topology & Configuration Documentation",
        "",
        "_Auto-generated from rendered Cisco IOS configurations by `generate_docs.py`._",
        "",
        "## Network Topology",
        "",
        "```mermaid",
        render_mermaid(devices, links),
        "```",
        "",
        "## Device Inventory Summary",
        "",
        "| Device | Role | Interfaces | OSPF PID | AAA | SNMPv3 | NTP / Syslog |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
    ]

    for dev in devices:
        pid = dev["ospf"]["pid"] or "—"
        aaa = "Enabled" if dev["aaa_enabled"] else "Missing"
        snmp = "v3 authPriv" if dev["snmpv3_enabled"] else "Missing"
        mgmt = ", ".join(dev["ntp_servers"] + dev["syslog_servers"]) or "—"
        sections.append(
            f"| **`{dev['hostname']}`** | {dev['role']} | {len(dev['interfaces'])} | {pid} | {aaa} | {snmp} | {mgmt} |"
        )

    sections.extend(
        [
            "",
            "## Interface & IP Addressing Matrix",
            "",
            "| Device | Interface | State | Mode | IP / VLAN Assignment | ACL | Description |",
            "| :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
        ]
    )

    for dev in devices:
        for intf in dev["interfaces"]:
            state = "DOWN" if intf["shutdown"] else "UP"
            if intf["mode"] == "trunk":
                assign = f"Native {intf['native_vlan'] or '1'} / Allowed {intf['allowed_vlans'] or 'all'}"
            elif intf["mode"] == "access":
                assign = f"VLAN {intf['access_vlan'] or '1'}"
            else:
                assign = intf["cidr"] or "—"
            acls = ", ".join(
                part
                for part in (
                    f"{intf['acl_in']} (in)" if intf["acl_in"] else "",
                    f"{intf['acl_out']} (out)" if intf["acl_out"] else "",
                )
                if part
            ) or "—"
            desc = intf["description"] or "—"
            sections.append(
                f"| `{dev['hostname']}` | `{intf['name']}` | {state} | {intf['mode']} | {assign} | {acls} | {desc} |"
            )

    vlan_rows: list[str] = []
    for dev in devices:
        for vid, vname in sorted(dev["vlans"].items(), key=lambda kv: int(kv[0])):
            vlan_rows.append(f"| `{dev['hostname']}` | {vid} | `{vname}` |")

    if vlan_rows:
        sections.extend(
            [
                "",
                "## VLAN Database",
                "",
                "| Switch | VLAN ID | Name |",
                "| :--- | :---: | :--- |",
                *vlan_rows,
            ]
        )

    ospf_rows: list[str] = []
    for dev in devices:
        pid = dev["ospf"]["pid"]
        if not pid:
            continue
        nets = ", ".join(f"`{n}`" for n in dev["ospf"]["networks"]) or "—"
        passive = ", ".join(f"`{p}`" for p in dev["ospf"]["passive_interfaces"]) or "—"
        ospf_rows.append(f"| `{dev['hostname']}` | {pid} | {nets} | {passive} |")

    if ospf_rows:
        sections.extend(
            [
                "",
                "## OSPF Routing Summary",
                "",
                "| Router | Process ID | Advertised Networks | Passive Interfaces |",
                "| :--- | :---: | :--- | :--- |",
                *ospf_rows,
            ]
        )

    sections.append("")
    return "\n".join(sections)


def collect_config_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.glob("*.cfg"))
    return []


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate as-built Markdown documentation and Mermaid topology from Cisco IOS configs."
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        default=Path("configs"),
        help="Directory or single .cfg file to document (default: configs/)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/network_as_built.md"),
        help="Output Markdown documentation path (default: reports/network_as_built.md)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    target = args.target.resolve()

    if not target.exists():
        print(f"[ERROR] Target path not found: {args.target}")
        return 1

    cfg_files = collect_config_files(target)
    if not cfg_files:
        print(f"[ERROR] No .cfg files found under {args.target}")
        return 1

    devices = [parse_device_config(cfg) for cfg in cfg_files]
    links = infer_topology_links(devices)
    markdown = render_markdown(devices, links)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(markdown, encoding="utf-8")
    print(
        f"[DOCS] Generated as-built docs for {len(devices)} device(s) and {len(links)} link(s) "
        f"-> {args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
