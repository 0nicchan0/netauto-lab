#!/usr/bin/env python3
"""Generate ready-to-apply Cisco IOS remediation CLI snippets for failed compliance rules."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from audit_configs import audit_config

RULE_SEVERITY: dict[str, str] = {
    "MGMT-01": "HIGH",
    "MGMT-02": "CRITICAL",
    "MGMT-03": "CRITICAL",
    "MGMT-04": "MEDIUM",
    "MGMT-05": "MEDIUM",
    "MGMT-06": "MEDIUM",
    "MGMT-07": "CRITICAL",
    "MGMT-08": "CRITICAL",
    "CTRL-01": "HIGH",
    "DATA-01": "CRITICAL",
    "L2-01": "HIGH",
    "L2-02": "HIGH",
    "L2-03": "HIGH",
}


def extract_hostname(config_text: str, fallback: str) -> str:
    match = re.search(r"^hostname\s+(\S+)", config_text, re.MULTILINE)
    raw = match.group(1) if match else fallback
    return re.sub(r"[^A-Za-z0-9._-]", "_", raw)


def parse_interfaces(config_text: str) -> dict[str, list[str]]:
    """Extract interface blocks mapped as {interface_name: [config_lines]}."""
    interfaces: dict[str, list[str]] = {}
    current_intf: str | None = None

    for raw_line in config_text.splitlines():
        line = raw_line.rstrip()
        if line.startswith("interface "):
            current_intf = line.split("interface ", 1)[1].strip()
            interfaces[current_intf] = []
        elif current_intf is not None:
            if line.startswith((" ", "\t")):
                interfaces[current_intf].append(line.strip())
            else:
                current_intf = None

    return interfaces


def build_rule_commands(rule_id: str, config_text: str) -> list[str]:
    """Build context-aware Cisco IOS remediation commands for a single failed rule."""
    interfaces = parse_interfaces(config_text)

    if rule_id == "MGMT-01":
        return ["service password-encryption"]

    if rule_id == "MGMT-02":
        return ["ip ssh version 2"]

    if rule_id == "MGMT-03":
        return [
            "line vty 0 4",
            " transport input ssh",
            "exit",
        ]

    if rule_id == "MGMT-04":
        return [
            "line vty 0 4",
            " exec-timeout 10 0",
            "exit",
        ]

    if rule_id == "MGMT-05":
        return [
            "ntp server <NTP_SERVER_IP>",
            "logging host <SYSLOG_SERVER_IP>",
        ]

    if rule_id == "MGMT-06":
        return [
            "banner motd ^C Authorized Access Only. All activity is monitored and logged. ^C",
        ]

    if rule_id == "MGMT-07":
        return [
            "aaa new-model",
            "radius server RADIUS-PRIMARY",
            " address ipv4 <RADIUS_SERVER_IP> auth-port 1812 acct-port 1813",
            " key <RADIUS_SHARED_SECRET>",
            "exit",
            "aaa group server radius RADIUS-SERVERS",
            " server name RADIUS-PRIMARY",
            "exit",
            "aaa authentication login default group RADIUS-SERVERS local",
        ]

    if rule_id == "MGMT-08":
        cmds: list[str] = []
        legacy = re.findall(r"^snmp-server community\s+(\S+)", config_text, re.MULTILINE)
        for comm in dict.fromkeys(legacy):
            cmds.append(f"no snmp-server community {comm}")
        cmds.extend(
            [
                "snmp-server group NETOPS-RO v3 priv",
                "snmp-server user netops-monitor NETOPS-RO v3 auth sha <SNMP_AUTH_KEY> priv aes 128 <SNMP_PRIV_KEY>",
            ]
        )
        return cmds

    if rule_id == "CTRL-01":
        ospf_match = re.search(r"^router ospf\s+(\d+)", config_text, re.MULTILINE)
        pid = ospf_match.group(1) if ospf_match else "1"
        return [
            f"router ospf {pid}",
            " passive-interface default",
            " no passive-interface <ROUTED_NEIGHBOR_INTF>",
            "exit",
        ]

    if rule_id == "DATA-01":
        outside_intf = "<OUTSIDE_ISP_INTF>"
        for name, lines in interfaces.items():
            if any(re.search(r"^description\s+.*(isp|outside)", ln, re.IGNORECASE) for ln in lines):
                outside_intf = name
                break
        return [
            "ip access-list extended WAN-IN",
            " deny ip 10.0.0.0 0.255.255.255 any",
            " deny ip 172.16.0.0 0.15.255.255 any",
            " deny ip 192.168.0.0 0.0.255.255 any",
            " permit tcp any any established",
            "exit",
            f"interface {outside_intf}",
            " ip access-group WAN-IN in",
            "exit",
        ]

    if rule_id == "L2-01":
        trunk_intf = "<UPLINK_TRUNK_INTF>"
        for name, lines in interfaces.items():
            if any("switchport mode trunk" in ln for ln in lines):
                trunk_intf = name
                break
        return [
            "ip dhcp snooping",
            "ip dhcp snooping vlan 10,20",
            f"interface {trunk_intf}",
            " ip dhcp snooping trust",
            "exit",
        ]

    if rule_id == "L2-02":
        access_ports = [
            name
            for name, lines in interfaces.items()
            if any("switchport mode access" in ln for ln in lines)
            and not any(ln == "shutdown" for ln in lines)
        ]
        targets = access_ports or ["<ACCESS_PORT_INTF>"]
        cmds = []
        for port in targets:
            cmds.extend(
                [
                    f"interface {port}",
                    " switchport port-security",
                    " spanning-tree portfast",
                    " spanning-tree bpduguard enable",
                    "exit",
                ]
            )
        return cmds

    if rule_id == "L2-03":
        trunk_ports = [
            name
            for name, lines in interfaces.items()
            if any("switchport mode trunk" in ln for ln in lines)
        ]
        targets = trunk_ports or ["<TRUNK_PORT_INTF>"]
        cmds = []
        for port in targets:
            cmds.extend(
                [
                    f"interface {port}",
                    " switchport nonegotiate",
                    " switchport trunk native vlan 99",
                    " switchport trunk allowed vlan 10,20,99",
                    "exit",
                ]
            )
        return cmds

    return [f"! Manual remediation required for {rule_id}"]


def generate_remediation(cfg_path: Path, base_dir: Path) -> dict:
    """Audit one Cisco config file and build a structured remediation plan."""
    config_text = cfg_path.read_text(encoding="utf-8")
    hostname = extract_hostname(config_text, cfg_path.stem)
    audit_result = audit_config(cfg_path, base_dir)
    failed_checks = [c for c in audit_result["checks"] if c["status"] == "FAIL"]

    if not failed_checks:
        return {
            "hostname": hostname,
            "cfg_path": cfg_path,
            "failed_count": 0,
            "findings": [],
            "script": "",
        }

    script_lines = [
        f"! Automated Cisco IOS Remediation Plan for {hostname}",
        f"! Source config: {cfg_path.name}",
        f"! Findings to remediate: {len(failed_checks)}",
        "! Review <PLACEHOLDER> values before applying to production hardware.",
        "!",
        "configure terminal",
        "!",
    ]

    findings: list[dict] = []
    for check in failed_checks:
        rule_id = check["id"]
        severity = RULE_SEVERITY.get(rule_id, "MEDIUM")
        detail = check.get("detail", "")
        commands = build_rule_commands(rule_id, config_text)

        findings.append(
            {
                "id": rule_id,
                "severity": severity,
                "detail": detail,
                "commands": commands,
            }
        )
        script_lines.append(f"! [{severity}] {rule_id} — {detail}")
        script_lines.extend(commands)
        script_lines.append("!")

    script_lines.extend(["end", "write memory", ""])
    return {
        "hostname": hostname,
        "cfg_path": cfg_path,
        "failed_count": len(failed_checks),
        "findings": findings,
        "script": "\n".join(script_lines),
    }


def collect_config_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.glob("*.cfg"))
    return []


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit Cisco IOS configs and generate ready-to-apply CLI remediation snippets."
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        default=Path("configs"),
        help="Config directory or single .cfg file to inspect (default: configs/)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("remediations"),
        help="Directory to write <HOSTNAME>_remediation.cfg files (default: remediations/)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print remediation snippets to stdout without writing files",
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

    base_dir = target.parent if target.is_file() else target
    total_fixes = 0

    for cfg_path in cfg_files:
        plan = generate_remediation(cfg_path, base_dir)
        hostname = plan["hostname"]

        if plan["failed_count"] == 0:
            print(f"[OK] {hostname}: 100% compliant — no remediation needed.")
            continue

        total_fixes += plan["failed_count"]
        severities = ", ".join(f"{f['id']}({f['severity']})" for f in plan["findings"])
        print(f"[FIX] {hostname}: {plan['failed_count']} finding(s) -> {severities}")

        if args.dry_run:
            print("-" * 72)
            print(plan["script"])
            print("-" * 72)
        else:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            out_file = args.output_dir / f"{hostname}_remediation.cfg"
            out_file.write_text(plan["script"], encoding="utf-8")
            print(f"      Saved remediation CLI to {out_file}")

    if total_fixes == 0:
        print("\n[OK] All inspected configs are compliant. Zero remediation scripts generated.")
    elif args.dry_run:
        print(f"\n[DRY-RUN] Previewed remediation plans for {total_fixes} finding(s).")
    else:
        print(f"\n[DONE] Generated remediation plans for {total_fixes} finding(s) in {args.output_dir}/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
