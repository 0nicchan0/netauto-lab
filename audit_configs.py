import csv
import json
import re
import sys
from datetime import datetime
from pathlib import Path

CONFIGS_DIR = Path("configs")
REPORTS_DIR = Path("reports")

RFC1918_PERMIT_RE = re.compile(
    r"^permit\s+\S+\s+"
    r"(10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b",
    re.IGNORECASE,
)


def get_blocks(lines: list[str], header_regex: str) -> list[tuple[str, list[str]]]:
    """Extract top-level Cisco IOS config blocks and their indented child lines."""
    blocks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith(" ") and re.match(header_regex, line):
            header = line.strip()
            children = []
            i += 1
            while i < len(lines) and lines[i].startswith(" "):
                children.append(lines[i].strip())
                i += 1
            blocks.append((header, children))
        else:
            i += 1
    return blocks


def audit_config(cfg_path: Path) -> dict:
    """Run Management, Control, and Data plane checks against a single .cfg file."""
    text = cfg_path.read_text()
    lines = text.splitlines()

    hostname_match = re.search(r"^hostname\s+(\S+)", text, re.MULTILINE)
    hostname = hostname_match.group(1) if hostname_match else cfg_path.stem

    checks = []

    def record(rule_id: str, plane: str, name: str, status: str, detail: str) -> None:
        checks.append({
            "hostname": hostname,
            "rule_id": rule_id,
            "plane": plane,
            "check": name,
            "status": status,
            "detail": detail,
        })

    # --- MANAGEMENT PLANE ---
    # MGMT-01: Password encryption
    if re.search(r"^service password-encryption$", text, re.MULTILINE):
        record("MGMT-01", "Management", "Password encryption", "PASS", "service password-encryption enabled")
    else:
        record("MGMT-01", "Management", "Password encryption", "FAIL", "Missing 'service password-encryption'")

    # MGMT-02: SSH version 2
    if re.search(r"^ip ssh version 2$", text, re.MULTILINE):
        record("MGMT-02", "Management", "SSH v2 enforced", "PASS", "ip ssh version 2 configured")
    else:
        record("MGMT-02", "Management", "SSH v2 enforced", "FAIL", "Missing 'ip ssh version 2'")

    # MGMT-03 & MGMT-04: VTY transport & idle timeout
    vty_blocks = get_blocks(lines, r"^line vty\b")
    if not vty_blocks:
        record("MGMT-03", "Management", "VTY SSH-only transport", "FAIL", "No 'line vty' section found")
        record("MGMT-04", "Management", "VTY idle timeout", "FAIL", "No 'line vty' section found")
    else:
        bad_transport = [
            hdr for hdr, cmds in vty_blocks
            if not any(re.match(r"^transport input ssh$", c) for c in cmds)
        ]
        if not bad_transport:
            record("MGMT-03", "Management", "VTY SSH-only transport", "PASS", "All VTY lines restrict transport to SSH")
        else:
            record("MGMT-03", "Management", "VTY SSH-only transport", "FAIL", f"SSH-only missing on: {', '.join(bad_transport)}")

        bad_timeout = []
        for hdr, cmds in vty_blocks:
            timeout_match = next((re.match(r"^exec-timeout\s+(\d+)", c) for c in cmds if c.startswith("exec-timeout")), None)
            if not timeout_match or not (1 <= int(timeout_match.group(1)) <= 15):
                bad_timeout.append(hdr)
        if not bad_timeout:
            record("MGMT-04", "Management", "VTY idle timeout", "PASS", "exec-timeout set between 1 and 15 minutes")
        else:
            record("MGMT-04", "Management", "VTY idle timeout", "FAIL", f"Missing/invalid exec-timeout on: {', '.join(bad_timeout)}")

    # MGMT-05: Centralized logging & NTP
    has_ntp = bool(re.search(r"^ntp server\s+\S+", text, re.MULTILINE))
    has_log = bool(re.search(r"^logging host\s+\S+", text, re.MULTILINE))
    if has_ntp and has_log:
        record("MGMT-05", "Management", "NTP & Syslog", "PASS", "Both NTP server and Syslog host configured")
    else:
        missing = [item for item, ok in [("NTP", has_ntp), ("Syslog", has_log)] if not ok]
        record("MGMT-05", "Management", "NTP & Syslog", "FAIL", f"Missing: {', '.join(missing)}")

    # MGMT-06: Legal login/MOTD banner
    if re.search(r"^banner\s+(motd|login)\b", text, re.MULTILINE):
        record("MGMT-06", "Management", "Login banner", "PASS", "Authorized access banner present")
    else:
        record("MGMT-06", "Management", "Login banner", "FAIL", "No MOTD or login banner configured")

    # MGMT-07: AAA & centralized RADIUS/TACACS+ authentication with local fallback
    has_aaa = bool(re.search(r"^aaa new-model$", text, re.MULTILINE))
    has_auth_login = bool(
        re.search(r"^aaa authentication login default group \S+ local$", text, re.MULTILINE)
    )
    has_aaa_server = bool(re.search(r"^(radius|tacacs) server\s+\S+", text, re.MULTILINE))
    if has_aaa and has_auth_login and has_aaa_server:
        record(
            "MGMT-07",
            "Management",
            "AAA & RADIUS auth",
            "PASS",
            "aaa new-model, server, and default login with local fallback configured",
        )
    else:
        missing = [
            lbl for lbl, ok in [
                ("aaa new-model", has_aaa),
                ("login fallback", has_auth_login),
                ("RADIUS/TACACS server", has_aaa_server),
            ] if not ok
        ]
        record("MGMT-07", "Management", "AAA & RADIUS auth", "FAIL", f"Missing: {', '.join(missing)}")

    # MGMT-08: Encrypted SNMPv3 (authPriv) with no legacy SNMPv1/v2c communities
    has_legacy_snmp = bool(re.search(r"^snmp-server community\s+", text, re.MULTILINE))
    has_snmpv3_group = bool(re.search(r"^snmp-server group\s+\S+\s+v3\s+priv\b", text, re.MULTILINE))
    has_snmpv3_user = bool(
        re.search(r"^snmp-server user\s+\S+\s+\S+\s+v3\s+auth\s+sha\b.*\bpriv\s+aes\b", text, re.MULTILINE)
    )
    if not has_legacy_snmp and has_snmpv3_group and has_snmpv3_user:
        record(
            "MGMT-08",
            "Management",
            "SNMPv3 authPriv",
            "PASS",
            "SNMPv3 SHA+AES enforced with no legacy v1/v2c community strings",
        )
    else:
        issues = []
        if has_legacy_snmp:
            issues.append("insecure snmp-server community present")
        if not has_snmpv3_group:
            issues.append("missing SNMPv3 priv group")
        if not has_snmpv3_user:
            issues.append("missing SNMPv3 SHA+AES user")
        record("MGMT-08", "Management", "SNMPv3 authPriv", "FAIL", "; ".join(issues))
        
    # --- CONTROL PLANE ---
    # CTRL-01: OSPF passive interfaces
    ospf_blocks = get_blocks(lines, r"^router ospf\b")
    if not ospf_blocks:
        record("CTRL-01", "Control", "OSPF passive interfaces", "N/A", "OSPF not configured on this device")
    else:
        has_passive = any(
            any(c.startswith("passive-interface") for c in cmds)
            for _, cmds in ospf_blocks
        )
        if has_passive:
            record("CTRL-01", "Control", "OSPF passive interfaces", "PASS", "Passive interfaces configured under OSPF")
        else:
            record("CTRL-01", "Control", "OSPF passive interfaces", "FAIL", "OSPF active without any passive-interface hardening")

    # --- DATA PLANE ---
    # DATA-01: External/ISP inbound ACL & anti-spoofing check
    interfaces = get_blocks(lines, r"^interface\s+")
    acls = {
        hdr.split()[-1]: cmds
        for hdr, cmds in get_blocks(lines, r"^ip access-list extended\s+")
    }

    outside_intfs = [
        (hdr, cmds) for hdr, cmds in interfaces
        if "ip nat outside" in cmds
        or any(re.search(r"^description\b.*\bISP\b", c, re.IGNORECASE) for c in cmds)
    ]

    if not outside_intfs:
        record("DATA-01", "Data", "WAN ACL & anti-spoofing", "N/A", "No ISP/outside interface on this device")
    else:
        issues = []
        for hdr, cmds in outside_intfs:
            acl_match = next((re.match(r"^ip access-group\s+(\S+)\s+in$", c) for c in cmds if c.startswith("ip access-group")), None)
            if not acl_match:
                issues.append(f"{hdr} has no inbound ACL")
                continue
            acl_name = acl_match.group(1)
            acl_rules = acls.get(acl_name, [])
            if not acl_rules:
                issues.append(f"ACL '{acl_name}' referenced on {hdr} is undefined")
                continue
            for rule in acl_rules:
                if RFC1918_PERMIT_RE.match(rule):
                    issues.append(f"{acl_name} permits private RFC1918 source: '{rule}'")

        if not issues:
            record("DATA-01", "Data", "WAN ACL & anti-spoofing", "PASS", "Outside interface ACL present with no RFC1918 source permits")
        else:
            record("DATA-01", "Data", "WAN ACL & anti-spoofing", "FAIL", "; ".join(issues))

            # --- LAYER 2 PLANE (Switches Only) ---
    is_switch = any(
        any(c.startswith("switchport") for c in cmds)
        for _, cmds in interfaces
    )

    if not is_switch:
        record("L2-01", "Layer 2", "DHCP Snooping", "N/A", "Not a Layer 2 switch")
        record("L2-02", "Layer 2", "Access port hardening", "N/A", "Not a Layer 2 switch")
        record("L2-03", "Layer 2", "Trunk port hardening", "N/A", "Not a Layer 2 switch")
    else:
        # L2-01: DHCP Snooping enabled globally, per-VLAN, and with a trusted uplink
        has_snoop = bool(re.search(r"^ip dhcp snooping$", text, re.MULTILINE))
        has_snoop_vlan = bool(re.search(r"^ip dhcp snooping vlan\s+\S+", text, re.MULTILINE))
        has_trust = any("ip dhcp snooping trust" in cmds for _, cmds in interfaces)
        if has_snoop and has_snoop_vlan and has_trust:
            record("L2-01", "Layer 2", "DHCP Snooping", "PASS", "Global, VLAN snooping, and trusted uplink configured")
        else:
            missing = [
                lbl for lbl, ok in [
                    ("global snooping", has_snoop),
                    ("VLAN snooping", has_snoop_vlan),
                    ("trusted port", has_trust),
                ] if not ok
            ]
            record("L2-01", "Layer 2", "DHCP Snooping", "FAIL", f"Missing: {', '.join(missing)}")

        # L2-02: Active access ports require PortFast, BPDU Guard, and Port Security
        access_issues = []
        for hdr, cmds in interfaces:
            if "switchport mode access" in cmds and "shutdown" not in cmds:
                for req in ("spanning-tree portfast", "spanning-tree bpduguard enable", "switchport port-security"):
                    if req not in cmds:
                        access_issues.append(f"{hdr} missing '{req}'")
        if not access_issues:
            record("L2-02", "Layer 2", "Access port hardening", "PASS", "Active access ports enforce PortFast, BPDU Guard & Port Security")
        else:
            record("L2-02", "Layer 2", "Access port hardening", "FAIL", "; ".join(access_issues))

        # L2-03: Trunk ports disable DTP, restrict VLANs, and avoid native VLAN 1
        trunk_issues = []
        for hdr, cmds in interfaces:
            if "switchport mode trunk" in cmds:
                if "switchport nonegotiate" not in cmds:
                    trunk_issues.append(f"{hdr} missing 'switchport nonegotiate'")
                if not any(c.startswith("switchport trunk allowed vlan") for c in cmds):
                    trunk_issues.append(f"{hdr} missing allowed VLAN list")
                native_match = next(
                    (re.match(r"^switchport trunk native vlan\s+(\d+)$", c) for c in cmds if c.startswith("switchport trunk native vlan")),
                    None,
                )
                if not native_match or int(native_match.group(1)) == 1:
                    trunk_issues.append(f"{hdr} uses default/unset native VLAN")
        if not trunk_issues:
            record("L2-03", "Layer 2", "Trunk port hardening", "PASS", "Trunks disable DTP, prune VLANs, and move native VLAN off VLAN 1")
        else:
            record("L2-03", "Layer 2", "Trunk port hardening", "FAIL", "; ".join(trunk_issues))
    scored = [c for c in checks if c["status"] != "N/A"]
    passed = sum(1 for c in scored if c["status"] == "PASS")
    score_pct = (passed / len(scored) * 100) if scored else 100.0

    return {
        "hostname": hostname,
        "file": str(cfg_path),
        "passed": passed,
        "total_applicable": len(scored),
        "score_pct": round(score_pct, 1),
        "checks": checks,
    }


def main() -> None:
    cfg_files = sorted(CONFIGS_DIR.glob("*.cfg"))
    if not cfg_files:
        print(f"[!] No .cfg files found in {CONFIGS_DIR}/")
        sys.exit(1)
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n=== Cisco Config Compliance Audit ({timestamp}) ===")

    all_results = []
    flat_rows = []

    for cfg_file in cfg_files:
        result = audit_config(cfg_file)
        all_results.append(result)
        flat_rows.extend(result["checks"])

        print(
            f"\n[{result['hostname']}] ({result['file']}) — "
            f"Score: {result['passed']}/{result['total_applicable']} ({result['score_pct']}%)"
        )
        print(f"{'ID':<9} {'PLANE':<12} {'CHECK':<25} {'STATUS':<7} {'DETAIL'}")
        print("-" * 92)
        for c in result["checks"]:
            print(
                f"{c['rule_id']:<9} {c['plane']:<12} {c['check']:<25} "
                f"{c['status']:<7} {c['detail']}"
            )

    # Save audit artifacts into reports/
    REPORTS_DIR.mkdir(exist_ok=True)
    json_path = REPORTS_DIR / "compliance_report.json"
    csv_path = REPORTS_DIR / "compliance_report.csv"

    json_path.write_text(json.dumps({"generated_at": timestamp, "devices": all_results}, indent=2))
    with csv_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["hostname", "rule_id", "plane", "check", "status", "detail"])
        writer.writeheader()
        writer.writerows(flat_rows)

    total_fails = sum(1 for r in flat_rows if r["status"] == "FAIL")
    print(f"\nReports saved to {csv_path} and {json_path}")
    if total_fails:
        print(f"[!] Audit finished with {total_fails} compliance failure(s).")
        sys.exit(1)
    else:
        print("[OK] All devices are 100% compliant.")


if __name__ == "__main__":
    main()
