#!/usr/bin/env python3
"""Cisco IOS Policy-as-Code Compliance Auditor & HTML Dashboard Generator."""

from __future__ import annotations

import csv
import html
import json
import re
import sys
from datetime import datetime
from pathlib import Path


def extract_blocks(text: str, header_regex: str) -> list[tuple[str, list[str]]]:
    """Extract indented Cisco IOS configuration stanzas matching header_regex."""
    blocks: list[tuple[str, list[str]]] = []
    current_header: str | None = None
    current_lines: list[str] = []

    for line in text.splitlines():
        if re.match(header_regex, line):
            if current_header is not None:
                blocks.append((current_header, current_lines))
            current_header = line.strip()
            current_lines = []
        elif current_header is not None:
            if line.startswith((" ", "\t")):
                current_lines.append(line.strip())
            else:
                blocks.append((current_header, current_lines))
                current_header = None
                current_lines = []

    if current_header is not None:
        blocks.append((current_header, current_lines))

    return blocks


def audit_config(cfg_path: Path, base_dir: Path) -> dict:
    """Audit a single Cisco IOS config file against the 13-rule baseline."""
    text = cfg_path.read_text(encoding="utf-8")
    host_match = re.search(r"^hostname\s+(\S+)", text, re.MULTILINE)
    hostname = host_match.group(1) if host_match else cfg_path.stem

    try:
        rel_path = cfg_path.relative_to(base_dir).as_posix()
    except ValueError:
        rel_path = cfg_path.as_posix()

    checks: list[dict] = []

    def record(rule_id: str, plane: str, check: str, status: str, detail: str) -> None:
        checks.append(
            {
                "hostname": hostname,
                "file": rel_path,
                "id": rule_id,
                "plane": plane,
                "check": check,
                "status": status,
                "detail": detail,
            }
        )

    # --- MANAGEMENT PLANE ---

    # MGMT-01: Service password encryption
    if re.search(r"^service password-encryption$", text, re.MULTILINE):
        record("MGMT-01", "Management", "Password encryption", "PASS", "service password-encryption enabled")
    else:
        record("MGMT-01", "Management", "Password encryption", "FAIL", "service password-encryption missing")

    # MGMT-02: SSH version 2 enforced
    if re.search(r"^ip ssh version 2$", text, re.MULTILINE):
        record("MGMT-02", "Management", "SSH v2 enforced", "PASS", "ip ssh version 2 configured")
    else:
        record("MGMT-02", "Management", "SSH v2 enforced", "FAIL", "ip ssh version 2 missing")

    # MGMT-03 & MGMT-04: VTY transport & idle timeout
    vty_blocks = extract_blocks(text, r"^line vty\b")
    if not vty_blocks:
        record("MGMT-03", "Management", "VTY SSH-only transport", "FAIL", "No line vty blocks configured")
        record("MGMT-04", "Management", "VTY idle timeout", "FAIL", "No line vty blocks configured")
    else:
        ssh_only_ok = all(
            any(line == "transport input ssh" for line in lines) for _, lines in vty_blocks
        )
        if ssh_only_ok:
            record(
                "MGMT-03",
                "Management",
                "VTY SSH-only transport",
                "PASS",
                "All VTY lines restrict transport to SSH",
            )
        else:
            record(
                "MGMT-03",
                "Management",
                "VTY SSH-only transport",
                "FAIL",
                "One or more VTY lines do not enforce 'transport input ssh'",
            )

        timeout_ok = True
        for _, lines in vty_blocks:
            found_valid = False
            for line in lines:
                m = re.match(r"^exec-timeout\s+(\d+)\s+(\d+)$", line)
                if m:
                    mins, secs = int(m.group(1)), int(m.group(2))
                    if (1 <= mins < 15) or (mins == 15 and secs == 0):
                        found_valid = True
            if not found_valid:
                timeout_ok = False
                break

        if timeout_ok:
            record(
                "MGMT-04",
                "Management",
                "VTY idle timeout",
                "PASS",
                "exec-timeout set between 1 and 15 minutes",
            )
        else:
            record(
                "MGMT-04",
                "Management",
                "VTY idle timeout",
                "FAIL",
                "VTY exec-timeout missing or outside 1-15 minutes",
            )

    # MGMT-05: NTP & Syslog
    has_ntp = bool(re.search(r"^ntp server\s+\S+", text, re.MULTILINE))
    has_syslog = bool(re.search(r"^logging host\s+\S+", text, re.MULTILINE))
    if has_ntp and has_syslog:
        record("MGMT-05", "Management", "NTP & Syslog", "PASS", "Both NTP server and Syslog host configured")
    else:
        missing = [lbl for lbl, ok in [("NTP server", has_ntp), ("Syslog host", has_syslog)] if not ok]
        record("MGMT-05", "Management", "NTP & Syslog", "FAIL", f"Missing: {', '.join(missing)}")

    # MGMT-06: Login banner
    if re.search(r"^banner\s+(motd|login)\s+\S+", text, re.MULTILINE):
        record("MGMT-06", "Management", "Login banner", "PASS", "Authorized access banner present")
    else:
        record("MGMT-06", "Management", "Login banner", "FAIL", "Login/MOTD banner missing")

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
            lbl
            for lbl, ok in [
                ("aaa new-model", has_aaa),
                ("login fallback", has_auth_login),
                ("RADIUS/TACACS server", has_aaa_server),
            ]
            if not ok
        ]
        record("MGMT-07", "Management", "AAA & RADIUS auth", "FAIL", f"Missing: {', '.join(missing)}")

    # MGMT-08: Encrypted SNMPv3 (authPriv) with no legacy SNMPv1/v2c communities
    has_legacy_snmp = bool(re.search(r"^snmp-server community\s+", text, re.MULTILINE))
    has_snmpv3_group = bool(re.search(r"^snmp-server group\s+\S+\s+v3\s+priv\b", text, re.MULTILINE))
    has_snmpv3_user = bool(
        re.search(
            r"^snmp-server user\s+\S+\s+\S+\s+v3\s+auth\s+sha\b.*\bpriv\s+aes\b",
            text,
            re.MULTILINE,
        )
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
    ospf_blocks = extract_blocks(text, r"^router ospf\s+\d+")
    if not ospf_blocks:
        record("CTRL-01", "Control", "OSPF passive interfaces", "N/A", "OSPF not configured on this device")
    else:
        has_passive = any(
            any(line.startswith("passive-interface") for line in lines) for _, lines in ospf_blocks
        )
        if has_passive:
            record(
                "CTRL-01",
                "Control",
                "OSPF passive interfaces",
                "PASS",
                "Passive interfaces configured under OSPF",
            )
        else:
            record(
                "CTRL-01",
                "Control",
                "OSPF passive interfaces",
                "FAIL",
                "No passive-interface statements found under OSPF",
            )

    # --- DATA PLANE ---

    # DATA-01: WAN ACL & anti-spoofing
    iface_blocks = extract_blocks(text, r"^interface\s+\S+")
    wan_ifaces = [
        (hdr, lines)
        for hdr, lines in iface_blocks
        if any(
            re.search(r"^description\s+.*(isp|wan|outside)", line, re.IGNORECASE)
            or line == "ip nat outside"
            for line in lines
        )
    ]

    if not wan_ifaces:
        record("DATA-01", "Data", "WAN ACL & anti-spoofing", "N/A", "No ISP/outside interface on this device")
    else:
        acl_blocks = {
            hdr.split()[-1]: lines
            for hdr, lines in extract_blocks(text, r"^ip access-list\s+(extended|standard)\s+\S+")
        }
        rfc1918_permit_re = re.compile(
            r"^permit\s+\S+\s+(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)"
        )
        wan_issues: list[str] = []

        for hdr, lines in wan_ifaces:
            acl_names = [
                m.group(1)
                for line in lines
                if (m := re.match(r"^ip access-group\s+(\S+)\s+in$", line))
            ]
            if not acl_names:
                wan_issues.append(f"{hdr} missing inbound ip access-group")
                continue
            for acl_name in acl_names:
                acl_lines = acl_blocks.get(acl_name)
                if acl_lines is None:
                    wan_issues.append(f"ACL {acl_name} referenced on {hdr} is undefined")
                elif any(rfc1918_permit_re.match(al) for al in acl_lines):
                    wan_issues.append(f"ACL {acl_name} permits RFC1918 source traffic")

        if not wan_issues:
            record(
                "DATA-01",
                "Data",
                "WAN ACL & anti-spoofing",
                "PASS",
                "Outside interface ACL present with no RFC1918 source permits",
            )
        else:
            record("DATA-01", "Data", "WAN ACL & anti-spoofing", "FAIL", "; ".join(wan_issues))

    # --- LAYER 2 PLANE ---

    is_switch = bool(re.search(r"^\s*switchport\b", text, re.MULTILINE))
    if not is_switch:
        record("L2-01", "Layer 2", "DHCP Snooping", "N/A", "Not a Layer 2 switch")
        record("L2-02", "Layer 2", "Access port hardening", "N/A", "Not a Layer 2 switch")
        record("L2-03", "Layer 2", "Trunk port hardening", "N/A", "Not a Layer 2 switch")
    else:
        # L2-01: DHCP Snooping
        has_snoop_global = bool(re.search(r"^ip dhcp snooping$", text, re.MULTILINE))
        has_snoop_vlan = bool(re.search(r"^ip dhcp snooping vlan\s+\S+", text, re.MULTILINE))
        has_snoop_trust = any("ip dhcp snooping trust" in lines for _, lines in iface_blocks)

        if has_snoop_global and has_snoop_vlan and has_snoop_trust:
            record(
                "L2-01",
                "Layer 2",
                "DHCP Snooping",
                "PASS",
                "Global, VLAN snooping, and trusted uplink configured",
            )
        else:
            missing = [
                lbl
                for lbl, ok in [
                    ("global snooping", has_snoop_global),
                    ("VLAN snooping", has_snoop_vlan),
                    ("trusted uplink", has_snoop_trust),
                ]
                if not ok
            ]
            record("L2-01", "Layer 2", "DHCP Snooping", "FAIL", f"Missing: {', '.join(missing)}")

        # L2-02: Access port hardening
        active_access = [
            (hdr, lines)
            for hdr, lines in iface_blocks
            if "switchport mode access" in lines and "shutdown" not in lines
        ]
        access_issues: list[str] = []
        for hdr, lines in active_access:
            has_portfast = any(line.startswith("spanning-tree portfast") for line in lines)
            has_bpdu = "spanning-tree bpduguard enable" in lines
            has_psec = any(line.startswith("switchport port-security") for line in lines)
            if not (has_portfast and has_bpdu and has_psec):
                access_issues.append(hdr)

        if active_access and not access_issues:
            record(
                "L2-02",
                "Layer 2",
                "Access port hardening",
                "PASS",
                "Active access ports enforce PortFast, BPDU Guard & Port Security",
            )
        elif not active_access:
            record("L2-02", "Layer 2", "Access port hardening", "FAIL", "No active access ports found")
        else:
            record(
                "L2-02",
                "Layer 2",
                "Access port hardening",
                "FAIL",
                f"Un-hardened access ports: {', '.join(access_issues)}",
            )

        # L2-03: Trunk port hardening
        active_trunks = [
            (hdr, lines)
            for hdr, lines in iface_blocks
            if "switchport mode trunk" in lines and "shutdown" not in lines
        ]
        trunk_issues: list[str] = []
        for hdr, lines in active_trunks:
            no_dtp = "switchport nonegotiate" in lines
            pruned = any(line.startswith("switchport trunk allowed vlan ") for line in lines)
            native_match = next(
                (m for line in lines if (m := re.match(r"^switchport trunk native vlan\s+(\d+)$", line))),
                None,
            )
            native_ok = native_match is not None and int(native_match.group(1)) != 1
            if not (no_dtp and pruned and native_ok):
                trunk_issues.append(hdr)

        if active_trunks and not trunk_issues:
            record(
                "L2-03",
                "Layer 2",
                "Trunk port hardening",
                "PASS",
                "Trunks disable DTP, prune VLANs, and move native VLAN off VLAN 1",
            )
        elif not active_trunks:
            record("L2-03", "Layer 2", "Trunk port hardening", "FAIL", "No active trunk ports found")
        else:
            record(
                "L2-03",
                "Layer 2",
                "Trunk port hardening",
                "FAIL",
                f"Un-hardened trunk ports: {', '.join(trunk_issues)}",
            )

    passed = sum(1 for c in checks if c["status"] == "PASS")
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    scored = passed + failed
    score_pct = (passed / scored * 100.0) if scored else 100.0

    return {
        "hostname": hostname,
        "file": rel_path,
        "passed": passed,
        "failed": failed,
        "scored": scored,
        "score_pct": round(score_pct, 1),
        "checks": checks,
    }


def write_html_dashboard(csv_path: Path, html_path: Path, timestamp: str) -> None:
    """Generate a self-contained HTML compliance dashboard from the CSV report."""
    devices: dict[str, dict] = {}
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            hostname = row.get("hostname", "UNKNOWN")
            entry = devices.setdefault(hostname, {"file": row.get("file", ""), "checks": []})
            entry["checks"].append(
                {
                    "id": row.get("id", ""),
                    "plane": row.get("plane", ""),
                    "check": row.get("check", ""),
                    "status": row.get("status", "").upper(),
                    "detail": row.get("detail", ""),
                }
            )

    total_passed = sum(1 for d in devices.values() for c in d["checks"] if c["status"] == "PASS")
    total_failed = sum(1 for d in devices.values() for c in d["checks"] if c["status"] == "FAIL")
    total_na = sum(1 for d in devices.values() for c in d["checks"] if c["status"] == "N/A")
    total_scored = total_passed + total_failed
    overall_pct = (total_passed / total_scored * 100.0) if total_scored else 100.0
    gate_passed = total_failed == 0

    device_sections: list[str] = []
    for hostname, data in devices.items():
        checks = data["checks"]
        passed = sum(1 for c in checks if c["status"] == "PASS")
        failed = sum(1 for c in checks if c["status"] == "FAIL")
        scored = passed + failed
        pct = (passed / scored * 100.0) if scored else 100.0
        bar_color = "#2ea043" if failed == 0 else "#f85149"

        rows_html: list[str] = []
        for c in checks:
            status_cls = (
                "badge-pass"
                if c["status"] == "PASS"
                else "badge-fail"
                if c["status"] == "FAIL"
                else "badge-na"
            )
            rows_html.append(
                f'<tr data-status="{html.escape(c["status"])}">'
                f'<td><code>{html.escape(c["id"])}</code></td>'
                f'<td>{html.escape(c["plane"])}</td>'
                f'<td>{html.escape(c["check"])}</td>'
                f'<td><span class="badge {status_cls}">{html.escape(c["status"])}</span></td>'
                f'<td class="detail">{html.escape(c["detail"])}</td>'
                f"</tr>"
            )

        file_subtitle = (
            f'<span class="cfg-path">{html.escape(data["file"])}</span>' if data["file"] else ""
        )
        device_sections.append(
            f"""
        <section class="device-card">
          <div class="device-header">
            <div>
              <h2>{html.escape(hostname)}</h2>
              {file_subtitle}
            </div>
            <div class="device-score">
              <span class="score-text">{passed}/{scored} ({pct:.1f}%)</span>
              <div class="progress-track">
                <div class="progress-fill" style="width: {pct:.1f}%; background: {bar_color};"></div>
              </div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Plane</th>
                <th>Check</th>
                <th>Status</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {"".join(rows_html)}
            </tbody>
          </table>
        </section>
        """
        )

    gate_cls = "gate-pass" if gate_passed else "gate-fail"
    gate_label = "COMPLIANCE GATE: PASSED" if gate_passed else "COMPLIANCE GATE: BLOCKED"

    dashboard_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetDevOps Compliance Dashboard — netauto-lab</title>
  <style>
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --pass: #2ea043;
      --fail: #f85149;
      --na: #6e7681;
      --accent: #58a6ff;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1150px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      padding-bottom: 1.25rem;
      border-bottom: 1px solid var(--border);
      margin-bottom: 1.5rem;
    }}
    h1 {{ margin: 0; font-size: 1.6rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 0.25rem; }}
    .gate-pill {{
      padding: 0.45rem 0.95rem;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.85rem;
      letter-spacing: 0.04em;
    }}
    .gate-pass {{ background: rgba(46, 160, 67, 0.18); color: #3fb950; border: 1px solid var(--pass); }}
    .gate-fail {{ background: rgba(248, 81, 73, 0.18); color: #ff7b72; border: 1px solid var(--fail); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 1.75rem; font-weight: 700; margin-top: 0.25rem; }}
    .filters {{ display: flex; gap: 0.5rem; margin-bottom: 1.25rem; flex-wrap: wrap; }}
    .filter-btn {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.4rem 0.85rem;
      cursor: pointer;
      font-size: 0.85rem;
    }}
    .filter-btn.active {{ border-color: var(--accent); color: var(--accent); background: rgba(88, 166, 255, 0.12); }}
    .device-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 1.5rem;
      overflow: hidden;
    }}
    .device-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      padding: 1rem 1.25rem;
      border-bottom: 1px solid var(--border);
    }}
    .device-header h2 {{ margin: 0; font-size: 1.15rem; }}
    .cfg-path {{ color: var(--muted); font-size: 0.85rem; font-family: monospace; }}
    .device-score {{ min-width: 180px; text-align: right; }}
    .score-text {{ font-weight: 600; font-size: 0.95rem; }}
    .progress-track {{
      height: 8px;
      background: #21262d;
      border-radius: 999px;
      overflow: hidden;
      margin-top: 0.35rem;
    }}
    .progress-fill {{ height: 100%; border-radius: 999px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ padding: 0.65rem 1rem; text-align: left; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; background: #12171e; }}
    tr:last-child td {{ border-bottom: none; }}
    code {{ color: var(--accent); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .detail {{ color: var(--muted); }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
    }}
    .badge-pass {{ background: rgba(46, 160, 67, 0.2); color: #3fb950; }}
    .badge-fail {{ background: rgba(248, 81, 73, 0.2); color: #ff7b72; }}
    .badge-na {{ background: rgba(110, 118, 129, 0.25); color: #8b949e; }}
    tr.hidden {{ display: none; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>NetDevOps Compliance Dashboard</h1>
        <div class="meta">Repository: <code>0nicchan0/netauto-lab</code> &bull; Generated: {html.escape(timestamp)}</div>
      </div>
      <div class="gate-pill {gate_cls}">{gate_label}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Overall Score</div>
        <div class="kpi-value">{overall_pct:.1f}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Managed Devices</div>
        <div class="kpi-value">{len(devices)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Checks Passed</div>
        <div class="kpi-value" style="color: #3fb950;">{total_passed}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Checks Failed</div>
        <div class="kpi-value" style="color: {'#ff7b72' if total_failed else '#e6edf3'};">{total_failed}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Not Applicable</div>
        <div class="kpi-value" style="color: var(--muted);">{total_na}</div>
      </div>
    </div>

    <div class="filters">
      <button class="filter-btn active" onclick="filterRows('ALL', this)">All</button>
      <button class="filter-btn" onclick="filterRows('PASS', this)">PASS ({total_passed})</button>
      <button class="filter-btn" onclick="filterRows('FAIL', this)">FAIL ({total_failed})</button>
      <button class="filter-btn" onclick="filterRows('N/A', this)">N/A ({total_na})</button>
    </div>

    {"".join(device_sections)}
  </div>
  <script>
    function filterRows(status, btn) {{
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('tbody tr').forEach(row => {{
        row.classList.toggle('hidden', status !== 'ALL' && row.dataset.status !== status);
      }});
    }}
  </script>
</body>
</html>
"""
    html_path.write_text(dashboard_html, encoding="utf-8")


def main() -> int:
    base_dir = Path(__file__).resolve().parent
    configs_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else base_dir / "configs"
    reports_dir = base_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    cfg_files = sorted(configs_dir.glob("*.cfg"))
    if not cfg_files:
        print(f"[ERROR] No .cfg files found in {configs_dir}")
        return 1

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    results = [audit_config(cfg, base_dir) for cfg in cfg_files]

    print(f"\n=== Cisco Config Compliance Audit ({timestamp}) ===\n")
    for dev in results:
        print(
            f"[{dev['hostname']}] ({dev['file']}) — Score: "
            f"{dev['passed']}/{dev['scored']} ({dev['score_pct']:.1f}%)"
        )
        print(f"{'ID':<9} {'PLANE':<12} {'CHECK':<25} {'STATUS':<7} DETAIL")
        print("-" * 92)
        for c in dev["checks"]:
            print(f"{c['id']:<9} {c['plane']:<12} {c['check']:<25} {c['status']:<7} {c['detail']}")
        print()

    csv_path = reports_dir / "compliance_report.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["hostname", "file", "id", "plane", "check", "status", "detail"]
        )
        writer.writeheader()
        for dev in results:
            writer.writerows(dev["checks"])

    json_path = reports_dir / "compliance_report.json"
    json_payload = {
        "timestamp": timestamp,
        "overall_compliant": all(dev["failed"] == 0 for dev in results),
        "devices": results,
    }
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")

    html_path = reports_dir / "compliance_dashboard.html"
    write_html_dashboard(csv_path, html_path, timestamp)

    print(
        "Reports saved to reports/compliance_report.csv, "
        "reports/compliance_report.json, and reports/compliance_dashboard.html"
    )

    if any(dev["failed"] > 0 for dev in results):
        print("[FAIL] Compliance violations detected.")
        return 1

    print("[OK] All devices are 100% compliant.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
