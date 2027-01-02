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
