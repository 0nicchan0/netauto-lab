#!/usr/bin/env python3
"""Export 13-rule Cisco IOS compliance audit findings in SARIF v2.1.0 format for GitHub Security."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from audit_configs import audit_config
from remediate_configs import RULE_SEVERITY

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "netauto-lab-auditor"
TOOL_VERSION = "1.3.0"
TOOL_URI = "https://github.com/0nicchan0/netauto-lab"

RULE_DESCRIPTIONS: dict[str, str] = {
    "MGMT-01": "Password encryption (service password-encryption) must be enabled.",
    "MGMT-02": "SSH version 2 must be enforced.",
    "MGMT-03": "All VTY lines must restrict transport input to SSH only.",
    "MGMT-04": "VTY exec-timeout must be configured between 1 and 15 minutes.",
    "MGMT-05": "Centralized NTP and Syslog servers must be configured.",
    "MGMT-06": "Authorized access MOTD login banner must be configured.",
    "MGMT-07": "AAA new-model with RADIUS/TACACS+ and local fallback must be configured.",
    "MGMT-08": "SNMPv3 authPriv must be enforced and legacy v1/v2c communities removed.",
    "CTRL-01": "OSPF passive interfaces must be configured to prevent rogue adjacencies.",
    "DATA-01": "Outside WAN interfaces must apply an anti-spoofing inbound ACL.",
    "L2-01": "DHCP Snooping must be enabled globally, per-VLAN, and trusted on uplinks.",
    "L2-02": "Active access ports must enforce PortFast, BPDU Guard, and Port Security.",
    "L2-03": "Trunk ports must disable DTP, prune allowed VLANs, and avoid native VLAN 1.",
}


def severity_to_sarif_level(severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def severity_to_security_score(severity: str) -> str:
    return {
        "CRITICAL": "9.0",
        "HIGH": "7.5",
        "MEDIUM": "5.0",
    }.get(severity, "3.0")


def extract_hostname(config_text: str, fallback: str) -> str:
    match = re.search(r"^hostname\s+(\S+)", config_text, re.MULTILINE)
    return match.group(1) if match else fallback


def build_sarif_rules() -> list[dict]:
    rules: list[dict] = []
    for rule_id, severity in RULE_SEVERITY.items():
        desc = RULE_DESCRIPTIONS.get(rule_id, f"Cisco IOS security control {rule_id}")
        rules.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": severity_to_sarif_level(severity)},
                "properties": {
                    "tags": ["security", "networking", "cisco-ios", "netdevops"],
                    "security-severity": severity_to_security_score(severity),
                },
            }
        )
    return rules


def build_sarif_report(
    cfg_files: list[Path],
    base_dir: Path,
    repo_root: Path | None = None,
) -> dict:
    """Audit Cisco config files and return a SARIF v2.1.0 dictionary."""
    root = (repo_root or Path(__file__).resolve().parent).resolve()
    results: list[dict] = []

    for cfg_path in cfg_files:
        config_text = cfg_path.read_text(encoding="utf-8")
        hostname = extract_hostname(config_text, cfg_path.stem)
        audit_result = audit_config(cfg_path, base_dir)

        try:
            artifact_uri = cfg_path.resolve().relative_to(root).as_posix()
        except ValueError:
            artifact_uri = cfg_path.name

        for check in audit_result["checks"]:
            if check["status"] != "FAIL":
                continue

            rule_id = check["id"]
            severity = RULE_SEVERITY.get(rule_id, "MEDIUM")
            detail = check.get("detail") or RULE_DESCRIPTIONS.get(rule_id, "Compliance check failed.")

            results.append(
                {
                    "ruleId": rule_id,
                    "level": severity_to_sarif_level(severity),
                    "message": {"text": f"[{hostname}] {detail}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": build_sarif_rules(),
                    }
                },
                "results": results,
            }
        ],
    }


def collect_config_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.glob("*.cfg"))
    return []


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit Cisco IOS configs and export findings as SARIF v2.1.0."
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        default=Path("configs"),
        help="Config directory or single .cfg file to audit (default: configs/)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/compliance.sarif"),
        help="Output SARIF file path (default: reports/compliance.sarif)",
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
    sarif_doc = build_sarif_report(cfg_files, base_dir)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    finding_count = len(sarif_doc["runs"][0]["results"])
    print(
        f"[SARIF] Exported {finding_count} finding(s) across {len(cfg_files)} config(s) "
        f"to {args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
