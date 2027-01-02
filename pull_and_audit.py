#!/usr/bin/env python3
"""Pull live Cisco IOS/IOS-XE running-config via Netmiko, audit compliance, and check baseline drift."""

from __future__ import annotations

import argparse
import difflib
import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

IOS_NOISE_PATTERNS = (
    re.compile(r"^Building configuration\.\.\.$"),
    re.compile(r"^Current configuration\s*:"),
    re.compile(r"^!\s*Last configuration change at\b"),
    re.compile(r"^!\s*NVRAM config last updated at\b"),
)


def extract_hostname(config_text: str, fallback: str) -> str:
    match = re.search(r"^hostname\s+(\S+)", config_text, re.MULTILINE)
    raw = match.group(1) if match else fallback
    return re.sub(r"[^A-Za-z0-9._-]", "_", raw)


def normalize_config(config_text: str) -> list[str]:
    """Strip Cisco IOS runtime headers, timestamps, blank lines, and standalone '!' dividers."""
    cleaned: list[str] = []
    for raw_line in config_text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped == "!":
            continue
        if any(pattern.match(stripped) for pattern in IOS_NOISE_PATTERNS):
            continue
        cleaned.append(line)
    return cleaned


def diff_against_baseline(
    live_config: str,
    baseline_path: Path,
    live_label: str,
) -> tuple[bool, str]:
    """Compare a pulled live config against a golden baseline config."""
    baseline_lines = normalize_config(baseline_path.read_text(encoding="utf-8"))
    live_lines = normalize_config(live_config)

    diff_lines = list(
        difflib.unified_diff(
            baseline_lines,
            live_lines,
            fromfile=f"baseline/{baseline_path.name}",
            tofile=f"live/{live_label}",
            lineterm="",
        )
    )
    return bool(diff_lines), "\n".join(diff_lines)


def pull_running_config(
    host: str,
    username: str,
    password: str,
    secret: str | None,
    port: int,
    device_type: str,
) -> str:
    device = {
        "device_type": device_type,
        "host": host,
        "username": username,
        "password": password,
        "port": port,
        "timeout": 15,
    }
    if secret:
        device["secret"] = secret

    with ConnectHandler(**device) as conn:
        if secret:
            conn.enable()
        return conn.send_command("show running-config", read_timeout=30)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Pull running-config from a live Cisco device, audit compliance, and check drift."
    )
    parser.add_argument("--host", required=True, help="Target router/switch IP or hostname")
    parser.add_argument("--user", required=True, help="SSH username")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument(
        "--device-type",
        default="cisco_ios",
        help="Netmiko device_type (default: cisco_ios)",
    )
    parser.add_argument(
        "--enable",
        action="store_true",
        help="Prompt for enable secret if user does not land in privileged EXEC mode",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Compare pulled config line-by-line against the Ansible golden baseline",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Custom golden config file path for --diff (default: configs/<HOSTNAME>.cfg)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    password = os.environ.get("NETAUTO_SSH_PASS") or getpass.getpass(
        f"SSH password for {args.user}@{args.host}: "
    )
    secret = None
    if args.enable:
        secret = os.environ.get("NETAUTO_ENABLE_SECRET") or getpass.getpass("Enable secret: ")

    print(f"[*] Connecting to {args.host}:{args.port} as {args.user} ({args.device_type})...")
    try:
        running_cfg = pull_running_config(
            host=args.host,
            username=args.user,
            password=password,
            secret=secret,
            port=args.port,
            device_type=args.device_type,
        )
    except NetmikoAuthenticationException:
        print(f"[ERROR] Authentication failed for {args.user}@{args.host}.")
        return 1
    except NetmikoTimeoutException:
        print(f"[ERROR] Connection timed out reaching {args.host}:{args.port}.")
        return 1
    except Exception as exc:
        print(f"[ERROR] Unexpected SSH error: {exc}")
        return 1

    base_dir = Path(__file__).resolve().parent
    live_dir = base_dir / "live_configs"
    live_dir.mkdir(parents=True, exist_ok=True)

    hostname = extract_hostname(running_cfg, args.host)
    cfg_path = live_dir / f"{hostname}.cfg"
    cfg_path.write_text(running_cfg.strip() + "\n", encoding="utf-8")
    print(f"[+] Saved running-config to {cfg_path.relative_to(base_dir)}")

    print(f"[*] Running 13-rule compliance audit against {live_dir.relative_to(base_dir)}/...")
    audit_proc = subprocess.run(
        [sys.executable, str(base_dir / "audit_configs.py"), str(live_dir)],
        check=False,
    )
    exit_code = audit_proc.returncode

    if args.diff:
        baseline_path = args.baseline if args.baseline else (base_dir / "configs" / f"{hostname}.cfg")
        if not baseline_path.exists():
            print(
                f"[ERROR] Baseline config not found at {baseline_path}. "
                "Run 'ansible-playbook generate_config.yml' first or specify --baseline <file>."
            )
            exit_code = 1
        else:
            has_drift, diff_text = diff_against_baseline(running_cfg, baseline_path, cfg_path.name)
            reports_dir = base_dir / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            diff_report_path = reports_dir / f"{hostname}_drift.diff"

            if has_drift:
                diff_report_path.write_text(diff_text + "\n", encoding="utf-8")
                print(f"\n[DRIFT] Configuration drift detected against {baseline_path}:")
                print(diff_text)
                print(f"\n[+] Unified diff saved to {diff_report_path.relative_to(base_dir)}")
                exit_code = 1
            else:
                diff_report_path.write_text("No configuration drift detected.\n", encoding="utf-8")
                print(f"\n[OK] Zero configuration drift against {baseline_path}.")

    print(
        '\nTip: View the live scorecard in Windows with:\n'
        '  explorer.exe "$(wslpath -w reports/compliance_dashboard.html)"'
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
