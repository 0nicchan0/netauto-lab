#!/usr/bin/env python3
"""Pull live Cisco IOS/IOS-XE running-config via Netmiko and audit against baseline."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException


def extract_hostname(config_text: str, fallback: str) -> str:
    match = re.search(r"^hostname\s+(\S+)", config_text, re.MULTILINE)
    raw = match.group(1) if match else fallback
    return re.sub(r"[^A-Za-z0-9._-]", "_", raw)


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
        description="Pull running-config from a live Cisco device and run compliance audit."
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
    print(
        '\nTip: View the live scorecard in Windows with:\n'
        '  explorer.exe "$(wslpath -w reports/compliance_dashboard.html)"'
    )
    return audit_proc.returncode


if __name__ == "__main__":
    sys.exit(main())
