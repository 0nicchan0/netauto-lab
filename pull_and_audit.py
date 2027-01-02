#!/usr/bin/env python3
"""Pull live Cisco IOS/IOS-XE running-configs via Netmiko (single or parallel inventory), audit compliance, check drift, and auto-remediate."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import difflib
import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
import yaml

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


def load_inventory(
    inventory_path: Path,
    cli_user: str | None = None,
    cli_enable: bool = False,
) -> list[dict]:
    """Load device targets from a YAML inventory file, merging defaults."""
    data = yaml.safe_load(inventory_path.read_text(encoding="utf-8")) or {}
    defaults = data.get("defaults") or {}
    raw_devices = data.get("devices") or []
    if not raw_devices:
        raise ValueError(f"No devices listed in inventory: {inventory_path}")

    targets: list[dict] = []
    for idx, entry in enumerate(raw_devices, start=1):
        host = entry.get("host")
        user = entry.get("user") or cli_user or defaults.get("user")
        if not host or not user:
            raise ValueError(f"Device #{idx} in {inventory_path} must define 'host' and 'user'.")

        targets.append(
            {
                "name": entry.get("name") or host,
                "host": str(host),
                "user": str(user),
                "port": int(entry.get("port", defaults.get("port", 22))),
                "device_type": str(
                    entry.get("device_type", defaults.get("device_type", "cisco_ios"))
                ),
                "enable": bool(cli_enable or entry.get("enable", defaults.get("enable", False))),
                "baseline": entry.get("baseline"),
            }
        )
    return targets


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


def pull_single_target(
    target: dict,
    password: str,
    secret: str | None,
    live_dir: Path,
    base_dir: Path,
) -> dict:
    """Connect to one target, save its running-config, and return the pull outcome."""
    host = target["host"]
    user = target["user"]
    port = target["port"]
    device_type = target["device_type"]
    target_secret = secret if target["enable"] else None

    print(f"[*] Connecting to {host}:{port} as {user} ({device_type})...")
    try:
        running_cfg = pull_running_config(
            host=host,
            username=user,
            password=password,
            secret=target_secret,
            port=port,
            device_type=device_type,
        )
    except NetmikoAuthenticationException:
        print(f"[ERROR] Authentication failed for {user}@{host}.")
        return {"target": target, "ok": False}
    except NetmikoTimeoutException:
        print(f"[ERROR] Connection timed out reaching {host}:{port}.")
        return {"target": target, "ok": False}
    except Exception as exc:
        print(f"[ERROR] Unexpected SSH error on {host}: {exc}")
        return {"target": target, "ok": False}

    hostname = extract_hostname(running_cfg, target["name"])
    cfg_path = live_dir / f"{hostname}.cfg"
    cfg_path.write_text(running_cfg.strip() + "\n", encoding="utf-8")
    print(f"[+] Saved running-config to {cfg_path.relative_to(base_dir)}")
    return {
        "target": target,
        "ok": True,
        "hostname": hostname,
        "cfg_path": cfg_path,
        "running_cfg": running_cfg,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Pull running-config from live Cisco devices, audit compliance, check drift, and auto-remediate."
    )
    parser.add_argument("--host", help="Single target router/switch IP or hostname")
    parser.add_argument("--user", help="SSH username (required with --host; optional override for --inventory)")
    parser.add_argument("--inventory", type=Path, help="YAML inventory file for parallel multi-device pulls")
    parser.add_argument("--workers", type=int, default=4, help="Max concurrent SSH threads (default: 4)")
    parser.add_argument("--port", type=int, default=22, help="SSH port for --host mode (default: 22)")
    parser.add_argument(
        "--device-type",
        default="cisco_ios",
        help="Netmiko device_type for --host mode (default: cisco_ios)",
    )
    parser.add_argument(
        "--enable",
        action="store_true",
        help="Prompt for enable secret if user does not land in privileged EXEC mode",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Compare pulled configs line-by-line against Ansible golden baselines",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Custom golden config file path for --diff in --host mode",
    )
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Auto-generate Cisco IOS remediation CLI scripts when live audit finds violations",
    )
    parser.add_argument(
        "--remediate-dry-run",
        action="store_true",
        help="Preview remediation CLI scripts to stdout on audit failure without writing files",
    )
    parser.add_argument(
        "--remediation-dir",
        type=Path,
        default=None,
        help="Custom output directory for generated remediation scripts (default: remediations/)",
    )
    args = parser.parse_args()
    if not args.inventory and not args.host:
        parser.error("Provide either --host and --user, or --inventory <file>.")
    if args.host and args.inventory:
        parser.error("Use either --host or --inventory, not both.")
    if args.host and not args.user:
        parser.error("--user is required when using --host.")
    return args


def main() -> int:
    args = parse_args()
    base_dir = Path(__file__).resolve().parent

    if args.inventory:
        try:
            targets = load_inventory(args.inventory, cli_user=args.user, cli_enable=args.enable)
        except Exception as exc:
            print(f"[ERROR] Failed to load inventory: {exc}")
            return 1
    else:
        targets = [
            {
                "name": args.host,
                "host": args.host,
                "user": args.user,
                "port": args.port,
                "device_type": args.device_type,
                "enable": args.enable,
                "baseline": None,
            }
        ]

    prompt_label = (
        f"SSH password for {len(targets)} inventory devices: "
        if args.inventory
        else f"SSH password for {args.user}@{args.host}: "
    )
    password = os.environ.get("NETAUTO_SSH_PASS") or getpass.getpass(prompt_label)

    secret = None
    if any(t["enable"] for t in targets):
        secret = os.environ.get("NETAUTO_ENABLE_SECRET") or getpass.getpass("Enable secret: ")

    live_dir = base_dir / "live_configs"
    live_dir.mkdir(parents=True, exist_ok=True)

    outcomes: list[dict] = []
    if len(targets) == 1:
        outcomes.append(pull_single_target(targets[0], password, secret, live_dir, base_dir))
    else:
        max_workers = max(1, min(args.workers, len(targets)))
        print(f"[*] Launching parallel SSH pull for {len(targets)} devices ({max_workers} workers)...")
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(pull_single_target, target, password, secret, live_dir, base_dir)
                for target in targets
            ]
            for future in as_completed(futures):
                outcomes.append(future.result())

    succeeded = [o for o in outcomes if o["ok"]]
    failed_pulls = [o for o in outcomes if not o["ok"]]

    if not succeeded:
        print("[ERROR] No device configs could be retrieved.")
        return 1

    print(f"[*] Running 13-rule compliance audit against {live_dir.relative_to(base_dir)}/...")
    audit_proc = subprocess.run(
        [sys.executable, str(base_dir / "audit_configs.py"), str(live_dir)],
        check=False,
    )
    exit_code = 1 if (failed_pulls or audit_proc.returncode != 0) else 0

    if args.remediate or args.remediate_dry_run:
        if audit_proc.returncode == 0:
            print("\n[OK] Live configs are 100% compliant — skipping remediation generation.")
        else:
            rem_dir = args.remediation_dir if args.remediation_dir else (base_dir / "remediations")
            rem_cmd = [
                sys.executable,
                str(base_dir / "remediate_configs.py"),
                str(live_dir),
                "--output-dir",
                str(rem_dir),
            ]
            if args.remediate_dry_run:
                rem_cmd.append("--dry-run")
            print("\n[*] Compliance failures detected — generating Cisco IOS remediation plans...")
            subprocess.run(rem_cmd, check=False)

    if args.diff:
        reports_dir = base_dir / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        for item in succeeded:
            hostname = item["hostname"]
            cfg_path = item["cfg_path"]
            custom_baseline = item["target"].get("baseline")

            if args.baseline and len(targets) == 1:
                baseline_path = args.baseline
            elif custom_baseline:
                bp = Path(custom_baseline)
                baseline_path = bp if bp.is_absolute() else (base_dir / bp)
            else:
                baseline_path = base_dir / "configs" / f"{hostname}.cfg"

            if not baseline_path.exists():
                print(
                    f"[ERROR] Baseline config not found for {hostname} at {baseline_path}. "
                    "Run 'ansible-playbook generate_config.yml' first or specify --baseline <file>."
                )
                exit_code = 1
                continue

            has_drift, diff_text = diff_against_baseline(
                item["running_cfg"], baseline_path, cfg_path.name
            )
            diff_report_path = reports_dir / f"{hostname}_drift.diff"

            if has_drift:
                diff_report_path.write_text(diff_text + "\n", encoding="utf-8")
                print(f"\n[DRIFT] Configuration drift detected for {hostname} against {baseline_path}:")
                print(diff_text)
                print(f"\n[+] Unified diff saved to {diff_report_path.relative_to(base_dir)}")
                exit_code = 1
            else:
                diff_report_path.write_text("No configuration drift detected.\n", encoding="utf-8")
                print(f"\n[OK] Zero configuration drift for {hostname} against {baseline_path}.")

    print(
        '\nTip: View the live scorecard in Windows with:\n'
        '  explorer.exe "$(wslpath -w reports/compliance_dashboard.html)"'
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
