"""Offline mock unit tests for pull_and_audit.py (no live SSH required)."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pull_and_audit  # noqa: E402


def test_extract_hostname_parses_and_sanitizes() -> None:
    cfg = "!\nhostname R1-WORKSHOP/2\n!\n"
    assert pull_and_audit.extract_hostname(cfg, "10.0.0.1") == "R1-WORKSHOP_2"


def test_extract_hostname_falls_back_to_host_ip() -> None:
    cfg = "service password-encryption\n"
    assert pull_and_audit.extract_hostname(cfg, "10.0.0.1") == "10.0.0.1"


def test_normalize_config_strips_cisco_ios_noise() -> None:
    noisy_cfg = (
        "Building configuration...\n"
        "Current configuration : 4123 bytes\n"
        "! Last configuration change at 14:22:01 UTC Sat Jan 2 2027\n"
        "! NVRAM config last updated at 14:22:05 UTC Sat Jan 2 2027\n"
        "!\n"
        "hostname R1-CORE   \n"
        "\n"
        "service password-encryption\n"
        "!\n"
    )
    assert pull_and_audit.normalize_config(noisy_cfg) == [
        "hostname R1-CORE",
        "service password-encryption",
    ]


def test_diff_against_baseline_ignores_runtime_noise(tmp_path: Path) -> None:
    baseline = tmp_path / "R1-CORE.cfg"
    baseline.write_text("hostname R1-CORE\nip ssh version 2\n", encoding="utf-8")

    live_cfg = (
        "Building configuration...\n"
        "Current configuration : 1200 bytes\n"
        "!\n"
        "hostname R1-CORE\n"
        "!\n"
        "ip ssh version 2\n"
    )
    has_drift, diff_text = pull_and_audit.diff_against_baseline(live_cfg, baseline, "R1-CORE.cfg")
    assert has_drift is False
    assert diff_text == ""


def test_diff_against_baseline_detects_unauthorized_change(tmp_path: Path) -> None:
    baseline = tmp_path / "R1-CORE.cfg"
    baseline.write_text(
        "hostname R1-CORE\nline vty 0 4\n transport input ssh\n",
        encoding="utf-8",
    )

    drifted_live = "hostname R1-CORE\nline vty 0 4\n transport input telnet ssh\n"
    has_drift, diff_text = pull_and_audit.diff_against_baseline(
        drifted_live, baseline, "R1-CORE.cfg"
    )
    assert has_drift is True
    assert "- transport input ssh" in diff_text
    assert "+ transport input telnet ssh" in diff_text


def test_pull_running_config_calls_enable_when_secret_provided() -> None:
    mock_conn = MagicMock()
    mock_conn.send_command.return_value = "hostname LAB-R1\n!"
    mock_handler = MagicMock()
    mock_handler.return_value.__enter__.return_value = mock_conn

    with patch.object(pull_and_audit, "ConnectHandler", mock_handler):
        output = pull_and_audit.pull_running_config(
            host="10.99.0.1",
            username="netops",
            password="ssh-password",
            secret="enable-secret",
            port=22,
            device_type="cisco_ios",
        )

    assert output == "hostname LAB-R1\n!"
    mock_conn.enable.assert_called_once()
    mock_conn.send_command.assert_called_once_with("show running-config", read_timeout=30)


def test_pull_running_config_skips_enable_without_secret() -> None:
    mock_conn = MagicMock()
    mock_conn.send_command.return_value = "hostname LAB-SW1\n!"
    mock_handler = MagicMock()
    mock_handler.return_value.__enter__.return_value = mock_conn

    with patch.object(pull_and_audit, "ConnectHandler", mock_handler):
        output = pull_and_audit.pull_running_config(
            host="10.99.0.2",
            username="netops",
            password="ssh-password",
            secret=None,
            port=22,
            device_type="cisco_ios",
        )

    assert output == "hostname LAB-SW1\n!"
    mock_conn.enable.assert_not_called()


def test_main_saves_live_config_and_runs_auditor(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops"],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\nservice password-encryption\n",
    )

    recorded: dict[str, list[str]] = {}

    def fake_subprocess_run(cmd: list[str], check: bool = False) -> MagicMock:
        recorded["cmd"] = cmd
        proc = MagicMock()
        proc.returncode = 0
        return proc

    monkeypatch.setattr(pull_and_audit.subprocess, "run", fake_subprocess_run)

    rc = pull_and_audit.main()
    saved_cfg = tmp_path.resolve() / "live_configs" / "LAB-R1.cfg"

    assert rc == 0
    assert saved_cfg.exists()
    assert "hostname LAB-R1" in saved_cfg.read_text(encoding="utf-8")
    assert recorded["cmd"][1].endswith("audit_configs.py")
    assert recorded["cmd"][2] == str(tmp_path.resolve() / "live_configs")


def test_main_with_diff_writes_drift_report_and_returns_1_on_drift(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")

    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    (configs_dir / "LAB-R1.cfg").write_text(
        "hostname LAB-R1\nip ssh version 2\n", encoding="utf-8"
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops", "--diff"],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\nip ssh version 2\nsnmp-server community public RO\n",
    )
    monkeypatch.setattr(
        pull_and_audit.subprocess,
        "run",
        lambda cmd, check=False: MagicMock(returncode=0),
    )

    rc = pull_and_audit.main()
    diff_report = tmp_path.resolve() / "reports" / "LAB-R1_drift.diff"

    assert rc == 1
    assert diff_report.exists()
    assert "+snmp-server community public RO" in diff_report.read_text(encoding="utf-8")


def test_main_returns_1_on_auth_or_timeout_failure(monkeypatch) -> None:
    monkeypatch.setenv("NETAUTO_SSH_PASS", "wrong-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops"],
    )

    def raise_auth(**kwargs):
        raise NetmikoAuthenticationException("Invalid credentials")

    monkeypatch.setattr(pull_and_audit, "pull_running_config", raise_auth)
    assert pull_and_audit.main() == 1

    def raise_timeout(**kwargs):
        raise NetmikoTimeoutException("Timed out")

    monkeypatch.setattr(pull_and_audit, "pull_running_config", raise_timeout)
    assert pull_and_audit.main() == 1

def test_load_inventory_merges_defaults(tmp_path: Path) -> None:
    inv = tmp_path / "devices.yml"
    inv.write_text(
        "defaults:\n"
        "  port: 2222\n"
        "  device_type: cisco_xe\n"
        "  enable: true\n"
        "devices:\n"
        "  - name: R1-CORE\n"
        "    host: 10.0.0.1\n"
        "    user: netops\n"
        "  - name: SW1-BRANCH\n"
        "    host: 10.0.0.2\n"
        "    user: switchadmin\n"
        "    port: 22\n",
        encoding="utf-8",
    )
    targets = pull_and_audit.load_inventory(inv)
    assert len(targets) == 2
    assert targets[0]["port"] == 2222
    assert targets[0]["device_type"] == "cisco_xe"
    assert targets[0]["enable"] is True
    assert targets[1]["port"] == 22
    assert targets[1]["user"] == "switchadmin"


def test_main_inventory_pulls_multiple_devices_in_parallel_and_audits(
    tmp_path: Path, monkeypatch
) -> None:
    inv = tmp_path / "devices.yml"
    inv.write_text(
        "devices:\n"
        "  - name: R1-CORE\n"
        "    host: 10.99.0.1\n"
        "    user: netops\n"
        "  - name: R2-BRANCH\n"
        "    host: 10.99.0.2\n"
        "    user: netops\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--inventory", str(inv), "--workers", "2"],
    )

    def fake_pull(**kwargs) -> str:
        name = "R1-CORE" if kwargs["host"] == "10.99.0.1" else "R2-BRANCH"
        return f"hostname {name}\nservice password-encryption\n"

    monkeypatch.setattr(pull_and_audit, "pull_running_config", fake_pull)
    monkeypatch.setattr(
        pull_and_audit.subprocess,
        "run",
        lambda cmd, check=False: MagicMock(returncode=0),
    )

    rc = pull_and_audit.main()
    live_dir = tmp_path.resolve() / "live_configs"
    assert rc == 0
    assert (live_dir / "R1-CORE.cfg").exists()
    assert (live_dir / "R2-BRANCH.cfg").exists()


def test_main_inventory_handles_partial_failure_without_aborting(
    tmp_path: Path, monkeypatch
) -> None:
    inv = tmp_path / "devices.yml"
    inv.write_text(
        "devices:\n"
        "  - name: R1-CORE\n"
        "    host: 10.99.0.1\n"
        "    user: netops\n"
        "  - name: R2-DOWN\n"
        "    host: 10.99.0.99\n"
        "    user: netops\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--inventory", str(inv)],
    )

    def fake_pull(**kwargs) -> str:
        if kwargs["host"] == "10.99.0.99":
            raise NetmikoTimeoutException("Unreachable")
        return "hostname R1-CORE\nip ssh version 2\n"

    monkeypatch.setattr(pull_and_audit, "pull_running_config", fake_pull)
    monkeypatch.setattr(
        pull_and_audit.subprocess,
        "run",
        lambda cmd, check=False: MagicMock(returncode=0),
    )

    rc = pull_and_audit.main()
    assert rc == 1
    assert (tmp_path.resolve() / "live_configs" / "R1-CORE.cfg").exists()


def test_main_inventory_with_diff_detects_drift_across_rack(
    tmp_path: Path, monkeypatch
) -> None:
    inv = tmp_path / "devices.yml"
    inv.write_text(
        "devices:\n"
        "  - name: R1-CORE\n"
        "    host: 10.99.0.1\n"
        "    user: netops\n"
        "  - name: SW1-BRANCH\n"
        "    host: 10.99.0.2\n"
        "    user: netops\n",
        encoding="utf-8",
    )
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    (configs_dir / "R1-CORE.cfg").write_text("hostname R1-CORE\nip ssh version 2\n", encoding="utf-8")
    (configs_dir / "SW1-BRANCH.cfg").write_text("hostname SW1-BRANCH\nip dhcp snooping\n", encoding="utf-8")

    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--inventory", str(inv), "--diff"],
    )

    def fake_pull(**kwargs) -> str:
        if kwargs["host"] == "10.99.0.1":
            return "hostname R1-CORE\nip ssh version 2\n"
        return "hostname SW1-BRANCH\nno ip dhcp snooping\n"

    monkeypatch.setattr(pull_and_audit, "pull_running_config", fake_pull)
    monkeypatch.setattr(
        pull_and_audit.subprocess,
        "run",
        lambda cmd, check=False: MagicMock(returncode=0),
    )

    rc = pull_and_audit.main()
    reports_dir = tmp_path.resolve() / "reports"
    assert rc == 1
    assert "No configuration drift" in (reports_dir / "R1-CORE_drift.diff").read_text(encoding="utf-8")
    assert "+no ip dhcp snooping" in (reports_dir / "SW1-BRANCH_drift.diff").read_text(encoding="utf-8")

def test_main_with_remediate_triggers_remediator_on_audit_failure(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops", "--remediate"],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\nline vty 0 4\n transport input telnet\n",
    )

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False) -> MagicMock:
        calls.append(cmd)
        return MagicMock(returncode=1 if len(calls) == 1 else 0)

    monkeypatch.setattr(pull_and_audit.subprocess, "run", fake_run)

    rc = pull_and_audit.main()
    assert rc == 1
    assert len(calls) == 2
    assert calls[0][1].endswith("audit_configs.py")
    assert calls[1][1].endswith("remediate_configs.py")
    assert "--output-dir" in calls[1]
    assert "--dry-run" not in calls[1]


def test_main_with_remediate_dry_run_passes_dry_run_flag(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops", "--remediate-dry-run"],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\n",
    )

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False) -> MagicMock:
        calls.append(cmd)
        return MagicMock(returncode=1 if len(calls) == 1 else 0)

    monkeypatch.setattr(pull_and_audit.subprocess, "run", fake_run)

    rc = pull_and_audit.main()
    assert rc == 1
    assert len(calls) == 2
    assert "--dry-run" in calls[1]


def test_main_with_remediate_skips_remediator_when_audit_passes(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        ["pull_and_audit.py", "--host", "10.99.0.1", "--user", "netops", "--remediate"],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\nip ssh version 2\n",
    )

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False) -> MagicMock:
        calls.append(cmd)
        return MagicMock(returncode=0)

    monkeypatch.setattr(pull_and_audit.subprocess, "run", fake_run)

    rc = pull_and_audit.main()
    assert rc == 0
    assert len(calls) == 1
    assert calls[0][1].endswith("audit_configs.py")


def test_main_with_custom_remediation_dir(tmp_path: Path, monkeypatch) -> None:
    custom_dir = tmp_path / "custom_fixes"
    monkeypatch.setattr(pull_and_audit, "__file__", str(tmp_path / "pull_and_audit.py"))
    monkeypatch.setenv("NETAUTO_SSH_PASS", "dummy-pass")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pull_and_audit.py",
            "--host",
            "10.99.0.1",
            "--user",
            "netops",
            "--remediate",
            "--remediation-dir",
            str(custom_dir),
        ],
    )
    monkeypatch.setattr(
        pull_and_audit,
        "pull_running_config",
        lambda **kwargs: "hostname LAB-R1\n",
    )

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False) -> MagicMock:
        calls.append(cmd)
        return MagicMock(returncode=1 if len(calls) == 1 else 0)

    monkeypatch.setattr(pull_and_audit.subprocess, "run", fake_run)

    rc = pull_and_audit.main()
    assert rc == 1
    assert str(custom_dir) in calls[1]
