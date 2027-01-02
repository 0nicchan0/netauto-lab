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
