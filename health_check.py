import socket
import subprocess
from datetime import datetime
from pathlib import Path

TARGETS_FILE = Path("targets.txt")
LOG_FILE = Path("health_log.txt")


def check_ping(host: str) -> bool:
    """Send 1 ICMP ping packet with a 2-second timeout (Linux/WSL)."""
    result = subprocess.run(
        ["ping", "-c", "1", "-W", "2", host],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def check_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Try opening a TCP connection to the target host and port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def main() -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n=== Network Health Check ({timestamp}) ===\n")
    print(f"{'TARGET':<20} {'PORT':<8} {'PING':<8} {'PORT STATUS'}")
    print("-" * 52)

    log_entries = []

    for raw_line in TARGETS_FILE.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        host, port_str = line.split(",")
        host = host.strip()
        port = int(port_str.strip())

        ping_ok = check_ping(host)
        port_ok = check_port(host, port)

        ping_status = "UP" if ping_ok else "DOWN"
        port_status = "OPEN" if port_ok else "CLOSED"

        print(f"{host:<20} {port:<8} {ping_status:<8} {port_status}")

        if not ping_ok or not port_ok:
            log_entries.append(
                f"[{timestamp}] ALERT: {host}:{port} | Ping={ping_status}, Port={port_status}\n"
            )

    if log_entries:
        with LOG_FILE.open("a") as log_file:
            log_file.writelines(log_entries)
        print(f"\n[!] {len(log_entries)} issue(s) logged to {LOG_FILE}")
    else:
        print("\n[OK] All targets healthy.")


if __name__ == "__main__":
    main()