import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

TARGETS_FILE = Path("targets.txt")
LOG_FILE = Path("health_log.txt")
MAX_WORKERS = 10


def check_ping(host: str) -> bool:
    """Send 1 ICMP ping packet with a 2-second timeout."""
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


def check_target(target: tuple[str, int]) -> dict:
    """Run ping and port checks for a single target inside a worker thread."""
    host, port = target
    start = time.perf_counter()

    ping_ok = check_ping(host)
    port_ok = check_port(host, port)
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "host": host,
        "port": port,
        "ping": "UP" if ping_ok else "DOWN",
        "port_status": "OPEN" if port_ok else "CLOSED",
        "healthy": ping_ok and port_ok,
        "ms": elapsed_ms,
    }


def load_targets(file_path: Path) -> list[tuple[str, int]]:
    targets = []
    for raw_line in file_path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        host, port_str = line.split(",")
        targets.append((host.strip(), int(port_str.strip())))
    return targets


def main() -> None:
    targets = load_targets(TARGETS_FILE)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    overall_start = time.perf_counter()

    print(f"\n=== Multi-Threaded Health Check ({timestamp}) ===")
    print(f"Scanning {len(targets)} targets with {MAX_WORKERS} workers...\n")
    print(f"{'TARGET':<20} {'PORT':<8} {'PING':<8} {'PORT STATUS':<13} {'TIME'}")
    print("-" * 62)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        results = list(executor.map(check_target, targets))

    log_entries = []
    for r in results:
        print(
            f"{r['host']:<20} {r['port']:<8} {r['ping']:<8} "
            f"{r['port_status']:<13} {r['ms']:.0f} ms"
        )
        if not r["healthy"]:
            log_entries.append(
                f"[{timestamp}] ALERT: {r['host']}:{r['port']} | "
                f"Ping={r['ping']}, Port={r['port_status']}\n"
            )

    total_time = time.perf_counter() - overall_start
    print(f"\nDone in {total_time:.2f} seconds.")

    if log_entries:
        with LOG_FILE.open("a") as log_file:
            log_file.writelines(log_entries)
        print(f"[!] {len(log_entries)} issue(s) logged to {LOG_FILE}")
    else:
        print("[OK] All targets healthy.")


if __name__ == "__main__":
    main()