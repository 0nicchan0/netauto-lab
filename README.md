![NetDevOps Compliance Gate](https://github.com/0nicchan0/netauto-lab/actions/workflows/compliance.yml/badge.svg)

# Network Automation & Compliance Lab (`netauto-lab`)

Hands-on NetDevOps lab built in Python, Ansible, and Jinja2 on Ubuntu (WSL 2), covering network health monitoring, automated Cisco IOS configuration generation, and policy-as-code security auditing.

## Projects Included

1. **Multi-Threaded Health Checker (`health_check_mt.py`)**
   - Uses `ThreadPoolExecutor` to run parallel ICMP ping and TCP port checks against `targets.txt`.
   - Logs unreachable hosts and closed ports with timestamps to `health_log.txt`.

2. **Local Toolkit Provisioner (`setup_nettools.yml`)**
   - Idempotent Ansible playbook that installs and verifies `nmap`, `mtr`, `traceroute`, `whois`, and `dnsutils` on Ubuntu.

3. **Cisco IOS Config Generator & Compliance Gate (`generate_config.yml` + `audit_configs.py`)**
   - Separates network data (`router_vars.yml`) from IOS syntax (`templates/cisco_router.j2`) to render multi-role configs (`R1-CORE` with OSPF, static routing, WAN ACL, and NAT Overload; `R2-BRANCH` with Router-on-a-Stick VLANs and Guest isolation).
   - Runs `audit_configs.py` across Management, Control, and Data plane controls, exports CSV/JSON audit reports to `reports/`, and blocks downstream deployment via `ansible.builtin.assert` if any rule fails.

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run multi-threaded health check
python3 health_check_mt.py

# Generate Cisco configs and enforce 100% compliance gate
ansible-playbook generate_config.yml

---

### 4. Initialize Git and Create Your First Commit
In your VS Code terminal inside `~/netauto-lab`, initialize the repo and inspect what Git plans to track **before** committing:

```bash
git init
git status