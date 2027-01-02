![NetDevOps Compliance Gate](https://github.com/0nicchan0/netauto-lab/actions/workflows/compliance.yml/badge.svg)
[![Live Compliance Dashboard](https://img.shields.io/badge/Compliance_Dashboard-Live-2ea043?logo=githubpages&logoColor=white)](https://0nicchan0.github.io/netauto-lab/)

# Network Automation & Compliance Lab (`netauto-lab`)

Hands-on NetDevOps lab built in Python, Ansible, Jinja2, Netmiko, `pytest`, and GitHub Actions on Ubuntu (WSL 2), implementing automated Cisco IOS router/switch configuration generation, AES-256 secret management with Ansible Vault, a 13-rule policy-as-code compliance gate, live drift auditing, and an auto-published GitHub Pages dashboard.

## Pipeline Architecture

```text
YAML Data Models (router_vars.yml, switch_vars.yml)
        + Encrypted Secrets (vault.yml / Ansible Vault)
                        │
                        ▼
      Ansible + Jinja2 Templates (cisco_router.j2, cisco_switch.j2)
                        │
                        ▼
      Rendered Golden Configs (configs/ — runtime only, gitignored)
                        │
      ┌─────────────────┴─────────────────┐
      ▼                                   ▼
pytest Regression & Mock Suite     Python Policy-as-Code Auditor
(22 unit tests — CI enforced)      (audit_configs.py — 13 rules)
                                          │
                    ┌─────────────────────┼─────────────────────┐
                    ▼                     ▼                     ▼
          Audit Reports            GitHub Actions Gate    GitHub Pages
          (CSV, JSON & HTML)       (Blocks PR on <100%)   (Live Dashboard)

Live Hardware Path (Read-Only):
Cisco IOS/IOS-XE ──[Netmiko SSH]──► pull_and_audit.py ──► 13-Rule Audit + --diff vs Golden Baseline
```

## Managed Network Devices

| Hostname | Role | Data Model | Jinja2 Template | Active Controls |
| :--- | :--- | :--- | :--- | :--- |
| **`R1-CORE`** | Core / Edge Router (OSPF + WAN ACL) | `router_vars.yml` | `templates/cisco_router.j2` | 10 / 13 (`L2-*` N/A) |
| **`R2-BRANCH`** | Branch Router (OSPF + Inter-VLAN) | `router_vars.yml` | `templates/cisco_router.j2` | 9 / 13 (`DATA-01`, `L2-*` N/A) |
| **`SW1-BRANCH`** | Layer 2 Access Switch (VLANs 10, 20, 99, 999) | `switch_vars.yml` | `templates/cisco_switch.j2` | 11 / 13 (`CTRL-01`, `DATA-01` N/A) |

## Policy-as-Code Compliance Baseline (13 Rules)

| Rule ID | Plane | Control | Enforced Standard |
| :--- | :--- | :--- | :--- |
| `MGMT-01` | Management | Password encryption | `service password-encryption` enabled |
| `MGMT-02` | Management | SSH v2 enforced | `ip ssh version 2` configured |
| `MGMT-03` | Management | VTY SSH-only transport | All VTY lines set `transport input ssh` |
| `MGMT-04` | Management | VTY idle timeout | `exec-timeout` configured between 1 and 15 minutes |
| `MGMT-05` | Management | NTP & Syslog | Centralized `ntp server` and `logging host` configured |
| `MGMT-06` | Management | Login banner | Authorized access `banner motd` present |
| `MGMT-07` | Management | AAA & RADIUS auth | `aaa new-model`, RADIUS/TACACS+ server, and local fallback |
| `MGMT-08` | Management | SNMPv3 `authPriv` | SHA + AES SNMPv3 enforced; legacy v1/v2c communities blocked |
| `CTRL-01` | Control | OSPF passive interfaces | Passive interfaces configured under OSPF |
| `DATA-01` | Data | WAN ACL & anti-spoofing | Outside ACL applied with no RFC1918 source permits |
| `L2-01` | Layer 2 | DHCP Snooping | Global snooping, VLAN snooping, and trusted uplink configured |
| `L2-02` | Layer 2 | Access port hardening | Active access ports enforce PortFast, BPDU Guard & Port Security |
| `L2-03` | Layer 2 | Trunk port hardening | Trunks disable DTP (`nonegotiate`), prune VLANs, and avoid native VLAN 1 |

## Projects Included

1. **Multi-Threaded Health Checker (`health_check_mt.py`)**
   - Uses `ThreadPoolExecutor` to run parallel ICMP ping and TCP port checks against `targets.txt`.
   - Logs unreachable hosts and closed ports with timestamps to `health_log.txt`.

2. **Local Toolkit Provisioner (`setup_nettools.yml`)**
   - Idempotent Ansible playbook that installs and verifies `nmap`, `mtr`, `traceroute`, `whois`, and `dnsutils` on Ubuntu.

3. **Cisco IOS Config Generator, Vault & Compliance Gate (`generate_config.yml`, `audit_configs.py`)**
   - Renders hardened Cisco IOS router and switch configs from YAML + Jinja2 templates with RADIUS and SNMPv3 keys decrypted at runtime from AES-256 `vault.yml`.
   - Audits all generated configs against the 13-rule baseline, exporting `reports/compliance_report.csv`, `reports/compliance_report.json`, and an interactive `reports/compliance_dashboard.html`.
   - Enforces a strict CI/CD gate via `.github/workflows/compliance.yml` and GitHub Branch Protection Rulesets on `main`, automatically publishing the live dashboard to GitHub Pages on merge.

4. **Live Config Pull & Baseline Drift Auditor (`pull_and_audit.py`)**
   - Connects read-only over SSH via Netmiko (`show running-config`), saves output to gitignored `live_configs/`, and scores the live device against all 13 rules.
   - Optional `--diff` flag strips Cisco IOS runtime noise and runs a unified line-by-line drift diff against the Ansible golden baseline (`configs/<HOSTNAME>.cfg`), exporting `reports/<HOSTNAME>_drift.diff`.

5. **Automated Regression & Mock Test Suite (`tests/`)**
   - 22 `pytest` checks covering compliant baselines, intentional policy violations (Telnet, SNMPv2c, RFC1918 WAN permits, native VLAN 1, missing BPDU Guard/DHCP Snooping), mocked Netmiko SSH collection, and `--diff` drift detection.

6. **Automated Cisco IOS Remediation Generator (`remediate_configs.py`)**
   - Evaluates non-compliant configs against the 13-rule baseline and generates context-aware Cisco IOS CLI remediation snippets (`remediations/<HOSTNAME>_remediation.cfg`) tagged by severity (`CRITICAL`, `HIGH`, `MEDIUM`).
   - Automatically detects device-specific details such as legacy SNMP community strings, OSPF process IDs, ISP interfaces, and active access/trunk ports, with a `--dry-run` preview mode.

7. **GitHub Security SARIF & Containerized CI (`export_sarif.py`, `Dockerfile`)**
   - Exports compliance findings in SARIF v2.1.0 (`reports/compliance.sarif`) for GitHub Code Scanning with CVSS-aligned severity scores.
   - Builds and tests the Docker image in CI (verifying `.vault_pass` and runtime configs are excluded) and publishes `ghcr.io/0nicchan0/netauto-lab:latest` to GitHub Packages on merge to `main`.

8. **Docs-as-Code Topology & As-Built Generator (`generate_docs.py`)**
   - Parses rendered Cisco IOS configs to auto-generate [As-Built Network Documentation](reports/network_as_built.md) with a Mermaid.js topology diagram, IP/interface matrix, VLAN database, and OSPF summary on every CI run.

## Secret Management & Security Posture

- **Zero plaintext secrets in Git:** RADIUS shared secrets and SNMPv3 `authPriv` credentials live exclusively in AES-256 encrypted `vault.yml`.
- **Runtime-only rendered & live configs:** `configs/` and `live_configs/` are gitignored and excluded from CI artifacts so decrypted device keys are never stored in version control or public downloads.
- **CI secret injection:** GitHub Actions decrypts `vault.yml` dynamically using the `ANSIBLE_VAULT_PASSWORD` repository secret and uploads only `reports/` as build artifacts.

## Local Setup & Usage

```bash
# 1. Clone and set up the virtual environment
git clone [https://github.com/0nicchan0/netauto-lab.git](https://github.com/0nicchan0/netauto-lab.git)
cd netauto-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Create your local Ansible Vault password file (gitignored)
printf '%s\n' '<your-vault-password>' > .vault_pass
chmod 600 .vault_pass

# 3. Run the 22-test pytest regression and mock suite
pytest -v

# 4. Generate golden configs and run the 13-rule compliance gate
ansible-playbook generate_config.yml

# 5. Open the HTML compliance dashboard (WSL 2)
explorer.exe "$(wslpath -w reports/compliance_dashboard.html)"

# 6. Read-only live device audit + baseline drift diff + auto-remediation
python3 pull_and_audit.py --inventory devices.yml --diff --remediate

# 7. Preview or generate Cisco IOS remediation CLI snippets for non-compliant configs
python3 remediate_configs.py configs/ --dry-run

# 8. Run the containerized NetDevOps test suite via Docker
docker build -t netauto-lab .
docker run --rm netauto-lab

## Repository Structure

```text
netauto-lab/
├── .github/workflows/
│   └── compliance.yml            # GitHub Actions CI gate + GitHub Pages deploy
├── templates/
│   ├── cisco_router.j2           # Cisco IOS L3 router Jinja2 template
│   └── cisco_switch.j2           # Cisco IOS L2 switch Jinja2 template
├── tests/
│   ├── test_audit_configs.py     # 12 regression tests for 13-rule auditor
│   └── test_pull_and_audit.py    # 10 offline mock tests for Netmiko & --diff
├── reports/
│   ├── compliance_report.csv     # Tabular compliance audit output
│   ├── compliance_report.json    # Structured JSON audit output
│   └── compliance_dashboard.html # Interactive HTML compliance scorecard
├── audit_configs.py              # 13-rule policy-as-code auditor + HTML generator
├── pull_and_audit.py             # Read-only Netmiko live auditor + --diff checker
├── generate_config.yml           # Ansible render + compliance gate playbook
├── router_vars.yml               # Global baseline + L3 router data model
├── switch_vars.yml               # L2 switch VLAN, trunk & access port model
├── vault.yml                     # AES-256 encrypted AAA/SNMPv3 secrets
├── health_check_mt.py            # Multi-threaded ICMP/TCP health checker
├── setup_nettools.yml            # Ubuntu network toolkit provisioner
├── ansible.cfg                   # Ansible inventory & vault defaults
├── inventory.ini                 # Local Ansible execution inventory
└── requirements.txt              # Python environment dependencies
```
