![NetDevOps Compliance Gate](https://github.com/0nicchan0/netauto-lab/actions/workflows/compliance.yml/badge.svg)
[![Live Compliance Dashboard](https://img.shields.io/badge/Compliance_Dashboard-Live-2ea043?logo=githubpages&logoColor=white)](https://0nicchan0.github.io/netauto-lab/)

# Network Automation & Compliance Lab (`netauto-lab`)

Hands-on NetDevOps lab built in Python, Ansible, Jinja2, and GitHub Actions on Ubuntu (WSL 2), implementing automated Cisco IOS router/switch configuration generation, AES-256 secret management with Ansible Vault, and a 13-rule policy-as-code compliance gate.

## Pipeline Architecture

```text
YAML Data Models (router_vars.yml, switch_vars.yml)
        + Encrypted Secrets (vault.yml / Ansible Vault)
                        │
                        ▼
      Ansible + Jinja2 Templates (cisco_router.j2, cisco_switch.j2)
                        │
                        ▼
      Rendered Cisco IOS Configs (configs/ — runtime only, gitignored)
                        │
                        ▼
      Python Policy-as-Code Auditor (audit_configs.py — 13 rules)
                        │
         ┌──────────────┴──────────────┐
         ▼                             ▼
  Audit Reports                 GitHub Actions Gate
  (CSV, JSON & HTML Dashboard)  (Blocks PR merges to main on <100%)
