# Phase 0 — Bootstrap (operator-driven, pre-handoff)

**Goal:** A workstation with all required tools installed; an initialized git repository with the directory skeleton from [repo-layout.md](repo-layout.md) populated; provider authentication configured for both hosts; ansible-vault password set up; UniFi VLANs and firewall rules configured per [conventions.md](conventions.md) and `section-2.md` §7.0. Performed by the operator manually before handing any phase off to Claude Code.

## 5.1 Workstation prerequisites

| Tool | Minimum version | Install method |
|---|---|---|
| Terraform | 1.6 | binary download or `tfenv` |
| Ansible | 2.16 | pipx |
| ansible-vault password file | — | local file `~/.config/ansible/vault-pass`, mode 0400 |
| OpenSSH client | any modern | OS package |
| `just` | 1.0 | OS package or cargo |
| `jq` | 1.6 | OS package |
| Rust toolchain | 1.83 | rustup, pinned via `rust-toolchain.toml` |
| `openssl` | 3.x | OS package — used to generate Caddy's self-signed leaf cert |
| `step-cli` (optional) | 0.25 | OS package — handy for cert inspection during bring-up |

## 5.2 Provider authentication

For each host:

```bash
# Sandbox host
export PVE_USERNAME="root@pam"
export PVE_PASSWORD="..."             # API token preferred; see bpg/proxmox docs
export PVE_ENDPOINT="https://pve-sandbox.lan:8006/"
cd terraform/sandbox && terraform init

# AI host
export PVE_USERNAME="root@pam"
export PVE_PASSWORD="..."
export PVE_ENDPOINT="https://pve-ai.lan:8006/"
cd terraform/ai && terraform init
```

Use API tokens with TLS verification enabled; do not disable `tls_insecure`. The two hosts get separate Proxmox API tokens — losing one doesn't compromise the other.

## 5.3 UniFi precondition

VLANs 10, 20, 30, 40 created on the UDM Pro per [conventions.md](conventions.md). Static IP reservations:

- `pve-sandbox` mgmt → 10.10.10.1
- Guardian (LXC 200, eth0) → 10.10.10.20
- Guardian (LXC 200, eth1) → 10.10.20.20 (static, set in Terraform; reserve in UniFi to prevent collision)
- Caddy (LXC 304, eth0) → 10.10.20.30 (static; reserve)
- Caddy (LXC 304, eth1) → 10.10.30.30 (static; reserve)
- Home Assistant → 10.10.30.40 (or whatever HA is currently on; move to VLAN 30 if needed)
- `pve-ai` mgmt → 10.10.40.1
- Ollama (LXC 302, eth1) → 10.10.40.20

Firewall rules per the table in [conventions.md](conventions.md). Verify with the `section-2.md` §7.0 verifications before starting Phase 1.
