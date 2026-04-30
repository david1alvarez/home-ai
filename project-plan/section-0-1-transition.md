# Section 0 → Section 1 Transition

Checkpoint between Phase 0 (Bootstrap) and Phase 1 (Per-host base).

## What exists at this boundary

**Workstation state:**
- All required tools installed at minimum versions: Terraform ≥1.6, Ansible ≥2.16, OpenSSH, `just`, `jq`, Rust 1.83+, OpenSSL 3.x.
- `~/.config/ansible/vault-pass` exists, mode 0400.
- Git repository initialized with the directory skeleton from [repo-layout.md](repo-layout.md) committed.
- Per-host SSH keys generated: `id_ed25519_pve_sandbox`, `id_ed25519_pve_ai`.
- Two Proxmox API tokens (one per host), exportable as `PVE_USERNAME`/`PVE_PASSWORD`/`PVE_ENDPOINT`.
- `terraform init` has succeeded in both `terraform/sandbox/` and `terraform/ai/`.

**UniFi UDM Pro state:**
- VLANs 10, 20, 30, 40 created with subnets per [conventions.md](conventions.md).
- Static IP reservations: `pve-sandbox` mgmt → 10.10.10.1; Guardian eth0 → 10.10.10.20, eth1 → 10.10.20.20; Caddy eth0 → 10.10.20.30, eth1 → 10.10.30.30; Home Assistant → 10.10.30.40; `pve-ai` mgmt → 10.10.40.1; Ollama eth1 → 10.10.40.20.
- Firewall rules 1–9 from [conventions.md](conventions.md) applied at LAN In.

**Hosts:** Not yet provisioned. No Proxmox install, no LXCs, no service containers.

**Containers:** None.

**Listening ports:** None (no hosts up).

**Firewall posture:** UniFi-side rules in place; host-side nftables not yet applied.

## Verification commands

UniFi-side rules verified per `section-2.md` §7.0 (executed before starting Phase 1):

```bash
# From a workstation on VLAN 10:
nc -zv 10.10.20.30 443
# Expected: connection refused or timeout (Rule 9).

# From a workstation on VLAN 30:
nc -zv 10.10.20.30 443
# Expected: connection refused or timeout (Rule 6).

# From a workstation on VLAN 30:
nc -zv 10.10.30.30 443
# Expected: firewall permits the path; the connect itself fails because Caddy
# isn't running yet — that's correct.
```

Workstation tooling smoke checks:

```bash
terraform -version           # ≥1.6
ansible --version            # ≥2.16
just --version               # ≥1.0
rustc --version              # ≥1.83
openssl version              # 3.x
ls -l ~/.config/ansible/vault-pass   # mode 0400
```

## Open assumptions for Phase 1

- The Beelink and Framework Desktop hardware are physically assembled, with BIOS configured (IOMMU + virtualization enabled, Secure Boot disabled on the AI host).
- Both hosts have Proxmox VE 9.x installed on internal NVMe with ZFS-on-root and the correct hostnames (`pve-sandbox`, `pve-ai`).
- Each host is reachable on its respective management VLAN.
- Operator's SSH pubkey is installed via the Proxmox web console on each host.
- An `ansible` service user exists on each host with passwordless sudo scoped to `/usr/sbin/pct` and a separate SSH key.
- Enterprise Proxmox repo disabled, no-subscription repo enabled, `apt full-upgrade` run on each host.
