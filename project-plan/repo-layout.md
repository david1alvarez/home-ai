# Repository layout

Single monorepo, with per-host Terraform roots and a shared Ansible inventory. Structure committed from day one.

```
zerotrust-claw/
├── README.md                          # the plan artifact itself
├── justfile                           # operator entry points
├── terraform/
│   ├── sandbox/                       # state file isolated per host
│   │   ├── main.tf, providers.tf
│   │   ├── variables.tf, outputs.tf
│   │   ├── containers.tf              # LXCs 200, 201, 203
│   │   └── secrets.auto.tfvars        # gitignored
│   └── ai/
│       ├── main.tf, providers.tf
│       ├── variables.tf, outputs.tf
│       ├── containers.tf              # LXCs 302, 304
│       └── secrets.auto.tfvars        # gitignored
├── ansible/
│   ├── ansible.cfg
│   ├── inventory.yml                  # both hosts grouped under sandbox/ai
│   ├── site.yml                       # top-level orchestration (per-host playbooks)
│   ├── group_vars/
│   │   ├── all/
│   │   │   ├── main.yml               # constants shared across both hosts (conventions.md)
│   │   │   └── vault.yml              # ansible-vault encrypted (both hosts)
│   │   ├── sandbox.yml                # sandbox-only constants
│   │   └── ai.yml                     # ai-only constants
│   ├── host_vars/
│   │   └── pve-sandbox/
│   │       └── ollama-frontend-ca.pem  # staged from AI host by caddy role; consumed by guardian role
│   ├── playbooks/
│   │   ├── sandbox-host.yml           # sandbox PVE base + bridges + nftables
│   │   ├── ai-host.yml                # ai PVE base + bridges + nftables + ROCm
│   │   ├── guardian.yml
│   │   ├── openclaw.yml
│   │   ├── ntfy.yml
│   │   ├── ollama.yml
│   │   └── caddy.yml
│   └── roles/
│       ├── sandbox-host-base/
│       ├── ai-host-base/
│       ├── nftables-sandbox/
│       ├── nftables-ai/
│       ├── apparmor-openclaw/
│       ├── seccomp-openclaw/
│       ├── tailscale-host/             # only applied to sandbox host
│       ├── rocm/                       # only applied to ai host
│       ├── ollama/
│       ├── caddy/
│       ├── openclaw-lxc/
│       ├── openclaw/
│       ├── guardian/
│       └── ntfy/
├── guardian/                           # Rust crate
│   ├── Cargo.toml, Cargo.lock
│   ├── rust-toolchain.toml
│   ├── src/
│   │   ├── main.rs
│   │   ├── config.rs
│   │   ├── storage.rs
│   │   ├── audit.rs
│   │   ├── classifier.rs
│   │   ├── policy.rs
│   │   ├── metrics.rs
│   │   ├── api/{mod,llm,approval}.rs
│   │   ├── llm/{mod,ollama}.rs
│   │   ├── llm/frontier/{mod,anthropic,openai}.rs
│   │   ├── proxy/{mod,forward}.rs
│   │   ├── dns.rs
│   │   └── approval/{mod,notifier}.rs
│   ├── migrations/
│   │   ├── 0001_audit.sql
│   │   ├── 0002_audit_classifications.sql
│   │   └── 0003_approvals.sql
│   ├── tests/                         # integration
│   └── config.example.toml
└── docs/runbooks/
    ├── 01-update-guardian.md
    ├── 02-rotate-frontier-key.md
    ├── 03-audit-forensics.md
    ├── 04-restart-recovery.md
    ├── 05-disaster-recovery.md
    ├── 06-add-frontier-provider.md
    ├── 07-rotate-caddy-bearer.md
    ├── 08-rotate-caddy-tls.md
    └── 09-add-trusted-consumer.md
```

## Tooling choices

| Concern | Tool | Rationale |
|---|---|---|
| LXC provisioning | Terraform with `bpg/proxmox` provider | actively maintained, current PVE 9 support |
| Per-host Terraform isolation | Separate root modules + state | clean blast radius; loss of one host's state doesn't affect the other |
| Runtime config | Ansible | matches existing homelab pattern |
| Multi-host inventory | Ansible groups (`sandbox`, `ai`) | playbooks target groups, roles are reusable per host |
| Secrets at rest in repo | `ansible-vault` | adequate for personal scale; no Vault/SOPS overhead |
| Secrets at rest at runtime | TOML/Caddyfile at restrictive mode owned by service user | standard Linux file ACL is sufficient |
| Rust toolchain | stable, pinned via `rust-toolchain.toml` | reproducibility |
| Front-end on AI host | Caddy 2.x official Debian package | smallest reverse-proxy attack surface; bearer auth via header_regexp matchers; TLS file-mode cert; no DB. Avoids the LiteLLM CVE-2026-42208 class of attack surface (pre-auth SQLi against an LLM-gateway DB). |
| Build pipeline | local `cargo build --release` | no CI required for personal use |

## Terraform/Ansible split

Terraform creates LXC containers (network interfaces, base resources) per host. Ansible configures their runtime (services, configs, profiles). Each container is touched by both tools. Where Terraform's Proxmox provider can't express a piece of LXC config (raw `lxc.*` directives like AppArmor profile, seccomp profile, GPU device passthrough), Ansible templates `/etc/pve/lxc/<id>.conf` after Terraform creates the container.

Each Terraform root has its own state. The `bpg/proxmox` provider in each root targets exactly one Proxmox host (different `endpoint` URL per root). State files are gitignored. Operator backs up Terraform state out-of-band (recommended: encrypted S3-compatible bucket via the `s3` backend, or a manual rsync to a known location). Loss of state requires `terraform import` for each container — annoying but not catastrophic.
