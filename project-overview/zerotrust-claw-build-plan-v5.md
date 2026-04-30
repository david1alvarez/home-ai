# Zero-Trust OpenClaw Sandbox — Build Plan (v5, two-host split)

A buildable, IaC-driven plan for running [OpenClaw](https://github.com/openclaw/openclaw) — an autonomous Node/TypeScript LLM agent — on a dedicated **sandbox** Proxmox VE host (Beelink mini-PC class), with the local LLM (Ollama on a Ryzen AI Max 395 / Framework Desktop with 128 GB unified LPDDR5x) running on a separate **AI** Proxmox VE host. A Rust security proxy ("Guardian") on the sandbox host gates all egress and frontier-model API calls; a Caddy-based front-end ("ollama-frontend") on the AI host terminates TLS and enforces bearer auth for every consumer of the local LLM.

This plan is written to be executed by Claude Code in plan mode. Every phase produces concrete artifacts (files at paths) and concrete verifications (commands with expected output). Anything done by hand outside of the IaC repository is a bug, with the documented exception of UniFi VLAN/firewall configuration on the UDM Pro, which is a precondition (§7.0).

> **Diff from v4.** v4 ran everything on one host with two host-only bridges (`vmbr1`, `vmbr2`). v5 splits Ollama onto a second host, replaces the host-only `vmbr2` with a tagged-VLAN crosslink between the two hosts, introduces a TLS-terminating front-end (Caddy) in front of Ollama, and exposes the front-end to additional consumers (Home Assistant, etc.) over separate VLANs. OpenClaw, Guardian, ntfy, the AppArmor/seccomp profiles, the audit hash chain, the approval state machine, the ntfy/Tailscale flow, and the Phase 6/7 logic are unchanged in substance. The Guardian → Ollama upstream URL changes from a host-only HTTP endpoint to a TLS endpoint with leaf-cert pinning. Where v4's diagram had `vmbr2`, v5 has a physical NIC on a tagged VLAN.

---

## 1. Purpose and threat model

OpenClaw is an autonomous agent: long-running, action-oriented, self-driven across sessions. It reads files, browses the web, runs subprocesses, calls LLMs (cloud and local), and acts on its own outputs. Its primary security failure mode is prompt injection — adversarial content embedded in a document, web page, or skill payload steering the agent into actions the user did not intend. See [arxiv.org/2603.12644v1](https://arxiv.org/html/2603.12644v1) (FASA / ClawGuard) for a published taxonomy of OpenClaw threats.

This system treats every output of OpenClaw and the LLMs it consults as untrusted. Trust is granted by Guardian — a Rust process with no LLM logic — at clearly-defined choke points: the LLM provider endpoint, the HTTP forward proxy, and the DNS resolver. Frontier-model calls additionally require explicit per-call user approval delivered to the user's phone via self-hosted ntfy.

**In scope:**
- Sandboxing OpenClaw's runtime in an unprivileged LXC with hardened AppArmor and seccomp profiles, on a dedicated sandbox host.
- Forcing all OpenClaw egress through Guardian; blocking all LAN access from OpenClaw including the cross-host AI link.
- Routing every LLM call through Guardian, including the local model. Guardian reaches the local model only over the sandbox-to-AI crosslink VLAN, terminated at Caddy on the AI host with bearer auth + TLS leaf-cert pinning.
- Holding frontier-model calls for user approval up to 12 hours via ntfy.
- Audit log with hash-chain integrity on the sandbox host (Guardian); access log with bearer-token attribution on the AI host (Caddy).
- Disaster recovery via Terraform + Ansible per host, with separate state files.
- Multi-tenant access to the AI host: Guardian on the sandbox-to-AI VLAN, Home Assistant (and additional future consumers) on the trusted-consumer VLAN. Each consumer has its own bearer token, distributed via Ansible.

**Threat model:** non-targeted; one standard CVE in the Linux kernel or in OpenClaw should not lead to LAN compromise or unauthorized frontier-model spending. Compromise of the AI host (Ollama or Caddy) gives the attacker GPU/memory and outbound internet (for `ollama pull`) but no path to Guardian's secrets, OpenClaw's workspace, or the sandbox host's filesystem. This plan is not designed to withstand a nation-state-grade adversary or a targeted 0-day.

**Trust delta from v4:** in v4, Ollama had no LAN reach at all because it sat on a host-only bridge with Guardian as the only peer. In v5, Ollama is on its own internal host-only bridge on the AI host (Caddy as the only peer), but the AI host as a whole is now reachable from multiple consumers over VLANs, and Ollama additionally has outbound internet for `ollama pull`. The semi-trusted classification still holds because Caddy authenticates every inbound request and Ollama's only inbound peer is still a single internal proxy, but the outbound exfil surface is real and called out in §4.1.

**Out of scope:** see [section 17](#17-out-of-scope).

---

## 2. Conventions

These are referenced throughout the plan. When you change one, change the corresponding Ansible variable in `ansible/group_vars/all.yml` (per host).

### 2.1 Hosts, hostnames, LXC IDs

| Host | Hostname | Hardware | Role |
|---|---|---|---|
| Sandbox host | `pve-sandbox` | Beelink mini-PC class (sufficient CPU, RAM, NVMe) | Runs OpenClaw, Guardian, ntfy. Single physical NIC. |
| AI host | `pve-ai` | Framework Desktop, Ryzen AI Max 395, 128 GB LPDDR5x, gfx1151 iGPU | Runs Ollama with ROCm and Caddy front-end. Single physical NIC. |

| Component | Host | Hostname | LXC ID | Trust tier |
|---|---|---|---|---|
| Sandbox Proxmox host | sandbox | `pve-sandbox` | (host) | trusted |
| Guardian | sandbox | `guardian` | 200 | trusted |
| OpenClaw | sandbox | `openclaw` | 201 | untrusted |
| ntfy server | sandbox | `ntfy` | 203 | trusted |
| AI Proxmox host | ai | `pve-ai` | (host) | trusted |
| Ollama (local LLM) | ai | `ollama` | 302 | semi-trusted |
| Caddy front-end | ai | `ollama-frontend` | 304 | trusted |

LXC IDs on the AI host are deliberately offset (300-block) from sandbox-host IDs (200-block) to avoid collision in any tooling that aggregates across hosts. v4's LXC 202 (Ollama on the single host) is now LXC 302 on the AI host. LXC 304 is new in v5.

### 2.2 Service users (uid 1000 inside each LXC)

| Container | User |
|---|---|
| Guardian (200) | `guardian` |
| OpenClaw (201) | `openclaw` |
| ntfy (203) | `ntfy` |
| Ollama (302) | `ollama` |
| Caddy (304) | `caddy` |

### 2.3 Network — VLANs (UniFi-side, precondition)

VLANs are configured on the UniFi Dream Machine Pro and are a precondition to running this plan (see §7.0). Subnets and IDs are configurable via Ansible variables; the defaults below are used throughout this document.

| VLAN ID | Name | Subnet | Members | Purpose |
|---|---|---|---|---|
| 10 | sandbox-mgmt-egress | 10.10.10.0/24 | `pve-sandbox` host mgmt IF, Guardian (egress IF) | Proxmox web UI, SSH from operator, Guardian internet egress for frontier APIs and Tailscale uplink |
| 20 | ai-from-sandbox | 10.10.20.0/24 | `pve-sandbox` (Guardian's AI-link IF), `pve-ai` (Caddy's sandbox-link IF) | The crosslink that Guardian uses to reach Caddy. Restricted by UniFi firewall to bidirectional traffic between exactly these two endpoints on TCP 443 only. |
| 30 | ai-from-trusted | 10.10.30.0/24 | Home Assistant, future trusted consumers, `pve-ai` (Caddy's trusted-link IF) | Trusted-consumer access to Caddy on TCP 443. UniFi firewall restricts to 443 to Caddy only. |
| 40 | ai-mgmt-egress | 10.10.40.0/24 | `pve-ai` host mgmt IF, Ollama (egress IF) | Proxmox web UI, SSH from operator, Ollama outbound internet for `ollama pull` |

UniFi inter-VLAN firewall rules required (set in UniFi Network → Firewall & Security → Firewall Rules → LAN In):

| Rule | Source | Destination | Action | Notes |
|---|---|---|---|---|
| 1 | VLAN 20 | VLAN 20 | Accept established/related | Stateful return |
| 2 | VLAN 20 (Guardian only — by IP reservation) | VLAN 20 (Caddy only — by IP reservation), TCP 443 | Accept | Crosslink |
| 3 | VLAN 20 | any | Drop | No lateral movement off the crosslink |
| 4 | VLAN 30 | VLAN 30 | Accept established/related | Stateful return |
| 5 | VLAN 30 (HA + trusted) | Caddy IP, TCP 443 | Accept | Trusted consumers |
| 6 | VLAN 30 | any other VLAN | Drop | Trusted consumers cannot reach sandbox VLANs |
| 7 | VLAN 40 (Ollama only — by IP reservation) | WAN | Accept | Pull egress |
| 8 | VLAN 40 | any RFC1918 | Drop | No LAN reach from Ollama's pull interface |
| 9 | VLAN 10 → VLAN 20/30/40 | any | Drop | Sandbox host cannot bypass Guardian to reach AI host directly. Guardian is the only path. |

Rule 9 is the key boundary rule: even though `pve-sandbox` carries a tagged VLAN-20 interface internally (consumed by Guardian's LXC), the host's own management interface on VLAN 10 cannot reach the AI host. The only sandbox-side process with a VLAN 20 IP is Guardian. This is an in-host enforcement (vmbr0 isolation) plus a UniFi-side belt-and-braces (Rule 9).

### 2.4 Network — bridges and per-LXC interfaces

#### 2.4.1 Sandbox host

| Bridge | Type | VLAN-aware | Trunk vids | Purpose |
|---|---|---|---|---|
| `vmbr0` | physical | yes | 10, 20 | Trunk to UniFi (single physical NIC) |
| `vmbr1` | host-only (no port) | no | — | Internal: Guardian ↔ OpenClaw ↔ ntfy. 10.0.1.0/24. |

(v4's `vmbr2` is removed. Ollama no longer lives on the sandbox host.)

| Container | Interface | Bridge | VLAN tag | IP | Default gateway | DNS |
|---|---|---|---|---|---|---|
| Guardian (200) | eth0 | vmbr0 | 10 | DHCP reservation on 10.10.10.20 | 10.10.10.1 (UniFi) | 10.10.10.1 |
| Guardian (200) | eth1 | vmbr0 | 20 | 10.10.20.20/24 (static) | none | none |
| Guardian (200) | eth2 | vmbr1 | (none) | 10.0.1.1/24 | none | none |
| OpenClaw (201) | eth0 | vmbr1 | (none) | 10.0.1.10/24 | 10.0.1.1 | 10.0.1.1 |
| ntfy (203) | eth0 | vmbr1 | (none) | 10.0.1.20/24 | 10.0.1.1 | 10.0.1.1 |

OpenClaw has zero physical-NIC reach by construction — its only interface is on `vmbr1`, a bridge with no uplink. Even if every nftables rule failed, OpenClaw could not reach the LAN or the AI host: the L2 path does not exist.

#### 2.4.2 AI host

| Bridge | Type | VLAN-aware | Trunk vids | Purpose |
|---|---|---|---|---|
| `vmbr0` | physical | yes | 20, 30, 40 | Trunk to UniFi (single physical NIC) |
| `vmbr1` | host-only (no port) | no | — | Internal: Caddy ↔ Ollama. 10.0.3.0/24. |

| Container | Interface | Bridge | VLAN tag | IP | Default gateway | DNS |
|---|---|---|---|---|---|---|
| Caddy (304) | eth0 | vmbr0 | 20 | 10.10.20.30/24 (static) | none | none |
| Caddy (304) | eth1 | vmbr0 | 30 | 10.10.30.30/24 (static) | none | none |
| Caddy (304) | eth2 | vmbr1 | (none) | 10.0.3.1/24 | none | none |
| Ollama (302) | eth0 | vmbr1 | (none) | 10.0.3.10/24 | 10.0.3.1 | 10.10.40.1 |
| Ollama (302) | eth1 | vmbr0 | 40 | 10.10.40.20/24 (static) | 10.10.40.1 (UniFi) | 10.10.40.1 |
| AI host mgmt | (host) | vmbr0 | 40 | 10.10.40.1/24 | (UniFi) | (UniFi) |

Ollama's default gateway routes outbound traffic via its `eth1` (VLAN 40 → UniFi → WAN) for `ollama pull`. Caddy reaches Ollama at `10.0.3.10:11434` over `vmbr1` (host-only). Caddy has no LAN-default-gateway — it accepts connections only on its tagged-VLAN interfaces, never initiates outbound to the LAN. Ollama has no route to `10.10.20.0/24` or `10.10.30.0/24` (those go via `eth0` → `vmbr1`, which has no uplink), so a compromised Ollama cannot pivot back to the consumers on those VLANs.

### 2.5 Service ports

Listening sockets in the system, by container and bind address:

| Container | Bind | Port | Protocol | Service |
|---|---|---|---|---|
| Guardian (sandbox) | 10.0.1.1 | 4000 | TCP | OpenAI-compat LLM endpoint |
| Guardian | 10.0.1.1 | 8080 | TCP | HTTP forward proxy |
| Guardian | 10.0.1.1 | 53 | TCP+UDP | DNS resolver |
| Guardian | 10.0.1.1 | 9443 | TCP (TLS) | Approval webhook (reached via Tailscale subnet route) |
| Guardian | 127.0.0.1 | 9090 | TCP | Prometheus metrics (Phase 8) |
| ntfy (sandbox) | 10.0.1.20 | 80 | TCP | ntfy publish/subscribe |
| Caddy (ai) | 10.10.20.30 | 443 | TCP (TLS) | OpenAI-compat proxy → Ollama, sandbox-side |
| Caddy (ai) | 10.10.30.30 | 443 | TCP (TLS) | OpenAI-compat proxy → Ollama, trusted-consumer-side |
| Caddy (ai) | 127.0.0.1 | 2019 | TCP | Caddy admin API (loopback only) |
| Ollama (ai) | 10.0.3.10 | 11434 | TCP | OpenAI-compat LLM API (and native Ollama API) |

Caddy listens on **two** addresses on port 443, one per ingress VLAN. This enables UniFi-side firewalling per source VLAN and lets Caddy log per-VLAN at the access-log layer (in addition to per-token attribution). Both listeners share the same TLS cert and bearer-token allowlist; the differentiation is purely for defense-in-depth so a misconfigured rule on one VLAN can't accidentally permit traffic on the other.

### 2.6 Filesystem conventions

#### 2.6.1 Sandbox host (Guardian)

| Path | Purpose | Owner | Mode |
|---|---|---|---|
| `/usr/local/bin/guardian` | Guardian binary | root | 0755 |
| `/etc/guardian/config.toml` | Non-secret config | root:guardian | 0640 |
| `/etc/guardian/policy.toml` | Host policy (allow/deny lists) | root:guardian | 0640 |
| `/etc/guardian/secrets.toml` | API keys, webhook token, Caddy bearer | guardian | 0400 |
| `/etc/guardian/webhook-cert.pem` | TLS cert for :9443 | root:guardian | 0640 |
| `/etc/guardian/webhook-key.pem` | TLS key for :9443 | guardian | 0400 |
| `/etc/guardian/ollama-frontend-ca.pem` | Pinned leaf cert for Caddy on AI host | root:guardian | 0644 |
| `/var/lib/guardian/guardian.db` | SQLite (audit + approvals) | guardian | 0600 |
| `/var/lib/guardian/audit.jsonl` | JSONL audit log | guardian | 0600 |
| `/var/lib/openclaw/.openclaw/` | OpenClaw workspace | openclaw | 0700 |
| `/opt/openclaw` | OpenClaw source | openclaw | 0755 |

#### 2.6.2 AI host (Caddy + Ollama)

| Path | Purpose | Owner | Mode |
|---|---|---|---|
| `/usr/bin/caddy` | Caddy binary (from official package) | root | 0755 |
| `/etc/caddy/Caddyfile` | Caddy configuration | root:caddy | 0640 |
| `/etc/caddy/certs/ollama-frontend.pem` | TLS leaf cert | root:caddy | 0644 |
| `/etc/caddy/certs/ollama-frontend.key` | TLS leaf key | caddy | 0400 |
| `/etc/caddy/tokens/` | Bearer-token-to-consumer mapping (sourced from vault) | root:caddy | 0750 |
| `/var/log/caddy/access.log` | Access log (rotated by logrotate) | caddy | 0640 |
| `/var/lib/ollama/models/` | Ollama model cache | ollama | 0700 |

---

## 3. Repository layout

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
│   ├── group_vars/all.yml             # constants shared across both hosts (§2)
│   ├── group_vars/sandbox.yml         # sandbox-only constants
│   ├── group_vars/ai.yml              # ai-only constants
│   ├── group_vars/all/vault.yml       # ansible-vault encrypted (both hosts)
│   ├── playbooks/
│   │   ├── sandbox-host.yml           # sandbox PVE base + bridges + nftables
│   │   ├── ai-host.yml                # ai PVE base + bridges + nftables + ROCm
│   │   ├── guardian.yml
│   │   ├── openclaw.yml
│   │   ├── ntfy.yml
│   │   ├── ollama.yml
│   │   └── caddy.yml                  # NEW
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
│       ├── caddy/                      # NEW
│       ├── openclaw-lxc/
│       ├── openclaw/
│       ├── guardian/
│       └── ntfy/
├── guardian/                           # Rust crate (unchanged from v4 except as noted in §9)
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
    ├── 07-rotate-caddy-bearer.md       # NEW (v5)
    ├── 08-rotate-caddy-tls.md          # NEW (v5)
    └── 09-add-trusted-consumer.md      # NEW (v5) — onboarding new VLAN-30 client
```

### 3.1 Tooling choices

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

### 3.2 Terraform/Ansible split

Terraform creates LXC containers (network interfaces, base resources) per host. Ansible configures their runtime (services, configs, profiles). Each container is touched by both tools. Where Terraform's Proxmox provider can't express a piece of LXC config (raw `lxc.*` directives like AppArmor profile, seccomp profile, GPU device passthrough), Ansible templates `/etc/pve/lxc/<id>.conf` after Terraform creates the container.

Each Terraform root has its own state. The `bpg/proxmox` provider in each root targets exactly one Proxmox host (different `endpoint` URL per root). State files are gitignored. Operator backs up Terraform state out-of-band (recommended: encrypted S3-compatible bucket via the `s3` backend, or a manual rsync to a known location). Loss of state requires `terraform import` for each container — annoying but not catastrophic.

---

## 4. Architecture overview

### 4.1 Trust tiers

**Trusted** (green): both Proxmox hosts, Guardian, ntfy, Caddy. These run code under direct operator control with no path for prompt-injected instructions to influence their behavior. The hosts have full power over their respective guests by definition; Guardian is the security boundary on the sandbox host; ntfy is a notification fanout with auth; Caddy is a stateless TLS-terminating reverse proxy on the AI host.

**Semi-trusted** (yellow): Ollama. Runs sensitive compute (model weights, ~110 GiB of unified memory in use) but doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Caddy (and ultimately Guardian) forwards. A compromised Ollama gives the attacker GPU and memory plus outbound internet on VLAN 40 (for `ollama pull`); it cannot reach the consumer VLANs (no route — its `eth0` is on a host-only bridge with Caddy as the only peer; its `eth1` on VLAN 40 has UniFi rule 8 dropping any RFC1918 destination). The exfiltration capacity is real but the lateral-movement surface is closed by the bridge topology and UniFi rules, not by software alone.

**Untrusted** (red): OpenClaw. The direct prompt-injection surface. Skills, web content, and cloud LLM responses can all carry adversarial instructions. Everything OpenClaw does is treated as potentially malicious unless gated.

### 4.2 Component responsibilities

**Guardian** (sandbox host, LXC 200) has five user-facing functions:

1. **OpenAI-compat LLM endpoint** (`:4000`). Single entrypoint for all LLM calls from OpenClaw. Classifies the request by model name (`local/*` vs `frontier/<provider>/*`), routes accordingly. Local routes are forwarded to Caddy on the AI host over the sandbox-to-AI VLAN, with Guardian's bearer token in the Authorization header. Frontier routes go through approval gating then directly out to the public internet via VLAN 10.
2. **HTTP forward proxy** (`:8080`). All web fetches from OpenClaw go through here. Applies host allowlist/denylist policy; hard-denies RFC1918 / loopback / link-local destinations regardless of policy. Returns structured 403 JSON bodies on deny.
3. **DNS resolver** (`:53`). All hostname resolution from OpenClaw goes through here. Same policy engine; rewrites resolved IPs in the hard-deny ranges to NXDOMAIN.
4. **Approval webhook** (`:9443`). User-facing only; bound to Guardian's eth2 (10.0.1.1) and reachable from the user's phone via Tailscale subnet routing (the sandbox host runs `tailscaled` and advertises the `10.0.1.0/24` route). Bearer-token auth; URLs delivered via ntfy push notifications.
5. **Audit log**. Hash-chained append-only log over every routed request, every policy decision, every approval transition. SQLite is the source of truth; JSONL mirror for grep-ability.

**OpenClaw** (sandbox host, LXC 201) runs the agent loop. Its only outbound destinations are `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53/udp`, and `10.0.1.1:53/tcp`. The host nftables egress rule on its veth enforces this; the LXC has no route or interface that could reach the AI host directly.

**ntfy** (sandbox host, LXC 203) publishes notifications to subscribed clients (the user's phone via Tailscale). Its only publisher is Guardian; its only subscriber is the user's phone. OpenClaw cannot reach ntfy — the host nftables rule restricts OpenClaw to destination 10.0.1.1.

**Caddy** (AI host, LXC 304) terminates TLS for the local-LLM API. It exposes one OpenAI-compatible endpoint on `:443` on each of two ingress interfaces (VLAN 20 and VLAN 30). Validates the `Authorization: Bearer` header against an allowlist of tokens, one per consumer; rejects anything else with 401. Strips the inbound Authorization header on the upstream hop (Ollama doesn't need it; reduces leak surface in logs). Reverse-proxies `/v1/...` requests to `http://10.0.3.10:11434/v1/...` via the host-only `vmbr1`. No `/api/...` (Ollama-native) paths are exposed externally — this is a deliberate single-endpoint surface and is documented for consumers in §8b. Writes per-request access logs with consumer attribution. Stateless: no DB, no UI, no plugins beyond stock Caddy.

**Ollama** (AI host, LXC 302) runs inference. Its only inbound peer is Caddy on `10.0.3.1` (Caddy's eth2). Listens on `10.0.3.10:11434`. iGPU is shared in via cgroup device passthrough (privileged LXC — see §8.1). Outbound on `eth1` (VLAN 40) for `ollama pull` only.

### 4.3 Request flows

#### Local LLM (no approval)

OpenClaw sends `POST http://10.0.1.1:4000/v1/chat/completions` with `Authorization: Bearer claw-junk-001` and a body specifying `model: "local/qwen2.5:72b-instruct-q4_K_M"`. Guardian:

1. Validates the OpenClaw client key.
2. Classifies the model name as local.
3. Opens a TLS connection to `https://ollama-frontend.lan:443/v1/chat/completions` (resolved via `/etc/hosts` to `10.10.20.30`), with `Authorization: Bearer <guardian-caddy-token>`. Cert validation pins to the leaf in `/etc/guardian/ollama-frontend-ca.pem`.
4. Streams the body to Caddy.
5. Caddy validates the Authorization header against its bearer allowlist, attributes to consumer `guardian`, strips Authorization, reverse-proxies to `http://10.0.3.10:11434/v1/chat/completions`.
6. Ollama produces the response (streaming or buffered).
7. Caddy pipes the response back; Guardian pipes back to OpenClaw byte-for-byte.

Audit events on Guardian: `request_received`, `upstream_requested` (with upstream=`ollama-frontend`), `upstream_responded`, `response_returned`. Caddy's access log captures one line: timestamp, `consumer=guardian`, request path, bytes, status, duration.

#### Frontier LLM (gated)

Unchanged from v4 §4.3 / §12 / §14. Guardian holds the connection, ntfy notifies the user's phone, the user approves/denies via webhook on `:9443`, and the request goes out to Anthropic or OpenAI directly via the sandbox-mgmt-egress VLAN (10). Frontier traffic does not touch the AI host.

#### Web fetch and DNS

Unchanged from v4 §4.3. Both go through Guardian's `:8080` and `:53`. Hard-deny ranges (RFC1918, loopback, link-local, CGNAT, ULA) still apply. **Important consequence:** OpenClaw cannot reach `10.10.20.30` (Caddy) directly via the forward proxy or DNS even if it tried — the hard-deny on 10/8 catches it. The only way OpenClaw's traffic reaches Ollama is through Guardian's `:4000` LLM endpoint, which is not subject to the policy engine's hard-deny rules (it's a backend connection initiated by Guardian, not a forwarded request).

---

## 5. Phase 0 — Bootstrap (operator-driven, pre-handoff)

**Goal:** A workstation with all required tools installed; an initialized git repository with the §3 directory skeleton populated; provider authentication configured for both hosts; ansible-vault password set up; UniFi VLANs and firewall rules configured per §2.3 and §7.0. Performed by the operator manually before handing any phase off to Claude Code.

### 5.1 Workstation prerequisites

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

### 5.2 Provider authentication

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

### 5.3 UniFi precondition

VLANs 10, 20, 30, 40 created on the UDM Pro per §2.3. Static IP reservations:

- `pve-sandbox` mgmt → 10.10.10.1
- Guardian (LXC 200, eth0) → 10.10.10.20
- Guardian (LXC 200, eth1) → 10.10.20.20 (static, set in Terraform; reserve in UniFi to prevent collision)
- Caddy (LXC 304, eth0) → 10.10.20.30 (static; reserve)
- Caddy (LXC 304, eth1) → 10.10.30.30 (static; reserve)
- Home Assistant → 10.10.30.40 (or whatever HA is currently on; move to VLAN 30 if needed)
- `pve-ai` mgmt → 10.10.40.1
- Ollama (LXC 302, eth1) → 10.10.40.20

Firewall rules per §2.3 table. Verify with the §7.0 verifications before starting Phase 1.

---

## 6. Phase 1 — Per-host base

**Goal:** Two Proxmox VE 9 hosts, each running on Debian Trixie, with a stable hostname, root SSH key from the operator's workstation, ZFS root pool, and basic monitoring (smartmon, prometheus-node-exporter on loopback). Hosts can be reached from the operator's workstation via SSH on their respective management VLAN.

This phase is essentially v4's Phase 1 applied twice. The only differences are:

- `ansible/roles/sandbox-host-base/` and `ansible/roles/ai-host-base/` exist as separate roles. They share most tasks via `ansible/roles/host-base-common/` (an `import_role` from each).
- The AI host installs ROCm and dependencies via `ansible/roles/rocm/`, applied only on the `ai` group. Carried forward from v4 §6's ROCm installation; no changes.
- The sandbox host installs Tailscale (§13.2), applied only on the `sandbox` group.

### 6.1 Sandbox host bootstrap

Carried forward from v4 §6 in substance. Key role tasks:

- Set hostname to `pve-sandbox`.
- Install minimal package set: `nftables`, `vim`, `tmux`, `curl`, `iproute2`, `ethtool`, `tcpdump`.
- Apply baseline kernel sysctls: `net.ipv4.ip_forward=1` (for Tailscale subnet routing — the same justification as v4 §13.2; the nftables `forward` chain is the boundary, not the sysctl).
- Configure `/etc/network/interfaces` with `vmbr0` as VLAN-aware (see §7).
- Install the operator's SSH key in `/root/.ssh/authorized_keys`.

### 6.2 AI host bootstrap

Same baseline plus ROCm. Carried forward from v4 §6 / §8 (host-side ROCm install). Key role tasks:

- Set hostname to `pve-ai`.
- Install ROCm 7.2 host-side packages per [the gfx1151 upgrade guide](https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html).
- Set `net.ipv4.ip_forward=0` — this host does not need to forward; its LXCs reach external networks via their own VLAN-tagged interfaces, not via host routing.

  > Sandbox host has `ip_forward=1` because Tailscale subnet routing requires it. AI host has no Tailscale, no host-routed cross-bridge traffic, so `ip_forward=0` is correct and slightly tightens the surface.

- Install operator SSH key.

### 6.3 Verifications

- `ssh root@pve-sandbox uname -a` and `ssh root@pve-ai uname -a` both return Debian Trixie kernel versions.
- `pveversion` on each returns Proxmox 9.x.
- `zpool status` on each returns `ONLINE`.
- `sysctl net.ipv4.ip_forward` returns `1` on sandbox, `0` on AI.

---

## 7. Phase 2 — Bridges and host-level firewall

**Goal:** On each host, create the bridges from §2.4 and apply the host-level nftables ruleset that enforces inter-bridge isolation. After this phase, no LXCs exist yet; verifications use throwaway test containers.

### 7.0 UniFi precondition recheck

Before applying host-side configuration, verify the UniFi-side rules from §2.3 are in place:

```bash
# From a workstation on VLAN 10:
nc -zv 10.10.20.30 443 && echo "WRONG — sandbox mgmt should not reach Caddy"
# Expected: connection refused or timeout (Rule 9).

# From a workstation on VLAN 30 (or HA's IP):
nc -zv 10.10.20.30 443 && echo "WRONG — VLAN 30 should not reach VLAN 20 endpoints"
# Expected: connection refused or timeout (Rule 6).

# From a workstation on VLAN 30:
nc -zv 10.10.30.30 443
# Expected: connection succeeds (Rule 5) — though Caddy is not yet running, so 443 will refuse.
# At this stage, you're verifying the firewall is permitting the path; once Caddy runs, this becomes a real connect.
```

### 7.1 Sandbox host — `/etc/network/interfaces`

Templated by `ansible/roles/sandbox-host-base/`:

```
auto lo
iface lo inet loopback

# Physical NIC: trunk to UniFi
auto enp1s0
iface enp1s0 inet manual

# vmbr0: VLAN-aware trunk
auto vmbr0
iface vmbr0 inet manual
    bridge-ports enp1s0
    bridge-stp off
    bridge-fd 0
    bridge-vlan-aware yes
    bridge-vids 10 20

# vmbr1: host-only bridge for OpenClaw, ntfy
auto vmbr1
iface vmbr1 inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0

# Host management IP on VLAN 10
auto vmbr0.10
iface vmbr0.10 inet static
    address 10.10.10.1/24
    gateway 10.10.10.1
    dns-nameservers 10.10.10.1
```

(Adjust `enp1s0` to whatever the Beelink's NIC name actually is — `lspci -nn | grep -i ether` and `ip -br link` post-install.)

### 7.2 AI host — `/etc/network/interfaces`

Templated by `ansible/roles/ai-host-base/`:

```
auto lo
iface lo inet loopback

# Physical NIC: trunk to UniFi
auto enp2s0
iface enp2s0 inet manual

# vmbr0: VLAN-aware trunk
auto vmbr0
iface vmbr0 inet manual
    bridge-ports enp2s0
    bridge-stp off
    bridge-fd 0
    bridge-vlan-aware yes
    bridge-vids 20 30 40

# vmbr1: host-only bridge for Caddy ↔ Ollama
auto vmbr1
iface vmbr1 inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0

# Host management IP on VLAN 40
auto vmbr0.40
iface vmbr0.40 inet static
    address 10.10.40.1/24
    gateway 10.10.40.1
    dns-nameservers 10.10.40.1
```

### 7.3 Sandbox host — nftables (`ansible/roles/nftables-sandbox/files/zerotrust-host.nft`)

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet zerotrust {
    chain input {
        type filter hook input priority 0; policy accept;

        # Drop SSH from container bridges
        iifname { "vmbr1" } tcp dport 22 drop
        # Drop SSH from VLAN 20 (only Caddy peer; should never SSH the host)
        iifname "vmbr0.20" tcp dport 22 drop

        # Allow established traffic from container bridges
        iifname { "vmbr1" } ct state established,related accept

        # Drop everything else inbound from container bridges
        iifname { "vmbr1" } drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;

        # Established/related: return path for accepted flows.
        ct state established,related accept

        # Tailnet subnet route: phone -> vmbr1 only (covers ntfy at
        # 10.0.1.20 and Guardian's webhook at 10.0.1.1:9443).
        # Explicitly NOT to vmbr0 (LAN) and NOT to any VLAN-tagged sub-interface.
        iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept

        # Everything else dropped by policy. In particular: no LXC<->LXC
        # across bridges (Guardian bridges vmbr1<->VLAN20 only at L7),
        # no LXC -> LAN, no tailnet -> VLANs, no inter-VLAN.
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }

    # Per-container egress chains — added in later phases.
}
```

### 7.4 AI host — nftables (`ansible/roles/nftables-ai/files/zerotrust-host.nft`)

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet zerotrust {
    chain input {
        type filter hook input priority 0; policy accept;

        # Drop SSH from any container bridge or VLAN sub-interface — admin
        # only via the host's own management interface (vmbr0.40).
        iifname { "vmbr1", "vmbr0.20", "vmbr0.30" } tcp dport 22 drop

        # Allow established traffic from container bridges
        iifname { "vmbr1", "vmbr0.20", "vmbr0.30" } ct state established,related accept

        # Drop everything else inbound from non-mgmt sources.
        iifname { "vmbr1", "vmbr0.20", "vmbr0.30" } drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;

        # Established/related: return path for accepted flows.
        ct state established,related accept

        # No cross-bridge or inter-VLAN forwarding on this host.
        # Caddy bridges vmbr0.20 ↔ vmbr1 and vmbr0.30 ↔ vmbr1 at L7 inside
        # its LXC, not via host routing. Ollama's pull traffic on vmbr0.40
        # exits via UniFi's WAN, which is a single-hop forward through the
        # bridge — no host forwarding required. (LXC default-route traffic
        # to a bridge gateway is handled at L2 within the bridge, not as
        # a kernel forward.)
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }

    # Per-container egress chains — added in Ollama phase.
}
```

### 7.5 Verifications (per host)

- `nft list ruleset` shows the `zerotrust` table with three chains, `forward` policy is `drop`.
- After reboot: `nft list ruleset` still shows the rules.
- `ip -br addr` shows `vmbr0` up, `vmbr1` up, `vmbr0.<vlan>` mgmt sub-interface configured.
- Throwaway test from sandbox host:

  ```bash
  pct create 999 local:vztmpl/debian-12-standard.tar.zst \
    --hostname test-vmbr1 --memory 256 \
    --net0 name=eth0,bridge=vmbr1,ip=10.0.1.99/24,gw=10.0.1.1 \
    --unprivileged 1
  pct start 999
  pct exec 999 -- ping -c1 -W2 10.10.10.1   # vmbr1 → mgmt VLAN: should fail (no route)
  pct exec 999 -- ping -c1 -W2 10.10.20.30  # vmbr1 → AI host Caddy: should fail
  pct stop 999 && pct destroy 999
  ```

- Throwaway test from AI host (analogous, on `vmbr1`):

  ```bash
  pct create 999 local:vztmpl/debian-12-standard.tar.zst \
    --hostname test-vmbr1 --memory 256 \
    --net0 name=eth0,bridge=vmbr1,ip=10.0.3.99/24,gw=10.0.3.1 \
    --unprivileged 1
  pct start 999
  pct exec 999 -- ping -c1 -W2 10.10.40.1   # vmbr1 → mgmt VLAN: should fail
  pct exec 999 -- ping -c1 -W2 10.10.20.20  # vmbr1 → sandbox Guardian: should fail
  pct stop 999 && pct destroy 999
  ```

---

## 8. Phase 3 — Ollama LXC (on AI host)

**Goal:** Standalone privileged LXC at `10.0.3.10` on the AI host, running Ollama with ROCm acceleration on the iGPU. Reachable from Caddy at `10.0.3.1`. Outbound internet egress on `eth1` (VLAN 40) for `ollama pull`. Privileged status is the deliberate trade — see §8.1 rationale.

### 8.1 IaC: Terraform (`terraform/ai/containers.tf`)

LXC 302:
- `unprivileged = false` — see rationale below.
- 4 cores, 8192 MB memory, swap 0.
- 32 GB rootfs on `local-zfs`.
- Network: two interfaces.
  - `net0`: bridge `vmbr1`, IP `10.0.3.10/24`, gateway `10.0.3.1`, no VLAN tag.
  - `net1`: bridge `vmbr0`, tag 40, IP `10.10.40.20/24`, gateway `10.10.40.1`, DNS `10.10.40.1`.
- Features: `nesting = 1`, `keyctl = 0`.
- Start at boot.
- Default route is on `eth1` (so outbound goes to UniFi via VLAN 40).

**Why privileged for 302:** The reflexive answer is "always unprivileged," but it doesn't apply uniformly. LXC 302 runs Ollama, which is semi-trusted: it doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Caddy forwards. A compromised Ollama gives the attacker GPU and memory plus outbound internet on VLAN 40, but no LAN reach to the consumer VLANs (the bridge topology blocks it: Ollama's `eth0` is host-only, and UniFi rule 8 drops any RFC1918 destination from VLAN 40), no inbound from the consumer VLANs (Caddy is the only inbound peer), and no path to Caddy's secrets (different LXC entirely). The unprivileged constraint primarily matters for LXC 201 (OpenClaw), where the prompt-injection surface lives.

The benefit of going privileged for 302 is sidestepping the GID-mapping complexity of `/dev/kfd` and `/dev/dri/renderD128` device passthrough into an unprivileged container. Unprivileged LXC + GPU passthrough requires explicit `lxc.idmap` lines aligning the host's `render` and `video` GIDs with the container's, and getting this wrong silently produces EACCES on `/dev/kfd` open. Privileged LXC just works with cgroup device allow + bind-mount.

Document this trade in `docs/runbooks/05-disaster-recovery.md` so future-you understands why the rule isn't "everything unprivileged."

The Terraform `bpg/proxmox` provider creates the container. Device passthrough (kfd, renderD128) is added by Ansible because the raw `lxc.cgroup2.devices.allow` and `lxc.mount.entry` directives don't fit cleanly in the provider's resource schema.

### 8.2 IaC: Ansible — `roles/ollama/`

After Terraform creates LXC 302, this role:

1. Templates additional lines into `/etc/pve/lxc/302.conf` on the host:
   ```
   lxc.cgroup2.devices.allow: c 226:* rwm
   lxc.cgroup2.devices.allow: c 235:* rwm
   lxc.mount.entry: /dev/kfd dev/kfd none bind,optional,create=file
   lxc.mount.entry: /dev/dri dev/dri none bind,optional,create=dir
   ```
   Major numbers: 226 is `drm` (renderD128), 235 is `kfd` (verify on host with `ls -l /dev/kfd /dev/dri/renderD128`; adjust if different).
2. Restarts the container.
3. Inside the container: install ROCm runtime userspace libraries (no DKMS — that's on the host).
4. Installs Ollama via the official install script, version pinned via Ansible variable `ollama_version`.
5. Drops a systemd override at `/etc/systemd/system/ollama.service.d/override.conf`:

   ```ini
   [Service]
   Environment="OLLAMA_HOST=10.0.3.10:11434"
   Environment="OLLAMA_KEEP_ALIVE=-1"
   Environment="OLLAMA_FLASH_ATTENTION=1"
   Environment="HSA_OVERRIDE_GFX_VERSION=11.5.1"
   ```

   Bind to `10.0.3.10` only (the host-only-bridge address). Ollama must NOT listen on `eth1` — that's the egress interface, not an ingress surface. The HSA override is required for `gfx1151` recognition; per [ollama#14855](https://github.com/ollama/ollama/issues/14855), this enables ROCm to treat the iGPU as a supported target.

6. Pulls the configured default model. Model selection is config (Ansible variable `ollama_default_model`), not hash. Default value: `qwen2.5:72b-instruct-q4_K_M`. The pull goes out via `eth1` → VLAN 40 → UniFi → WAN. **First-time pull is bandwidth-heavy (~40 GB for the 72B Q4 model);** allow time.

### 8.3 Egress firewall on Ollama (`ansible/roles/nftables-ai/`)

Extends the AI host's nftables ruleset with a per-LXC chain restricting Ollama's outbound:

```nft
table inet zerotrust {
    # ... existing chains from §7.4 ...

    chain ollama_egress {
        type filter hook forward priority -100; policy drop;

        # Resolve the veth name post-creation; templated. See §10.5 for the
        # discovery pattern (carried forward from v4 — same Ansible task).
        # Allow Ollama → 10.0.3.1 (Caddy on vmbr1) — though this is L2, not
        # forwarded; included only to make the rule explicit if the bridge
        # topology ever changes.

        # Allow Ollama (vmbr0.40 side) → WAN via UniFi (10.10.40.1)
        iifname "<ollama_veth1>" oifname "vmbr0.40" ip daddr 10.10.40.1 accept

        # Allow Ollama → public internet (anything not RFC1918)
        # The UniFi-side rule 8 also enforces this at the gateway.
        iifname "<ollama_veth1>" oifname "vmbr0.40" \
            ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept

        # Established return
        iifname "vmbr0.40" oifname "<ollama_veth1>" ct state established,related accept

        # Everything else from Ollama → drop with logging
        iifname "<ollama_veth1>" log prefix "ollama-blocked: " level info \
            limit rate 10/minute drop
    }
}
```

The veth name is discovered at apply time via `lxc-info -n 302 -i` (same pattern as v4 §10.5). The **vmbr1-side veth** of Ollama is not constrained here — Caddy ↔ Ollama is L2 within the bridge, and the input chain already drops anything that isn't established/return on that bridge.

### 8.4 Verifications

- From the AI host: `pct exec 302 -- curl http://10.0.3.10:11434/api/tags` returns the pulled model list.
- From the AI host:
  ```bash
  pct exec 302 -- curl -X POST http://10.0.3.10:11434/v1/chat/completions \
    -H 'Content-Type: application/json' \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns a valid OpenAI-format response. Tokens-per-second visible in the response timing should be ≥20 tok/s on a 30B-class model, lower on 70B.
- From the AI host: `curl http://10.10.40.20:11434` should fail or hang — Ollama is bound to `10.0.3.10`, not `eth1`. Verify Ollama isn't listening on the egress interface. (`pct exec 302 -- ss -tlnp | grep 11434` should show only `10.0.3.10:11434`.)
- From a workstation on VLAN 30: `curl http://10.0.3.10:11434` should fail (no route — `10.0.3.0/24` is host-only on the AI host).
- From a workstation on VLAN 30: `curl http://10.10.40.20:11434` should fail at the UniFi firewall (rule 8 drops VLAN 40 → RFC1918).
- `pct exec 302 -- rocm-smi` shows the GPU and non-zero VRAM allocation when the model is loaded.

### 8.5 Common failure modes

- `kfd` permission denied: cgroup major number wrong. Verify with `ls -l /dev/kfd` on host and adjust the `lxc.cgroup2.devices.allow` entry.
- ROCm reports "no GPU agents found": HSA override missing or wrong value.
- Ollama bound to 0.0.0.0 (or to `eth1`): some versions ignore `OLLAMA_HOST`. Verify with `ss -tlnp | grep 11434` inside the LXC; if bound to anything other than `10.0.3.10`, the systemd override didn't take. Check `systemctl cat ollama.service`.
- `ollama pull` hangs: VLAN 40 firewall rule misconfigured at UniFi. Verify with `pct exec 302 -- curl -v https://ollama.com` — should connect.

---

## 8b. Phase 3b — Caddy front-end LXC (on AI host)

**Goal:** Caddy 2.x in unprivileged LXC 304 on the AI host, terminating TLS on VLAN 20 and VLAN 30, validating bearer tokens against an allowlist, reverse-proxying authenticated requests to Ollama on `10.0.3.10:11434`. No `/api/...` (Ollama-native) paths exposed; only `/v1/...` (OpenAI-compat).

### 8b.1 IaC: Terraform (`terraform/ai/containers.tf`)

LXC 304:
- `unprivileged = true`.
- 1 core, 512 MB memory, 4 GB rootfs on `local-zfs`.
- Three network interfaces:
  - `net0`: bridge `vmbr0`, tag 20, IP `10.10.20.30/24`, no gateway, no DNS.
  - `net1`: bridge `vmbr0`, tag 30, IP `10.10.30.30/24`, no gateway, no DNS.
  - `net2`: bridge `vmbr1`, IP `10.0.3.1/24`, no gateway, no DNS.
- Features: `nesting = 0`, `keyctl = 0`.
- Start at boot.
- Start order depends on LXC 302 (Terraform `depends_on`).

No default route. Caddy never initiates outbound. All traffic to Caddy is inbound on a tagged-VLAN interface; the only outbound Caddy makes is reverse-proxy traffic to `10.0.3.10:11434` via `vmbr1`, which is L2.

### 8b.2 IaC: Ansible — `roles/caddy/`

1. Install Caddy from the official Cloudsmith repo for Debian Trixie ([Caddy install docs](https://caddyserver.com/docs/install#debian-ubuntu-raspbian)). Pin via Ansible variable `caddy_version`.
2. Create `caddy` system user (uid 1000) if not present.
3. Generate self-signed leaf cert on first apply (idempotent — skip if files exist):

   ```yaml
   - name: Generate Caddy self-signed cert
     command: |
       openssl req -x509 -newkey rsa:2048 -nodes \
         -keyout /etc/caddy/certs/ollama-frontend.key \
         -out /etc/caddy/certs/ollama-frontend.pem \
         -days 1095 -subj "/CN=ollama-frontend.lan" \
         -addext "subjectAltName=DNS:ollama-frontend.lan,IP:10.10.20.30,IP:10.10.30.30"
     args:
       creates: /etc/caddy/certs/ollama-frontend.pem
   ```

   Three-year validity. Cert rotation runbook is `docs/runbooks/08-rotate-caddy-tls.md`.

4. Read the cert (not the key) from the AI host and store it back into ansible-vault as `vault_caddy_leaf_cert_pem`. This is how Guardian's role (on the sandbox host) gets a pinned copy.

   ```yaml
   - name: Slurp leaf cert
     slurp:
       src: /etc/caddy/certs/ollama-frontend.pem
     register: caddy_cert

   - name: Stash to host_vars for Guardian to consume
     delegate_to: localhost
     copy:
       content: "{{ caddy_cert.content | b64decode }}"
       dest: "{{ playbook_dir }}/host_vars/pve-sandbox/ollama-frontend-ca.pem"
       mode: '0644'
   ```

   The Guardian role on the next pass copies that file to `/etc/guardian/ollama-frontend-ca.pem` inside LXC 200. This is a two-pass apply: first pass on the AI host generates the cert and stages it; second pass on the sandbox host distributes. Document in `docs/runbooks/08-rotate-caddy-tls.md`.

5. Generate per-consumer bearer tokens on first apply (one per consumer) using `openssl rand -hex 32`. Stash in ansible-vault: `vault_caddy_token_guardian`, `vault_caddy_token_homeassistant`. Token rotation runbook: `docs/runbooks/07-rotate-caddy-bearer.md`.

6. Template `/etc/caddy/Caddyfile`:

   ```caddyfile
   {
       # Disable automatic HTTPS — we use a manually-managed self-signed cert.
       auto_https off
       # Admin API on loopback only (default, but explicit).
       admin 127.0.0.1:2019
       # Access log — JSON for grep-ability + structured ingest later.
       log {
           output file /var/log/caddy/access.log {
               roll_size 100MiB
               roll_keep 12
           }
           format json
           level INFO
       }
   }

   # Sandbox-side listener (Guardian)
   https://10.10.20.30:443 {
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       # Each named matcher tests one consumer's token. Multiple matchers,
       # one per consumer, each with its own log attribution. The header_regexp
       # uses anchored exact match — no globbing.
       @guardian header_regexp Authorization "^Bearer {{ vault_caddy_token_guardian }}$"

       handle @guardian {
           # Strip the inbound Authorization before reverse-proxying. Ollama
           # ignores it but log surface should be minimized.
           request_header -Authorization
           # Restrict path: only /v1/* is allowed through.
           @v1 path /v1/*
           handle @v1 {
               reverse_proxy http://10.0.3.10:11434 {
                   header_up Host {http.reverse_proxy.upstream.hostport}
                   # Add attribution header for downstream logging.
                   header_up X-Consumer guardian
                   transport http {
                       dial_timeout 5s
                       response_header_timeout 600s  # long for 70B-class generation
                   }
               }
           }
           handle {
               respond "Forbidden: only /v1/* paths are exposed by this gateway" 403
           }
       }

       handle {
           # No matcher fired — bad or missing token.
           respond "Unauthorized" 401
       }
   }

   # Trusted-consumer listener (Home Assistant + future)
   https://10.10.30.30:443 {
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       @ha header_regexp Authorization "^Bearer {{ vault_caddy_token_homeassistant }}$"

       handle @ha {
           request_header -Authorization
           @v1 path /v1/*
           handle @v1 {
               reverse_proxy http://10.0.3.10:11434 {
                   header_up Host {http.reverse_proxy.upstream.hostport}
                   header_up X-Consumer homeassistant
                   transport http {
                       dial_timeout 5s
                       response_header_timeout 600s
                   }
               }
           }
           handle {
               respond "Forbidden: only /v1/* paths are exposed by this gateway" 403
           }
       }

       handle {
           respond "Unauthorized" 401
       }
   }
   ```

   Tokens are templated from vault. Adding a new consumer = add a new `@matcher` and `handle` block (use `docs/runbooks/09-add-trusted-consumer.md`). Token rotation = update vault, re-apply role, Caddy graceful-reloads on file change.

7. Drop a systemd override at `/etc/systemd/system/caddy.service.d/override.conf`:

   ```ini
   [Service]
   # Caddy package default already runs as `caddy` user with reasonable hardening,
   # but pin a few extras:
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   ReadWritePaths=/var/log/caddy
   ```

8. Enable and start `caddy.service`.

### 8b.3 Egress firewall on Caddy

Extends the AI host's nftables ruleset with a per-LXC chain. Caddy should:
- Accept inbound on its tagged-VLAN interfaces on TCP 443 only.
- Initiate outbound only to `10.0.3.10:11434` over `vmbr1`.
- Reject anything else.

```nft
table inet zerotrust {
    chain caddy_filter {
        type filter hook forward priority -100; policy drop;

        # Caddy receives inbound on its veths on vmbr0.20 and vmbr0.30.
        # Inbound to Caddy on TCP 443 only (the rest is dropped at UniFi too,
        # but defense-in-depth).
        iifname "vmbr0.20" oifname "<caddy_veth0>" tcp dport 443 accept
        iifname "vmbr0.30" oifname "<caddy_veth1>" tcp dport 443 accept

        # Established return
        iifname "<caddy_veth0>" oifname "vmbr0.20" ct state established,related accept
        iifname "<caddy_veth1>" oifname "vmbr0.30" ct state established,related accept

        # Caddy → Ollama (vmbr1, L2 — but explicit forward chain entry for
        # consistency if the topology changes).
        iifname "<caddy_veth2>" oifname "vmbr1" ip daddr 10.0.3.10 tcp dport 11434 accept
        iifname "vmbr1" oifname "<caddy_veth2>" ct state established,related accept

        # Everything else from Caddy → drop with logging
        iifname { "<caddy_veth0>", "<caddy_veth1>", "<caddy_veth2>" } \
            log prefix "caddy-blocked: " level info limit rate 10/minute drop
    }
}
```

veths discovered at apply time (same pattern as Ollama's chain).

### 8b.4 Verifications

- Caddy is running:
  ```
  ssh root@pve-ai pct exec 304 -- systemctl --quiet is-active caddy
  ```
  Exit 0.
- TLS handshake works:
  ```bash
  openssl s_client -connect 10.10.20.30:443 -showcerts < /dev/null 2>&1 | grep -E '(subject|CN)'
  # CN=ollama-frontend.lan, with SANs IP:10.10.20.30, IP:10.10.30.30
  ```
- Bad bearer is rejected:
  ```bash
  curl -k -H 'Authorization: Bearer wrong' https://10.10.20.30/v1/models
  # 401 Unauthorized
  ```
- Good bearer reaches Ollama:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models
  # 200 with Ollama's model list, OpenAI-format
  ```
- Disallowed path returns 403:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/api/tags
  # 403, "Forbidden: only /v1/* paths are exposed by this gateway"
  ```
- Consumer attribution in access log:
  ```bash
  ssh root@pve-ai pct exec 304 -- jq -r '.request.headers."X-Consumer"' /var/log/caddy/access.log | sort -u
  # Should show only consumer names that have been seen, e.g. ["guardian"].
  # X-Consumer is added by Caddy on the upstream hop, not present in inbound logs;
  # the inbound log's `request.uri` plus the matched `@guardian`/`@ha` matcher
  # is the attribution. See Caddy's log fields for "matcher" labels.
  ```
  Adjust the verification to whatever Caddy's actual JSON log structure includes — the key point is per-request attribution exists.
- Cross-VLAN isolation: from a workstation on VLAN 30:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models
  # Should fail at UniFi firewall (rule 6).
  ```
  Even with the right token, VLAN 30 cannot reach the VLAN 20 Caddy listener. This is the per-VLAN segregation working.

### 8b.5 Common failure modes

- **Cert SAN mismatch:** Guardian's reqwest validation requires the SNI hostname to be in the cert SAN. The cert generation in §8b.2 step 3 includes both DNS:`ollama-frontend.lan` and IP SANs. If Guardian connects via IP, the IP SAN matches; if via hostname, the DNS SAN matches.
- **Caddy can't read cert/key:** mode of `/etc/caddy/certs/ollama-frontend.key` must be 0400 owned by `caddy`. Check with `ls -l /etc/caddy/certs/`.
- **Long-running requests time out at Caddy:** 70B inference can run for minutes. The `response_header_timeout 600s` in the transport config covers up to 10 min. Adjust if your model is slower.
- **Streaming chunks arrive late:** Caddy buffers responses by default. For SSE streaming (which OpenAI clients use), set `flush_interval -1` in the reverse_proxy block. Add this if you observe streaming-chunk delays:
  ```caddyfile
  reverse_proxy http://10.0.3.10:11434 {
      flush_interval -1
      ...
  }
  ```

### 8b.6 Home Assistant integration note

Home Assistant's [core Ollama integration](https://www.home-assistant.io/integrations/ollama/) speaks Ollama's *native* API at `/api/...`, not `/v1/...`. Since Caddy exposes only `/v1/...`, HA users have two options:

1. **Recommended:** HA's [OpenAI Conversation integration](https://www.home-assistant.io/integrations/openai_conversation/) configured with custom `base_url` set to `https://10.10.30.30:443/v1` and `api_key` set to the bearer token. This is supported natively in HA core.
2. The `extended_openai_conversation` HACS custom component, which adds function-calling for HA control alongside custom base URL support.

The HA system has to trust Caddy's self-signed cert. Two paths:
- Distribute the cert PEM to HA's trust store (Settings → System → Certificates if running HA OS, or `/etc/ssl/certs/` for HA Container).
- (Less secure, OK for personal use) set `verify_ssl: false` in the integration config.

Document the chosen path in `docs/runbooks/09-add-trusted-consumer.md`.

---

## 9. Phase 4 — Guardian skeleton (delta from v4)

**Goal:** Guardian binary running in LXC 200 on the sandbox host. Single function exposed: OpenAI-compat LLM endpoint on `10.0.1.1:4000`, transparently proxying to Caddy on the AI host at `https://ollama-frontend.lan:443/v1/chat/completions`. SQLite-backed audit log with hash-chain integrity. No policy logic, no approvals, no HTTP proxy, no DNS yet.

This phase is v4 §9 with the following changes:

### 9.1 Crate setup — additions

Carried forward from v4 §9.1. The `reqwest` dependency already includes `rustls-tls`; no new dependencies required.

### 9.2 Module signatures — `OllamaConfig` change

```rust
#[derive(Debug, Deserialize, Clone)]
pub struct OllamaConfig {
    pub base_url: Url,                  // now https://ollama-frontend.lan:443
    pub timeout_secs: u64,
    pub bearer_token: SecretString,     // NEW: Caddy bearer
    pub pinned_cert_pem: PathBuf,       // NEW: path to /etc/guardian/ollama-frontend-ca.pem
}
```

### 9.3 Reqwest client construction (in `src/llm/ollama.rs`)

The `OllamaClient` is constructed once at startup with a custom `reqwest::Client` that:
1. Loads the pinned PEM and adds it as a `RootCertificate`.
2. Disables system root CAs (we don't need them for a private endpoint, and including them widens the trust surface).
3. Always sets `Authorization: Bearer <bearer_token>` on every request.

```rust
pub struct OllamaClient {
    http: reqwest::Client,
    base_url: Url,
    bearer: SecretString,
}

impl OllamaClient {
    pub fn new(config: &OllamaConfig) -> anyhow::Result<Self> {
        let cert_bytes = std::fs::read(&config.pinned_cert_pem)?;
        let cert = reqwest::Certificate::from_pem(&cert_bytes)?;
        let http = reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()?;
        Ok(Self {
            http,
            base_url: config.base_url.clone(),
            bearer: config.bearer_token.clone(),
        })
    }

    pub async fn chat_completions(&self, body: Bytes) -> Result<reqwest::Response, reqwest::Error> {
        let url = self.base_url.join("/v1/chat/completions").expect("static path");
        self.http
            .post(url)
            .header("authorization", format!("Bearer {}", self.bearer.expose_secret()))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
    }

    // Similar for /v1/models, etc.
}
```

The `tls_built_in_root_certs(false)` is the key knob: it makes Guardian's reqwest client trust **only** the pinned Caddy cert and nothing else. Frontier-model calls (Anthropic, OpenAI) use a separate `reqwest::Client` instance constructed with the default trust store — they need WebPKI for `api.anthropic.com`. Two clients, two trust stores; cleanly separated.

### 9.4 Config example

`/etc/guardian/config.toml`:

```toml
[upstream.ollama]
base_url = "https://ollama-frontend.lan:443"
timeout_secs = 600
pinned_cert_pem = "/etc/guardian/ollama-frontend-ca.pem"
```

`/etc/guardian/secrets.toml`:

```toml
[upstream.ollama]
bearer_token = "<from vault: vault_caddy_token_guardian>"
```

### 9.5 /etc/hosts on Guardian

Ansible's `guardian` role appends:

```
10.10.20.30  ollama-frontend.lan
```

This is the simplest hostname-resolution path. No DNS dependency for the most critical upstream.

### 9.6 IaC: Ansible — `roles/guardian/` additions

In addition to v4 §9.6:

1. After Caddy's role has run on the AI host (first pass), the operator's playbook continues to the sandbox host. The cert PEM staged at `host_vars/pve-sandbox/ollama-frontend-ca.pem` (per §8b.2 step 4) is copied into LXC 200 at `/etc/guardian/ollama-frontend-ca.pem` with mode 0644 owned by root.
2. Templating of `secrets.toml` includes `vault_caddy_token_guardian`.
3. `/etc/hosts` entry templated.
4. Restart Guardian.

### 9.7 Required unit tests — additions

- `llm::ollama::tests`: client construction with pinned cert succeeds; client rejects an upstream with a different cert (use a wiremock with a DIFFERENT self-signed cert and assert the request fails); bearer is included in every outbound request; system roots are NOT trusted (verify by attempting connection to a real public HTTPS endpoint with a public cert — should fail).

### 9.8 Verifications — updates

- From the host: `pct exec 200 -- curl -s -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models | jq` returns the same model list as `curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30:443/v1/models` (executed from a workstation on VLAN 20 if you have one, or from the AI host with appropriate routes).
- From the host:
  ```bash
  pct exec 200 -- curl -s -H 'Authorization: Bearer claw-junk-001' \
    -H 'Content-Type: application/json' \
    http://10.0.1.1:4000/v1/chat/completions \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns valid OpenAI-format response. End-to-end latency includes the cross-host TCP+TLS round-trip (~1-2 ms over gigabit LAN) plus generation. The added latency vs v4's local socket should be sub-millisecond and dominated by inference time.
- Inside LXC 200, `journalctl -u guardian` should show `tls handshake completed` for the upstream connection (if tracing is verbose). No cert-validation errors.

### 9.9 Common failure modes — additions

- **TLS handshake error: "unknown CA"**: the pinned cert file at `/etc/guardian/ollama-frontend-ca.pem` doesn't match Caddy's actual cert. Re-run the Caddy role on the AI host (which is idempotent), then re-run the Guardian role on the sandbox host to re-stage the cert.
- **TLS handshake error: "hostname mismatch"**: SNI hostname (from URL) isn't in cert SAN. The cert generation in §8b.2 includes `DNS:ollama-frontend.lan,IP:10.10.20.30,IP:10.10.30.30` — verify with `openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'`.
- **401 from Caddy on upstream call**: bearer token mismatch. Vault values for `vault_caddy_token_guardian` must be byte-identical between `roles/caddy/` (templating Caddyfile) and `roles/guardian/` (templating Guardian's secrets.toml). Check both. Re-render with `ansible-vault view group_vars/all/vault.yml`.
- **Connect timeout from Guardian to Caddy**: UniFi firewall rule 2 misconfigured, or the bridge VLAN tag is off. Verify with `pct exec 200 -- curl -kv https://10.10.20.30:443` from inside LXC 200 — it should connect to the TLS layer (and fail auth).

---

## 10. Phase 5 — OpenClaw LXC

**Carried forward from v4 §10 with one substitution:** every reference to `vmbr1` (which is the host-only bridge for OpenClaw, ntfy, and Guardian's eth2) is unchanged because the bridge name is preserved across v4 → v5. The egress firewall constraint that OpenClaw can only reach `10.0.1.1` on ports 4000, 8080, and 53 is unchanged. OpenClaw still has zero physical-NIC reach. Re-validate the §10.7 verification:

```
pct exec 201 -- curl http://10.10.20.30:443  # AI host Caddy: no route. **Critical**.
```

Must fail. OpenClaw's only network reach is `vmbr1`. Even with the cross-host split, OpenClaw cannot reach the AI host directly — Guardian remains the sole conduit.

All other v4 §10 content (AppArmor profile, seccomp profile, OpenClaw install, openclaw.json templating, systemd unit, verifications, common failure modes) carries forward verbatim. No changes.

---

## 11. Phase 6 — Guardian HTTP forward proxy + DNS

**Carried forward from v4 §11 unchanged.** The HTTP forward proxy and DNS resolver and policy engine and hard-deny networks are all sandbox-side functionality independent of the Ollama upstream. The only subtle interaction with the v5 split is reaffirmed in §4.3: even if OpenClaw tried to web-fetch `https://10.10.20.30:443`, Guardian's hard-deny on 10/8 catches it and returns 403. OpenClaw cannot reach Caddy via the forward proxy.

---

## 12. Phase 7a — frontier classifier and direct frontier calls

**Carried forward from v4 §12 unchanged.** Frontier-model calls (Anthropic, OpenAI) go from Guardian directly out via the sandbox-mgmt-egress VLAN (10) to the public internet. Frontier traffic does not touch the AI host. The `reqwest::Client` used for frontier calls uses the system trust store (WebPKI) — separate from the pinned-cert client used for Ollama upstream.

---

## 13. Phase 7b — ntfy + Tailscale + notifier trait

**Carried forward from v4 §13 unchanged in substance.** Adjustments:

- Tailscale is installed only on the **sandbox host**. Subnet route advertised: `10.0.1.0/24` (covers ntfy at `10.0.1.20` and Guardian's webhook at `10.0.1.1:9443`). Identical to v4.
- The AI host runs no Tailscale. Approval flow does not involve the AI host at all.
- ntfy LXC 203 is on the sandbox host's `vmbr1`, identical to v4.

---

## 14. Phase 7c — webhook + state machine

**Carried forward from v4 §14 unchanged.** All sandbox-side, all unchanged.

---

## 15. Phase 8 — Hardening, observability, restart recovery

**Carried forward from v4 §15 with additions for the AI host.**

### 15.1 Log rotation and retention

Per host. v4 §15.1 applies to the sandbox host. Additionally for the AI host:

- `/etc/logrotate.d/caddy` — daily, 14 days retention, owner caddy. Caddy reopens log files on SIGUSR1 (handled by the systemd unit's `ExecReload`).
- `/etc/logrotate.d/ollama` — Ollama's own logs go to journald, capture via `SystemMaxUse=2G` in `/etc/systemd/journald.conf.d/ollama.conf`.

Snapshot helpers per host:
- Sandbox: `/usr/local/sbin/sandbox-snapshot` → `pct snapshot {200,201,203} pre-update-$(date +%Y%m%d-%H%M)`.
- AI: `/usr/local/sbin/ai-snapshot` → `pct snapshot {302,304} pre-update-$(date +%Y%m%d-%H%M)`.

### 15.2 Metrics

Carried forward from v4 §15.2. Guardian's metrics endpoint at `127.0.0.1:9090` adds three v5-relevant counters:

- `guardian_upstream_tls_handshake_errors_total{upstream="ollama-frontend"}` — early-warning for cert drift between hosts.
- `guardian_upstream_auth_errors_total{upstream="ollama-frontend"}` — early-warning for bearer drift between hosts.
- `guardian_upstream_request_duration_seconds{upstream}` — Ollama latency now includes a network leg; useful to baseline.

Caddy emits its own access log; for parity, instrument the AI host with `prometheus-node-exporter` on the host (loopback only) and parse Caddy's JSON log into a `vector` or `promtail` sidecar if you later want centralized observability. Out of scope for v1 — see §18.

### 15.3 Runbooks

Existing v4 runbooks plus three new ones:

- **07-rotate-caddy-bearer.md**: Generate new tokens via `openssl rand -hex 32`. Update vault. Run `roles/caddy` on AI host (Caddy graceful-reloads). Run `roles/guardian` on sandbox host (Guardian re-reads secrets on SIGHUP — ensure your `config.rs` reload handler covers `secrets.toml`). End-to-end smoke test: trigger an OpenClaw local-LLM call. Roll back by restoring previous vault commit.
- **08-rotate-caddy-tls.md**: Re-generate cert (`creates: ...` Ansible idiom requires removing the old cert first). Re-stage to Guardian. Apply both roles. Verify Guardian accepts new cert in `journalctl -u guardian`. Rollback by reverting both roles in tandem.
- **09-add-trusted-consumer.md**: Generate a token. Add a new vault var. Add a new `@matcher` and `handle` block in the Caddyfile template. Apply `roles/caddy`. On the consumer side: install the Caddy leaf cert in their trust store (or distribute via Ansible if it's another managed host). Add UniFi firewall rule for the new client's IP. Verify with the consumer's own client.
- **05-disaster-recovery.md** updated: now includes both hosts. Two `terraform destroy && terraform apply` cycles. Two `ansible-playbook` runs. The Caddy cert is regenerated on the AI host; Guardian's pinned copy is re-staged automatically by the `caddy` and `guardian` roles in sequence. Phone re-trust for the Guardian webhook cert (the v4 phone-trust step) is unchanged.

### 15.4–15.6

Carried forward from v4 §15.4–15.6 with the additions noted above.

---

## 16. Phase 9 — Operator workflow consolidation

**Goal:** Repository documentation and entry points sufficient for a future operator to use without the chat history.

### 16.1 README.md

Same role as v4 §16.1. Contains:
- Purpose and threat model (§1).
- Conventions (§2), including the per-host structure and VLAN scheme.
- Architecture overview (§4).
- Per-phase summary linking to runbooks.
- Build instructions: how to build Guardian, apply Terraform per host, apply Ansible.
- Disaster recovery summary linking to full runbook.
- Out-of-scope statement (§17).

### 16.2 justfile

```just
build-guardian:
    cd guardian && cargo build --release

test-guardian:
    cd guardian && cargo test
    cd guardian && cargo clippy -- -D warnings

terraform-apply-sandbox:
    cd terraform/sandbox && terraform apply

terraform-apply-ai:
    cd terraform/ai && terraform apply

terraform-apply: terraform-apply-ai terraform-apply-sandbox

# Apply Ansible to one or both hosts. Default: all.
# Apply order matters: AI host first (so Caddy generates the cert), then sandbox
# (so Guardian pins it).
ansible-apply tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/site.yml --tags {{tag}}

ansible-apply-ai tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ai-host.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ollama.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/caddy.yml --tags {{tag}}

ansible-apply-sandbox tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/sandbox-host.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/guardian.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/openclaw.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ntfy.yml --tags {{tag}}

deploy-guardian: build-guardian
    just ansible-apply-sandbox tag=guardian

snapshot-all:
    ssh root@pve-sandbox 'for id in 200 201 203; do pct snapshot $id pre-deploy-$(date +%Y%m%d-%H%M); done'
    ssh root@pve-ai 'for id in 302 304; do pct snapshot $id pre-deploy-$(date +%Y%m%d-%H%M); done'

audit-recent:
    ssh root@pve-sandbox 'pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db \
      "SELECT seq, ts, event_type, model FROM audit_log ORDER BY seq DESC LIMIT 30;"'

caddy-access-recent:
    ssh root@pve-ai 'pct exec 304 -- tail -n 30 /var/log/caddy/access.log | jq .'

ntfy-test:
    ssh root@pve-sandbox 'pct exec 200 -- curl -u guardian:$NTFY_PASS \
      -d "test from operator" http://10.0.1.20/claw-approval'

guardian-logs:
    ssh root@pve-sandbox 'pct exec 200 -- journalctl -u guardian -f'

caddy-logs:
    ssh root@pve-ai 'pct exec 304 -- journalctl -u caddy -f'

ollama-logs:
    ssh root@pve-ai 'pct exec 302 -- journalctl -u ollama -f'

rotate-caddy-bearer:
    @echo "See docs/runbooks/07-rotate-caddy-bearer.md — this is interactive"
```

### 16.3 ansible/site.yml

Top-level orchestration, in dependency order:

```yaml
# AI host first: bridges, ROCm, Ollama, Caddy (which generates the leaf cert
# and stages it for Guardian to pin).
- import_playbook: playbooks/ai-host.yml
- import_playbook: playbooks/ollama.yml
- import_playbook: playbooks/caddy.yml

# Sandbox host second: bridges, Tailscale, Guardian (pins Caddy's cert),
# ntfy, OpenClaw (depends on Guardian's LLM endpoint).
- import_playbook: playbooks/sandbox-host.yml
- import_playbook: playbooks/guardian.yml
- import_playbook: playbooks/ntfy.yml
- import_playbook: playbooks/openclaw.yml
```

The cross-host dependency (Caddy cert → Guardian pin) is implemented via the Ansible `delegate_to: localhost` + slurp/copy pattern in §8b.2 step 4. First apply works in one pass because the sandbox-side roles read the cert from the local checkout, not from the AI host directly.

### 16.4 ansible/inventory.yml

```yaml
all:
  children:
    sandbox:
      hosts:
        pve-sandbox:
          ansible_host: 10.10.10.1
          ansible_user: root
    ai:
      hosts:
        pve-ai:
          ansible_host: 10.10.40.1
          ansible_user: root
```

### 16.5 Verifications

- `just test-guardian` passes from clean checkout.
- `just terraform-apply` (which runs both roots) from clean checkout brings up all five LXCs across two hosts.
- `just ansible-apply` configures all to working state — running site.yml in the documented order is sufficient.
- `just deploy-guardian` rolls out a new Guardian binary without touching the AI host.
- README is sufficient for another senior engineer to get to a working build without questions.

---

## 17. Out of scope

This plan does not cover:

- Framework Desktop physical assembly. Beelink (or whichever) sandbox-host physical assembly.
- Proxmox install media creation, on either host.
- Existing Tailscale tenant setup. The `tailscale-host` role assumes you have a Tailscale account and auth key.
- Backup strategy beyond Proxmox ZFS snapshots. Off-host backup of `/var/lib/guardian/guardian.db` and Caddy's access logs is recommended but not implemented.
- Secret management beyond ansible-vault + restrictive-mode TOML files. No HashiCorp Vault, no SOPS.
- HMAC-signed webhook URLs (option (b) from v4's design discussion was not selected).
- TLS termination via public CA (Caddy + Let's Encrypt). The webhook uses self-signed TLS over Tailscale; Caddy's leaf cert is self-signed and pinned.
- Streaming frontier responses. By design, frontier requests are forced to `stream: false` to enable response approval.
- Sandbox-escape testing. Required, but tracked separately and does not require this plan's context.
- Observability beyond per-host logs and Guardian's local Prometheus endpoint. No central log shipping, no cross-host metrics aggregation.
- DNS-rebinding mitigation across successive CONNECTs to the same hostname. Same status as v4: tolerated gap under the §1 threat model. See §18.
- **Automated UniFi configuration.** VLAN definitions and firewall rules are a precondition (§2.3, §7.0). UniFi's API has tooling — `unifi-cli`, the Network Application controller — but bringing it under Terraform/Ansible is not in v1 scope. The required state is documented; verify by hand.
- **Automated cert-pin sync between hosts.** v5 stages the Caddy leaf cert via Ansible's slurp+copy pattern through localhost. A Vault-style central secret broker would be cleaner. Out of v1 scope.
- **Per-key rate limiting at Caddy.** Stock Caddy supports request limits via the `limits` directive, but a multi-tenant rate limit across consumers needs more thought. Out of v1 scope.
- **Multi-AI-host scaling.** This v5 has exactly one AI host. Adding a second (e.g., for redundancy or model-class separation) requires Caddy-side load-balancing or a separate Caddy per host. Out of v1 scope.
- **Centralized audit across both hosts.** Guardian's audit log lives on the sandbox host; Caddy's access log lives on the AI host. Cross-correlation requires manual log fetch or a future shipping pipeline.

## 18. Future iterations

Worth knowing where these slot in, not implementing in v1:

- **HMAC-signed webhook URLs**: easy add; URL routing unchanged; replace token query param with HMAC over (request_id || expires_at), validated in `api::approval`.
- **Log shipping**: useful with two hosts; lightly incremental over v4. Slot: replace `tracing_journald` with a network sink on the sandbox host; ship Caddy's JSON access log via vector/promtail on the AI host. Aggregate at a central Loki or similar.
- **Metric-based alerting**: Prometheus + alertmanager when manual dashboard checking gets old. Notable v5-relevant alerts: TLS handshake errors (cert drift), upstream auth errors (bearer drift), Ollama pull failures.
- **Rate limiting per consumer at Caddy**: out of scope for one user. Slot: Caddy's `limits` directive scoped per matcher block, or a tiny custom Caddy module.
- **Caching of deterministic prompts**: see [LumaDock's discussion](https://lumadock.com/tutorials/openclaw-api-proxy-setup) for the pattern. Useful for cost control if frontier usage grows. Slot: `api::llm::cache` module on Guardian, keyed by content_hash + model.
- **VFIO/GPU passthrough to a VM** instead of LXC for Ollama: only worth pursuing if a kernel CVE in your threat model becomes specific. ROCm 7.2 + gfx1151 inside a KVM guest is currently uncharted; revisit when ROCm officially supports gfx1151.
- **Approval-with-modification**: user could edit the request before approving. Significant UX work; not v1.
- **DNS-rebinding mitigation**: cache resolved-and-verified IPs for the hostname's TTL. Slot: `proxy::dns::resolved_cache` module storing `(hostname, ip, expires_at)` tuples.
- **Replace Caddy with a custom Rust shim**: if you want unified audit semantics across both hosts, a tiny Axum service mirroring Guardian's pattern makes sense. Caddy's stock attack surface is already small, so the win here is uniformity, not security.
- **UniFi IaC**: `unifi-controller` Ansible modules exist; bringing the VLAN/firewall config into the repo would close the "manual precondition" gap.
- **Automatic cert renewal between hosts**: a small step-ca instance on the sandbox host as a private CA; Caddy on the AI host requests certs via ACME against it. Eliminates the "rotate every 3 years and re-distribute" runbook in favor of a handful of weeks-long certs.
- **Separate Caddy LXC per consumer VLAN**: if VLAN 30's consumer set grows large, splitting Caddy into two LXCs (one per VLAN) tightens blast radius. Currently a single LXC with two ingress interfaces is fine for the small consumer set described.

---

## 19. References

- OpenClaw upstream: https://github.com/openclaw/openclaw
- OpenClaw security analysis (FASA / ClawGuard paper): https://arxiv.org/html/2603.12644v1
- Ollama OpenAI compatibility: https://docs.ollama.com/api/openai-compatibility
- Ollama gfx1151 working configuration: https://github.com/ollama/ollama/issues/14855
- ROCm on Strix Halo (gfx1151) practical guide: https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html
- ROCm clock-locking bug on Strix Halo: https://github.com/ROCm/ROCm/issues/5750
- Caddy reverse proxy directive: https://caddyserver.com/docs/caddyfile/directives/reverse_proxy
- Caddy header_regexp matcher: https://caddyserver.com/docs/caddyfile/matchers#header-regexp
- LiteLLM CVE-2026-42208 (rationale for not using LiteLLM as the AI-host front-end): https://www.cve.org/CVERecord?id=CVE-2026-42208 and https://www.sysdig.com/blog/cve-2026-42208-targeted-sql-injection-against-litellms-authentication-path-discovered-36-hours-following-vulnerability-disclosure
- Tailscale subnet routers: https://tailscale.com/kb/1019/subnets
- Home Assistant OpenAI Conversation integration: https://www.home-assistant.io/integrations/openai_conversation/
- UniFi Network firewall rules (UDM Pro): https://help.ui.com/hc/en-us/articles/115003173168
- Google's io_uring security writeup: https://www.phoronix.com/news/Google-Restricting-IO_uring
- io_uring Wikipedia entry: https://en.wikipedia.org/wiki/Io_uring
- ARMO Curing rootkit (io_uring as security blind spot): https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/
- containerd discussion of removing io_uring from RuntimeDefault: https://github.com/containerd/containerd/issues/9048

---

## 20. Operator quick reference

| Task | Command |
|---|---|
| Build Guardian | `just build-guardian` |
| Run all tests | `just test-guardian` |
| Provision LXCs (both hosts) | `just terraform-apply` |
| Provision LXCs (sandbox only) | `just terraform-apply-sandbox` |
| Provision LXCs (AI only) | `just terraform-apply-ai` |
| Apply config (both hosts, ordered) | `just ansible-apply` |
| Apply config (AI only) | `just ansible-apply-ai` |
| Apply config (sandbox only) | `just ansible-apply-sandbox` |
| Deploy new Guardian | `just deploy-guardian` |
| Snapshot all | `just snapshot-all` |
| View recent audit (Guardian) | `just audit-recent` |
| View recent access log (Caddy) | `just caddy-access-recent` |
| Test ntfy | `just ntfy-test` |
| Tail Guardian logs | `just guardian-logs` |
| Tail Caddy logs | `just caddy-logs` |
| Tail Ollama logs | `just ollama-logs` |
| Approve via curl (manual fallback) | `curl -X POST https://10.0.1.1:9443/approve/<id>?token=<token> -k` |
| Deny via curl with message | `curl -X POST https://10.0.1.1:9443/deny/<id>?token=<token> -d '{"message":"..."}' -H 'Content-Type: application/json' -k` |
| Inspect approval state | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT request_id, phase, model, created_at FROM approvals ORDER BY created_at DESC LIMIT 10;'` |
| Verify hash chain | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;' \| <verify each row's prev_hash == previous row's self_hash>` |
| Rotate Caddy bearer | `docs/runbooks/07-rotate-caddy-bearer.md` |
| Rotate Caddy TLS | `docs/runbooks/08-rotate-caddy-tls.md` |
| Add new trusted consumer | `docs/runbooks/09-add-trusted-consumer.md` |
