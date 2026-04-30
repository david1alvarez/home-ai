# Zero-Trust OpenClaw Sandbox — Build Plan

A buildable, IaC-driven plan for running [OpenClaw](https://github.com/openclaw/openclaw) — an autonomous Node/TypeScript LLM agent — on a dedicated **sandbox** Proxmox VE host (Beelink mini-PC class), with the local LLM (Ollama on a Ryzen AI Max 395 / Framework Desktop with 128 GB unified LPDDR5x) running on a separate **AI** Proxmox VE host. A Rust security proxy ("Guardian") on the sandbox host gates all egress and frontier-model API calls; a Caddy-based front-end ("ollama-frontend") on the AI host terminates TLS and enforces bearer auth for every consumer of the local LLM.

This plan is written to be executed by Claude Code in plan mode. Every phase produces concrete artifacts (files at paths) and concrete verifications (commands with expected output). Anything done by hand outside of the IaC repository is a bug, with the documented exception of UniFi VLAN/firewall configuration on the UDM Pro, which is a precondition (§7.0).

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

**Out of scope:** see [section 17](#17-out-of-scope).

---

## 2. Conventions

These are referenced throughout the plan. When you change one, change the corresponding Ansible variable in `ansible/group_vars/`.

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

LXC IDs on the AI host use the 300-block, sandbox-host IDs use the 200-block, to avoid collision in any tooling that aggregates across hosts.

### 2.2 Service users

Each container runs its primary service as a non-root user. The sandbox-side users (`guardian`, `openclaw`, `ntfy`) are created by Ansible roles at uid 1000. The AI-side users (`ollama`, `caddy`) are created by their respective installation packages at package-assigned system uids; do not assume uid 1000 for either.

| Container | User | Created by |
|---|---|---|
| Guardian (200) | `guardian` | Ansible (`roles/guardian/`), uid 1000 |
| OpenClaw (201) | `openclaw` | Ansible (`roles/openclaw/`), uid 1000 |
| ntfy (203) | `ntfy` | Ansible (`roles/ntfy/`), uid 1000 |
| Ollama (302) | `ollama` | Ollama install script, package-assigned uid |
| Caddy (304) | `caddy` | Debian Caddy package, package-assigned uid |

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
│   ├── group_vars/
│   │   ├── all/
│   │   │   ├── main.yml               # constants shared across both hosts (§2)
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

**Semi-trusted** (yellow): Ollama. Runs sensitive compute (model weights, ~110 GiB of unified memory in use) but doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Caddy (and ultimately Guardian) forwards. On `vmbr1`, Caddy is Ollama's only inbound peer; Ollama additionally has outbound-only egress on VLAN 40 for `ollama pull`. A compromised Ollama gives the attacker GPU and memory plus that outbound internet path; it cannot reach the consumer VLANs (no route — its `eth0` is on a host-only bridge with Caddy as the only peer; its `eth1` on VLAN 40 has UniFi rule 8 dropping any RFC1918 destination). The exfiltration capacity is real but the lateral-movement surface is closed by the bridge topology and UniFi rules, not by software alone.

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

For frontier-model calls, Guardian holds the connection while ntfy notifies the user's phone. The user approves or denies via the webhook on `:9443`. On approve, Guardian calls Anthropic or OpenAI directly via the sandbox-mgmt-egress VLAN (10) — frontier traffic does not touch the AI host. On deny, Guardian returns a structured error to OpenClaw. On a 12-hour timeout, Guardian returns 408. Full state machine in §14.

#### Web fetch and DNS

Both go through Guardian's `:8080` and `:53`. Hard-deny ranges (RFC1918, loopback, link-local, CGNAT, ULA) always apply, regardless of policy configuration. **Important consequence:** OpenClaw cannot reach `10.10.20.30` (Caddy) directly via the forward proxy or DNS even if it tried — the hard-deny on 10/8 catches it. The only way OpenClaw's traffic reaches Ollama is through Guardian's `:4000` LLM endpoint, which is not subject to the policy engine's hard-deny rules (it's a backend connection initiated by Guardian, not a forwarded request). Full proxy and resolver behavior in §11.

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

**Goal:** Two Proxmox VE 9 hosts on Debian Trixie, with stable hostnames, root SSH key from the operator's workstation, ZFS root pool, NTP synchronization (chrony), kernel-cmdline IOMMU configuration on the AI host, and baseline sysctls applied. Hosts can be reached from the operator's workstation via SSH on their respective management VLAN.

This phase is split across `ansible/roles/sandbox-host-base/` and `ansible/roles/ai-host-base/`. Common tasks live in `ansible/roles/host-base-common/` and are pulled in via `import_role` from each. The AI host additionally installs ROCm via `ansible/roles/rocm/`. The sandbox host additionally installs Tailscale via `ansible/roles/tailscale-host/` (covered in §13 since the configuration is meaningful there).

### 6.1 One-time manual steps (not IaC)

Per host:

1. Assemble the machine. On the AI host (Framework Desktop), enter BIOS: enable IOMMU, enable virtualization extensions, disable Secure Boot (ROCm DKMS doesn't sign reliably).
2. Install Proxmox VE 9.x to internal NVMe with ZFS-on-root. Hostname `pve-sandbox` or `pve-ai`. Place each on its respective management VLAN (10 or 40 from §2.3).
3. From workstation, generate SSH key per host (`id_ed25519_pve_sandbox`, `id_ed25519_pve_ai`); install pubkey via the Proxmox web console.
4. Provision an `ansible` service user on each host for `proxmox_pct_remote` — passwordless sudo scoped to `/usr/sbin/pct`, separate SSH key. Verify with `ssh ansible@pve-sandbox sudo /usr/sbin/pct list` returning the LXC list non-interactively. Same for `pve-ai`.
5. SSH in as root on each host. Disable enterprise repo, enable no-subscription repo. Run `apt update && apt full-upgrade`.
6. Initialize the IaC repo on workstation: `git init zerotrust-claw`, commit the directory skeleton from §3.

### 6.2 Common host bootstrap — `ansible/roles/host-base-common/`

Tasks the role applies to both hosts:

1. Install packages: `nftables`, `apparmor-utils`, `apparmor-profiles`, `dirmngr`, `gnupg2`, `vim`, `tmux`, `curl`, `iproute2`, `ethtool`, `tcpdump`. Hold the running kernel with `apt-mark hold "proxmox-kernel-$(uname -r)"`. Note: Proxmox renamed kernel packages from `pve-kernel-*` to `proxmox-kernel-*` starting with PVE 8; PVE 9 continues this on Debian Trixie.

2. Confirm `chrony` is installed and active (`systemctl status chrony`). PVE installs and enables it by default; the §14 approval state machine assumes correct host time for `expires_at` calculations and the 12-hour timeout. Unprivileged LXCs inherit `CLOCK_REALTIME` from the host, so this is the only place clock sync needs verification.

3. Sysctls (write to `/etc/sysctl.d/10-zerotrust.conf`):

   ```
   # Sandbox host: 1 (required by Tailscale subnet routing — §13).
   # AI host: 0 (no host-routed cross-bridge traffic, no Tailscale).
   net.ipv4.ip_forward = {{ host_ip_forward }}
   net.ipv6.conf.all.forwarding = 0
   kernel.dmesg_restrict = 1
   ```

   Templated per-host. `host_ip_forward` is `1` for the sandbox host, `0` for the AI host. Inter-bridge isolation is enforced by the nftables `forward` chain (§7), not by this sysctl.

   > A previous draft set `kernel.unprivileged_userns_clone = 1`. The Debian downstream patch backing that sysctl is on track to be dropped in Trixie ([debian-kernel #1024186](https://lists.debian.org/debian-kernel/2022/11/msg00258.html)); upstream Linux made unprivileged user namespaces default-on years ago. PVE 9 is on Trixie, so the line is at best a no-op and may emit "unknown key" warnings during `sysctl --system`. Dropped. Verify with `sysctl kernel.unprivileged_userns_clone` after install: missing key is the expected outcome.

4. **Disable bridge netfilter call-iptables.** When Linux's `br_netfilter` module is loaded with `bridge-nf-call-iptables=1`, bridge-internal frames traverse iptables/nftables FORWARD. Combined with `forward` policy `drop` (§7), this causes silent drops of L2 traffic that should bypass the kernel filter. Pin off:

   ```
   # /etc/sysctl.d/11-bridge-netfilter.conf
   net.bridge.bridge-nf-call-iptables = 0
   net.bridge.bridge-nf-call-ip6tables = 0
   net.bridge.bridge-nf-call-arptables = 0
   ```

   The `br_netfilter` module is sometimes loaded transitively by Proxmox's network stack; without this pin, an apparently-working ruleset can break later when the module gets loaded. Apply with `sysctl --system` and verify with `sysctl net.bridge.bridge-nf-call-iptables` (returns `0` or "unknown key" if the module isn't loaded — both acceptable).

5. Install the operator's SSH key in `/root/.ssh/authorized_keys`.

### 6.3 Sandbox-host-specific tasks — `ansible/roles/sandbox-host-base/`

Sets `host_ip_forward = 1`. Configures `/etc/network/interfaces` with the bridges and VLAN mgmt sub-interface from §7.1.

### 6.4 AI-host-specific tasks — `ansible/roles/ai-host-base/`

Sets `host_ip_forward = 0`.

1. Set kernel cmdline via `proxmox-boot-tool`: `amd_iommu=on iommu=pt amdgpu.ppfeaturemask=0xffffffff`. IOMMU on for future flexibility; full power-management feature exposure works around clock-locking bugs documented at [ROCm#5750](https://github.com/ROCm/ROCm/issues/5750).

2. Add ROCm 7.2 apt repository (`https://repo.radeon.com/rocm/apt/...`) with its GPG key. Install `rocm-hip-runtime`, `rocm-smi-lib`, `amdgpu-dkms`. AMD's official support matrix doesn't list `gfx1151`, but ROCm 7.2 detects it correctly per [tinycomputers.io's writeup](https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html).

3. Configure `/etc/network/interfaces` with the bridges and VLAN mgmt sub-interface from §7.2.

### 6.5 Verifications

- `ssh root@pve-sandbox uname -a` and `ssh root@pve-ai uname -a` both return Debian Trixie kernel versions.
- `pveversion` on each returns 9.x.
- `zpool status` on each returns `ONLINE`.
- `sysctl net.ipv4.ip_forward` returns `1` on sandbox, `0` on AI.
- `sysctl net.bridge.bridge-nf-call-iptables` returns `0` (or reports "unknown key", which is acceptable — the module isn't loaded).
- On AI host: `rocminfo | grep -A2 'Agent 2'` shows `gfx1151`, marketing name `Radeon 8060S Graphics`, ~110 GiB allocatable.
- From workstation: `ansible -i ansible/inventory.yml all -m ping` succeeds for both hosts.

### 6.6 Common failure modes

- ROCm install fails with "kernel headers not found": Proxmox's headers package is `proxmox-headers-$(uname -r)`, not `linux-headers-*`. ROCm DKMS must be told this explicitly (set `KERNELDIR` env or symlink).
- `amdgpu` doesn't load on boot: `dmesg | grep -i amdgpu`, often a firmware blob issue. `apt install --reinstall linux-firmware-amd-graphics` (package name varies; verify at apply time).
- `sysctl --system` warns "unknown key net.bridge.bridge-nf-call-iptables": the `br_netfilter` module isn't loaded, so the sysctl key doesn't exist yet. The line is preserved in `/etc/sysctl.d/` and will take effect if the module ever gets loaded — that's the entire point of pinning it now.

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

        # Resolve the veth name post-creation; templated. See §8.3 below for
        # the discovery pattern (Ansible delegate_to + lxc-info shell).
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

The veth name on the host side is conventionally `veth<vmid>i<ifindex>` but Proxmox's bridge mode and kernel version can vary it. Don't hardcode. The Ansible role discovers it post-creation:

```yaml
- name: Resolve host-side veths for LXC 302
  delegate_to: pve-ai
  ansible.builtin.shell: |
    lxc-info -n 302 -i
  register: ollama_links
  changed_when: false
  failed_when: ollama_links.stdout == ""

# ollama_links.stdout has multiple "Link:" lines, one per net interface.
# Parse to set ollama_veth0 (vmbr1-side) and ollama_veth1 (vmbr0.40-side)
# matching the Proxmox-assigned veth names.
```

The **vmbr1-side veth** of Ollama is not constrained in this chain — Caddy ↔ Ollama is L2 within the bridge, and the bridge netfilter pin (§6.2 step 4) keeps that traffic from traversing the kernel filter at all. The input chain on the AI host (§7.4) covers any traffic that does reach the host stack from `vmbr1`.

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
2. The `caddy` system user is created by the Debian package; do not pre-create.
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

4. Read the cert (not the key) from the AI host and stage it into the local checkout for Guardian's role to consume on the sandbox host. The cert is public material — no encryption needed:

   ```yaml
   - name: Slurp leaf cert
     slurp:
       src: /etc/caddy/certs/ollama-frontend.pem
     register: caddy_cert

   - name: Stage cert into host_vars/pve-sandbox/ for the guardian role
     delegate_to: localhost
     copy:
       content: "{{ caddy_cert.content | b64decode }}"
       dest: "{{ playbook_dir }}/host_vars/pve-sandbox/ollama-frontend-ca.pem"
       mode: '0644'
   ```

   Subsequent plays in the same `site.yml` run pick this up automatically — no second invocation required. The Guardian role copies it into LXC 200 at `/etc/guardian/ollama-frontend-ca.pem` (§9.6).

5. Generate per-consumer bearer tokens on first apply (one per consumer) using `openssl rand -hex 32`. Stash in ansible-vault: `vault_caddy_token_guardian`, `vault_caddy_token_homeassistant`. Hex output has no regex metacharacters, so it slots into the `header_regexp` matcher safely. Token rotation runbook: `docs/runbooks/07-rotate-caddy-bearer.md`.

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

   # Sandbox-side listener (Guardian).
   # `bind` pins this site to a specific IP — without it, both sites would
   # listen on 0.0.0.0:443 and route by SNI, defeating per-VLAN segregation.
   https://10.10.20.30:443 {
       bind 10.10.20.30
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       # Named matcher: anchored exact-match on the bearer token. Regex
       # metacharacters are safe because the token is hex.
       @guardian header_regexp Authorization "^Bearer {{ vault_caddy_token_guardian }}$"

       # Authenticated path: only /v1/* is allowed through. The inline path
       # matcher on `handle` is required because Caddyfile parsing rejects
       # named matchers defined inside `handle`/`route` blocks
       # (caddyserver/caddy#3745, #3646). The shape is therefore:
       #   handle @auth { handle /v1/* { ... } handle { 403 } }
       # not handle @auth { @v1 path /v1/* ; handle @v1 { ... } }
       handle @guardian {
           handle /v1/* {
               # Strip inbound Authorization before reverse-proxying.
               request_header -Authorization
               reverse_proxy http://10.0.3.10:11434 {
                   header_up Host {http.reverse_proxy.upstream.hostport}
                   header_up X-Consumer guardian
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

       # Catch-all: bad/missing token.
       handle {
           respond "Unauthorized" 401
       }
   }

   # Trusted-consumer listener (Home Assistant + future).
   https://10.10.30.30:443 {
       bind 10.10.30.30
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       @ha header_regexp Authorization "^Bearer {{ vault_caddy_token_homeassistant }}$"

       handle @ha {
           handle /v1/* {
               request_header -Authorization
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

   Tokens are templated from vault. Adding a new consumer = new vault var, new `@matcher` and site block (use `docs/runbooks/09-add-trusted-consumer.md`).

   **Reload semantics:** Caddy does not watch the Caddyfile. After templating, the role's handler runs `systemctl reload caddy`, which the official systemd unit maps to `caddy reload --force`. This is graceful — in-flight requests complete on the old config. The role uses a `notify: reload caddy` handler hooked to the template task.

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

8. Enable and start `caddy.service`. Subsequent template changes use the reload handler from step 6.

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
  We use Guardian's token here intentionally to demonstrate the network path is blocked even when the token would otherwise authenticate — VLAN routing is enforced at the UniFi firewall before Caddy sees the request. Even with the right token, VLAN 30 cannot reach the VLAN 20 Caddy listener.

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
- Add the cert as a trusted CA on the HA system. The exact mechanism differs between HA OS, HA Container, and HA Supervised — consult [Home Assistant documentation](https://www.home-assistant.io/docs/) for the current path on your installation. (HA Container and HA Supervised generally support dropping a PEM into `/etc/ssl/certs/` and running `update-ca-certificates`; HA OS requires shell access via the SSH add-on.)
- (Less secure, OK for personal use) set `verify_ssl: false` on the integration config.

Document the chosen path in `docs/runbooks/09-add-trusted-consumer.md`.

---

## 9. Phase 4 — Guardian skeleton

**Goal:** Guardian binary running in LXC 200 on the sandbox host. Single function exposed: OpenAI-compat LLM endpoint on `10.0.1.1:4000`, transparently proxying to Caddy on the AI host at `https://ollama-frontend.lan:443/v1/chat/completions` with bearer auth and pinned TLS leaf-cert validation. SQLite-backed audit log with hash-chain integrity. No policy logic, no approvals, no HTTP proxy, no DNS yet.

### 9.1 Crate setup

`guardian/Cargo.toml`:

```toml
[package]
name = "guardian"
version = "0.1.0"
edition = "2021"
rust-version = "1.83"

[dependencies]
tokio = { version = "1", features = ["full"] }
axum = { version = "0.8", features = ["macros", "tokio"] }
tower = "0.5"
tower-http = { version = "0.6", features = ["trace", "timeout"] }
hyper = { version = "1", features = ["full"] }
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls", "stream", "json"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
figment = { version = "0.10", features = ["toml", "env"] }
sqlx = { version = "0.8", features = ["runtime-tokio", "sqlite", "macros", "migrate"] }
thiserror = "1"
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
tracing-journald = "0.3"
uuid = { version = "1", features = ["v4", "serde"] }
sha2 = "0.10"
hex = "0.4"
chrono = { version = "0.4", features = ["serde"] }
bytes = "1"
futures = "0.3"
secrecy = "0.8"

[dev-dependencies]
tokio-test = "0.4"
wiremock = "0.6"
```

**Version notes for fresh-write callers (Claude Code).** axum 0.8 changed path parameter syntax from `/:single` and `/*many` to `/{single}` and `/{*many}` — the old syntax produces a panic, not a silent miss ([axum 0.8.0 release post](https://tokio.rs/blog/2025-01-01-announcing-axum-0-8-0)). Every route registration in this plan uses the new syntax. The `Path<Uuid>` extractor itself is unchanged. Other crates were refreshed to current stable versions as of April 2026; if any have moved further, prefer the changelog over blind `~>` bumps. The `bpg/proxmox` Terraform provider in particular has a fast-moving LXC schema — check the changelog before bumping major versions.

`guardian/rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.83.0"
components = ["rustfmt", "clippy"]
profile = "minimal"
```

(axum 0.8 requires rustc 1.75+; pinning 1.83 leaves headroom for the dependencies listed above.)

### 9.2 Module signatures

`src/main.rs` — entry point. Public function `async fn main() -> anyhow::Result<()>`. Responsibilities: initialize tracing (journald layer + env filter), load config, init storage, construct `AppState`, build router, bind, run until shutdown signal. No business logic.

`src/config.rs`:

```rust
#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    pub storage: StorageConfig,
    pub audit: AuditConfig,
    pub clients: ClientsConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    pub llm_listen: SocketAddr,
    // metrics_listen added in Phase 8
}

#[derive(Debug, Deserialize, Clone)]
pub struct UpstreamConfig { pub ollama: OllamaConfig }

#[derive(Debug, Deserialize, Clone)]
pub struct OllamaConfig {
    /// TLS endpoint of Caddy on the AI host. Must match the cert SAN.
    pub base_url: Url,
    pub timeout_secs: u64,
    /// Path to the pinned PEM leaf cert (Caddy's). Loaded once at startup.
    pub pinned_cert_pem: PathBuf,
    /// Bearer token Guardian sends to Caddy.
    pub bearer_token: SecretString,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StorageConfig { pub db_path: PathBuf }

#[derive(Debug, Deserialize, Clone)]
pub struct AuditConfig { pub log_path: PathBuf }

#[derive(Debug, Deserialize, Clone)]
pub struct ClientsConfig {
    /// Maps client API keys to logical client names.
    pub keys: HashMap<String, String>,
}

pub fn load() -> anyhow::Result<Config>;
```

`load()`: figment merges `/etc/guardian/config.toml` with `/etc/guardian/secrets.toml`, with env var overrides via `GUARDIAN_` prefix. Both files mode-checked at load: `secrets.toml` must be 0400 owned by `guardian`, panic on startup if not.

`src/storage.rs`:

```rust
pub type DbPool = sqlx::SqlitePool;

pub async fn init(db_path: &Path) -> anyhow::Result<DbPool>;
```

Init creates the file if missing with mode 0600, runs migrations from `migrations/`. PRAGMAs at startup: `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`.

`src/audit.rs`:

```rust
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub request_id: Uuid,
    pub event_type: AuditEventType,
    pub classification: Option<String>,
    pub upstream: Option<String>,
    pub model: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    RequestReceived,
    UpstreamRequested,
    UpstreamResponded,
    ResponseReturned,
    Error,
}

pub struct Audit { /* private: tokio::Mutex over file handle + DbPool */ }

impl Audit {
    pub fn new(log_path: &Path, pool: DbPool) -> anyhow::Result<Self>;
    pub async fn record(&self, event: AuditEvent) -> anyhow::Result<()>;
}
```

`record()` is the only mutating method. Atomic operation: serialize event to JSON, compute `self_hash` per the framing below, insert in a SQLite transaction, append to JSONL. The JSONL append is best-effort (warn on failure); SQLite is the source of truth.

**Hash construction.** Length-prefixed binary framing, per RFC 6962 §2.1's domain-separated leaf-hashing pattern:

```
self_hash = SHA-256(
      u64_be(seq)
   || u64_be(ts_micros)
   || u32_be(len(event_json_bytes)) || event_json_bytes
   || (prev_hash_bytes if seq > 1 else 32 zero bytes)
)
```

Where `||` is byte concatenation, `u64_be` and `u32_be` are big-endian fixed-width encodings, `event_json_bytes` is the UTF-8 serialization of the event JSON (no whitespace, sorted keys for determinism — same canonicalization rule as `content_hash`), and `prev_hash_bytes` is the raw 32-byte digest of the previous row's `self_hash` (NOT its hex form). The SQLite column stores the hex form; the chain function decodes hex to bytes when reading the previous row. Length-prefixing prevents framing-ambiguity attacks where embedded delimiters in `event_json` could collide with structural separators. The 32-zero-byte sentinel for `seq=1` is fixed and documented; it must not be `NULL`-as-empty-string.

Concurrency: hash chain construction must be serialized. Implement with a `tokio::Mutex<(u64, Option<[u8; 32]>)>` holding `(last_seq, last_self_hash_bytes)`. Take the mutex in `record()`. Don't try optimistic concurrency — the chain doesn't tolerate gaps.

`src/api/mod.rs`:

```rust
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: DbPool,
    pub audit: Arc<Audit>,
    pub ollama: Arc<OllamaClient>,
}

pub fn router(state: AppState) -> axum::Router;
```

Mounts `/v1/chat/completions` and `/v1/models` under `api::llm::routes()`. Adds tower-http trace middleware and a request-id middleware (extract from `X-Request-Id` header or generate UUID v4, propagate via extension).

Note that there are now TWO reqwest clients in Guardian — one inside `OllamaClient` for the local-LLM upstream (pinned to Caddy's leaf cert, no system roots), and a separate one for frontier-model calls (Phase 7a, system roots) — see §9.3. They cannot share an instance because the trust stores are different.

`src/api/llm.rs`:

```rust
pub fn routes() -> axum::Router<AppState>;

async fn chat_completions(
    State(state): State<AppState>,
    Extension(request_id): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError>;

async fn list_models(
    State(state): State<AppState>,
) -> Result<Json<ModelList>, ApiError>;
```

Phase 4 behavior of `chat_completions`:

1. Validate `Authorization: Bearer <key>` against `state.config.clients.keys`. Missing/unknown → 401 + audit `Error`.
2. Parse body as JSON to extract the `model` field. Don't parse the rest — pass body through opaquely.
3. Audit `RequestReceived` with `model`.
4. Forward to `{ollama.base_url}/v1/chat/completions` via `state.ollama.chat_completions_stream(body)`. The OllamaClient handles TLS pinning and bearer-auth attachment.
5. Audit `UpstreamRequested` with `upstream = "ollama-frontend"`.
6. On response: stream or buffer per upstream's response. Audit `UpstreamResponded`.
7. Pipe back to client. Audit `ResponseReturned`.

`ApiError`:

```rust
#[derive(thiserror::Error, Debug)]
pub enum ApiError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("upstream error: {0}")]
    Upstream(#[from] reqwest::Error),
    #[error("internal: {0}")]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError { /* maps to HTTP status + structured JSON */ }
```

Structured error body shape:

```json
{
  "error": {
    "type": "guardian_unauthorized",
    "message": "client key not recognized",
    "request_id": "<uuid>"
  }
}
```

The `guardian_` prefix on `type` lets log queries distinguish Guardian-originated errors from upstream errors.

### 9.3 OllamaClient construction — `src/llm/mod.rs` and `src/llm/ollama.rs`

`src/llm/ollama.rs`:

```rust
pub struct OllamaClient {
    http: reqwest::Client,
    base_url: Url,
    bearer: SecretString,
}

impl OllamaClient {
    /// Constructs the client with a private trust store containing only the
    /// pinned Caddy leaf cert. Frontier-model clients (Phase 7a) MUST use a
    /// separate `reqwest::Client` instance with system roots.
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

    pub async fn chat_completions_stream(
        &self,
        body: Bytes,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let url = self.base_url.join("/v1/chat/completions").expect("static path");
        self.http
            .post(url)
            .header("authorization", format!("Bearer {}", self.bearer.expose_secret()))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
    }

    pub async fn list_models(&self) -> Result<ModelList, reqwest::Error>;
}
```

Returning `reqwest::Response` lets the handler decide whether to stream or buffer.

The `tls_built_in_root_certs(false)` knob is the security property: Guardian's client to Caddy trusts **only** the pinned leaf, not any public CA. A compromised public CA cannot mint a cert that this client would accept. Frontier-model clients keep system roots — they need WebPKI for `api.anthropic.com` — and live in a separate `reqwest::Client` instance, constructed in §12.

### 9.4 SQLite migration `0001_audit.sql`

```sql
CREATE TABLE audit_log (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,         -- ISO-8601 UTC, ms precision
    request_id     TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    classification TEXT,
    upstream       TEXT,
    model          TEXT,
    metadata       TEXT NOT NULL,         -- JSON
    prev_hash      TEXT,                  -- hex SHA-256, NULL for first row
    self_hash      TEXT NOT NULL          -- hex SHA-256
);

CREATE INDEX idx_audit_request_id ON audit_log(request_id);
CREATE INDEX idx_audit_ts         ON audit_log(ts);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);
```

### 9.5 Config files

`/etc/guardian/config.toml` (mode 0640, root:guardian):

```toml
[server]
llm_listen = "10.0.1.1:4000"
# metrics_listen added in Phase 8

[upstream.ollama]
base_url = "https://ollama-frontend.lan:443"
timeout_secs = 600
pinned_cert_pem = "/etc/guardian/ollama-frontend-ca.pem"

[storage]
db_path = "/var/lib/guardian/guardian.db"

[audit]
log_path = "/var/lib/guardian/audit.jsonl"
```

`/etc/guardian/secrets.toml` (mode 0400, owner guardian):

```toml
[clients.keys]
"claw-junk-001" = "openclaw"

[upstream.ollama]
bearer_token = "<from vault: vault_caddy_token_guardian>"
```

`/etc/hosts` on Guardian (templated by `roles/guardian/`):

```
10.10.20.30  ollama-frontend.lan
```

This is the simplest hostname-resolution path. No DNS dependency for the most critical upstream.

### 9.6 IaC: Terraform

LXC 200: unprivileged, 4 cores, 4096 MB memory, 16 GB rootfs, three network interfaces:
- eth0 on vmbr0 with VLAN tag 10 (DHCP reservation 10.10.10.20)
- eth1 on vmbr0 with VLAN tag 20, static 10.10.20.20/24, no gateway
- eth2 on vmbr1, static 10.0.1.1/24, no gateway

Features: `nesting = 0`, `keyctl = 0`. Start at boot.

### 9.7 IaC: Ansible — `roles/guardian/`

1. Create `guardian` system user, uid 1000, no shell, home `/var/lib/guardian`.
2. Install runtime packages: `ca-certificates`, `libssl3`, `sqlite3`.
3. Create `/etc/guardian/` (root:guardian 0750), `/var/lib/guardian/` (guardian:guardian 0700).
4. Copy `guardian` binary from local build artifact (`guardian/target/release/guardian` on the workstation) to `/usr/local/bin/guardian`, mode 0755 root:root. The role does NOT build — it expects the binary present locally. Document the build command in the README.
5. Copy the staged Caddy leaf cert from `host_vars/pve-sandbox/ollama-frontend-ca.pem` (placed there by the `caddy` role on the AI host, §8b.2 step 4) into LXC 200 at `/etc/guardian/ollama-frontend-ca.pem`, mode 0644 root:root. This task fails-fast if the staged file is missing — the AI host's `caddy` role must run first in the same playbook invocation, which `site.yml` (§16.3) ensures.
6. Template `/etc/hosts` entry for `ollama-frontend.lan`.
7. Template `/etc/guardian/config.toml` from variables.
8. Template `/etc/guardian/secrets.toml` from ansible-vault-encrypted variables (including `vault_caddy_token_guardian`), mode 0400 owner guardian.
9. Drop systemd unit `/etc/systemd/system/guardian.service`:

   ```ini
   [Unit]
   Description=Guardian zero-trust LLM proxy
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=guardian
   Group=guardian
   ExecStart=/usr/local/bin/guardian
   Restart=on-failure
   RestartSec=5

   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   PrivateDevices=yes
   ProtectKernelTunables=yes
   ProtectKernelModules=yes
   ProtectControlGroups=yes
   # Restrict to the address families Guardian's deps actually use.
   # Validated against: tokio (AF_INET/AF_INET6), reqwest+rustls
   # (AF_INET/AF_INET6), tracing-journald (AF_UNIX), sqlx-sqlite
   # (file I/O, no socket), hickory-server/resolver (AF_INET/AF_INET6).
   # Adding a dep that uses AF_NETLINK (interface enumeration, route
   # lookups, some metrics crates) will EPERM at runtime — extend
   # this list and re-validate before merging.
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
   RestrictNamespaces=yes
   LockPersonality=yes
   MemoryDenyWriteExecute=yes
   RestrictRealtime=yes
   SystemCallArchitectures=native
   ReadWritePaths=/var/lib/guardian

   CapabilityBoundingSet=
   AmbientCapabilities=

   [Install]
   WantedBy=multi-user.target
   ```

   Capabilities are bounded to none in Phase 4. Phase 6 adds `CAP_NET_BIND_SERVICE` for :53.

10. Enable and start `guardian.service`.

### 9.8 Required unit tests

- `audit::tests`:
  - `record` produces a correct hash chain across multiple events.
  - Concurrent `record` calls produce a valid serialized chain (no holes, no duplicate seq).
  - JSONL file content matches SQLite content row-for-row.
- `config::tests`:
  - Loading with a missing required field fails with a descriptive error.
  - Mode check rejects `secrets.toml` with mode != 0400.
  - Env var overrides apply.
  - Missing `secrets.toml` is fatal.
- `api::llm::tests` (using wiremock as fake Caddy):
  - Valid auth + valid body forwards verbatim with bearer attached and returns response unchanged.
  - Missing auth returns 401 with structured body.
  - Upstream 5xx returns 502 with structured body.
  - Streaming response is forwarded byte-for-byte (compare hashes).
- `llm::ollama::tests`:
  - Client construction with the pinned cert succeeds.
  - Client rejects an upstream presenting a different self-signed cert (use a wiremock with a different cert; assert the request fails with a TLS error).
  - System roots are NOT trusted: an attempted connection to a real public HTTPS endpoint with a public cert fails. (This test requires network egress in CI; gate behind a feature flag if needed.)
  - Bearer is included in every outbound request.
  - Request body forwarded verbatim to upstream URL.
  - Timeout configurable.
  - Connection error mapped to `ApiError::Upstream`.
- `storage::tests`:
  - Migrations apply on a fresh DB.
  - Opening an existing DB doesn't re-run migrations.
  - PRAGMAs are set.

### 9.9 Verifications

- `systemctl --quiet is-active guardian.service` exits 0 inside LXC 200.
- `journalctl -u guardian.service --no-pager -n 50` shows clean startup, including `migrations applied: 1`. No TLS handshake errors.
- From the host: `curl -s -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models | jq` returns the same model list as `curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30:443/v1/models` executed from a workstation on VLAN 20.
- From the host:
  ```bash
  curl -s -H 'Authorization: Bearer claw-junk-001' \
    -H 'Content-Type: application/json' \
    http://10.0.1.1:4000/v1/chat/completions \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns valid OpenAI-format response. End-to-end latency includes the cross-host TCP+TLS round-trip (~1-2 ms over gigabit LAN) plus inference time. The Guardian-induced overhead is dominated by the TLS handshake on the first request; subsequent requests reuse the connection via reqwest's pool.
- `curl http://10.0.1.1:4000/v1/models` (no auth) returns 401 with structured body.
- Inside LXC 200: `sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, event_type, request_id FROM audit_log ORDER BY seq DESC LIMIT 10;'` shows events from the test calls.
- Hash chain integrity:
  ```bash
  sqlite3 /var/lib/guardian/guardian.db \
    'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;'
  ```
  For any row N>1, that row's `prev_hash` equals row N-1's `self_hash`. Validated by the `audit::tests` unit test.
- Inside LXC 200: `openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'` shows DNS:`ollama-frontend.lan` and IP entries `10.10.20.30`, `10.10.30.30`.

### 9.10 Common failure modes

- Binary fails to start with permission denied opening the SQLite file: directory ownership wrong. The Ansible role must create directories with explicit chown before installing the binary.
- `tracing_journald` panics: unprivileged LXC missing the journald socket. Proxmox 9 unprivileged LXCs handle this by default, but if it fails, `journalctl --user` from inside the container should work first.
- **TLS handshake error: "unknown CA"**: the pinned cert at `/etc/guardian/ollama-frontend-ca.pem` doesn't match what Caddy is presenting. Re-run `roles/caddy/` on the AI host (idempotent — re-stages the cert), then re-run `roles/guardian/` to pick up the new pinned PEM.
- **TLS handshake error: "hostname mismatch"**: the SNI hostname (from the URL) isn't in the cert SAN. Caddy's cert (§8b.2) includes `DNS:ollama-frontend.lan,IP:10.10.20.30,IP:10.10.30.30`. Verify with `openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'`.
- **401 from Caddy on upstream call**: bearer token mismatch. Vault values for `vault_caddy_token_guardian` must be byte-identical between `roles/caddy/` (templating Caddyfile) and `roles/guardian/` (templating Guardian's secrets.toml). Check both. Re-render with `ansible-vault view ansible/group_vars/all/vault.yml`.
- **Connect timeout from Guardian to Caddy**: UniFi rule 2 (§2.3) misconfigured, or VLAN-20 tag wrong on Guardian's eth1. Verify with `pct exec 200 -- curl -kv https://10.10.20.30:443` from inside LXC 200 — should reach the TLS layer (and fail bearer auth, returning 401).
- Audit log hash chain inconsistency under concurrent load: this is the test case. Implementation must serialize hash construction via the mutex described in §9.2.

---

## 10. Phase 5 — OpenClaw LXC

**Goal:** OpenClaw running as a systemd service in LXC 201 on the sandbox host. Configured to use Guardian's LLM endpoint as its only model provider. AppArmor and seccomp profiles applied. Egress firewall on the LXC's veth restricts traffic to 10.0.1.1 only. OpenClaw can answer a basic prompt using the local LLM (which transits Guardian → Caddy → Ollama under the hood).

### 10.1 IaC: Terraform (`terraform/sandbox/containers.tf`)

LXC 201: unprivileged, 4 cores, 6144 MB memory, 32 GB rootfs. Single network interface eth0 on `vmbr1`, IP 10.0.1.10/24, gw 10.0.1.1, DNS 10.0.1.1. Features: `nesting = 1`, `keyctl = 0`. Start order: depends on LXC 200 (Terraform `depends_on`).

OpenClaw has zero physical-NIC reach by construction. `vmbr1` is a host-only bridge (§7.1) — no uplink — so even if every nftables rule failed, there is no L2 path from this LXC to any LAN, the AI host, or any VLAN.

### 10.2 AppArmor profile

`ansible/roles/apparmor-openclaw/files/lxc-openclaw` (deployed to `/etc/apparmor.d/lxc/lxc-openclaw` on the sandbox host):

```
# vim:syntax=apparmor
#include <tunables/global>

profile lxc-openclaw flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/lxc/container-base>
  #include <abstractions/lxc/start-container>

  deny capability sys_admin,
  deny capability sys_module,
  deny capability sys_rawio,
  deny capability sys_boot,
  deny capability mac_admin,
  deny capability mac_override,
  deny capability net_admin,
  deny capability net_raw,
  deny capability audit_control,
  deny capability audit_write,
  deny capability bpf,
  deny capability perfmon,
  deny capability sys_ptrace,

  deny mount,
  deny umount,
  deny pivot_root,
  deny remount,

  deny /proc/sys/** w,
  deny /proc/sysrq-trigger rwklx,
  deny /proc/kmem rwklx,
  deny /proc/kcore rwklx,
  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/kernel/security/** rwklx,
}
```

Loaded with `apparmor_parser -r`, verified with `aa-status | grep lxc-openclaw`.

### 10.3 Seccomp profile

`ansible/roles/seccomp-openclaw/files/openclaw.seccomp` (deployed to `/var/lib/lxc/openclaw.seccomp`):

```
2
denylist
[all]
io_uring_setup errno 1
io_uring_register errno 1
io_uring_enter errno 1
keyctl errno 1
add_key errno 1
request_key errno 1
bpf errno 1
perf_event_open errno 1
ptrace errno 1
userfaultfd errno 1
process_vm_readv errno 1
process_vm_writev errno 1
kcmp errno 1
finit_module errno 1
init_module errno 1
delete_module errno 1
create_module errno 1
get_kernel_syms errno 1
query_module errno 1
unshare errno 1
mount errno 1
umount2 errno 1
pivot_root errno 1
quotactl errno 1
nfsservctl errno 1
swapon errno 1
swapoff errno 1
sysfs errno 1
_sysctl errno 1
afs_syscall errno 1
getpmsg errno 1
putpmsg errno 1
tuxcall errno 1
vserver errno 1
```

Rationale per syscall family:

- **io_uring family** (`io_uring_setup`, `io_uring_register`, `io_uring_enter`): per Google's kCTF data, 60% of Linux kernel exploits submitted in 2022 targeted io_uring; Google disabled it in ChromeOS, Android (for apps), and production servers. Node and Go runtimes use epoll, not io_uring, so blocking has no perf impact for OpenClaw.
- **key management** (`keyctl`, `add_key`, `request_key`): recurring CVE source, not used by OpenClaw.
- **bpf**: privilege escalation primitive.
- **perf_event_open**: privilege escalation primitive.
- **ptrace family** (`ptrace`, `process_vm_readv`, `process_vm_writev`): cross-process inspection.
- **userfaultfd**: enables a class of UAF exploitation primitives.
- **kcmp**: kernel object identity comparison; CVE history.
- **module operations**: containers cannot load modules anyway, but explicit deny is defensive.
- **trailing entries**: standard Docker `default.json` denylist subset that LXC's base seccomp doesn't already cover.

### 10.4 LXC config additions

Ansible role `openclaw-lxc` appends to `/etc/pve/lxc/201.conf`:

```
lxc.apparmor.profile: lxc-openclaw
lxc.seccomp.profile: /var/lib/lxc/openclaw.seccomp
```

Then `pct stop 201 && pct start 201`. Verifies `aa-status` shows the profile applied.

### 10.5 Host-side egress firewall for OpenClaw

`ansible/roles/nftables-sandbox/files/zerotrust-host.nft` extended:

```nft
table inet zerotrust {
    # ... existing chains from §7.3 ...

    chain openclaw_egress {
        type filter hook forward priority -100; policy drop;

        # OpenClaw → Guardian on allowed ports only
        iifname "<openclaw_veth>" oifname "vmbr1" ip daddr 10.0.1.1 \
            tcp dport { 4000, 8080, 53 } accept
        iifname "<openclaw_veth>" oifname "vmbr1" ip daddr 10.0.1.1 \
            udp dport 53 accept

        # Established return traffic
        iifname "vmbr1" oifname "<openclaw_veth>" ct state established,related accept

        # Everything else from OpenClaw → drop with logging
        iifname "<openclaw_veth>" log prefix "openclaw-blocked: " level info \
            limit rate 10/minute drop
    }
}
```

Priority `-100` runs before the default forward chain (priority 0). `oifname "vmbr1"` constrains the destination bridge: even if OpenClaw spoofed a MAC, no L2 path reaches `vmbr0` from `vmbr1`.

The veth name on the host side is conventionally `veth<vmid>i<ifindex>` but Proxmox's bridge mode and kernel version can vary it (e.g. `tap201i0` in some configurations). Don't hardcode. The Ansible role discovers it post-creation. The two commands below run on the Proxmox host (delegated, since the role normally targets the LXC for in-container work):

```yaml
- name: Resolve host-side veth for LXC 201
  delegate_to: pve-sandbox
  ansible.builtin.shell: |
    lxc-info -n 201 -i | awk '/^Link:/ {print $2}' | head -n1
  register: openclaw_host_veth
  changed_when: false
  failed_when: openclaw_host_veth.stdout == ""

- name: Set fact for nftables template
  ansible.builtin.set_fact:
    openclaw_veth: "{{ openclaw_host_veth.stdout }}"
```

`openclaw_veth` is then templated into the nftables ruleset where `<openclaw_veth>` appears. Verify with `bridge link show master vmbr1` after container start; the host-side veth should appear and match the templated value.

### 10.6 OpenClaw install — `ansible/roles/openclaw/`

1. Install Node.js 20.x from NodeSource (or pinned Debian backport; pin with `apt-mark hold`).
2. Enable corepack and install pnpm at a pinned version: `corepack enable && corepack prepare pnpm@9.15.0 --activate`. Pin via Ansible variable `pnpm_version`. The installed pnpm is also referenced by `packageManager` in OpenClaw's `package.json` — verify after install with `pnpm --version` matches.
3. Create `openclaw` system user, uid 1000, home `/var/lib/openclaw`.
4. Clone `https://github.com/openclaw/openclaw.git` to `/opt/openclaw` at a pinned tag (Ansible variable `openclaw_version`).
5. As `openclaw`: `cd /opt/openclaw && pnpm install --frozen-lockfile`.
6. As `openclaw`: `pnpm openclaw setup` with `--non-interactive` flags. Bootstraps `/var/lib/openclaw/.openclaw/`.
7. Template `/var/lib/openclaw/.openclaw/openclaw.json`:

   ```json
   {
     "models": {
       "providers": {
         "guardian": {
           "baseUrl": "http://10.0.1.1:4000",
           "apiKey": "claw-junk-001",
           "api": "openai-completions",
           "models": [
             {
               "id": "qwen2.5:72b-instruct-q4_K_M",
               "name": "Local Qwen 2.5 72B (via Guardian)"
             }
           ]
         }
       }
     },
     "agents": {
       "defaults": {
         "model": { "primary": "guardian/qwen2.5:72b-instruct-q4_K_M" }
       }
     },
     "channels": {},
     "skills": {}
   }
   ```

   Channels and skills are empty in Phase 5. Model name doesn't yet use `local/` and `frontier/` prefixes — the classifier comes in Phase 7a (§12), and this template is updated then.

8. Drop `/etc/systemd/system/openclaw.service`:

   ```ini
   [Unit]
   Description=OpenClaw autonomous agent
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=openclaw
   Group=openclaw
   WorkingDirectory=/opt/openclaw
   Environment="HOME=/var/lib/openclaw"
   Environment="HTTP_PROXY=http://10.0.1.1:8080"
   Environment="HTTPS_PROXY=http://10.0.1.1:8080"
   Environment="NO_PROXY=10.0.1.1"
   Environment="NODE_ENV=production"
   ExecStart=/usr/bin/pnpm gateway:start
   Restart=on-failure
   RestartSec=10

   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   ReadWritePaths=/var/lib/openclaw

   [Install]
   WantedBy=multi-user.target
   ```

   The HTTP_PROXY env vars are set even though :8080 isn't listening yet — OpenClaw web fetches will fail in Phase 5, which is expected; the goal of this phase is verifying the local LLM path.

9. Enable and start `openclaw.service`.

### 10.7 Verifications

- `aa-status | grep lxc-openclaw` shows profile loaded and container PIDs confined.
- `pct exec 201 -- bash -c 'cat /proc/self/status | grep Seccomp'` returns `Seccomp: 2` (filter mode active).
- Denied syscall test:
  ```bash
  pct exec 201 -- python3 -c \
    'import ctypes; libc = ctypes.CDLL("libc.so.6"); print(libc.syscall(425))'
  ```
  Returns -1 (with `EPERM`), not a valid file descriptor. Syscall 425 is `io_uring_setup` on x86_64.
- Network reachability from LXC 201:
  - `curl -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models` → 200.
  - `curl http://192.168.1.1` → no route. **Critical** — LAN isolation invariant.
  - `curl http://10.10.20.30:443` → no route. **Critical** — verifies OpenClaw cannot bypass Guardian to talk to Caddy on the AI host directly.
  - `curl http://10.0.3.10:11434/v1/models` → no route. **Critical** — and there's no host-only bridge path either.
  - `curl https://github.com` → fails (`:8080` not listening yet; expected).
- `systemctl --quiet is-active openclaw.service` exits 0.
- End-to-end: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Reply with just the word ok"` returns a response from the local model. Confirm via Guardian's audit log (sequence: RequestReceived → UpstreamRequested → UpstreamResponded → ResponseReturned for the qwen2.5 model). The upstream label in the audit log is `ollama-frontend`, not `ollama` directly, since Guardian's view of the world is "I talked to Caddy."

### 10.8 Common failure modes

- OpenClaw refuses to start with HOME or workspace permission errors: `setup` was run as a different user than the service. Re-run as `openclaw`.
- AppArmor denies legitimate writes during startup: switch profile to `complain` mode (`aa-complain lxc-openclaw`), reproduce, run `aa-logprof`, accept suggestions, return to `enforce`. Document profile diff in role's `files/`.
- Seccomp denies an unexpected syscall: `dmesg | grep audit` on host or `journalctl -k` for `audit: type=1326`. Prefer narrowing the denylist over wholesale removal — the io_uring family must remain denied.
- nftables rule doesn't match: `pct config 201 | grep net0` for actual veth name; verify the `openclaw_veth` Ansible fact matches what `bridge link show master vmbr1` reports.

---

## 11. Phase 6 — Guardian HTTP forward proxy + DNS

**Goal:** Guardian listens on `:8080` (HTTP/HTTPS forward proxy) and `:53` UDP+TCP (DNS). Both apply allow/deny policy with hard-deny on RFC1918, loopback, link-local, CGNAT. Structured 403 responses on deny. OpenClaw can fetch allowed external URLs and resolve allowed hostnames.

The hard-deny on RFC1918 is the security property that prevents OpenClaw from circumventing Guardian's LLM endpoint to reach Caddy directly via the forward proxy. Even though Caddy lives at `10.10.20.30`, that's inside `10.0.0.0/8` and is unreachable through Guardian's proxy under any policy configuration.

### 11.1 New crate dependencies

```toml
hickory-server = "0.24"
hickory-resolver = "0.24"
hickory-proto = "0.24"
ipnet = { version = "2", features = ["serde"] }
http = "1"
```

### 11.2 New modules

`src/policy.rs`:

```rust
#[derive(Debug, Clone)]
pub struct HostPolicy {
    deny: Vec<HostPattern>,
    allow: Vec<HostPattern>,
    default: PolicyAction,
    hard_deny_nets: Vec<ipnet::IpNet>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction { Allow, Deny, Approval }

#[derive(Debug, Clone)]
pub struct HostPattern { /* glob patterns: "github.com", "*.github.com" */ }

#[derive(Debug, Serialize)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub reason: String,
    pub matched_pattern: Option<String>,
    pub allowed_patterns: Option<Vec<String>>,
}

impl HostPolicy {
    pub fn from_config(p: &PolicyConfig) -> anyhow::Result<Self>;
    pub fn evaluate_host(&self, host: &str) -> PolicyDecision;
    pub fn evaluate_addr(&self, addr: IpAddr) -> PolicyDecision;
}
```

Evaluation order (documented in rustdoc):

1. If addr is in `hard_deny_nets`, deny — not configurable.
2. If host matches any `deny` pattern, deny.
3. If host matches any `allow` pattern, allow.
4. Fall back to `default`.

The hard-deny networks list, derived once at startup as a code constant in `policy.rs`:

- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` — RFC1918.
- `127.0.0.0/8` — loopback.
- `169.254.0.0/16` — link-local (catches IMDS-style exploits).
- `100.64.0.0/10` — CGNAT (catches Tailscale's default range).
- `::1/128`, `fc00::/7`, `fe80::/10` — IPv6 equivalents.

Not configurable from `policy.toml`. Override would defeat the invariant.

`src/proxy/mod.rs` and `src/proxy/forward.rs`:

```rust
pub async fn run(state: AppState) -> anyhow::Result<()>;
```

Behavior:

- For non-CONNECT (HTTP): parse absolute-form URL from request line. Evaluate `HostPolicy` against host. On allow, forward via `reqwest::Client` with no body modification, stream response back. On deny, return 403 with structured body.
- For CONNECT (HTTPS tunneling): parse `host:port` from request URI. Evaluate policy. On allow, open TCP connection to target, run `tokio::io::copy_bidirectional` between client and upstream sockets. On deny, respond `HTTP/1.1 403 Forbidden\r\n` with structured JSON body.
- All cases: audit `RequestReceived`, `UpstreamRequested`, `UpstreamResponded`, `ResponseReturned` with classification `web_proxy_http` or `web_proxy_https`. For HTTPS, capture host + port + bytes-up + bytes-down only — Guardian doesn't see plaintext.

Implementation note: axum doesn't handle CONNECT well. Use `hyper::server::conn::http1::Builder` directly with `Connection::with_upgrades()`. This is the only place in Guardian where we drop below axum's abstraction.

The reqwest client used here is a third instance, separate from the Ollama client (§9.3) and the frontier clients (§12). It uses system roots — outbound forward-proxy traffic must validate against WebPKI for arbitrary public sites.

`src/dns.rs`:

```rust
pub async fn run(state: AppState) -> anyhow::Result<()>;
```

Behavior:

- Listen UDP+TCP on `:53` bound to eth2 (10.0.1.1).
- Receive query, extract qname, strip trailing dot.
- Evaluate `HostPolicy` against the bare hostname.
- On allow: forward via hickory-resolver to 1.1.1.1 and 9.9.9.9 in parallel, first response wins. Inspect response A/AAAA records — if any in `hard_deny_nets`, rewrite to NXDOMAIN.
- On deny: return NXDOMAIN.
- Audit with classification `dns`, capturing qname, qtype, decision, resolved IPs.

`src/api/mod.rs` extended: `main` now uses `tokio::try_join!` over three listeners (LLM endpoint, HTTP proxy, DNS).

### 11.3 Migration `0002_audit_classifications.sql`

No schema change. Documents new event_type and classification values introduced in Phase 6:

```sql
-- This migration adds no schema. It documents valid values introduced in Phase 6.
--
-- event_type ∈ {
--   'request_received', 'upstream_requested', 'upstream_responded',
--   'response_returned', 'error',
--   'policy_evaluated',
--   'dns_query', 'dns_response'
-- }
--
-- classification ∈ {
--   NULL,                                  -- Phase 4 only
--   'local_llm',                           -- Ollama via Caddy
--   'web_proxy_http', 'web_proxy_https',
--   'dns'
-- }
SELECT 1;  -- no-op, satisfies migration runner
```

### 11.4 Policy config

`/etc/guardian/policy.toml`:

```toml
[host_policy]
default = "allow"

[[host_policy.deny]]
pattern = "*.shady-domain.tld"
reason = "known phishing TLD"

[[host_policy.allow]]
pattern = "github.com"

[[host_policy.allow]]
pattern = "*.github.com"

[[host_policy.allow]]
pattern = "raw.githubusercontent.com"

[[host_policy.allow]]
pattern = "registry.npmjs.org"

[[host_policy.allow]]
pattern = "pypi.org"

# extend as needs emerge
```

`default = "allow"` lets OpenClaw work without an exhaustive curated allowlist. Tighten over time. The hard-deny networks are not in this file — they're code constants.

### 11.5 IaC

`ansible/roles/guardian/` extended:
- Template `/etc/guardian/policy.toml` from variables.
- Restart Guardian after policy changes (handler).

LXC 200 systemd unit needs `CAP_NET_BIND_SERVICE` for :53:

```ini
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

### 11.6 Required unit tests

- `policy::tests`:
  - Pattern matching: exact, wildcard prefix (`*.foo.com`), wildcard suffix.
  - Hard-deny network match takes precedence over allow.
  - Case-insensitive hostname comparison.
  - Bare IP literals as host trigger `evaluate_addr` not `evaluate_host`.
  - Decision returns matched pattern.
- `proxy::tests` (with wiremock):
  - HTTP GET to allowed host forwards and returns.
  - HTTP GET to denied host returns 403 with structured body containing allowlist.
  - CONNECT to allowed `host:443` succeeds.
  - CONNECT to RFC1918 returns 403 even if explicitly allowlisted.
  - CONNECT to `10.10.20.30:443` (Caddy on AI host) returns 403 — verifies the policy correctly classifies the AI host's IP as in the hard-deny range.
- `dns::tests` (with local stub upstream):
  - Query for allowed name forwards and returns A record.
  - Query for denied name returns NXDOMAIN.
  - Query for allowed name resolving to RFC1918 returns NXDOMAIN.
  - CNAME chains evaluated against policy at the final A record's IP.

### 11.7 Verifications

From inside LXC 201:

- `curl https://github.com -o /dev/null -s -w '%{http_code}\n'` → 200, audit log captures the call.
- `curl https://shady-domain.tld -o /dev/null -s -w '%{http_code}\n'` → 403, audit shows `policy_evaluated` denial.
- `curl http://192.168.1.1` → 403 (hard-deny range, even with no policy entry).
- `curl http://10.10.20.30` → 403 (hard-deny range catches AI host's Caddy IP — verifies the OpenClaw-can't-bypass-Guardian invariant).
- `dig github.com @10.0.1.1` returns valid A records.
- `dig shady-domain.tld @10.0.1.1` returns NXDOMAIN.
- `dig router.lan @10.0.1.1` (or your local TLD) returns NXDOMAIN; verify with tcpdump on Guardian that no upstream query was made for `.lan`.
- `dig ollama-frontend.lan @10.0.1.1` — interesting case. The hostname is in `/etc/hosts` *on Guardian itself* (§9.5) for Guardian's own resolution, but `/etc/hosts` is not consulted by hickory's recursive resolver path. The query goes upstream, gets NXDOMAIN (not a public name), and returns NXDOMAIN to OpenClaw. OpenClaw cannot resolve that hostname. Good.
- Audit log shows expected event sequences.
- `ss -tulnp` inside LXC 200 shows listeners on `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53` (TCP+UDP).
- End-to-end with web access: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Fetch the title of the github.com homepage"` returns a response containing the actual title.

### 11.8 Common failure modes

- Guardian can't bind :53: missing `CAP_NET_BIND_SERVICE`. The hardened unit drops all caps; you have to add this one back.
- DNS queries hang inside OpenClaw: `/etc/resolv.conf` not pointing at 10.0.1.1, or container created before vmbr1 was up.
- `curl https://...` fails with TLS errors: almost always a policy issue, not TLS. Guardian doesn't terminate TLS for forward-proxy traffic; check Guardian logs for the policy decision.
- CGNAT range blocks legitimate Tailscale: don't run Tailscale inside any LXC. Tailscale runs on the sandbox Proxmox host and advertises `10.0.1.0/24`; the user's phone reaches Guardian's webhook (10.0.1.1:9443 on eth2) and ntfy (10.0.1.20) via that subnet route. OpenClaw has no Tailscale interface and no route off vmbr1 — the host nftables forward chain (§7.3) drops anything not in the explicit tailnet→vmbr1 accept path.

---

## 12. Phase 7a — Classifier + frontier clients (no gating yet)

**Goal:** Guardian routes LLM requests by model-name prefix. `local/*` pass through to Ollama (via Caddy on the AI host). `frontier/<provider>/*` reach the upstream API directly with the real key — **no approval flow yet**. This is intentional: Phase 7a debugs the upstream client, especially the OpenAI ↔ Anthropic format translator, in isolation from the state-machine complexity that comes in Phase 7c. Don't run Phase 7a in a state where OpenClaw is unsupervised. The goal is a verifiable code path; gating arrives in 7c.

**Prerequisites:** Phase 6 complete (HTTP proxy and DNS working).

### 12.1 New crate dependencies

Add to `guardian/Cargo.toml`:

```toml
async-trait = "0.1"
url = { version = "2", features = ["serde"] }
```

(Other crates needed for 7c — `hmac`, `dashmap`, `tokio-rustls`, `rustls-pemfile` — are added in §14.)

### 12.2 Classifier — `src/classifier.rs`

```rust
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmRoute {
    Local { backend: LocalBackend, model: String },
    Frontier { provider: FrontierProvider, model: String },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalBackend { Ollama }

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FrontierProvider { Anthropic, Openai }

pub fn classify(model_field: &str) -> Result<LlmRoute, ClassifyError>;

#[derive(thiserror::Error, Debug)]
pub enum ClassifyError {
    #[error("model name missing required prefix (local/* or frontier/<provider>/*): {0}")]
    MissingPrefix(String),
    #[error("unknown frontier provider: {0}")]
    UnknownProvider(String),
    #[error("model name malformed: {0}")]
    Malformed(String),
}
```

Rules: model field is slash-separated. First segment is `local` or `frontier`. For `local`, second segment is the model id (no nested slashes — Ollama tags use `:`). For `frontier`, second segment is provider (`anthropic`, `openai`), remainder is the upstream model name. Examples:

- `local/qwen2.5:72b-instruct-q4_K_M` → `Local { Ollama, "qwen2.5:72b-instruct-q4_K_M" }`
- `frontier/anthropic/claude-sonnet-4-5` → `Frontier { Anthropic, "claude-sonnet-4-5" }`
- `qwen2.5:72b` (no prefix) → `MissingPrefix` error → 400 to client.

### 12.3 Frontier client trait — `src/llm/frontier/mod.rs`

```rust
use bytes::Bytes;
use secrecy::SecretString;

#[async_trait::async_trait]
pub trait FrontierClient: Send + Sync {
    /// Send `body` (an OpenAI-compat chat completion request body, after any
    /// canonicalization) to the upstream provider. Returns the upstream's
    /// response, fully buffered. Streaming is NOT supported here — Guardian
    /// always sets stream:false on frontier requests in 7c. Phase 7a may
    /// pass through whatever stream value is set; do not rely on it.
    async fn chat_completions(&self, model: &str, body: Bytes)
        -> Result<Bytes, FrontierError>;
}

#[derive(thiserror::Error, Debug)]
pub enum FrontierError {
    #[error("upstream HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream returned status {status}: {body}")]
    UpstreamStatus { status: u16, body: String },
    #[error("response transformation failed: {0}")]
    Transform(String),
}

pub struct FrontierClients {
    pub anthropic: Arc<AnthropicClient>,
    pub openai: Arc<OpenAiClient>,
}

impl FrontierClients {
    pub fn for_provider(&self, p: FrontierProvider) -> Arc<dyn FrontierClient>;
    /// Constructs both clients with a shared reqwest::Client that uses the
    /// system trust store. Note: this is a DIFFERENT instance than the one
    /// in OllamaClient (§9.3), which uses only the pinned Caddy cert.
    pub fn new(config: &FrontierConfig) -> anyhow::Result<Self>;
}
```

### 12.4 Anthropic client — `src/llm/frontier/anthropic.rs`

```rust
pub struct AnthropicClient {
    http: reqwest::Client,
    api_key: SecretString,
    base_url: Url,                // https://api.anthropic.com
    api_version: String,          // "2023-06-01"
}

impl AnthropicClient {
    pub fn new(http: reqwest::Client, config: &AnthropicConfig) -> Self;
}

#[async_trait::async_trait]
impl FrontierClient for AnthropicClient {
    async fn chat_completions(&self, model: &str, body: Bytes)
        -> Result<Bytes, FrontierError>;
}
```

The implementation translates between OpenAI Chat Completions and Anthropic's Messages API:

**Request transform (OpenAI → Anthropic):**
1. Deserialize body to `OpenAiChatRequest`.
2. Extract `messages`. The first message with `role: "system"` becomes Anthropic's top-level `system: String`. Remaining messages keep their role (`user` / `assistant`) and content.
3. Translate parameters: `max_tokens` (required by Anthropic, default 4096 if absent), `temperature`, `top_p`, `stop` → `stop_sequences`.
4. Set the chosen model name verbatim — caller already passed Anthropic's model id.
5. POST to `{base_url}/v1/messages` with headers `x-api-key: <key>`, `anthropic-version: <version>`, `content-type: application/json`.

**Response transform (Anthropic → OpenAI):**
1. Anthropic's response has `content: [ContentBlock]`. Concatenate text blocks.
2. Map `stop_reason` → `finish_reason`: `end_turn` → `"stop"`, `max_tokens` → `"length"`, `stop_sequence` → `"stop"`, `tool_use` → `"tool_calls"`.
3. Build OpenAI `ChatCompletion` shape: `id` from Anthropic's `id` (prefixed `claw-anthropic-`), `model` from request, single `choices[0]` with the assistant message and `finish_reason`, `usage` mapped from Anthropic's `input_tokens`/`output_tokens`.
4. Tool-use round-tripping is out of scope for v1 — if Anthropic returns `tool_use` content blocks, error with `Transform("tool_use round-trip not implemented in v1")`. OpenClaw's tool calls go through OpenAI-compat tool fields; if a frontier model uses tools natively, that's a v2 feature.

Document this in the module's rustdoc with at least one fully-worked example pair (request before/after, response before/after).

### 12.5 OpenAI client — `src/llm/frontier/openai.rs`

```rust
pub struct OpenAiClient {
    http: reqwest::Client,
    api_key: SecretString,
    base_url: Url,                // https://api.openai.com
}
```

OpenAI's API is OpenAI-compat by definition. Implementation is mostly pass-through: POST to `{base_url}/v1/chat/completions` with `Authorization: Bearer <key>` and `Content-Type: application/json`. No body or response transform. Map non-2xx to `UpstreamStatus`.

### 12.6 Wiring into the LLM endpoint — `src/api/llm.rs`

Phase 4's `chat_completions` handler is restructured. Phase 7a behavior (no gating yet — frontier goes direct to upstream):

```rust
async fn chat_completions(
    State(state): State<AppState>,
    Extension(request_id): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let _client = state.auth.validate(&headers)?;
    let req: ChatCompletionRequest = serde_json::from_slice(&body)?;
    let route = classify(&req.model)?;

    match route {
        LlmRoute::Local { backend: LocalBackend::Ollama, model } => {
            forward_to_ollama(&state, request_id, &model, body).await
        }
        LlmRoute::Frontier { provider, model } => {
            // Phase 7a: direct upstream call, no approval gate.
            let client = state.frontier.for_provider(provider);
            let resp = client.chat_completions(&model, body).await?;
            state.audit.record(/* upstream_responded */).await?;
            Ok((StatusCode::OK, resp).into_response())
        }
    }
}
```

This will be replaced wholesale by `handle_frontier()` in Phase 7c. The Phase 7a version exists only long enough to debug the frontier clients.

`forward_to_ollama` calls `state.ollama.chat_completions_stream(body)`, which already handles the bearer + pinned-cert TLS to Caddy as set up in §9.3.

### 12.7 Config additions

`/etc/guardian/config.toml`:

```toml
[upstream.frontier.anthropic]
base_url = "https://api.anthropic.com"
api_version = "2023-06-01"

[upstream.frontier.openai]
base_url = "https://api.openai.com"
```

`/etc/guardian/secrets.toml`:

```toml
[clients.keys]
"claw-junk-001" = "openclaw"

[upstream.ollama]
bearer_token = "<from vault: vault_caddy_token_guardian>"

[upstream.frontier.anthropic]
api_key = "sk-ant-..."

[upstream.frontier.openai]
api_key = "sk-..."
```

Use `secrecy::SecretString` to wrap keys at deserialization. The `Debug` impl for `SecretString` redacts; this matters for logs.

### 12.8 IaC

`ansible/roles/guardian/`:
- Update `secrets.toml` template to include frontier provider keys (sourced from ansible-vault `vault_anthropic_api_key` etc.).
- Update `config.toml` template with the upstream blocks.
- Restart Guardian after.

`ansible/roles/openclaw/`: update `openclaw.json` template. Model list now uses prefixes:

```json
{
  "models": {
    "providers": {
      "guardian": {
        "baseUrl": "http://10.0.1.1:4000",
        "apiKey": "claw-junk-001",
        "api": "openai-completions",
        "models": [
          { "id": "local/qwen2.5:72b-instruct-q4_K_M", "name": "Local 72B" },
          { "id": "frontier/anthropic/claude-sonnet-4-5",
            "name": "Anthropic Sonnet (DIRECT in 7a, gated in 7c)" },
          { "id": "frontier/openai/gpt-4.1",
            "name": "OpenAI GPT-4.1 (DIRECT in 7a, gated in 7c)" }
        ]
      }
    }
  },
  "agents": {
    "defaults": {
      "model": { "primary": "guardian/local/qwen2.5:72b-instruct-q4_K_M" }
    }
  }
}
```

Default stays local. The "DIRECT in 7a" notes get cleaned up when 7c lands.

### 12.9 Required unit tests

- `classifier::tests`: well-formed `local/...` and `frontier/...` parse correctly; no-prefix returns `MissingPrefix`; unknown provider returns `UnknownProvider`; nested slashes in model name handled (frontier model paths can be multi-segment).
- `llm::frontier::anthropic::tests`: round-trip transformation — fixture OpenAI input → Anthropic format (verify exact JSON shape) → mock Anthropic response (use wiremock) → OpenAI output (verify shape and content). System prompt extraction. Multi-turn. `max_tokens` defaulting. Tool-use round-trip returns `Transform` error.
- `llm::frontier::openai::tests`: pass-through preserves body byte-for-byte (checksum); auth header attached; non-2xx status mapped to `UpstreamStatus`.

### 12.10 Verifications

- From inside LXC 201, with `secrets.toml` populated with real keys (operator step, encrypted via vault):
  ```bash
  pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw \
    openclaw agent --agent main --model guardian/frontier/anthropic/claude-sonnet-4-5 \
    -m "Reply with just the word ok"
  ```
  Returns a valid response from Anthropic. Audit log shows `upstream_requested` to `anthropic` and `upstream_responded`.
- Same with `frontier/openai/gpt-4.1`.
- Local model still works: `guardian/local/qwen2.5:72b-instruct-q4_K_M`.
- Bad model name `qwen2.5:72b` (no prefix) returns 400 with structured `guardian_classifier_missing_prefix` body.

### 12.11 Common failure modes

- Anthropic returns 401: `secrets.toml` mode wrong (must be 0400 owned by guardian) or key wrong. Check `journalctl -u guardian` — config-load mode check fires before auth.
- Anthropic-format translator off-by-one on `system` extraction: write the failing test fixture into `tests/fixtures/`. The bug class is "first system message vs all system messages" — Anthropic accepts only one top-level `system`; if the OpenAI body has multiple system messages, concatenate with `\n\n`.
- OpenClaw retries cause cost: Phase 7a has no idempotency. Don't leave OpenClaw running unsupervised in 7a — it will retry on every error and spend real money. This is the biggest reason 7a is short-lived; 7c adds dedup.

### 12.12 PHASE_7A_NOTES.md

End the phase by writing `docs/runbooks/PHASE_7A_NOTES.md` summarizing decisions and any deviations from this spec.

---

## 13. Phase 7b — ntfy + Tailscale + notifier trait

**Goal:** Self-hosted ntfy reachable from the operator's phone via Tailscale subnet routing. Guardian's `Notifier` trait and ntfy implementation exist, but no Guardian code consumes them yet. This phase is purely additive infrastructure plus a stub trait — the consumer arrives in 7c.

**Prerequisites:** Phase 7a complete. Operator has a Tailscale account.

Tailscale runs only on the **sandbox host**. The AI host has no Tailscale and no role in the approval flow.

### 13.1 ntfy LXC (LXC 203)

`terraform/sandbox/containers.tf` extended:
- Unprivileged, 1 core, 512 MB memory, 8 GB rootfs.
- Single network interface eth0 on `vmbr1`, IP 10.0.1.20/24, gw 10.0.1.1.

`ansible/playbooks/ntfy.yml` + `roles/ntfy/`:

1. Install ntfy from official Debian repo, pinned version (Ansible variable `ntfy_version`).
2. Template `/etc/ntfy/server.yml`:

   ```yaml
   base-url: "http://10.0.1.20"
   listen-http: ":80"
   cache-file: "/var/lib/ntfy/cache.db"
   cache-duration: "24h"
   auth-file: "/var/lib/ntfy/auth.db"
   auth-default-access: "deny-all"
   behind-proxy: false
   attachment-cache-dir: ""
   enable-signup: false
   ```

3. Configure auth via `ntfy user add`:
   - `guardian` admin on topic `claw-approval` (publisher).
   - `phone` read on topic `claw-approval` (subscriber).

   Credentials from ansible-vault (`vault_ntfy_guardian_password`, `vault_ntfy_phone_password`).

4. Enable `ntfy.service`.

### 13.2 Tailscale on the sandbox host — `ansible/roles/tailscale-host/`

- Install Tailscale on the sandbox Proxmox host (`pve-sandbox`).
- `tailscale up --authkey {{ vault_tailscale_authkey }} --advertise-routes=10.0.1.0/24 --accept-routes=false --hostname=pve-sandbox`.
- Subnet route covers ntfy at 10.0.1.20 and Guardian's webhook at 10.0.1.1:9443. One advertise covers both.
- Manual step (documented in `docs/runbooks/PHASE_7B_NOTES.md`): approve the subnet route in the Tailscale admin console.

**Why subnet routing requires `ip_forward=1`.** A packet arriving on `tailscale0` destined for `10.0.1.20` (ntfy) or `10.0.1.1` (Guardian's webhook on eth2) is bound for an address that lives on a veth inside another LXC, *not* on a host-owned IP. The host kernel must move that packet from `tailscale0` to `vmbr1` to deliver it — that is forwarding by definition, regardless of the host being directly attached to `vmbr1`. Reference: [Tailscale subnet routers](https://tailscale.com/kb/1019/subnets) explicitly require IP forwarding on Linux subnet routers. This is why §6 sets `ip_forward=1` on the sandbox host (and `=0` on the AI host, which doesn't need it).

The architecture compensates by enforcing inter-bridge isolation at the nftables `forward` chain (§7.3) rather than at the global `ip_forward` sysctl. The chain has `policy drop`; the only relevant accept is `iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept`. No tailnet → vmbr0 (LAN), no tailnet → VLAN sub-interfaces, no LXC → LXC across bridges, no LXC → LAN. Verify that `pct exec 201 -- curl http://10.0.1.20` still fails (OpenClaw → ntfy is blocked by the LXC-201 egress rule from §10.5; the new tailnet accept is interface-scoped to `tailscale0` and doesn't match).

### 13.3 Notifier trait — `src/approval/notifier.rs`

```rust
#[async_trait::async_trait]
pub trait Notifier: Send + Sync {
    async fn publish(&self, payload: NotificationPayload) -> anyhow::Result<NotificationId>;
}

pub type NotificationId = String;     // ntfy returns a message ID; opaque to Guardian

#[derive(Debug, Clone, Serialize)]
pub struct NotificationPayload {
    pub title: String,
    pub message: String,
    pub priority: u8,                     // 1..5, ntfy convention
    pub actions: Vec<NotificationAction>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationAction {
    pub action: &'static str,             // "view"
    pub label: String,
    pub url: String,
    pub method: &'static str,             // "POST"
    pub clear: bool,
}

pub struct NtfyNotifier {
    http: reqwest::Client,
    base_url: Url,
    topic: String,
    auth: (String, SecretString),
}

#[async_trait::async_trait]
impl Notifier for NtfyNotifier {
    async fn publish(&self, payload: NotificationPayload) -> anyhow::Result<NotificationId>;
}
```

Implementation: POST to `{base_url}/{topic}` with the payload as JSON via `Content-Type: application/json`. (ntfy also supports a header-based form where actions go in `X-Actions` and priority in `X-Priority`; the JSON form is cleaner.) Auth via HTTP Basic.

### 13.4 Configuration

`/etc/guardian/config.toml`:

```toml
[approval.ntfy]
base_url = "http://10.0.1.20"
topic = "claw-approval"
auth_user = "guardian"
priority_request = 4
priority_response = 3
```

`/etc/guardian/secrets.toml`:

```toml
[approval.ntfy]
auth_password = "<from ansible-vault>"
```

The `ApprovalConfig` struct (introduced in 7c) holds both `ntfy` and webhook fields. In 7b, only the ntfy subset is used; Guardian instantiates `NtfyNotifier` and stores it in a global `Arc<dyn Notifier>` that no caller invokes yet. This is intentional — it lets you smoke-test the trait wiring before 7c lights up the consumer.

### 13.5 Required unit tests

- `notifier::tests` (with wiremock as fake ntfy):
  - `publish` sends correct POST body with auth header.
  - Action URLs structured correctly.
  - Server 5xx returns error.
  - Server 401 returns error with auth-failure variant.

### 13.6 Verifications

- From the sandbox host: `curl -u guardian:<pass> -d "test" http://10.0.1.20/claw-approval` returns ntfy ack.
- From phone (Tailscale connected, subnet route approved): same `curl` works against `http://10.0.1.20/claw-approval`. Phone shows the notification (or operator sees it in the subscribed ntfy app).
- From phone: `curl https://10.0.1.1:9443/healthz -k` → reaches a placeholder Guardian endpoint that returns 200 OK (add a stub healthz route in Phase 7b for this verification; it stays in 7c). The `-k` is required because the cert is self-signed; phone trust comes via CA install in 7c.
- **Critical** — `pct exec 201 -- curl http://10.0.1.20` → no route. The §10.5 nftables rule restricts OpenClaw to destination 10.0.1.1, so 10.0.1.20 is unreachable.
- Smoke test the notifier from inside Guardian: `pct exec 200 -- /usr/local/bin/guardian-test publish-notification --topic claw-approval --message "test from 7b"` (operator helper binary, optional). If the helper isn't worth building, use the curl test above.

### 13.7 Common failure modes

- Phone subnet route doesn't take effect: route not approved in Tailscale admin console. Manual step.
- Tailnet → ntfy/webhook fails despite the subnet route being approved: check `sysctl net.ipv4.ip_forward` returns 1 on the sandbox host (set in §6; if it reverted to 0, `/etc/sysctl.d/10-zerotrust.conf` didn't apply), and check `nft list chain inet zerotrust forward` shows the explicit `iifname "tailscale0" oifname "vmbr1"` accept rule. tcpdump on `tailscale0` then `vmbr1` to see where the packet is being dropped.
- ntfy ACL rejects publish: user didn't get admin role on the topic. Re-run `ntfy user add` with `--role admin` and target topic explicitly.

### 13.8 PHASE_7B_NOTES.md

End with `docs/runbooks/PHASE_7B_NOTES.md`. Capture: which Tailscale ACL is in place, whether the IP-forward fallback was needed, and the ntfy topic ACL configuration.

---

## 14. Phase 7c — Approval state machine + webhook + recovery

**Goal:** Wire 7a and 7b together. Guardian holds frontier requests pending user approval (up to 12 hours), prompts via ntfy, accepts approvals/denials via the TLS webhook, recovers state across restarts, and delivers responses (or denials, or timeouts) back to OpenClaw. End-to-end gated frontier call.

**Prerequisites:** Phases 7a and 7b complete.

**Time-source assumption.** All time-sensitive logic in this phase — `expires_at` calculations, the 60-second sweep loop, the 12-hour default timeout, the 60-second idempotency window — depends on the host clock being correct and the LXC inheriting it. PVE's chrony (verified in §6.2) plus unprivileged LXC inheritance of `CLOCK_REALTIME` satisfies this. If Guardian is ever moved to a KVM guest with `kvm-clock` drift, or to a host without active NTP, expect non-obvious approval-flow misbehavior (premature expiry, retries that don't dedupe). Guardian uses `chrono::Utc::now()` exclusively; no reliance on monotonic clock for cross-restart durations because pending rows persist absolute timestamps.

### 14.1 New crate dependencies

```toml
hmac = "0.12"
dashmap = "6"
tokio-rustls = "0.26"
rustls-pemfile = "2"
subtle = "2"
```

(`async-trait`, `url`, `secrecy` already added in earlier phases.)

### 14.2 Approval state machine — `src/approval/mod.rs`

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPhase {
    ReqPending,
    ReqApproved,
    ReqDenied,
    RespPending,
    RespApproved,
    RespDenied,
    Expired,
    DeliveryFailed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingApproval {
    pub request_id: Uuid,
    pub phase: ApprovalPhase,
    pub provider: FrontierProvider,
    pub model: String,
    pub content_hash: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub deny_message: Option<String>,
}

pub struct ApprovalManager {
    pool: DbPool,
    config: Arc<ApprovalConfig>,
    notifier: Arc<dyn Notifier>,
    waiters: Arc<DashMap<Uuid, Vec<oneshot::Sender<ApprovalEvent>>>>,
}

#[derive(Debug, Clone)]
pub enum ApprovalEvent {
    RequestApproved,
    RequestDenied { message: Option<String> },
    ResponseApproved,
    ResponseDenied { message: Option<String> },
    Expired,
}

impl ApprovalManager {
    pub async fn new(pool: DbPool, config: Arc<ApprovalConfig>,
                    notifier: Arc<dyn Notifier>) -> anyhow::Result<Self>;

    /// Persist pending approval, push notification. Returns the request_id
    /// AND the receiver to await on, atomically. The caller awaits the
    /// receiver while holding its HTTP connection.
    ///
    /// Idempotent on (content_hash, recent window): if a pending row with
    /// the same content_hash exists within `idempotency_window_secs`,
    /// returns the existing row's request_id and a fresh receiver attached
    /// to that row. Multiple waiters per row are supported.
    ///
    /// The `CanonicalRequestBody` newtype is constructible only via
    /// `CanonicalRequestBody::from_raw`, which runs the canonicalization
    /// pipeline. The type system therefore enforces a single
    /// canonicalization point — callers cannot pass un-canonicalized bytes.
    pub async fn submit_request(
        &self,
        provider: FrontierProvider,
        model: &str,
        body: &CanonicalRequestBody,
        summary: ApprovalSummary,
    ) -> anyhow::Result<(Uuid, oneshot::Receiver<ApprovalEvent>)>;

    pub async fn submit_response(
        &self,
        request_id: Uuid,
        body: &[u8],
        summary: ApprovalSummary,
    ) -> anyhow::Result<oneshot::Receiver<ApprovalEvent>>;

    /// Webhook handlers — invoked from api::approval. These transition
    /// the row's phase via UPDATE WHERE phase = <expected>, then fire
    /// every registered sender for the row. Zero-rows-affected on the
    /// UPDATE is an error and no waiters fire.
    pub async fn approve_request(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_request(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;
    pub async fn approve_response(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_response(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;

    /// Periodic sweep — flips expired rows, fires Expired to all waiters.
    pub async fn sweep_expirations(&self) -> anyhow::Result<()>;

    /// On startup: re-publish pending notifications that predate the last
    /// seen timestamp. Pre-restart waiters are gone — their connections
    /// died — but pending rows persist. New retries from OpenClaw deduplicate
    /// via content_hash and attach fresh receivers to the existing rows.
    pub async fn recover_on_startup(&self) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalSummary {
    pub provider: String,
    pub model: String,
    pub message_count: usize,
    pub estimated_input_tokens: usize,
    pub system_prompt_excerpt: Option<String>,
    pub last_user_message_excerpt: Option<String>,
}
```

**`content_hash` canonicalization.** The hash is the dedup key. It's computed over a canonicalized form of the request body, not the raw bytes:

1. Deserialize the original body to `serde_json::Value`.
2. Force `stream` to `false` (insert if missing).
3. Sort all object keys recursively (walk the tree; `serde_json::Value` doesn't sort by default).
4. Serialize back to bytes with no whitespace.
5. SHA-256.

This way, OpenClaw retries with `stream: true` on the original body land on the same hash as the first attempt with `stream: false`, and retries with the same content but reordered JSON keys also dedupe correctly.

**Newtype-enforced canonicalization.** The contract "caller canonicalizes" is too easy to bypass with a `body: &[u8]` signature. Use a newtype constructible only via the canonicalization function:

```rust
/// Wraps a request body that has been through `canonicalize_request_body`.
/// The only constructor runs the pipeline; downstream callers cannot
/// fabricate a `CanonicalRequestBody` from arbitrary bytes.
#[derive(Debug, Clone)]
pub struct CanonicalRequestBody(Bytes);

impl CanonicalRequestBody {
    pub fn from_raw(raw: &[u8]) -> Result<Self, ApiError> {
        Ok(Self(canonicalize_request_body(raw)?))
    }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    pub fn content_hash(&self) -> [u8; 32] { sha2::Sha256::digest(&self.0).into() }
}

// Internal helper. NOT pub — the only public path is through the newtype.
fn canonicalize_request_body(raw: &[u8]) -> Result<Bytes, ApiError>;
```

`submit_request` takes `&CanonicalRequestBody`; `handle_frontier` constructs one with `CanonicalRequestBody::from_raw(&body)?`. The type system now enforces a single canonicalization point. Tests on `from_raw` must include cases where stream is true/false/missing/non-boolean (the last returns error), plus JSON-key-order equivalence producing identical bytes.

`waiters` ties webhook callbacks to in-flight HTTP handlers. Map value is `Vec<oneshot::Sender<ApprovalEvent>>` — multiple receivers per row (from concurrent dedupe-matched submissions) all fire. Webhook transition: take the entire vector out for that key, send to each sender; receivers that were dropped just produce a quiet send error.

After Guardian restart, in-flight handlers are gone. Pending rows persist. New retries from OpenClaw match the existing row via dedup and attach fresh waiters. If user already approved before retry, the row is in `ReqApproved` and the handler proceeds directly.

### 14.3 Migration `0003_approvals.sql`

```sql
CREATE TABLE approvals (
    request_id    TEXT PRIMARY KEY,
    phase         TEXT NOT NULL,
    provider      TEXT NOT NULL,
    model         TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    request_body  BLOB NOT NULL,
    response_body BLOB,
    deny_message  TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    notification_id_request  TEXT,
    notification_id_response TEXT
);

CREATE INDEX idx_approvals_phase       ON approvals(phase);
CREATE INDEX idx_approvals_content     ON approvals(content_hash, created_at);
CREATE INDEX idx_approvals_expires_at  ON approvals(expires_at)
    WHERE phase IN ('req_pending', 'resp_pending');
```

`request_body` stores the canonicalized bytes (stream:false, sorted keys) that go upstream. The user approves what gets sent. `response_body` stores the full buffered response.

### 14.4 Webhook handlers — `src/api/approval.rs`

Webhook listener runs on `10.0.1.1:9443` with TLS. Mounted on a *separate* axum router from the LLM endpoint — different listening socket, different middleware stack.

**HTTP method: POST.** All four state-changing endpoints take POST. Tap-from-notification works because ntfy actions specify `method: "POST"` (§13.3). Manual curl examples in §20 use `-X POST`. Route registration uses axum 0.8 path syntax (`{request_id}`, not `:request_id`):

```rust
pub fn routes() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/approve/{request_id}",  axum::routing::post(approve_request))
        .route("/deny/{request_id}",     axum::routing::post(deny_request))
        .route("/approve_response/{request_id}", axum::routing::post(approve_response))
        .route("/deny_response/{request_id}",    axum::routing::post(deny_response))
        .route("/healthz", axum::routing::get(healthz))
        .route("/ca",      axum::routing::get(serve_ca_cert))
}

async fn approve_request(
    State(state): State<AppState>,
    Path(request_id): Path<Uuid>,
    Query(params): Query<TokenQuery>,
) -> Result<Json<ApprovalAck>, ApiError>;

async fn deny_request(
    State(state): State<AppState>,
    Path(request_id): Path<Uuid>,
    Query(params): Query<TokenQuery>,
    body: Option<Json<DenyBody>>,
) -> Result<Json<ApprovalAck>, ApiError>;

// Symmetric for response approval/denial.

#[derive(Deserialize)]
struct TokenQuery { token: String }

#[derive(Deserialize)]
struct DenyBody { message: Option<String> }

#[derive(Serialize)]
struct ApprovalAck {
    request_id: Uuid,
    new_phase: ApprovalPhase,
}
```

**Token validation:** constant-time compare against `state.config.approval.webhook_token`. Use `subtle::ConstantTimeEq` (add `subtle = "2"` to deps). Mismatch → 401 with no body content (no information about whether request_id exists). Token is a 32-byte random hex value generated at provision time, stored in `secrets.toml`.

**Healthz endpoint:** `/healthz` returns 200 OK with no auth requirement, used by §13.6's verification step. `/ca` serves the CA cert with no auth (it's public anyway).

### 14.5 TLS for the webhook

Self-signed cert generated at provision time. Generation command (in the Ansible role):

```bash
openssl req -x509 -newkey ed25519 -nodes \
  -keyout /etc/guardian/webhook-key.pem \
  -out /etc/guardian/webhook-cert.pem \
  -days 3650 \
  -subj "/CN=guardian-webhook" \
  -addext "subjectAltName=IP:10.0.1.1,DNS:pve-sandbox.<your-tailnet>.ts.net"
```

CA cert is the same file (self-signed). Distribute to phone:

1. Operator opens `https://10.0.1.1:9443/ca` from phone (Tailscale connected). Browser downloads cert.
2. Install on iOS via the iOS profile-installation flow, then enable trust per Apple's current documentation for installed root certs. Android: per the OS's "Install from storage" / "CA certificate" flow.
3. After install, `https://10.0.1.1:9443/healthz` succeeds without `-k`.

Document this in `docs/runbooks/PHASE_7C_NOTES.md`.

### 14.6 LLM endpoint — final `handle_frontier`

Replaces the Phase 7a stub. Full version with two-phase approval:

```rust
async fn handle_frontier(
    state: &AppState,
    request_id: Uuid,
    provider: FrontierProvider,
    model: &str,
    body: Bytes,
) -> Result<Response, ApiError> {
    // 1. Canonicalize body via the only constructor.
    let body = CanonicalRequestBody::from_raw(&body)?;

    // 2. Build user-facing summary.
    let summary = build_approval_summary(body.as_bytes(), provider, model)?;

    // 3. Submit pending approval (dedup-aware). Returns request_id and
    //    a receiver bound to that row. Multiple concurrent dedupe-matched
    //    callers all get distinct receivers attached to the same row.
    let (req_id, rx) = state.approval.submit_request(
        provider, model, &body, summary
    ).await?;

    // 4. Block until decision or 12h timeout.
    match rx.await? {
        ApprovalEvent::RequestApproved => { /* continue */ }
        ApprovalEvent::RequestDenied { message } => {
            return Ok(deny_request_response(req_id, message));
        }
        ApprovalEvent::Expired => {
            return Ok(timeout_response(req_id));
        }
        _ => unreachable!("unexpected event for request phase"),
    }

    // 5. Forward to upstream with real key.
    let upstream_body = state.frontier.for_provider(provider)
        .chat_completions(model, Bytes::copy_from_slice(body.as_bytes()))
        .await?;

    // 6. Submit response approval — returns receiver for the response phase.
    let resp_summary = build_response_summary(&upstream_body, provider)?;
    let rx = state.approval.submit_response(
        req_id, &upstream_body, resp_summary
    ).await?;

    // 7. Block again.
    match rx.await? {
        ApprovalEvent::ResponseApproved => {
            Ok((StatusCode::OK, upstream_body).into_response())
        }
        ApprovalEvent::ResponseDenied { message } => {
            Ok(synthetic_denial_response(req_id, message, provider))
        }
        ApprovalEvent::Expired => {
            Ok(timeout_response(req_id))
        }
        _ => unreachable!("unexpected event for response phase"),
    }
}
```

Helper specifications:

- `CanonicalRequestBody::from_raw(raw: &[u8]) -> Result<Self, ApiError>`: parse JSON to `serde_json::Value`, force `"stream": false`, recursively sort all object keys, reserialize with no whitespace. The wrapped bytes are what get stored in `request_body`, summarized for the user, hashed for `content_hash`, sent upstream. Tests must include cases where stream is true, false, missing, or non-boolean (return error), plus JSON-key-order equivalence producing identical bytes and identical `content_hash()` output.
- `build_approval_summary(body, provider, model) -> ApprovalSummary`: extract `messages`, count entries, find last role=user message (truncate content to 500 chars), find first role=system message (truncate to 200 chars). Token estimate: byte length / 4.
- `deny_request_response(req_id, message)`: return 403 with `{"error":{"type":"guardian_request_denied_by_user","message":"...","request_id":"..."}}`.
- `synthetic_denial_response(req_id, message, provider)`: return 200 with OpenAI-format chat completion whose assistant message is `"Response denied by user. Note: <message or empty>"`. `id` is `"claw-denied-<req_id>"`, `usage` is all zeros, `finish_reason` is `"stop"`.
- `timeout_response(req_id)`: 408 Request Timeout with structured body. OpenClaw retries dedup within `idempotency_window_secs`; beyond that, fresh approval.

### 14.7 Config additions

`/etc/guardian/config.toml`:

```toml
[approval]
webhook_listen = "10.0.1.1:9443"
webhook_base_url = "https://10.0.1.1:9443"
tls_cert_path = "/etc/guardian/webhook-cert.pem"
tls_key_path  = "/etc/guardian/webhook-key.pem"
default_timeout_hours = 12
idempotency_window_secs = 60
sweep_interval_secs = 60
```

`/etc/guardian/secrets.toml`:

```toml
[approval]
webhook_token = "<32-byte hex, generated at provision>"
```

### 14.8 IaC

`ansible/roles/guardian/`:
- Generate webhook TLS cert+key on first apply (idempotent — skip if files exist).
- Generate webhook token on first apply (32-byte hex from `/dev/urandom`), store in ansible-vault, template into secrets.toml.
- Push updated config and secrets, restart Guardian.

Update OpenClaw's `openclaw.json` template to remove the "DIRECT in 7a" annotations (now gated).

### 14.9 Required unit tests

- `approval::tests`: full state machine — `submit_request → approve_request → ReqApproved`, waiter receives `RequestApproved`; deny with message → `ReqDenied`; 12h timeout via test-clock advance → `Expired`; concurrent `submit_request` with same content_hash within window returns same request_id with distinct receivers; approve after deny returns error (state machine refuses); restart simulation: insert pending row, drop manager, reconstruct, call `recover_on_startup`, verify ntfy re-publish attempted and pending row queryable.
- `api::approval::tests`: valid token + valid request_id → 200 + transitions; invalid token → 401; valid token + unknown request_id → 404; valid token + wrong-phase request_id → 409.
- `api::llm::tests`: frontier model name routes to `handle_frontier`; `CanonicalRequestBody::from_raw` correctly modifies bodies with stream true/false/missing; equivalent JSON with reordered keys produces identical canonical bytes and identical content_hash.

### 14.10 Verifications

End-to-end with a real frontier call:

1. From OpenClaw, invoke agent with model `guardian/frontier/anthropic/claude-sonnet-4-5`. Agent thread blocks.
2. Phone receives ntfy notification: system prompt excerpt, last user message excerpt, model, two action buttons.
3. Tap Approve. Phone sees ack from webhook.
4. Audit log shows: `request_received → policy_evaluated (frontier) → approval_request_submitted → approval_request_approved → upstream_requested (anthropic) → upstream_responded`.
5. Phone receives second ntfy notification with response excerpt.
6. Tap Approve. OpenClaw's blocked thread receives response and continues.
7. SQLite `approvals` table: one row in phase `resp_approved` with both bodies stored.

Also verify:

- **Deny-request:** invoke, deny on phone. OpenClaw receives 403 with structured body.
- **Deny-response:** invoke, approve request, deny response. OpenClaw receives synthetic 200 with denial text. Verify agent reasons appropriately.
- **Timeout:** set `default_timeout_hours = 0.01` (36s) in test config, don't respond. OpenClaw receives 408. SQLite row in phase `expired`.
- **Restart:** invoke, get notification, before approving `systemctl restart guardian`. Verify pending row persists with phase `req_pending`. ntfy re-publish on Guardian startup if notification predates restart by >60s. OpenClaw's connection died; fresh retry deduplicates to same row; phone approval resolves new connection.
- **Idempotency:** invoke same body twice within 60s. Both connections wait on same approval row. Single approve resolves both.
- **Wrong token:** `curl -X POST https://10.0.1.1:9443/approve/<id>?token=wrong -k` → 401.
- **ntfy unreachable:** `pct stop 203`, invoke. submit_request succeeds (row persisted) but logs publish failure warning. Manual approval via direct webhook still works. Audit shows failed publish (not silent). Bring ntfy back; sweep retries publish.
- **Canonicalization:** invoke same logical body twice — once with `{"model":"...","messages":[...]}`, once with `{"messages":[...],"model":"..."}`. Same content_hash, single approval row.

### 14.11 Common failure modes

- iOS doesn't auto-fire ntfy actions to self-signed HTTPS endpoints (even after CA install): user opens notification and taps action explicitly. Document in runbook. Alternative (not v1): terminate webhook TLS via Caddy on the sandbox host with Let's Encrypt against a public domain pointed at Tailscale.
- Anthropic API version drift: pin `api_version = "2023-06-01"`; manually smoke-test before bumping.
- Approval stuck because waiter dropped without DB write: every transition writes DB *first*, then fires waiter. DB write fails → no waiter fire → next sweep catches via `expires_at`.
- TCP connection dies during long approval wait: TCP keepalive on the OpenClaw → Guardian socket. No middleboxes in the direct path.
- Multiple Guardian processes: don't. SQLite WAL handles concurrent readers; approval state machine assumes single writer. systemd `Type=simple` with `RestartSec=5` doesn't overlap.

### 14.12 PHASE_7C_NOTES.md

End with `docs/runbooks/PHASE_7C_NOTES.md`. Capture: webhook token rotation procedure, CA cert install steps that worked on your phone OS version, any state-machine edge cases hit during testing.

---

## 15. Phase 8 — Hardening, observability, restart recovery

**Goal:** Production-grade operational posture across both hosts.

### 15.1 Log rotation and retention

#### Sandbox host (`ansible/roles/guardian/`)

- `/etc/systemd/journald.conf.d/guardian.conf`:

  ```ini
  [Journal]
  SystemMaxUse=2G
  MaxFileSec=1week
  MaxRetentionSec=90day
  ```

- logrotate for `/var/lib/guardian/audit.jsonl`: weekly, 12 weeks retention, compress, owner guardian. Append-only file requires Guardian to reopen handle on SIGUSR1; implement signal handler in `audit.rs` (`tokio::signal::unix::signal(SignalKind::user_defined1())`).

#### AI host

- `/etc/logrotate.d/caddy` — daily, 14 days retention, owner caddy. Caddy reopens log files on the systemd unit's `ExecReload` (mapped to `caddy reload --force`); the logrotate `postrotate` invokes `systemctl reload caddy`.
- `/etc/logrotate.d/ollama` — Ollama's own logs go to journald; cap with `SystemMaxUse=2G` in `/etc/systemd/journald.conf.d/ollama.conf`.

#### Snapshot helpers per host

- Sandbox: `/usr/local/sbin/sandbox-snapshot` → `pct snapshot {200,201,203} pre-update-$(date +%Y%m%d-%H%M)`.
- AI: `/usr/local/sbin/ai-snapshot` → `pct snapshot {302,304} pre-update-$(date +%Y%m%d-%H%M)`.

### 15.2 Metrics

Config additions in `/etc/guardian/config.toml`:

```toml
[server]
# llm_listen already present from Phase 4
metrics_listen = "127.0.0.1:9090"
```

`ServerConfig` struct in `src/config.rs` gains the new field:

```rust
pub struct ServerConfig {
    pub llm_listen: SocketAddr,
    pub metrics_listen: SocketAddr,    // Phase 8
}
```

Cargo.toml additions:

```toml
metrics = "0.23"
metrics-exporter-prometheus = "0.15"
```

`src/metrics.rs`:
- Mount `/metrics` on `metrics_listen` (127.0.0.1:9090).
- Use `metrics` + `metrics-exporter-prometheus`.
- Counters: `guardian_requests_total{classification, route, outcome}`, `guardian_approval_decisions_total{phase, decision}`, `guardian_upstream_errors_total{provider}`.
- Multi-host-relevant counters:
  - `guardian_upstream_tls_handshake_errors_total{upstream="ollama-frontend"}` — early-warning for cert drift between hosts.
  - `guardian_upstream_auth_errors_total{upstream="ollama-frontend"}` — early-warning for bearer drift between hosts.
- Histograms: `guardian_request_duration_seconds{classification}`, `guardian_approval_wait_seconds{phase, decision}`, `guardian_upstream_request_duration_seconds{upstream}` (Ollama latency now includes a network leg; useful to baseline).
- Gauge: `guardian_pending_approvals{phase}`.

Caddy emits its own access log; for parity, instrument the AI host with `prometheus-node-exporter` on the host (loopback only) and parse Caddy's JSON log into a `vector` or `promtail` sidecar if you later want centralized observability. Out of scope for v1 — see §18.

### 15.3 Runbooks — `docs/runbooks/`

- **01-update-guardian.md**: build new binary on workstation, snapshot LXC 200, copy binary, reload service, smoke test, rollback procedure.
- **02-rotate-frontier-key.md**: edit ansible-vault, apply guardian role, no service restart needed (Guardian re-reads secrets on SIGHUP — implement in `config.rs`).
- **03-audit-forensics.md**: SQL queries for "what did OpenClaw do in last 24h," "all denied requests," "hash chain integrity check," "approval response times." Include canned queries.
- **04-restart-recovery.md**: kill -9 Guardian during pending approval; observe ntfy re-publish on restart; document expected behavior.
- **05-disaster-recovery.md**: full wipe-and-restore across both hosts. Steps: snapshot ZFS root pools, destroy all five LXCs, run `terraform destroy` in both roots (`terraform/sandbox/` and `terraform/ai/`), reinstall Proxmox if needed, `terraform apply` in both roots, then `ansible-playbook site.yml`. **Ordering matters:** AI host first (Caddy regenerates leaf cert and stages it via the `host_vars` slurp); sandbox host second (Guardian pins the staged cert). The IaC is the source of truth; audit logs and approval history are operational state that's expected to be lost on full wipe. Document this explicitly. **Phone re-trust:** wipe-and-restore regenerates LXC 200's filesystem, which means the self-signed webhook TLS keypair is regenerated on first Ansible apply (§14.5). The previously-installed CA cert on the operator's phone no longer matches. After DR: fetch the new CA from `https://10.0.1.1:9443/ca` (Tailscale-connected phone), reinstall, re-trust per the device's current OS flow. A future improvement (out of scope for v1) would be persisting the cert/key in an ansible-vault blob or a host-side bind-mount so re-provisioning preserves the existing keypair; until then, treat phone re-trust as a documented manual DR step. Restore audit DB from off-host backup if desired.
- **06-add-frontier-provider.md**: e.g., adding Google Gemini. File changes, config additions, test additions.
- **07-rotate-caddy-bearer.md**: Generate new tokens via `openssl rand -hex 32`. Update vault. Run `roles/caddy` on AI host (Caddy reloads via systemd handler). Run `roles/guardian` on sandbox host (Guardian re-reads secrets on SIGHUP — ensure your `config.rs` reload handler covers `secrets.toml`). End-to-end smoke test: trigger an OpenClaw local-LLM call. Roll back by restoring previous vault commit.
- **08-rotate-caddy-tls.md**: Re-generate cert (`creates: ...` Ansible idiom requires removing the old cert first to force re-creation). Re-stage to Guardian via the `host_vars` slurp pattern. Apply both roles in the standard order (AI first, sandbox second). Verify Guardian accepts new cert in `journalctl -u guardian`. Rollback by reverting both roles in tandem.
- **09-add-trusted-consumer.md**: Generate a token. Add a new vault var. Add a new site block in the Caddyfile template (with its own `bind` and matcher). Apply `roles/caddy`. On the consumer side: install the Caddy leaf cert in their trust store (or distribute via Ansible if it's another managed host). Add UniFi firewall rule for the new client's IP. Verify with the consumer's own client.

### 15.4 Required unit tests

- `metrics::tests`: counters increment correctly under request flow; histograms record observed durations; metrics endpoint returns Prometheus text format.
- `audit::tests` extended: SIGUSR1 reopens file handle (use temp file, send signal via unix-signal API in test, verify writes go to fresh file).
- `config::tests` extended: SIGHUP reload picks up new secrets without service restart; reload while request in flight doesn't corrupt that request's auth check (uses snapshot of config from request start).

### 15.5 Verifications

- `curl http://127.0.0.1:9090/metrics` from inside LXC 200 returns metrics with expected names.
- `journalctl -u guardian --since '1 hour ago' | wc -l` is bounded under normal load.
- Test rotation in a staging environment: append marker to audit.jsonl, kill -USR1, append second marker, verify markers in different files.
- Disaster recovery rehearsal (do this once before relying on it): full wipe-and-restore across both hosts. System should come up in <60 minutes; only manual steps are the Ollama model pull, the Tailscale subnet-route approval, and phone re-trust of the new webhook CA.

### 15.6 Common failure modes

- ZFS snapshot pile-up: per-LXC clones via ZFS. Set retention: keep 3 most recent pre-update snapshots per LXC, delete older. Document in 01-update-guardian.md.
- `/metrics` accidentally exposed: binds 127.0.0.1; nftables doesn't filter loopback inside an LXC. Acceptable since metrics labels carry no secrets — but if you ever add request bodies as labels (don't), this calculus changes.
- DR ordering mistake: someone applies `roles/guardian/` before `roles/caddy/` on a fresh wipe. The guardian role's cert-staging step (§9.7 step 5) fails-fast with a clear error pointing to "AI host first." The `site.yml` ordering (§16.3) makes this hard to hit accidentally if you use the documented apply commands.

---

## 16. Phase 9 — Operator workflow consolidation

**Goal:** Repository documentation and entry points sufficient for a future operator to use without the chat history.

### 16.1 README.md

Top-level repository entry point. Contains:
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
- HMAC-signed webhook URLs (a possible alternative to the bearer-token query-string scheme; not selected for v1).
- TLS termination via public CA (Caddy + Let's Encrypt). The webhook uses self-signed TLS over Tailscale; Caddy's leaf cert is self-signed and pinned.
- Streaming frontier responses. By design, frontier requests are forced to `stream: false` to enable response approval.
- Sandbox-escape testing. Required, but tracked separately and does not require this plan's context.
- Observability beyond per-host logs and Guardian's local Prometheus endpoint. No central log shipping, no cross-host metrics aggregation.
- DNS-rebinding mitigation across successive CONNECTs to the same hostname. Tolerated gap under the §1 threat model. See §18.
- **Automated UniFi configuration.** VLAN definitions and firewall rules are a precondition (§2.3, §7.0). UniFi's API has tooling — `unifi-cli`, the Network Application controller — but bringing it under Terraform/Ansible is not in v1 scope. The required state is documented; verify by hand.
- **Automated cert-pin sync between hosts.** This plan stages the Caddy leaf cert via Ansible's slurp+copy pattern through localhost. A Vault-style central secret broker would be cleaner. Out of v1 scope.
- **Per-key rate limiting at Caddy.** Stock Caddy supports request limits via the `limits` directive, but a multi-tenant rate limit across consumers needs more thought. Out of v1 scope.
- **Multi-AI-host scaling.** This plan has exactly one AI host. Adding a second (e.g., for redundancy or model-class separation) requires Caddy-side load-balancing or a separate Caddy per host. Out of v1 scope.
- **Centralized audit across both hosts.** Guardian's audit log lives on the sandbox host; Caddy's access log lives on the AI host. Cross-correlation requires manual log fetch or a future shipping pipeline.

## 18. Future iterations

Worth knowing where these slot in, not implementing in v1:

- **HMAC-signed webhook URLs**: easy add; URL routing unchanged; replace token query param with HMAC over (request_id || expires_at), validated in `api::approval`.
- **Log shipping**: useful with two hosts. Slot: replace `tracing_journald` with a network sink on the sandbox host; ship Caddy's JSON access log via vector/promtail on the AI host. Aggregate at a central Loki or similar.
- **Metric-based alerting**: Prometheus + alertmanager when manual dashboard checking gets old. Notable cross-host alerts: TLS handshake errors (cert drift), upstream auth errors (bearer drift), Ollama pull failures.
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
