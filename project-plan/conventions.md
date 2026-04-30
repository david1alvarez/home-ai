# Conventions

These are referenced throughout the plan. When you change one, change the corresponding Ansible variable in `ansible/group_vars/`.

## Hosts, hostnames, LXC IDs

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

## Service users

Each container runs its primary service as a non-root user. The sandbox-side users (`guardian`, `openclaw`, `ntfy`) are created by Ansible roles at uid 1000. The AI-side users (`ollama`, `caddy`) are created by their respective installation packages at package-assigned system uids; do not assume uid 1000 for either.

| Container | User | Created by |
|---|---|---|
| Guardian (200) | `guardian` | Ansible (`roles/guardian/`), uid 1000 |
| OpenClaw (201) | `openclaw` | Ansible (`roles/openclaw/`), uid 1000 |
| ntfy (203) | `ntfy` | Ansible (`roles/ntfy/`), uid 1000 |
| Ollama (302) | `ollama` | Ollama install script, package-assigned uid |
| Caddy (304) | `caddy` | Debian Caddy package, package-assigned uid |

## Network — VLANs (UniFi-side, precondition)

VLANs are configured on the UniFi Dream Machine Pro and are a precondition to running this plan (see `section-2.md` §7.0). Subnets and IDs are configurable via Ansible variables; the defaults below are used throughout this document.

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

## Network — bridges and per-LXC interfaces

### Sandbox host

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

### AI host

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

## Service ports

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

## Filesystem conventions

### Sandbox host (Guardian)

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

### AI host (Caddy + Ollama)

| Path | Purpose | Owner | Mode |
|---|---|---|---|
| `/usr/bin/caddy` | Caddy binary (from official package) | root | 0755 |
| `/etc/caddy/Caddyfile` | Caddy configuration | root:caddy | 0640 |
| `/etc/caddy/certs/ollama-frontend.pem` | TLS leaf cert | root:caddy | 0644 |
| `/etc/caddy/certs/ollama-frontend.key` | TLS leaf key | caddy | 0400 |
| `/etc/caddy/tokens/` | Bearer-token-to-consumer mapping (sourced from vault) | root:caddy | 0750 |
| `/var/log/caddy/access.log` | Access log (rotated by logrotate) | caddy | 0640 |
| `/var/lib/ollama/models/` | Ollama model cache | ollama | 0700 |
