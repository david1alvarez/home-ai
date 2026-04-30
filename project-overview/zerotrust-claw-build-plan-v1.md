# Zero-Trust OpenClaw Sandbox — Build Plan

A buildable, IaC-driven plan for running [OpenClaw](https://github.com/openclaw/openclaw) — an autonomous Node/TypeScript LLM agent — on a Framework Desktop (Ryzen AI Max 395, 128 GB unified LPDDR5x) under Proxmox VE 9, with a Rust security proxy ("Guardian") gating all egress and frontier-model API calls.

This plan is written to be executed by Claude Code in plan mode. Every phase produces concrete artifacts (files at paths) and concrete verifications (commands with expected output). Anything done by hand outside of the IaC repository is a bug.

---

## 1. Purpose and threat model

OpenClaw is an autonomous agent: long-running, action-oriented, self-driven across sessions. It reads files, browses the web, runs subprocesses, calls LLMs (cloud and local), and acts on its own outputs. Its primary security failure mode is prompt injection — adversarial content embedded in a document, web page, or skill payload steering the agent into actions the user did not intend. See [arxiv.org/2603.12644v1](https://arxiv.org/html/2603.12644v1) (FASA / ClawGuard) for a published taxonomy of OpenClaw threats.

This system treats every output of OpenClaw and the LLMs it consults as untrusted. Trust is granted by Guardian — a Rust process with no LLM logic — at clearly-defined choke points: the LLM provider endpoint, the HTTP forward proxy, and the DNS resolver. Frontier-model calls additionally require explicit per-call user approval delivered to the user's phone via self-hosted ntfy.

**In scope:**
- Sandboxing OpenClaw's runtime in an unprivileged LXC with hardened AppArmor and seccomp profiles.
- Forcing all OpenClaw egress through Guardian; blocking all LAN access.
- Routing every LLM call through Guardian, including the local model.
- Holding frontier-model calls for user approval up to 12 hours via ntfy.
- Audit log with hash-chain integrity.
- Disaster recovery via Terraform + Ansible.

**Threat model:** non-targeted; one standard CVE in the Linux kernel or in OpenClaw should not lead to LAN compromise or unauthorized frontier-model spending. This plan is not designed to withstand a nation-state-grade adversary or a targeted 0-day.

**Out of scope:** see [section 13](#13-out-of-scope).

---

## 2. Conventions

These are referenced throughout the plan. When you change one, change the corresponding Ansible variable in `ansible/group_vars/all.yml`.

### 2.1 Hostnames and LXC IDs

| Component | Hostname | LXC ID | Trust tier |
|---|---|---|---|
| Proxmox host | `pve` | (host) | trusted |
| Guardian | `guardian` | 200 | trusted |
| OpenClaw | `openclaw` | 201 | untrusted |
| Ollama (local LLM) | `ollama` | 202 | semi-trusted |
| ntfy server | `ntfy` | 203 | trusted |

### 2.2 Service users (uid 1000 inside each LXC)

| Container | User |
|---|---|
| Guardian (200) | `guardian` |
| OpenClaw (201) | `openclaw` |
| Ollama (202) | `ollama` |
| ntfy (203) | `ntfy` |

### 2.3 Network

| Bridge | Subnet | Purpose | Uplink |
|---|---|---|---|
| `vmbr0` | LAN (existing) | Host LAN, Guardian eth0 | physical NIC |
| `vmbr1` | 10.0.1.0/24 | Guardian ↔ OpenClaw, Guardian ↔ ntfy | host-only |
| `vmbr2` | 10.0.2.0/24 | Guardian ↔ Ollama | host-only |

| Container | Interface | IP | Default gateway | DNS |
|---|---|---|---|---|
| Guardian | eth0 | DHCP on vmbr0 | LAN router | LAN router |
| Guardian | eth1 | 10.0.1.1/24 | none | none |
| Guardian | eth2 | 10.0.2.1/24 | none | none |
| OpenClaw | eth0 | 10.0.1.10/24 | 10.0.1.1 | 10.0.1.1 |
| Ollama | eth0 | 10.0.2.10/24 | 10.0.2.1 | 10.0.2.1 |
| ntfy | eth0 | 10.0.1.20/24 | 10.0.1.1 | 10.0.1.1 |

The bridges `vmbr1` and `vmbr2` carry no IP on the host itself; gateway IPs (10.0.1.1, 10.0.2.1) live on Guardian's veth interfaces. `net.ipv4.ip_forward=0` and an nftables `forward` chain with `policy drop` prevent the kernel from routing between bridges. Guardian bridges them only at L7, by accepting on one interface and opening fresh sockets on another.

### 2.4 Service ports

Listening sockets in the system, by container and bind address:

| Container | Bind | Port | Protocol | Service |
|---|---|---|---|---|
| Guardian | 10.0.1.1 | 4000 | TCP | OpenAI-compat LLM endpoint |
| Guardian | 10.0.1.1 | 8080 | TCP | HTTP forward proxy |
| Guardian | 10.0.1.1 | 53 | TCP+UDP | DNS resolver |
| Guardian | eth0 | 9443 | TCP (TLS) | Approval webhook |
| Guardian | 127.0.0.1 | 9090 | TCP | Prometheus metrics |
| Ollama | 10.0.2.10 | 11434 | TCP | OpenAI-compat LLM API |
| ntfy | 10.0.1.20 | 80 | TCP | ntfy publish/subscribe |

### 2.5 Filesystem conventions

| Path | Purpose | Owner | Mode |
|---|---|---|---|
| `/usr/local/bin/guardian` | Guardian binary | root | 0755 |
| `/etc/guardian/config.toml` | Non-secret config | root:guardian | 0640 |
| `/etc/guardian/policy.toml` | Host policy (allow/deny lists) | root:guardian | 0640 |
| `/etc/guardian/secrets.toml` | API keys, webhook token | guardian | 0400 |
| `/etc/guardian/webhook-cert.pem` | TLS cert for :9443 | root:guardian | 0640 |
| `/etc/guardian/webhook-key.pem` | TLS key for :9443 | guardian | 0400 |
| `/var/lib/guardian/guardian.db` | SQLite (audit + approvals) | guardian | 0600 |
| `/var/lib/guardian/audit.jsonl` | JSONL audit log | guardian | 0600 |
| `/var/lib/openclaw/.openclaw/` | OpenClaw workspace | openclaw | 0700 |
| `/opt/openclaw` | OpenClaw source | openclaw | 0755 |

---

## 3. Repository layout

Single monorepo. Structure committed from day one.

```
zerotrust-claw/
├── README.md                          # the plan artifact itself
├── justfile                           # operator entry points
├── terraform/
│   ├── main.tf, providers.tf
│   ├── variables.tf, outputs.tf
│   ├── containers.tf                  # all four LXCs
│   └── secrets.auto.tfvars            # gitignored
├── ansible/
│   ├── ansible.cfg, inventory.yml
│   ├── site.yml                       # top-level orchestration
│   ├── group_vars/all.yml             # constants from §2
│   ├── group_vars/all/vault.yml       # ansible-vault encrypted
│   ├── playbooks/
│   │   ├── host.yml
│   │   ├── guardian.yml
│   │   ├── openclaw.yml
│   │   ├── ollama.yml
│   │   └── ntfy.yml
│   └── roles/
│       ├── host-base/
│       ├── nftables/
│       ├── apparmor-openclaw/
│       ├── seccomp-openclaw/
│       ├── tailscale-host/
│       ├── rocm/
│       ├── ollama/
│       ├── openclaw-lxc/
│       ├── openclaw/
│       ├── guardian/
│       └── ntfy/
├── guardian/                          # Rust crate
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
    └── 06-add-frontier-provider.md
```

### 3.1 Tooling choices

| Concern | Tool | Rationale |
|---|---|---|
| LXC provisioning | Terraform with `bpg/proxmox` provider | actively maintained, current PVE 9 support |
| Runtime config | Ansible | matches existing homelab pattern |
| Secrets at rest in repo | `ansible-vault` | adequate for personal scale; no Vault/SOPS overhead |
| Secrets at rest at runtime | TOML at 0400 owned by service user | standard Linux file ACL is sufficient |
| Rust toolchain | stable, pinned via `rust-toolchain.toml` | reproducibility |
| Build pipeline | local `cargo build --release` | no CI required for personal use |

### 3.2 Terraform/Ansible split

Terraform creates LXC containers (network interfaces, base resources). Ansible configures their runtime (services, configs, profiles). This means each container is touched by both tools, but the separation of concerns is clean: Terraform manages the container resource lifecycle, Ansible manages what runs inside. Where Terraform's Proxmox provider can't express a piece of LXC config (raw `lxc.*` directives like AppArmor profile, seccomp profile, GPU device passthrough), Ansible templates `/etc/pve/lxc/<id>.conf` after Terraform creates the container.

---

## 4. Architecture overview

### 4.1 Trust tiers

**Trusted** (green): the Proxmox host, Guardian, and ntfy. These run code under direct operator control with no path for prompt-injected instructions to influence their behavior. The host has full power over its guests by definition; Guardian is the security boundary; ntfy is a notification fanout with auth.

**Semi-trusted** (yellow): Ollama. Runs sensitive compute (model weights, ~110 GiB of unified memory in use) but doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Guardian forwards. A compromised Ollama gives the attacker GPU and memory but nothing more; it has no LAN reach, no internet egress, and no path to Guardian's secrets.

**Untrusted** (red): OpenClaw. The direct prompt-injection surface. Skills, web content, and cloud LLM responses can all carry adversarial instructions. Everything OpenClaw does is treated as potentially malicious unless gated.

### 4.2 Component responsibilities

**Guardian** has five user-facing functions:

1. **OpenAI-compat LLM endpoint** (`:4000`). Single entrypoint for all LLM calls from OpenClaw. Classifies the request by model name (`local/*` vs `frontier/<provider>/*`), routes accordingly. Local routes pass through immediately to Ollama. Frontier routes go through approval gating.
2. **HTTP forward proxy** (`:8080`). All web fetches from OpenClaw go through here. Applies host allowlist/denylist policy; hard-denies RFC1918 / loopback / link-local destinations regardless of policy. Returns structured 403 JSON bodies on deny so OpenClaw can reason about the failure.
3. **DNS resolver** (`:53`). All hostname resolution from OpenClaw goes through here. Same policy engine; rewrites resolved IPs in the hard-deny ranges to NXDOMAIN to prevent DNS-rebinding-style bypasses.
4. **Approval webhook** (`:9443`). User-facing only; reachable via Tailscale on Guardian's eth0. Bearer-token auth (option (a) from design discussion: token in URL query). Webhook URLs are tapped from ntfy notifications on the user's phone.
5. **Audit log**. Hash-chained append-only log over every routed request, every policy decision, every approval transition. SQLite is the source of truth; JSONL mirror for grep-ability.

**OpenClaw** runs the agent loop. Its only outbound destinations are `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53/udp`, and `10.0.1.1:53/tcp`. The host nftables egress rule on its veth enforces this; the LXC has no route or interface that could reach anything else.

**Ollama** runs inference. Its only inbound is from `10.0.2.1` (Guardian's eth2). Listens on `10.0.2.10:11434`. iGPU is shared in via cgroup device passthrough.

**ntfy** publishes notifications to subscribed clients (the user's phone via Tailscale). Its only publisher is Guardian; its only subscriber is the user's phone. OpenClaw cannot reach ntfy — the host nftables rule restricts OpenClaw to destination 10.0.1.1, and ntfy is on 10.0.1.20.

### 4.3 Request flows

#### Local LLM (no approval)

OpenClaw sends `POST http://10.0.1.1:4000/v1/chat/completions` with `Authorization: Bearer claw-junk-001` and a body specifying `model: "local/qwen2.5:72b-instruct-q4_K_M"`. Guardian validates the client key, classifies the model name as local, opens an upstream connection to `http://10.0.2.10:11434/v1/chat/completions`, forwards the body, and pipes the response (streaming or buffered) back to OpenClaw byte-for-byte. Audit events: `request_received`, `upstream_requested`, `upstream_responded`, `response_returned`.

#### Frontier LLM (gated)

OpenClaw sends the same shape of request but with `model: "frontier/anthropic/claude-sonnet-4-5"`. Guardian:

1. Validates client key.
2. Classifies as frontier.
3. Rewrites the request body to set `stream: false` (forced; non-streaming is required so the response can be buffered and approved before delivery).
4. Builds an `ApprovalSummary` (model, provider, message count, system prompt excerpt, last user message excerpt, estimated input tokens).
5. Inserts a row in the `approvals` table with phase `req_pending`, content hash of the request body, expires_at = now + 12h.
6. Publishes a notification to ntfy on topic `claw-approval` with the summary and two action URLs: `https://guardian.<tailnet>.ts.net:9443/approve/<request_id>?token=<webhook_token>` and `.../deny/<request_id>?token=...`.
7. Holds the OpenClaw HTTP connection open. Awaits a one-shot channel keyed by request_id.

The user's phone receives the ntfy push, taps "Approve" or "Deny." The webhook handler validates the token, transitions the row's phase, and fires on the channel. Guardian's holding handler resumes:

- If denied: returns 403 with `{"error":{"type":"guardian_request_denied_by_user","message":...}}`.
- If approved: opens a connection to the upstream provider with the real API key from `secrets.toml`, sends the (already-stream-false-rewritten) body, buffers the full response.

For Anthropic specifically, the request is translated from OpenAI-compat format to Anthropic's `/v1/messages` format on the way out, and the response is translated back. This is documented in `src/llm/frontier/anthropic.rs`.

Once the response is buffered, Guardian:

1. Stores the response body in the same row, transitions phase to `resp_pending`.
2. Publishes a second ntfy notification with a response summary.
3. Awaits a second decision.

On response approval: returns the buffered upstream response to OpenClaw with status 200.
On response denial: returns 200 with a synthetic OpenAI-format chat completion whose assistant message reads `"Response denied by user. Note: <user's optional message or empty>"`. The 200 status (rather than an error) keeps OpenClaw's logic simple — it sees a normal completion and reasons about the denial as if the model had said it.

If 12 hours elapse in either pending phase, the periodic sweep (every 60s) flips the row to `expired` and fires `Expired` to any waiting handlers. Holding handlers receive `Expired`, return 408 to OpenClaw.

#### Web fetch

OpenClaw sends an HTTP request through `http://10.0.1.1:8080` (set via `HTTP_PROXY`/`HTTPS_PROXY` environment variables). For HTTP, the absolute-form URL is parsed; for HTTPS, the CONNECT verb names a `host:port`. Guardian:

1. Evaluates the host against `policy.toml`'s allow/deny lists.
2. Hard-denies if the host (or any of its A/AAAA records on resolution) falls in 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, ::1, fc00::/7, or fe80::/10. Hard denies are not configurable from `policy.toml` — they're code constants.
3. On allow: for HTTP, forwards via `reqwest` and pipes the response. For HTTPS (CONNECT), opens a TCP socket to the destination and bidirectionally copies bytes with `tokio::io::copy_bidirectional`. **TLS is not terminated by Guardian.** CONNECT is a tunnel.
4. On deny: returns 403 with body `{"error":{"type":"guardian_policy_denied","reason":"...","matched_pattern":"...","allowed_patterns":[...]}}`.

Audit events capture host, port, classification (`web_proxy_http` or `web_proxy_https`), bytes up, bytes down. For HTTPS, no body content is captured — Guardian doesn't see plaintext.

#### DNS

OpenClaw resolves names against `10.0.1.1:53`. Guardian's resolver:

1. Strips the trailing dot from the qname.
2. Evaluates the bare name against the same `HostPolicy` instance used by the HTTP proxy.
3. On deny: returns NXDOMAIN.
4. On allow: forwards to upstream resolvers (1.1.1.1 and 9.9.9.9 in parallel via hickory-resolver, first response wins). Inspects the resolved A/AAAA records — if any are in the hard-deny networks, rewrites the response to NXDOMAIN.

Audit captures qname, qtype, decision, resolved IPs (truncated for log size).

---

## 5. Phase 1 — Host bring-up

**Goal:** Proxmox 9 installed on the Framework Desktop. ZFS root. ROCm 7.2+ functional from the host with `gfx1151` recognized. Network bridges `vmbr1` and `vmbr2` exist. IaC repository skeleton initialized. No containers yet.

### 5.1 One-time manual steps (not IaC)

1. Assemble Framework Desktop. BIOS: enable IOMMU, enable virtualization extensions, disable Secure Boot (ROCm DKMS doesn't sign reliably).
2. Install Proxmox VE 9.x to internal NVMe with ZFS-on-root. Hostname `pve`. Configure to existing LAN.
3. From workstation, generate SSH key for `root@pve`, install pubkey via the Proxmox web console.
4. SSH in. Disable enterprise repo, enable no-subscription repo. Run `apt update && apt full-upgrade`.
5. Initialize the IaC repo on workstation: `git init zerotrust-claw`, commit the directory skeleton from §3.

### 5.2 IaC: `ansible/playbooks/host.yml` and `roles/host-base/`

Tasks the role applies to the host directly:

1. Install packages: `nftables`, `apparmor-utils`, `apparmor-profiles`, `dirmngr`, `gnupg2`. Hold `pve-kernel-*` at the current version with `apt-mark hold` so ROCm DKMS doesn't break on unattended kernel updates.
2. Add ROCm 7.2 apt repository (`https://repo.radeon.com/rocm/apt/...`) with its GPG key. Install `rocm-hip-runtime`, `rocm-smi-lib`, `amdgpu-dkms`. Note: AMD's official support matrix doesn't list `gfx1151`, but ROCm 7.2 detects it correctly per [tinycomputers.io's writeup](https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html).
3. Set kernel cmdline via `proxmox-boot-tool`: `amd_iommu=on iommu=pt amdgpu.ppfeaturemask=0xffffffff`. IOMMU on for future flexibility; full power-management feature exposure works around clock-locking bugs documented at [ROCm#5750](https://github.com/ROCm/ROCm/issues/5750).
4. Sysctls (write to `/etc/sysctl.d/10-zerotrust.conf`):
   - `net.ipv4.ip_forward = 0`
   - `net.ipv6.conf.all.forwarding = 0`
   - `kernel.unprivileged_userns_clone = 1` (Proxmox needs this for unprivileged LXCs)
   - `kernel.dmesg_restrict = 1`
5. Create `/etc/network/interfaces.d/zerotrust-bridges`:

   ```
   auto vmbr1
   iface vmbr1 inet manual
       bridge-ports none
       bridge-stp off
       bridge-fd 0

   auto vmbr2
   iface vmbr2 inet manual
       bridge-ports none
       bridge-stp off
       bridge-fd 0
   ```

   Bridges have no IP — gateway IPs live on Guardian's veths. Reload with `ifreload -a`.

### 5.3 Verifications

- `pveversion` returns 9.x.
- `rocminfo | grep -A2 'Agent 2'` shows `gfx1151`, marketing name `Radeon 8060S Graphics`, ~110 GiB allocatable.
- `ip link show vmbr1` and `vmbr2` exist and are up.
- `sysctl net.ipv4.ip_forward` returns 0.
- From workstation: `ansible -i ansible/inventory.yml pve -m ping` succeeds.

### 5.4 Common failure modes

- ROCm install fails with "kernel headers not found": Proxmox's headers package is `pve-headers-$(uname -r)`, not `linux-headers-*`. ROCm DKMS must be told this explicitly (set `KERNELDIR` env or symlink).
- `amdgpu` doesn't load on boot: `dmesg | grep -i amdgpu`, often a firmware blob issue. `apt install --reinstall linux-firmware-amd-graphics` (package name varies; verify at apply time).

---

## 6. Phase 2 — Network skeleton + nftables policy

**Goal:** Host firewall in place. Forward chain defaults to drop. Two throwaway LXCs prove that L2/L3 isolation works as designed before any real workload is built.

### 6.1 IaC: `ansible/roles/nftables/files/zerotrust-host.nft`

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet zerotrust {
    chain input {
        type filter hook input priority 0; policy accept;

        # Drop SSH from container bridges
        iifname { "vmbr1", "vmbr2" } tcp dport 22 drop

        # Allow established traffic
        iifname { "vmbr1", "vmbr2" } ct state established,related accept

        # Drop everything else inbound from container bridges
        iifname { "vmbr1", "vmbr2" } drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
        # No L3 forwarding between bridges. Guardian bridges them at L7.
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }

    # Per-container egress chains — added in later phases.
}
```

Loaded via `ansible/roles/nftables/tasks/main.yml`:

1. Validate with `nft -c -f /etc/nftables.conf` before apply.
2. Symlink the file as `/etc/nftables.conf`.
3. Enable `nftables.service`.
4. Apply with `systemctl restart nftables`.

### 6.2 Throwaway verification (manual, not committed)

```bash
# Create two test containers on different bridges
pct create 999 local:vztmpl/debian-12-standard.tar.zst \
  --hostname test1 --memory 256 \
  --net0 name=eth0,bridge=vmbr1,ip=10.0.1.99/24,gw=10.0.1.1 \
  --unprivileged 1
pct create 998 local:vztmpl/debian-12-standard.tar.zst \
  --hostname test2 --memory 256 \
  --net0 name=eth0,bridge=vmbr2,ip=10.0.2.99/24,gw=10.0.2.1 \
  --unprivileged 1
pct start 999 && pct start 998

# These should ALL fail:
pct exec 999 -- ping -c1 -W2 10.0.2.99      # cross-bridge: no route
pct exec 999 -- ping -c1 -W2 192.168.1.1    # LAN: no route via vmbr1
pct exec 998 -- ping -c1 -W2 10.0.1.99      # cross-bridge: no route

# This succeeds (both on vmbr1, but only one container — N/A; just shows
# that egress to the bridge gateway IP is even a concept):
# (Skip — Phase 2 has no Guardian yet to answer 10.0.1.1.)

# Cleanup
pct stop 999 && pct destroy 999
pct stop 998 && pct destroy 998
```

### 6.3 Verifications

- `nft list ruleset` shows the `zerotrust` table with three chains, `forward` policy is `drop`.
- After reboot: `nft list ruleset` still shows the rules.
- The throwaway test above passes.

---

## 7. Phase 3 — Ollama LXC

**Goal:** Standalone unprivileged LXC at 10.0.2.10 running Ollama with ROCm acceleration on the iGPU. Reachable from the Proxmox host (10.0.2.1) for testing. Not reachable from anywhere else.

### 7.1 IaC: Terraform — `terraform/containers.tf`

LXC 202:
- `unprivileged = true`
- 4 cores, 8192 MB memory, swap 0
- 32 GB rootfs on `local-zfs`
- Network: single interface on vmbr2, IP 10.0.2.10/24, gateway 10.0.2.1
- Features: `nesting = 1`, `keyctl = 0`
- Start at boot

The Terraform `bpg/proxmox` provider creates the container with default config. Device passthrough (kfd, renderD128) is added by Ansible because the raw `lxc.cgroup2.devices.allow` and `lxc.mount.entry` directives don't fit cleanly in the provider's resource schema.

### 7.2 IaC: Ansible — `roles/ollama/`

After Terraform creates LXC 202, this role:

1. Templates additional lines into `/etc/pve/lxc/202.conf` on the host:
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
   Environment="OLLAMA_HOST=10.0.2.10:11434"
   Environment="OLLAMA_KEEP_ALIVE=-1"
   Environment="OLLAMA_FLASH_ATTENTION=1"
   Environment="HSA_OVERRIDE_GFX_VERSION=11.5.1"
   ```

   The HSA override is required for `gfx1151` recognition; per [ollama#14855](https://github.com/ollama/ollama/issues/14855), this enables ROCm to treat the iGPU as a supported target.

6. Pulls the configured default model. Model selection is config (Ansible variable `ollama_default_model`), not hash. Default value: `qwen2.5:72b-instruct-q4_K_M`.

### 7.3 Verifications

- From the host: `curl http://10.0.2.10:11434/api/tags` returns the pulled model list.
- From the host:
  ```bash
  curl -X POST http://10.0.2.10:11434/v1/chat/completions \
    -H 'Content-Type: application/json' \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns a valid OpenAI-format response. Tokens-per-second visible in the response timing should be ≥20 tok/s on a 30B-class model, lower on 70B.
- From the workstation (LAN): `curl http://10.0.2.10:11434` fails (host-only bridge, not routable from LAN).
- `pct exec 202 -- rocm-smi` shows the GPU and non-zero VRAM allocation when the model is loaded.

### 7.4 Common failure modes

- `kfd` permission denied: cgroup major number wrong. Verify with `ls -l /dev/kfd` on host and adjust the `lxc.cgroup2.devices.allow` entry.
- ROCm reports "no GPU agents found": HSA override missing or wrong value.
- Ollama bound to 0.0.0.0: some versions ignore `OLLAMA_HOST`. Verify with `ss -tlnp | grep 11434` inside the LXC; if bound to 0.0.0.0, file an Ansible task that explicitly patches the systemd unit.

---

## 8. Phase 4 — Guardian skeleton

**Goal:** Guardian binary running in LXC 200. Single function exposed: OpenAI-compat LLM endpoint on `10.0.1.1:4000`, transparently proxying to Ollama at `10.0.2.10:11434`. SQLite-backed audit log with hash-chain integrity. No policy logic, no approvals, no HTTP proxy, no DNS yet.

### 8.1 Crate setup

`guardian/Cargo.toml`:

```toml
[package]
name = "guardian"
version = "0.1.0"
edition = "2021"
rust-version = "1.78"

[dependencies]
tokio = { version = "1", features = ["full"] }
axum = { version = "0.7", features = ["macros", "tokio"] }
tower = "0.4"
tower-http = { version = "0.5", features = ["trace", "timeout"] }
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

[dev-dependencies]
tokio-test = "0.4"
wiremock = "0.6"
```

`guardian/rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.78.0"
components = ["rustfmt", "clippy"]
profile = "minimal"
```

### 8.2 Module signatures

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
    pub metrics_listen: SocketAddr,
}

#[derive(Debug, Deserialize, Clone)]
pub struct UpstreamConfig { pub ollama: OllamaConfig }

#[derive(Debug, Deserialize, Clone)]
pub struct OllamaConfig {
    pub base_url: Url,
    pub timeout_secs: u64,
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

`record()` is the only mutating method. Atomic operation: serialize event to JSON, compute `self_hash = SHA256(seq || ts || event_json || prev_hash)` (where `prev_hash` is the previous row's `self_hash`, NULL for first row), insert in a SQLite transaction, append to JSONL. The JSONL append is best-effort (warn on failure); SQLite is the source of truth.

Concurrency: hash chain construction must be serialized. Implement with a `tokio::Mutex<(u64, Option<String>)>` holding `(last_seq, last_self_hash)`. Take the mutex in `record()`. Don't try optimistic concurrency — the chain doesn't tolerate gaps.

`src/api/mod.rs`:

```rust
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: DbPool,
    pub audit: Arc<Audit>,
    pub http: reqwest::Client,
}

pub fn router(state: AppState) -> axum::Router;
```

Mounts `/v1/chat/completions` and `/v1/models` under `api::llm::routes()`. Adds tower-http trace middleware and a request-id middleware (extract from `X-Request-Id` header or generate UUID v4, propagate via extension).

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
4. Forward to `{ollama.base_url}/v1/chat/completions`. (Phase 4 has no classifier; all model names route to Ollama.)
5. Audit `UpstreamRequested`.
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

`src/llm/mod.rs` and `src/llm/ollama.rs`:

```rust
pub struct OllamaClient {
    http: reqwest::Client,
    base_url: Url,
}

impl OllamaClient {
    pub fn new(http: reqwest::Client, config: &OllamaConfig) -> Self;

    pub async fn chat_completions_stream(
        &self,
        body: Bytes,
    ) -> reqwest::Result<reqwest::Response>;

    pub async fn list_models(&self) -> reqwest::Result<ModelList>;
}
```

Returning `reqwest::Response` lets the handler decide whether to stream or buffer.

### 8.3 SQLite migration `0001_audit.sql`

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

### 8.4 Config files

`/etc/guardian/config.toml` (mode 0640, root:guardian):

```toml
[server]
llm_listen = "10.0.1.1:4000"
metrics_listen = "127.0.0.1:9090"

[upstream.ollama]
base_url = "http://10.0.2.10:11434"
timeout_secs = 600

[storage]
db_path = "/var/lib/guardian/guardian.db"

[audit]
log_path = "/var/lib/guardian/audit.jsonl"
```

`/etc/guardian/secrets.toml` (mode 0400, owner guardian):

```toml
[clients.keys]
"claw-junk-001" = "openclaw"
```

### 8.5 IaC: Terraform

LXC 200: unprivileged, 4 cores, 4096 MB memory, 16 GB rootfs, three network interfaces:
- eth0 on vmbr0 (DHCP)
- eth1 on vmbr1, static 10.0.1.1/24
- eth2 on vmbr2, static 10.0.2.1/24

Features: `nesting = 0`, `keyctl = 0`. Start at boot.

### 8.6 IaC: Ansible — `roles/guardian/`

1. Create `guardian` system user, uid 1000, no shell, home `/var/lib/guardian`.
2. Install runtime packages: `ca-certificates`, `libssl3`, `sqlite3`.
3. Create `/etc/guardian/` (root:guardian 0750), `/var/lib/guardian/` (guardian:guardian 0700).
4. Copy `guardian` binary from local build artifact (`guardian/target/release/guardian` on the workstation) to `/usr/local/bin/guardian`, mode 0755 root:root. The role does NOT build — it expects the binary present locally. Document the build command in the README.
5. Template `/etc/guardian/config.toml` from variables.
6. Template `/etc/guardian/secrets.toml` from ansible-vault-encrypted variables, mode 0400 owner guardian.
7. Drop systemd unit `/etc/systemd/system/guardian.service`:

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

8. Enable and start `guardian.service`.

### 8.7 Required unit tests

- `audit::tests`:
  - `record` produces a correct hash chain across multiple events.
  - Concurrent `record` calls produce a valid serialized chain (no holes, no duplicate seq).
  - JSONL file content matches SQLite content row-for-row.
- `config::tests`:
  - Loading with a missing required field fails with a descriptive error.
  - Mode check rejects `secrets.toml` with mode != 0400.
  - Env var overrides apply.
  - Missing `secrets.toml` is fatal.
- `api::llm::tests` (using wiremock as fake Ollama):
  - Valid auth + valid body forwards verbatim and returns response unchanged.
  - Missing auth returns 401 with structured body.
  - Upstream 5xx returns 502 with structured body.
  - Streaming response is forwarded byte-for-byte (compare hashes).
- `llm::ollama::tests`:
  - Request body forwarded verbatim to upstream URL.
  - Timeout configurable.
  - Connection error mapped to `ApiError::Upstream`.
- `storage::tests`:
  - Migrations apply on a fresh DB.
  - Opening an existing DB doesn't re-run migrations.
  - PRAGMAs are set.

### 8.8 Verifications

- `systemctl --quiet is-active guardian.service` exits 0 inside LXC 200.
- `journalctl -u guardian.service --no-pager -n 50` shows clean startup, including `migrations applied: 1`.
- From the host: `curl -s -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models | jq` returns the same model list as `curl http://10.0.2.10:11434/v1/models`.
- From the host:
  ```bash
  curl -s -H 'Authorization: Bearer claw-junk-001' \
    -H 'Content-Type: application/json' \
    http://10.0.1.1:4000/v1/chat/completions \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns valid OpenAI-format response. Latency added by Guardian over direct Ollama call <50 ms.
- `curl http://10.0.1.1:4000/v1/models` (no auth) returns 401 with structured body.
- Inside LXC 200: `sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, event_type, request_id FROM audit_log ORDER BY seq DESC LIMIT 10;'` shows events from the test calls.
- Hash chain integrity:
  ```bash
  sqlite3 /var/lib/guardian/guardian.db \
    'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;'
  ```
  For any row N>1, that row's `prev_hash` equals row N-1's `self_hash`. Validated by the `audit::tests` unit test.

### 8.9 Common failure modes

- Binary fails to start with permission denied opening the SQLite file: directory ownership wrong. The Ansible role must create directories with explicit chown before installing the binary.
- `tracing_journald` panics: unprivileged LXC missing the journald socket. Proxmox 9 unprivileged LXCs handle this by default, but if it fails, `journalctl --user` from inside the container should work first.
- TLS errors talking to Ollama: shouldn't happen at this stage (HTTP, not HTTPS); if you later switch Ollama to TLS, `reqwest` is configured with `rustls-tls` and uses its own CA store.
- Audit log hash chain inconsistency under concurrent load: this is the test case. Implementation must serialize hash construction via the mutex described in §8.2.

---

## 9. Phase 5 — OpenClaw LXC

**Goal:** OpenClaw running as a systemd service in LXC 201. Configured to use Guardian's LLM endpoint as its only model provider. AppArmor and seccomp profiles applied. Egress firewall on the LXC's veth restricts traffic to 10.0.1.1 only. OpenClaw can answer a basic prompt using the local LLM.

### 9.1 IaC: Terraform

LXC 201: unprivileged, 4 cores, 6144 MB memory, 32 GB rootfs. Single network interface eth0 on vmbr1, IP 10.0.1.10/24, gw 10.0.1.1, DNS 10.0.1.1. Features: `nesting = 1`, `keyctl = 0`. Start order: depends on LXC 200 (Terraform `depends_on`).

### 9.2 AppArmor profile

`ansible/roles/apparmor-openclaw/files/lxc-openclaw` (deployed to `/etc/apparmor.d/lxc/lxc-openclaw` on the host):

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

### 9.3 Seccomp profile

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

### 9.4 LXC config additions

Ansible role `openclaw-lxc` appends to `/etc/pve/lxc/201.conf`:

```
lxc.apparmor.profile: lxc-openclaw
lxc.seccomp.profile: /var/lib/lxc/openclaw.seccomp
```

Then `pct stop 201 && pct start 201`. Verifies `aa-status` shows the profile applied.

### 9.5 Host-side egress firewall for OpenClaw

`ansible/roles/nftables/files/zerotrust-host.nft` extended:

```nft
table inet zerotrust {
    # ... existing chains from Phase 2 ...

    chain openclaw_egress {
        type filter hook forward priority -100; policy drop;

        # OpenClaw → Guardian on allowed ports only
        iifname "veth201i0" oifname "vmbr1" ip daddr 10.0.1.1 \
            tcp dport { 4000, 8080, 53 } accept
        iifname "veth201i0" oifname "vmbr1" ip daddr 10.0.1.1 \
            udp dport 53 accept

        # Established return traffic
        iifname "vmbr1" oifname "veth201i0" ct state established,related accept

        # Everything else from OpenClaw → drop with logging
        iifname "veth201i0" log prefix "openclaw-blocked: " level info \
            limit rate 10/minute drop
    }
}
```

Priority `-100` runs before the default forward chain (priority 0). `oifname "vmbr1"` constrains: even if OpenClaw spoofed a MAC, no L2 path reaches vmbr0.

The `veth201i0` name is Proxmox's default for LXC 201's first interface; it's stable across container restarts but version-dependent. Parameterize via Ansible variable; verify with `pct config 201 | grep net0` after container creation.

### 9.6 OpenClaw install — `ansible/roles/openclaw/`

1. Install Node.js 20.x from NodeSource (or pinned Debian backport; pin with `apt-mark hold`).
2. Enable corepack and install pnpm: `corepack enable && corepack prepare pnpm@latest --activate`.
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

   Channels and skills are empty in Phase 5. Model name doesn't yet use `local/` and `frontier/` prefixes — classifier comes in Phase 7, and this template is updated then.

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

### 9.7 Verifications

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
  - `curl http://10.0.2.10:11434/v1/models` → no route. **Critical** — verifies OpenClaw cannot bypass Guardian to talk to Ollama directly.
  - `curl https://github.com` → fails (`:8080` not listening yet; expected).
- `systemctl --quiet is-active openclaw.service` exits 0.
- End-to-end: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Reply with just the word ok"` returns a response from the local model. Confirm via Guardian's audit log (sequence: RequestReceived → UpstreamRequested → UpstreamResponded → ResponseReturned for the qwen2.5 model).

### 9.8 Common failure modes

- OpenClaw refuses to start with HOME or workspace permission errors: `setup` was run as a different user than the service. Re-run as `openclaw`.
- AppArmor denies legitimate writes during startup: switch profile to `complain` mode (`aa-complain lxc-openclaw`), reproduce, run `aa-logprof`, accept suggestions, return to `enforce`. Document profile diff in role's `files/`.
- Seccomp denies an unexpected syscall: `dmesg | grep audit` on host or `journalctl -k` for `audit: type=1326`. Prefer narrowing the denylist over wholesale removal — the io_uring family must remain denied.
- nftables rule doesn't match: `pct config 201 | grep net0` for actual veth name; parameterize via Ansible if different from `veth201i0`.

---

## 10. Phase 6 — Guardian HTTP forward proxy + DNS

**Goal:** Guardian listens on `:8080` (HTTP/HTTPS forward proxy) and `:53` UDP+TCP (DNS). Both apply allow/deny policy with hard-deny on RFC1918, loopback, link-local, CGNAT. Structured 403 responses on deny. OpenClaw can fetch allowed external URLs and resolve allowed hostnames.

### 10.1 New crate dependencies

```toml
hickory-server = "0.24"
hickory-resolver = "0.24"
hickory-proto = "0.24"
ipnet = { version = "2", features = ["serde"] }
http = "1"
```

### 10.2 New modules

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

`src/dns.rs`:

```rust
pub async fn run(state: AppState) -> anyhow::Result<()>;
```

Behavior:

- Listen UDP+TCP on `:53` bound to eth1.
- Receive query, extract qname, strip trailing dot.
- Evaluate `HostPolicy` against the bare hostname.
- On allow: forward via hickory-resolver to 1.1.1.1 and 9.9.9.9 in parallel, first response wins. Inspect response A/AAAA records — if any in `hard_deny_nets`, rewrite to NXDOMAIN.
- On deny: return NXDOMAIN.
- Audit with classification `dns`, capturing qname, qtype, decision, resolved IPs.

`src/api/mod.rs` extended: `main` now uses `tokio::try_join!` over three listeners (LLM endpoint, HTTP proxy, DNS).

### 10.3 Migration `0002_audit_classifications.sql`

No schema change. Documents new event_type and classification values introduced in Phase 6:

```sql
-- This migration adds no schema. It documents valid values introduced in P6.
--
-- event_type ∈ {
--   'request_received', 'upstream_requested', 'upstream_responded',
--   'response_returned', 'error',
--   'policy_evaluated',                    -- Phase 6
--   'dns_query', 'dns_response'            -- Phase 6
-- }
--
-- classification ∈ {
--   NULL,                                  -- Phase 4 only
--   'local_llm',                           -- Ollama
--   'web_proxy_http', 'web_proxy_https',
--   'dns'
-- }
SELECT 1;  -- no-op, satisfies migration runner
```

### 10.4 Policy config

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

`default = "allow"` lets OpenClaw work in v1 without an exhaustive curated allowlist. Tighten over time. The hard-deny networks are not in this file — they're code constants.

### 10.5 IaC

`ansible/roles/guardian/` extended:
- Template `/etc/guardian/policy.toml` from variables.
- Restart Guardian after policy changes (handler).

LXC 200 systemd unit needs `CAP_NET_BIND_SERVICE` for :53:

```ini
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

### 10.6 Required unit tests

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
- `dns::tests` (with local stub upstream):
  - Query for allowed name forwards and returns A record.
  - Query for denied name returns NXDOMAIN.
  - Query for allowed name resolving to RFC1918 returns NXDOMAIN.
  - CNAME chains evaluated against policy at the final A record's IP.

### 10.7 Verifications

From inside LXC 201:

- `curl https://github.com -o /dev/null -s -w '%{http_code}\n'` → 200, audit log captures the call.
- `curl https://shady-domain.tld -o /dev/null -s -w '%{http_code}\n'` → 403, audit shows `policy_evaluated` denial.
- `curl http://192.168.1.1` → 403 (hard-deny range, even with no policy entry).
- `dig github.com @10.0.1.1` returns valid A records.
- `dig shady-domain.tld @10.0.1.1` returns NXDOMAIN.
- `dig router.lan @10.0.1.1` (or your local TLD) returns NXDOMAIN; verify with tcpdump on Guardian that no upstream query was made for `.lan`.
- Audit log shows expected event sequences.
- `ss -tulnp` inside LXC 200 shows listeners on `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53` (TCP+UDP).
- End-to-end with web access: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Fetch the title of the github.com homepage"` returns a response containing the actual title.

### 10.8 Common failure modes

- Guardian can't bind :53: missing `CAP_NET_BIND_SERVICE`. The hardened unit drops all caps; you have to add this one back.
- DNS queries hang inside OpenClaw: `/etc/resolv.conf` not pointing at 10.0.1.1, or container created before vmbr1 was up.
- `curl https://...` fails with TLS errors: almost always a policy issue, not TLS. Guardian doesn't terminate TLS; check Guardian logs for the policy decision.
- CGNAT range blocks legitimate Tailscale: don't run Tailscale inside OpenClaw. The user's phone reaches Guardian's webhook over Tailscale via `eth0`, not eth1; OpenClaw can't see eth0.

---

## 11. Phase 7 — Frontier API gating + ntfy + approval flow

**Goal:** Guardian classifies LLM requests by model-name prefix. Local requests pass through. Frontier requests are held, summarized, pushed to self-hosted ntfy with approve/deny URLs, blocked until user response (up to 12h). On approve: junk key swapped for real upstream API key, request forwarded with `stream: false`, response buffered, second approval prompted. On final approve: returned to OpenClaw. Recovers across Guardian restarts.

### 11.1 ntfy LXC (LXC 203)

`terraform/containers.tf` extended:
- Unprivileged, 1 core, 512 MB memory, 8 GB rootfs.
- Single network interface eth0 on vmbr1, IP 10.0.1.20/24, gw 10.0.1.1.

Phone reachability via Tailscale on the Proxmox host, not via a separate LAN interface on LXC 203. This keeps LXC 203 simple while still being phone-reachable.

`ansible/playbooks/ntfy.yml` + `roles/ntfy/`:

1. Install ntfy from official Debian repo, pinned version.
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

   Credentials in ansible-vault.

4. Enable `ntfy.service`.

`ansible/roles/tailscale-host/`:
- Install Tailscale on the Proxmox host.
- Bring up `tailscale0`. Auth key from ansible-vault.
- Advertise route `10.0.1.20/32` (only ntfy is exposed; Guardian's webhook is also reached via Tailscale but on Guardian's eth0, so the host's tailscale0 doesn't need to advertise it — Guardian itself joins the tailnet via its own MagicDNS hostname).

Tailscale ACL configuration is operator-managed in the Tailscale admin console; documented in the runbook.

**Verifications:**

- From host: `curl -u guardian:<pass> -d "test" http://10.0.1.20/claw-approval` returns ntfy ack.
- From phone (Tailscale connected): same `curl` works against `http://10.0.1.20/claw-approval`.
- `pct exec 201 -- curl http://10.0.1.20` → no route. **Critical** — the nftables rule from Phase 5 only allows OpenClaw → 10.0.1.1, blocking 10.0.1.20.

### 11.2 Guardian — new modules

New crate dependencies:

```toml
hmac = "0.12"
url = { version = "2", features = ["serde"] }
async-trait = "0.1"
dashmap = "6"
tokio-rustls = "0.26"
rustls-pemfile = "2"
```

`src/classifier.rs`:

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

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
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

Rules: model field is slash-separated. First segment `local` or `frontier`. For `local`, second segment is model id (no nested slashes — Ollama tags use `:`). For `frontier`, second segment is provider, remainder is upstream model name. Examples:

- `local/qwen2.5:72b-instruct-q4_K_M` → `Local { Ollama, "qwen2.5:72b-instruct-q4_K_M" }`
- `frontier/anthropic/claude-sonnet-4-5` → `Frontier { Anthropic, "claude-sonnet-4-5" }`
- `qwen2.5:72b` (no prefix) → `MissingPrefix` error → 400.

`src/approval/mod.rs`:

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
    waiters: Arc<DashMap<Uuid, oneshot::Sender<ApprovalEvent>>>,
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

    /// Persist pending approval, push notification. Returns request_id.
    /// Idempotent on (content_hash, recent window): if a pending row with
    /// the same content_hash exists within `idempotency_window_secs`,
    /// returns the existing request_id.
    pub async fn submit_request(
        &self,
        provider: FrontierProvider,
        model: &str,
        body: &[u8],
        summary: ApprovalSummary,
    ) -> anyhow::Result<Uuid>;

    /// Block until decision/expiry. Caller holds the HTTP connection.
    pub async fn await_request_decision(
        &self,
        request_id: Uuid,
    ) -> anyhow::Result<ApprovalEvent>;

    pub async fn submit_response(
        &self,
        request_id: Uuid,
        body: &[u8],
        summary: ApprovalSummary,
    ) -> anyhow::Result<()>;

    pub async fn await_response_decision(
        &self,
        request_id: Uuid,
    ) -> anyhow::Result<ApprovalEvent>;

    /// Webhook handlers — invoked from api::approval.
    pub async fn approve_request(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_request(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;
    pub async fn approve_response(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_response(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;

    /// Periodic sweep — flips expired rows, fires Expired to waiters.
    pub async fn sweep_expirations(&self) -> anyhow::Result<()>;

    /// On startup: re-publish pending notifications that predate Guardian's
    /// last seen timestamp. Pre-restart waiters are gone — their connections
    /// died — but pending rows persist; new retries deduplicate via content_hash.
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

`waiters` ties webhook callbacks to in-flight HTTP handlers. Handler inserts a one-shot channel keyed by request_id, then awaits. Webhook handler takes the sender from the map and fires.

Key invariant: every state transition is `UPDATE ... WHERE phase = <expected>`. Zero rows affected → error, no waiter fired. Prevents races.

After Guardian restart, in-flight handlers are gone. Pending rows persist. Incoming retries from OpenClaw match the existing row via dedup (content_hash within window) and attach a fresh waiter. If the user already approved before retry, the row is in `ReqApproved` and the handler proceeds directly to upstream.

`src/approval/notifier.rs`:

```rust
#[async_trait::async_trait]
pub trait Notifier: Send + Sync {
    async fn publish(&self, payload: NotificationPayload) -> anyhow::Result<()>;
}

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
    pub clear: bool,                      // dismiss notif on tap
}

pub struct NtfyNotifier {
    http: reqwest::Client,
    base_url: Url,
    topic: String,
    auth: (String, String),
}
```

ntfy supports HTTP POST as a "view action," enabling one-tap approval. Action URLs point at Guardian's webhook with bearer token in query string (option (a) from design discussion).

`src/api/approval.rs`:

```rust
pub fn routes() -> axum::Router<AppState>;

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

Token validation: constant-time compare against `state.config.approval.webhook_token`. Mismatch → 401 with no information about whether request_id exists. Token is a 32-byte random hex value generated at provision time, stored in `secrets.toml`.

The :9443 listener uses TLS with self-signed cert. Generate at provision time. Distribute CA cert to phone via Tailscale-served URL. Phone's HTTPS client trusts the cert. Acceptable since trust path is the operator's tailnet.

`src/api/llm.rs` — extended for Phase 7:

```rust
async fn chat_completions(
    State(state): State<AppState>,
    Extension(request_id): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let client = state.auth.validate(&headers)?;
    let req: ChatCompletionRequest = serde_json::from_slice(&body)?;
    let route = classify(&req.model)?;

    match route {
        LlmRoute::Local { backend: LocalBackend::Ollama, model } => {
            forward_to_ollama(&state, request_id, &model, body).await
        }
        LlmRoute::Frontier { provider, model } => {
            handle_frontier(&state, request_id, provider, &model, body).await
        }
    }
}

async fn handle_frontier(
    state: &AppState,
    request_id: Uuid,
    provider: FrontierProvider,
    model: &str,
    body: Bytes,
) -> Result<Response, ApiError> {
    // 1. Force stream: false in request body.
    let body = rewrite_stream_false(&body)?;

    // 2. Build user-facing summary.
    let summary = build_approval_summary(&body, provider, model)?;

    // 3. Submit pending approval (dedup-aware).
    let req_id = state.approval.submit_request(
        provider, model, &body, summary
    ).await?;

    // 4. Block until decision or 12h timeout.
    match state.approval.await_request_decision(req_id).await? {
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
    let upstream_resp = state.llm
        .frontier_for(provider)
        .chat_completions(model, &body)
        .await?;
    let upstream_body = upstream_resp.bytes().await?;

    // 6. Submit response approval.
    let resp_summary = build_response_summary(&upstream_body, provider)?;
    state.approval.submit_response(req_id, &upstream_body, resp_summary).await?;

    // 7. Block again.
    match state.approval.await_response_decision(req_id).await? {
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

- `rewrite_stream_false(body: &[u8]) -> Result<Bytes, ApiError>`: parse JSON, set `"stream": false` (insert if missing), reserialize. Preserves all other fields verbatim. Tests must include cases where stream is true, false, missing, or non-boolean (return error).
- `build_approval_summary(body, provider, model) -> ApprovalSummary`: extract `messages`, count entries, find last role=user message (truncate content to 500 chars), find first role=system message (truncate to 200 chars). Token estimate: byte length / 4.
- `deny_request_response(req_id, message)`: return 403 with body `{"error":{"type":"guardian_request_denied_by_user","message":"...","request_id":"..."}}`.
- `synthetic_denial_response(req_id, message, provider)`: return 200 with OpenAI-format chat completion whose assistant message is `"Response denied by user. Note: <message or empty>"`. `id` is `"claw-denied-<req_id>"`, `usage` is all zeros, `finish_reason` is `"stop"`.
- `timeout_response(req_id)`: 408 Request Timeout with structured body. OpenClaw retries are dedup'd within `idempotency_window_secs`; beyond window, retry creates fresh approval.

`src/llm/frontier/` — upstream clients:

```rust
pub trait FrontierClient: Send + Sync {
    async fn chat_completions(&self, model: &str, body: &[u8])
        -> reqwest::Result<reqwest::Response>;
}

pub struct AnthropicClient {
    http: reqwest::Client,
    api_key: SecretString,
    base_url: Url,                // https://api.anthropic.com
    api_version: String,          // "2023-06-01"
}

pub struct OpenAiClient { /* analogous */ }
```

Anthropic's API path is `/v1/messages`, not `/v1/chat/completions`. The Anthropic client translates the OpenAI-compat request body Guardian receives into Anthropic's format (system prompt as top-level field, etc.) and translates the response back. This is the only place Guardian transforms content. Document the transformation in `src/llm/frontier/anthropic.rs` with examples. Tests must cover the round-trip.

OpenAI is OpenAI-compat by definition; `OpenAiClient` is mostly pass-through with API key swapped in.

### 11.3 Migration `0003_approvals.sql`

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

`request_body` is the already-rewritten (stream:false) bytes that will be sent upstream. The user approves what gets sent. `response_body` stores the full buffered response.

### 11.4 Config additions

`/etc/guardian/config.toml`:

```toml
[approval]
webhook_listen = "0.0.0.0:9443"
webhook_base_url = "https://guardian.<your-tailnet>.ts.net:9443"
tls_cert_path = "/etc/guardian/webhook-cert.pem"
tls_key_path  = "/etc/guardian/webhook-key.pem"
default_timeout_hours = 12
idempotency_window_secs = 60
sweep_interval_secs = 60

[approval.ntfy]
base_url = "http://10.0.1.20"
topic = "claw-approval"
auth_user = "guardian"
priority_request = 4
priority_response = 3
```

`/etc/guardian/secrets.toml`:

```toml
[clients.keys]
"claw-junk-001" = "openclaw"

[approval]
webhook_token = "<32-byte hex>"

[approval.ntfy]
auth_password = "<from ansible-vault>"

[upstream.frontier.anthropic]
api_key = "sk-ant-..."

[upstream.frontier.openai]
api_key = "sk-..."
```

### 11.5 IaC

`ansible/roles/guardian/`:
- Generate webhook TLS cert+key on first apply (idempotent, skip if exists). Use openssl with appropriate SAN.
- Generate webhook token on first apply, store in ansible-vault, template into secrets.toml.
- Drop CA cert at path served by Guardian on `:9443` via `/ca` endpoint. Document QR-code phone install in runbook.
- Push updated config and secrets, restart Guardian.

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
            "name": "Anthropic Sonnet (gated)" },
          { "id": "frontier/openai/gpt-4.1",
            "name": "OpenAI GPT-4.1 (gated)" }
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

Default stays local. OpenClaw's `agent` invocation can override per-call.

### 11.6 Required unit tests

- `classifier::tests`: well-formed local/frontier parse correctly; no-prefix returns MissingPrefix; unknown provider returns UnknownProvider; nested slashes in model name handled.
- `approval::tests`: full state machine (submit → approve → ReqApproved, waiter receives RequestApproved); deny with message → ReqDenied; 12h timeout via test clock advance → Expired; concurrent submit_request with same content_hash within window returns same request_id; approve after deny returns error (state machine refuses); restart simulation: insert pending row, drop ApprovalManager, reconstruct, call recover_on_startup, verify ntfy re-publish attempted and pending row queryable.
- `llm::frontier::anthropic::tests`: round-trip transformation (OpenAI input → Anthropic format → mock response → OpenAI output); system prompt extraction; multi-turn message handling.
- `api::approval::tests`: valid token + valid request_id → 200, transitions; invalid token → 401; valid token + unknown request_id → 404; valid token + wrong-phase request_id → 409.
- `api::llm::tests` extended: frontier model name routes to handle_frontier; rewrite_stream_false correctly modifies bodies with stream true, false, missing.
- `notifier::tests` (with wiremock as fake ntfy): publish sends correct POST body, auth header, structured action URLs.

### 11.7 Verifications

End-to-end with a real frontier call:

1. From OpenClaw, invoke agent with model `guardian/frontier/anthropic/claude-sonnet-4-5`. Agent thread blocks.
2. Phone receives ntfy notification: system prompt excerpt, last user message excerpt, model, two action buttons.
3. Tap Approve. Phone sees ack from webhook.
4. Audit log shows: request_received → policy_evaluated (frontier) → approval_request_submitted → approval_request_approved → upstream_requested (anthropic) → upstream_responded.
5. Phone receives second ntfy notification with response excerpt.
6. Tap Approve. OpenClaw's blocked thread receives response and continues.
7. SQLite `approvals` table: one row in phase `resp_approved` with both bodies stored.

Also verify:

- Deny-request: invoke, deny on phone. OpenClaw receives 403 with structured body. Audit shows approval_request_denied.
- Deny-response: invoke, approve request, deny response. OpenClaw receives synthetic 200 with denial text. Verify agent reasons appropriately.
- Timeout: set `default_timeout_hours = 0.01` (36s) in test config, don't respond. OpenClaw receives 408. SQLite row in phase `expired`.
- Restart: invoke, get notification, before approving `systemctl restart guardian`. Verify pending row persists with phase `req_pending`. ntfy re-publish on Guardian startup if notification predates restart by >60s. OpenClaw's connection died; fresh retry deduplicates to same row; phone approval resolves new connection.
- Idempotency: invoke same body twice within 60s. Both connections wait on same approval row. Single approve resolves both.
- Wrong token: `curl https://guardian:9443/approve/<id>?token=wrong` → 401.
- ntfy unreachable: `pct stop 203`, invoke. submit_request succeeds (row persisted) but logs publish failure warning. Manual approval via direct webhook still works. Audit shows failed publish (not silent). Bring ntfy back; sweep retries publish.

### 11.8 Common failure modes

- iOS doesn't auto-fire ntfy actions to self-signed HTTPS endpoints: user opens notification, taps action explicitly. Document in runbook. Alternative: terminate webhook TLS via Caddy on host with Let's Encrypt against a public domain pointed at Tailscale — significant scope creep; not implemented in v1.
- Anthropic API version drift: pin `api_version = "2023-06-01"` in config; manually smoke-test before bumping.
- Approval stuck because waiter dropped without DB write: every transition writes DB *first*, then fires waiter. DB write fails → no waiter fire → next sweep catches via expires_at.
- TCP connection dies during long approval wait: empty SSE keepalive comments help if middleboxes are between OpenClaw and Guardian. Direct path is one hop, no middleboxes; rely on TCP keepalive.
- Multiple Guardian processes: don't. SQLite WAL handles concurrent readers; approval state machine assumes single writer. systemd `Type=simple` with `RestartSec=5` doesn't overlap.

---

## 12. Phase 8 — Hardening, observability, restart recovery

**Goal:** Production-grade operational posture.

### 12.1 Log rotation and retention

`ansible/roles/guardian/`:
- `/etc/systemd/journald.conf.d/guardian.conf`:

  ```ini
  [Journal]
  SystemMaxUse=2G
  MaxFileSec=1week
  MaxRetentionSec=90day
  ```

- logrotate for `/var/lib/guardian/audit.jsonl`: weekly, 12 weeks retention, compress, owner guardian. Append-only file requires Guardian to reopen handle on SIGUSR1; implement signal handler in `audit.rs` (`tokio::signal::unix::signal(SignalKind::user_defined1())`).
- Snapshot helper `/usr/local/sbin/guardian-snapshot` (host-side, not container): `pct snapshot 200 pre-update-$(date +%Y%m%d-%H%M)`.

### 12.2 Metrics

`src/metrics.rs`:
- Mount `/metrics` on `metrics_listen` (127.0.0.1:9090).
- Use `metrics` + `metrics-exporter-prometheus`.
- Counters: `guardian_requests_total{classification, route, outcome}`, `guardian_approval_decisions_total{phase, decision}`, `guardian_upstream_errors_total{provider}`.
- Histograms: `guardian_request_duration_seconds{classification}`, `guardian_approval_wait_seconds{phase, decision}`.
- Gauge: `guardian_pending_approvals{phase}`.

### 12.3 Runbooks — `docs/runbooks/`

- **01-update-guardian.md**: build new binary on workstation, snapshot LXC 200, copy binary, reload service, smoke test, rollback procedure.
- **02-rotate-frontier-key.md**: edit ansible-vault, apply guardian role, no service restart needed (Guardian re-reads secrets on SIGHUP — implement in `config.rs`).
- **03-audit-forensics.md**: SQL queries for "what did OpenClaw do in last 24h," "all denied requests," "hash chain integrity check," "approval response times." Include canned queries.
- **04-restart-recovery.md**: kill -9 Guardian during pending approval; observe ntfy re-publish on restart; document expected behavior.
- **05-disaster-recovery.md**: full wipe-and-restore. Steps: snapshot ZFS root pool, destroy four LXCs, `terraform destroy`, reinstall Proxmox if needed, `terraform apply` then `ansible-playbook site.yml`. Restore audit DB from off-host backup if desired. **Note:** the IaC is the source of truth; audit logs and approval history are operational state that's expected to be lost on full wipe. Document this explicitly.
- **06-add-frontier-provider.md**: e.g., adding Google Gemini. File changes, config additions, test additions.

### 12.4 Required unit tests

- `metrics::tests`: counters increment correctly under request flow; histograms record observed durations; metrics endpoint returns Prometheus text format.
- `audit::tests` extended: SIGUSR1 reopens file handle (use temp file, send signal via unix-signal API in test, verify writes go to fresh file).
- `config::tests` extended: SIGHUP reload picks up new secrets without service restart; reload while request in flight doesn't corrupt that request's auth check (uses snapshot of config from request start).

### 12.5 Verifications

- `curl http://127.0.0.1:9090/metrics` from inside LXC 200 returns metrics with expected names.
- `journalctl -u guardian --since '1 hour ago' | wc -l` is bounded under normal load.
- Test rotation in a staging environment: append marker to audit.jsonl, kill -USR1, append second marker, verify markers in different files.
- Disaster recovery rehearsal (do this once before relying on it): `terraform destroy && terraform apply && ansible-playbook site.yml`. System should come up in <30 minutes; only manual step is re-pulling the Ollama model.

### 12.6 Common failure modes

- ZFS snapshot pile-up: per-LXC clones via ZFS. Set retention: keep 3 most recent pre-update snapshots per LXC, delete older. Document in 01-update-guardian.md.
- `/metrics` accidentally exposed: binds 127.0.0.1; nftables doesn't filter loopback inside an LXC. Acceptable since metrics labels carry no secrets — but if you ever add request bodies as labels (don't), this calculus changes.

---

## 13. Phase 9 — Operator workflow consolidation

**Goal:** Repository documentation and entry points sufficient for a future operator (you, in 6 months) to use without the chat history.

### 13.1 README.md

The artifact you are reading. Contains:
- Purpose and threat model (§1).
- Conventions (§2).
- Architecture overview (§4).
- Per-phase summary linking to runbooks.
- Build instructions: how to build Guardian, apply Terraform, apply Ansible.
- Disaster recovery summary linking to full runbook.
- Out-of-scope statement (§14).

### 13.2 justfile

```
build-guardian:
    cd guardian && cargo build --release

test-guardian:
    cd guardian && cargo test
    cd guardian && cargo clippy -- -D warnings

terraform-apply:
    cd terraform && terraform apply

ansible-apply tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/site.yml --tags {{tag}}

deploy-guardian: build-guardian
    just ansible-apply tag=guardian

snapshot-all:
    ssh root@pve 'for id in 200 201 202 203; do pct snapshot $id pre-deploy-$(date +%Y%m%d-%H%M); done'

audit-recent:
    ssh root@pve 'pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db \
      "SELECT seq, ts, event_type, model FROM audit_log ORDER BY seq DESC LIMIT 30;"'

ntfy-test:
    ssh root@pve 'pct exec 200 -- curl -u guardian:$NTFY_PASS \
      -d "test from operator" http://10.0.1.20/claw-approval'

guardian-logs:
    ssh root@pve 'pct exec 200 -- journalctl -u guardian -f'
```

### 13.3 ansible/site.yml

Top-level orchestration, in dependency order:

```yaml
- import_playbook: playbooks/host.yml
- import_playbook: playbooks/guardian.yml
- import_playbook: playbooks/ollama.yml
- import_playbook: playbooks/ntfy.yml
- import_playbook: playbooks/openclaw.yml
```

OpenClaw last because it depends on Guardian's LLM endpoint being responsive at startup.

### 13.4 Verifications

- `just test-guardian` passes from clean checkout.
- `just terraform-apply` from clean checkout (with IaC variables filled) brings up four LXCs.
- `just ansible-apply` configures all to working state.
- `just deploy-guardian` rolls out new Guardian binary.
- README is sufficient for another senior engineer to get to a working build without questions.

---

## 14. Out of scope

This plan does not cover:

- Framework Desktop physical assembly.
- Unifi LAN configuration. Only the boundary policy at the host nftables layer is in scope.
- Proxmox install media creation.
- Existing Tailscale tenant setup. The `tailscale-host` role assumes you have a Tailscale account and auth key.
- Backup strategy beyond Proxmox ZFS snapshots. Off-host backup of `/var/lib/guardian/guardian.db` is recommended but not implemented.
- Secret management beyond ansible-vault + 0400 TOML files. No HashiCorp Vault, no SOPS.
- HMAC-signed webhook URLs (option (b) from design discussion was not selected).
- TLS termination via public CA (Caddy + Let's Encrypt). The webhook uses self-signed TLS over Tailscale.
- Streaming frontier responses. By design, frontier requests are forced to `stream: false` to enable response approval.
- Sandbox-escape testing. Required, but tracked separately and does not require this plan's context.
- Multi-host operation. This is a single-host system.
- Multi-user operation. Single operator, single OpenClaw instance.

## 15. Future iterations

Worth knowing where these slot in, not implementing in v1:

- **HMAC-signed webhook URLs**: easy add; URL routing unchanged; replace token query param with HMAC over (request_id || expires_at), validated in `api::approval`.
- **Log shipping**: useful only beyond a single host. Slot: replace `tracing_journald` with a network sink.
- **Metric-based alerting**: Prometheus + alertmanager when manual dashboard checking gets old.
- **Rate limiting per client key**: out of scope for one user. Slot: `api::auth::rate_limit` module.
- **Caching of deterministic prompts**: see [LumaDock's discussion](https://lumadock.com/tutorials/openclaw-api-proxy-setup) for the pattern. Useful for cost control if frontier usage grows. Slot: `api::llm::cache` module, keyed by content_hash + model.
- **VFIO/GPU passthrough to a VM** instead of LXC for Ollama: only worth pursuing if a kernel CVE in your threat model becomes specific. ROCm 7.2 + gfx1151 inside a KVM guest is currently uncharted; revisit when ROCm officially supports gfx1151.
- **Approval-with-modification**: user could edit the request before approving (e.g., redact a system prompt). Significant UX work; not v1.

---

## 16. References

- OpenClaw upstream: https://github.com/openclaw/openclaw
- OpenClaw security analysis (FASA / ClawGuard paper): https://arxiv.org/html/2603.12644v1
- LiteLLM ↔ OpenClaw integration (proxy contract pattern): https://docs.litellm.ai/docs/tutorials/openclaw_integration
- ROCm on Strix Halo (gfx1151) practical guide: https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html
- Ollama gfx1151 working configuration: https://github.com/ollama/ollama/issues/14855
- ROCm clock-locking bug on Strix Halo: https://github.com/ROCm/ROCm/issues/5750
- Google's io_uring security writeup: https://www.phoronix.com/news/Google-Restricting-IO_uring
- io_uring Wikipedia entry (60% of Google kCTF exploits in 2022): https://en.wikipedia.org/wiki/Io_uring
- ARMO Curing rootkit (io_uring as security blind spot): https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/
- containerd discussion of removing io_uring from RuntimeDefault: https://github.com/containerd/containerd/issues/9048

---

## 17. Operator quick reference

| Task | Command |
|---|---|
| Build Guardian | `just build-guardian` |
| Run all tests | `just test-guardian` |
| Provision LXCs | `just terraform-apply` |
| Apply config | `just ansible-apply` |
| Deploy new Guardian | `just deploy-guardian` |
| Snapshot all | `just snapshot-all` |
| View recent audit | `just audit-recent` |
| Test ntfy | `just ntfy-test` |
| Tail Guardian logs | `just guardian-logs` |
| Approve via curl (manual fallback) | `curl https://guardian.<tailnet>.ts.net:9443/approve/<id>?token=<token>` |
| Deny via curl with message | `curl -X POST https://guardian.<tailnet>.ts.net:9443/deny/<id>?token=<token> -d '{"message":"..."}' -H 'Content-Type: application/json'` |
| Inspect approval state | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT request_id, phase, model, created_at FROM approvals ORDER BY created_at DESC LIMIT 10;'` |
| Verify hash chain | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;' | <verify each row's prev_hash == previous row's self_hash>` |
