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

**Out of scope:** see [section 17](#17-out-of-scope).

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

The bridges `vmbr1` and `vmbr2` carry no IP on the host itself; gateway IPs (10.0.1.1, 10.0.2.1) live on Guardian's veth interfaces. The host has `net.ipv4.ip_forward=1` because Tailscale subnet routing requires it (§13.2). Inter-bridge isolation is enforced by the nftables `forward` chain — `policy drop`, with explicit accepts only for the tailnet → vmbr1 path. Guardian still bridges `vmbr1` ↔ `vmbr2` traffic only at L7, by accepting on one interface and opening fresh sockets on another. This is a deliberate defense-in-depth concession: the chain (rather than a global sysctl) is the enforcer; getting the chain wrong is the failure mode to verify against.

### 2.4 Service ports

Listening sockets in the system, by container and bind address:

| Container | Bind | Port | Protocol | Service |
|---|---|---|---|---|
| Guardian | 10.0.1.1 | 4000 | TCP | OpenAI-compat LLM endpoint |
| Guardian | 10.0.1.1 | 8080 | TCP | HTTP forward proxy |
| Guardian | 10.0.1.1 | 53 | TCP+UDP | DNS resolver |
| Guardian | 10.0.1.1 | 9443 | TCP (TLS) | Approval webhook (reached via Tailscale subnet route) |
| Guardian | 127.0.0.1 | 9090 | TCP | Prometheus metrics (Phase 8) |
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
4. **Approval webhook** (`:9443`). User-facing only; bound to Guardian's eth1 (10.0.1.1) and reachable from the user's phone via Tailscale subnet routing. The Proxmox host runs `tailscaled` and advertises the `10.0.1.0/24` subnet route to the tailnet. The user's phone joins the tailnet, gets the route, and reaches `https://10.0.1.1:9443` directly. No Tailscale daemon runs inside any LXC. Bearer-token auth (option (a) from design discussion: token in URL query). Webhook URLs are tapped from ntfy notifications on the user's phone.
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

## 5. Phase 0 — Bootstrap (operator-driven, pre-handoff)

**Goal:** A workstation with all required tools installed; an initialized git repository with the §3 directory skeleton populated; provider authentication configured; ansible-vault password set up. Performed by the operator manually before handing any phase off to Claude Code.

This phase exists because Claude Code's first session shouldn't be 11 `mkdir` calls and a `git init` — context is wasted on rote work. The operator does it once.

### 5.1 Workstation prerequisites

| Tool | Minimum version | Install method |
|---|---|---|
| Terraform | 1.6 | from terraform.io binary release |
| Ansible | 2.16 | `pipx install ansible-core` |
| just | 1.x | `cargo install just` or distro package |
| Rust toolchain | per `rust-toolchain.toml` | `rustup` |
| jq | 1.6+ | distro package |
| openssl | 3.x | distro package (already present on most) |
| ssh | OpenSSH 8.x+ | distro package |

### 5.2 Repository skeleton

```bash
mkdir -p zerotrust-claw && cd zerotrust-claw
git init
mkdir -p terraform
mkdir -p ansible/{playbooks,roles,group_vars}
mkdir -p ansible/group_vars/all
mkdir -p ansible/roles/{host-base,nftables,apparmor-openclaw,seccomp-openclaw,tailscale-host,rocm,ollama,openclaw-lxc,openclaw,guardian,ntfy}/{tasks,files,templates,handlers,vars,defaults}
mkdir -p guardian/{src,migrations,tests}
mkdir -p guardian/src/{api,llm,llm/frontier,proxy,approval}
mkdir -p docs/runbooks
touch README.md justfile
```

`.gitignore`:

```
*.tfstate
*.tfstate.*
.terraform/
secrets.auto.tfvars
ansible/group_vars/all/vault.yml.dec
target/
node_modules/
```

### 5.3 Ansible inventory and vault

**Connection model.** Ansible runs from the workstation. The Proxmox host (`pve`) is reached over OpenSSH directly. Containers are reached via the [`community.proxmox.proxmox_pct_remote`](https://docs.ansible.com/ansible/latest/collections/community/proxmox/proxmox_pct_remote_connection.html) connection plugin: it paramiko-SSHes to the Proxmox host and runs `pct exec <vmid> -- <cmd>` to execute inside the container. Critically, no SSH server runs inside any LXC — important for OpenClaw (red tier), where minimizing in-container surface area is the point.

The plugin uses paramiko, which doesn't support persistent SSH connections, so per-task latency is ~1–2s higher than `ansible_connection=ssh` with ControlMaster. For one-off provisioning runs this is acceptable; document it in `PHASE_0_NOTES.md` so it's not surprising during long playbook runs. Mitigations: `forks: 8` in ansible.cfg, `gather_facts: false` on plays that don't need them.

**Collection requirements.** Create `ansible/requirements.yml`:

```yaml
collections:
  - name: community.proxmox
    version: ">=1.6.0"
  - name: community.general
    version: ">=10.3.0"
```

Install with `ansible-galaxy collection install -r ansible/requirements.yml`. Document this in `justfile` as a `bootstrap` target.

**Proxmox host: ansible user setup (manual, one-time).** The `proxmox_pct_remote` plugin needs an SSH-reachable user on the Proxmox host with passwordless sudo for `pct`. Run on the host (as root, after Proxmox install):

```bash
useradd -d /opt/ansible-pct -r -m -s /bin/sh ansible
mkdir -p /opt/ansible-pct/.ssh
# Paste the operator's public key (the one Ansible will use):
cat > /opt/ansible-pct/.ssh/authorized_keys <<'EOF'
ssh-ed25519 AAAA... operator@workstation
EOF
chown -R ansible:ansible /opt/ansible-pct/.ssh
chmod 700 /opt/ansible-pct/.ssh
chmod 600 /opt/ansible-pct/.ssh/authorized_keys

# Passwordless sudo, scoped to /usr/sbin/pct only:
echo 'ansible ALL = (root) NOPASSWD: /usr/sbin/pct' \
  > /etc/sudoers.d/ansible_pct
chmod 440 /etc/sudoers.d/ansible_pct
visudo -c -f /etc/sudoers.d/ansible_pct
```

Threat-model note: passwordless sudo for `pct` is broad — it lets the `ansible` user execute arbitrary code in any container. The operator's SSH key into this account is therefore a high-value credential; it should be a hardware-backed key (YubiKey, Secure Enclave) or live only on the operator's workstation. Document key rotation procedure in `docs/runbooks/05-disaster-recovery.md`.

**Inventory.** `ansible/inventory.yml`:

```yaml
all:
  hosts:
    pve:
      ansible_host: <LAN_IP_OF_PROXMOX_HOST>
      ansible_user: root
      ansible_connection: ssh
      ansible_python_interpreter: /usr/bin/python3
  children:
    containers:
      vars:
        ansible_connection: community.proxmox.proxmox_pct_remote
        # The plugin SSHes here, then runs pct exec on the target vmid.
        ansible_host: <LAN_IP_OF_PROXMOX_HOST>
        ansible_user: ansible
        ansible_become: true
        ansible_become_method: sudo
        ansible_become_user: root
        # Disable fact gathering for in-LXC plays where it's not needed;
        # see notes on paramiko slowness in PHASE_0_NOTES.md.
      hosts:
        guardian:
          proxmox_lxc_vmid: 200
        openclaw:
          proxmox_lxc_vmid: 201
        ollama:
          proxmox_lxc_vmid: 202
        ntfy:
          proxmox_lxc_vmid: 203
```

The plugin's exact host-identification parameter (`proxmox_lxc_vmid` here) varies slightly between collection versions — confirm against the version installed by `ansible-galaxy collection list community.proxmox` and the [plugin docs](https://docs.ansible.com/ansible/latest/collections/community/proxmox/proxmox_pct_remote_connection.html). If a parameter rename happens, update inventory and document the discovered name in `PHASE_0_NOTES.md`.


`ansible/group_vars/all.yml` — non-secret constants from §2:

```yaml
network:
  vmbr1: { subnet: "10.0.1.0/24", gateway: "10.0.1.1" }
  vmbr2: { subnet: "10.0.2.0/24", gateway: "10.0.2.1" }
hosts:
  guardian: { id: 200, ip_vmbr1: "10.0.1.1", ip_vmbr2: "10.0.2.1" }
  openclaw: { id: 201, ip_vmbr1: "10.0.1.10" }
  ollama:   { id: 202, ip_vmbr2: "10.0.2.10" }
  ntfy:     { id: 203, ip_vmbr1: "10.0.1.20" }
ports:
  guardian:
    llm: 4000
    proxy: 8080
    dns: 53
    webhook: 9443
ollama_default_model: "qwen2.5:72b-instruct-q4_K_M"
ollama_version: "0.4.7"
openclaw_version: "v0.30.0"
pnpm_version: "9.15.0"
```

Set up `ansible-vault` password file at `~/.ansible-vault-pw-zerotrust`, mode 0400:

```bash
openssl rand -hex 32 > ~/.ansible-vault-pw-zerotrust
chmod 400 ~/.ansible-vault-pw-zerotrust
```

`ansible/ansible.cfg`:

```ini
[defaults]
inventory = ./inventory.yml
host_key_checking = False
vault_password_file = ~/.ansible-vault-pw-zerotrust
roles_path = ./roles
collections_path = ./collections
stdout_callback = yaml

[ssh_connection]
pipelining = True
```

Create the encrypted vault file:

```bash
ansible-vault create ansible/group_vars/all/vault.yml
```

Populate with placeholder keys (operator updates with real values during phase 7):

```yaml
vault_anthropic_api_key: "sk-ant-CHANGEME"
vault_openai_api_key: "sk-CHANGEME"
vault_ntfy_guardian_password: "CHANGEME-32chars-random"
vault_ntfy_phone_password: "CHANGEME-32chars-random"
vault_tailscale_authkey: "tskey-auth-CHANGEME"
```

### 5.4 Terraform provider config

`terraform/providers.tf`:

```hcl
terraform {
  required_version = ">= 1.6"
  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      # Pin to the version you've validated. The bpg/proxmox provider's
      # LXC resource schema changes between minor versions; do NOT use a
      # tilde-pin and let it drift. Last validated against 0.104.x as of
      # April 2026; verify the current version's changelog before bumping.
      version = "0.104.0"
    }
  }
}

provider "proxmox" {
  endpoint = var.pve_endpoint
  api_token = var.pve_api_token
  insecure = true   # internal CA on Proxmox; document if you swap to public CA
  ssh {
    agent = true
    username = "root"
  }
}
```

`terraform/variables.tf` declares the inputs; `terraform/secrets.auto.tfvars` (gitignored) holds the actual values.

### 5.5 Initial commit and verifications

```bash
git add .gitignore README.md justfile ansible/ terraform/ guardian/ docs/
git commit -m "Phase 0: repo skeleton, IaC scaffolding"
```

Verifications:

- `ansible-galaxy collection install -r ansible/requirements.yml` succeeds.
- `ansible-galaxy collection list | grep -E '(community.proxmox|community.general)'` shows both installed at versions matching the requirements file.
- `ansible -i ansible/inventory.yml pve -m ping` returns SUCCESS once Phase 1 completes (skip in Phase 0).
- `ansible -i ansible/inventory.yml containers -m ping` returns SUCCESS once Phase 4/5 has containers running. Skip in Phase 0.
- `cd terraform && terraform init && terraform plan` runs without errors and reports "no changes" — providers initialized, no resources defined yet.
- `ansible-vault view ansible/group_vars/all/vault.yml` returns the placeholder content (with the password file in place).
- Repository tree matches §3.

### 5.6 Operational note

Each subsequent phase, after Claude Code completes it, ends with the operator (or Claude Code as its last task) producing `docs/runbooks/PHASE_N_NOTES.md` summarizing decisions made, deviations from this plan, and any issues encountered. This gives the next session continuity without forcing it to re-derive context from code alone. Brief is fine — a few hundred words.

---

## 6. Phase 1 — Host bring-up

**Goal:** Proxmox 9 installed on the Framework Desktop. ZFS root. ROCm 7.2+ functional from the host with `gfx1151` recognized. Network bridges `vmbr1` and `vmbr2` exist. IaC repository skeleton initialized. No containers yet.

### 6.1 One-time manual steps (not IaC)

1. Assemble Framework Desktop. BIOS: enable IOMMU, enable virtualization extensions, disable Secure Boot (ROCm DKMS doesn't sign reliably).
2. Install Proxmox VE 9.x to internal NVMe with ZFS-on-root. Hostname `pve`. Configure to existing LAN.
3. From workstation, generate SSH key for `root@pve`, install pubkey via the Proxmox web console.
4. Provision the `ansible` service user on the host for `proxmox_pct_remote` (per §5.3 manual setup block) — passwordless sudo scoped to `/usr/sbin/pct`, separate SSH key. Verify with `ssh ansible@pve sudo /usr/sbin/pct list` returning the LXC list non-interactively.
5. SSH in as root. Disable enterprise repo, enable no-subscription repo. Run `apt update && apt full-upgrade`.
6. Initialize the IaC repo on workstation: `git init zerotrust-claw`, commit the directory skeleton from §3.

### 6.2 IaC: `ansible/playbooks/host.yml` and `roles/host-base/`

Tasks the role applies to the host directly:

1. Install packages: `nftables`, `apparmor-utils`, `apparmor-profiles`, `dirmngr`, `gnupg2`. Hold the running kernel with `apt-mark hold "proxmox-kernel-$(uname -r)"` so ROCm DKMS doesn't break on unattended kernel updates. Note: Proxmox renamed kernel packages from `pve-kernel-*` to `proxmox-kernel-*` starting with PVE 8; PVE 9 continues this on Debian Trixie.
2. Add ROCm 7.2 apt repository (`https://repo.radeon.com/rocm/apt/...`) with its GPG key. Install `rocm-hip-runtime`, `rocm-smi-lib`, `amdgpu-dkms`. Note: AMD's official support matrix doesn't list `gfx1151`, but ROCm 7.2 detects it correctly per [tinycomputers.io's writeup](https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html).
3. Set kernel cmdline via `proxmox-boot-tool`: `amd_iommu=on iommu=pt amdgpu.ppfeaturemask=0xffffffff`. IOMMU on for future flexibility; full power-management feature exposure works around clock-locking bugs documented at [ROCm#5750](https://github.com/ROCm/ROCm/issues/5750).
4. Sysctls (write to `/etc/sysctl.d/10-zerotrust.conf`):
   - `net.ipv4.ip_forward = 1` — required by Tailscale subnet routing (§13.2). Inter-bridge isolation is enforced by the nftables `forward` chain (§7.1), not by this sysctl.
   - `net.ipv6.conf.all.forwarding = 0` — no IPv6 forwarding; this build is IPv4-only.
   - `kernel.dmesg_restrict = 1`
   - Note: a previous draft set `kernel.unprivileged_userns_clone = 1`. The Debian downstream patch backing that sysctl is on track to be dropped in Trixie ([debian-kernel #1024186](https://lists.debian.org/debian-kernel/2022/11/msg00258.html)); upstream Linux made unprivileged user namespaces default-on years ago. PVE 9 is on Trixie, so the line is at best a no-op and may emit "unknown key" warnings during `sysctl --system`. Dropped. Verify with `sysctl kernel.unprivileged_userns_clone` after install: missing key is the expected outcome.
5. Confirm `chrony` is installed and active (`systemctl status chrony`). PVE installs and enables it by default; the §14 approval state machine assumes correct host time for `expires_at` calculations and the 12-hour timeout. Unprivileged LXCs inherit `CLOCK_REALTIME` from the host, so this is the only place clock sync needs verification.
6. Create `/etc/network/interfaces.d/zerotrust-bridges`:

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

### 6.3 Verifications

- `pveversion` returns 9.x.
- `rocminfo | grep -A2 'Agent 2'` shows `gfx1151`, marketing name `Radeon 8060S Graphics`, ~110 GiB allocatable.
- `ip link show vmbr1` and `vmbr2` exist and are up.
- `sysctl net.ipv4.ip_forward` returns 1. (Inter-bridge isolation is enforced by the nftables `forward` chain in Phase 2, not by this sysctl.)
- From workstation: `ansible -i ansible/inventory.yml pve -m ping` succeeds.

### 6.4 Common failure modes

- ROCm install fails with "kernel headers not found": Proxmox's headers package is `proxmox-headers-$(uname -r)`, not `linux-headers-*`. ROCm DKMS must be told this explicitly (set `KERNELDIR` env or symlink).
- `amdgpu` doesn't load on boot: `dmesg | grep -i amdgpu`, often a firmware blob issue. `apt install --reinstall linux-firmware-amd-graphics` (package name varies; verify at apply time).

---

## 7. Phase 2 — Network skeleton + nftables policy

**Goal:** Host firewall in place. Forward chain defaults to drop. Two throwaway LXCs prove that L2/L3 isolation works as designed before any real workload is built.

### 7.1 IaC: `ansible/roles/nftables/files/zerotrust-host.nft`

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

        # Established/related: return path for accepted flows.
        ct state established,related accept

        # Tailnet subnet route: phone -> vmbr1 only (covers ntfy at
        # 10.0.1.20 and Guardian's webhook at 10.0.1.1:9443).
        # Explicitly NOT to vmbr2 (Ollama bridge) and NOT to vmbr0 (LAN).
        iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept

        # Everything else dropped by policy. In particular: no LXC<->LXC
        # across bridges (Guardian bridges vmbr1<->vmbr2 only at L7),
        # no LXC -> LAN, no LAN -> LXC, no tailnet -> LAN, no tailnet -> vmbr2.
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

### 7.2 Throwaway verification (manual, not committed)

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

### 7.3 Verifications

- `nft list ruleset` shows the `zerotrust` table with three chains, `forward` policy is `drop`.
- After reboot: `nft list ruleset` still shows the rules.
- The throwaway test above passes.

---

## 8. Phase 3 — Ollama LXC

**Goal:** Standalone privileged LXC at 10.0.2.10 running Ollama with ROCm acceleration on the iGPU. Reachable from the Proxmox host (10.0.2.1) for testing. Not reachable from anywhere else. Privileged status is the deliberate trade — see §8.1 rationale.

### 8.1 IaC: Terraform — `terraform/containers.tf`

LXC 202:
- `unprivileged = false` — see rationale below
- 4 cores, 8192 MB memory, swap 0
- 32 GB rootfs on `local-zfs`
- Network: single interface on vmbr2, IP 10.0.2.10/24, gateway 10.0.2.1
- Features: `nesting = 1`, `keyctl = 0`
- Start at boot

**Why privileged for 202:** The reflexive answer is "always unprivileged," but it doesn't apply uniformly. LXC 202 runs Ollama, which is semi-trusted: it doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Guardian forwards. A compromised Ollama gives the attacker GPU and memory but nothing else: no LAN reach (vmbr2 isolation holds regardless of privileged status), no internet egress (same), no Guardian secrets (different LXC entirely). The unprivileged constraint primarily matters for LXC 201 (OpenClaw), where the prompt-injection surface lives.

The benefit of going privileged for 202 is sidestepping the GID-mapping complexity of `/dev/kfd` and `/dev/dri/renderD128` device passthrough into an unprivileged container. Unprivileged LXC + GPU passthrough requires explicit `lxc.idmap` lines aligning the host's `render` and `video` GIDs with the container's, and getting this wrong silently produces EACCES on `/dev/kfd` open. Privileged LXC just works with cgroup device allow + bind-mount.

Document this trade in `docs/runbooks/05-disaster-recovery.md` so future-you understands why the rule isn't "everything unprivileged."

The Terraform `bpg/proxmox` provider creates the container. Device passthrough (kfd, renderD128) is added by Ansible because the raw `lxc.cgroup2.devices.allow` and `lxc.mount.entry` directives don't fit cleanly in the provider's resource schema.

### 8.2 IaC: Ansible — `roles/ollama/`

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

### 8.3 Verifications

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

### 8.4 Common failure modes

- `kfd` permission denied: cgroup major number wrong. Verify with `ls -l /dev/kfd` on host and adjust the `lxc.cgroup2.devices.allow` entry.
- ROCm reports "no GPU agents found": HSA override missing or wrong value.
- Ollama bound to 0.0.0.0: some versions ignore `OLLAMA_HOST`. Verify with `ss -tlnp | grep 11434` inside the LXC; if bound to 0.0.0.0, file an Ansible task that explicitly patches the systemd unit.

---

## 9. Phase 4 — Guardian skeleton

**Goal:** Guardian binary running in LXC 200. Single function exposed: OpenAI-compat LLM endpoint on `10.0.1.1:4000`, transparently proxying to Ollama at `10.0.2.10:11434`. SQLite-backed audit log with hash-chain integrity. No policy logic, no approvals, no HTTP proxy, no DNS yet.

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

### 9.3 SQLite migration `0001_audit.sql`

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

### 9.4 Config files

`/etc/guardian/config.toml` (mode 0640, root:guardian):

```toml
[server]
llm_listen = "10.0.1.1:4000"
# metrics_listen added in Phase 8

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

### 9.5 IaC: Terraform

LXC 200: unprivileged, 4 cores, 4096 MB memory, 16 GB rootfs, three network interfaces:
- eth0 on vmbr0 (DHCP)
- eth1 on vmbr1, static 10.0.1.1/24
- eth2 on vmbr2, static 10.0.2.1/24

Features: `nesting = 0`, `keyctl = 0`. Start at boot.

### 9.6 IaC: Ansible — `roles/guardian/`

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

8. Enable and start `guardian.service`.

### 9.7 Required unit tests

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

### 9.8 Verifications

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

### 9.9 Common failure modes

- Binary fails to start with permission denied opening the SQLite file: directory ownership wrong. The Ansible role must create directories with explicit chown before installing the binary.
- `tracing_journald` panics: unprivileged LXC missing the journald socket. Proxmox 9 unprivileged LXCs handle this by default, but if it fails, `journalctl --user` from inside the container should work first.
- TLS errors talking to Ollama: shouldn't happen at this stage (HTTP, not HTTPS); if you later switch Ollama to TLS, `reqwest` is configured with `rustls-tls` and uses its own CA store.
- Audit log hash chain inconsistency under concurrent load: this is the test case. Implementation must serialize hash construction via the mutex described in §9.2.

---

## 10. Phase 5 — OpenClaw LXC

**Goal:** OpenClaw running as a systemd service in LXC 201. Configured to use Guardian's LLM endpoint as its only model provider. AppArmor and seccomp profiles applied. Egress firewall on the LXC's veth restricts traffic to 10.0.1.1 only. OpenClaw can answer a basic prompt using the local LLM.

### 10.1 IaC: Terraform

LXC 201: unprivileged, 4 cores, 6144 MB memory, 32 GB rootfs. Single network interface eth0 on vmbr1, IP 10.0.1.10/24, gw 10.0.1.1, DNS 10.0.1.1. Features: `nesting = 1`, `keyctl = 0`. Start order: depends on LXC 200 (Terraform `depends_on`).

### 10.2 AppArmor profile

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

The veth name on the host side is conventionally `veth<vmid>i<ifindex>` but Proxmox's bridge mode and kernel version can vary it (e.g. `tap201i0` in some configurations). Don't hardcode. The Ansible role discovers it post-creation. The two commands below run on the Proxmox host (delegated, since the role normally targets the LXC for in-container work):

```yaml
- name: Resolve host-side veth for LXC 201
  delegate_to: pve
  ansible.builtin.shell: |
    lxc-info -n 201 -i | awk '/^Link:/ {print $2}' | head -n1
  register: openclaw_host_veth
  changed_when: false
  failed_when: openclaw_host_veth.stdout == ""

- name: Set fact for nftables template
  ansible.builtin.set_fact:
    openclaw_veth: "{{ openclaw_host_veth.stdout }}"
```

`openclaw_veth` is then templated into the nftables ruleset where `veth201i0` previously appeared. Verify with `bridge link show master vmbr1` after container start; the host-side veth should appear and match the templated value.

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

   Channels and skills are empty in Phase 5. Model name doesn't yet use `local/` and `frontier/` prefixes — classifier comes in Phase 7a, and this template is updated then.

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
  - `curl http://10.0.2.10:11434/v1/models` → no route. **Critical** — verifies OpenClaw cannot bypass Guardian to talk to Ollama directly.
  - `curl https://github.com` → fails (`:8080` not listening yet; expected).
- `systemctl --quiet is-active openclaw.service` exits 0.
- End-to-end: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Reply with just the word ok"` returns a response from the local model. Confirm via Guardian's audit log (sequence: RequestReceived → UpstreamRequested → UpstreamResponded → ResponseReturned for the qwen2.5 model).

### 10.8 Common failure modes

- OpenClaw refuses to start with HOME or workspace permission errors: `setup` was run as a different user than the service. Re-run as `openclaw`.
- AppArmor denies legitimate writes during startup: switch profile to `complain` mode (`aa-complain lxc-openclaw`), reproduce, run `aa-logprof`, accept suggestions, return to `enforce`. Document profile diff in role's `files/`.
- Seccomp denies an unexpected syscall: `dmesg | grep audit` on host or `journalctl -k` for `audit: type=1326`. Prefer narrowing the denylist over wholesale removal — the io_uring family must remain denied.
- nftables rule doesn't match: `pct config 201 | grep net0` for actual veth name; parameterize via Ansible if different from `veth201i0`.

---

## 11. Phase 6 — Guardian HTTP forward proxy + DNS

**Goal:** Guardian listens on `:8080` (HTTP/HTTPS forward proxy) and `:53` UDP+TCP (DNS). Both apply allow/deny policy with hard-deny on RFC1918, loopback, link-local, CGNAT. Structured 403 responses on deny. OpenClaw can fetch allowed external URLs and resolve allowed hostnames.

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

### 11.3 Migration `0002_audit_classifications.sql`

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

`default = "allow"` lets OpenClaw work in v1 without an exhaustive curated allowlist. Tighten over time. The hard-deny networks are not in this file — they're code constants.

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
- `dig github.com @10.0.1.1` returns valid A records.
- `dig shady-domain.tld @10.0.1.1` returns NXDOMAIN.
- `dig router.lan @10.0.1.1` (or your local TLD) returns NXDOMAIN; verify with tcpdump on Guardian that no upstream query was made for `.lan`.
- Audit log shows expected event sequences.
- `ss -tulnp` inside LXC 200 shows listeners on `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53` (TCP+UDP).
- End-to-end with web access: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Fetch the title of the github.com homepage"` returns a response containing the actual title.

### 11.8 Common failure modes

- Guardian can't bind :53: missing `CAP_NET_BIND_SERVICE`. The hardened unit drops all caps; you have to add this one back.
- DNS queries hang inside OpenClaw: `/etc/resolv.conf` not pointing at 10.0.1.1, or container created before vmbr1 was up.
- `curl https://...` fails with TLS errors: almost always a policy issue, not TLS. Guardian doesn't terminate TLS; check Guardian logs for the policy decision.
- CGNAT range blocks legitimate Tailscale: don't run Tailscale inside any LXC. Tailscale runs on the Proxmox host and advertises `10.0.1.0/24`; the user's phone reaches Guardian's webhook (10.0.1.1:9443 on eth1) and ntfy (10.0.1.20) via that subnet route. OpenClaw has no Tailscale interface and no route off vmbr1 — the host nftables forward chain (§7.1) drops anything not in the explicit tailnet→vmbr1 accept path.

---

## 12. Phase 7a — Classifier + frontier clients (no gating yet)

**Goal:** Guardian routes LLM requests by model-name prefix. `local/*` pass through to Ollama. `frontier/<provider>/*` reach the upstream API directly with the real key — **no approval flow yet**. This is intentional: Phase 7a debugs the upstream client, especially the OpenAI ↔ Anthropic format translator, in isolation from the state-machine complexity that comes in Phase 7c. Don't run Phase 7a in a state where OpenClaw is unsupervised. The goal is a verifiable code path; gating arrives in 7c.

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

### 13.1 ntfy LXC (LXC 203)

`terraform/containers.tf` extended:
- Unprivileged, 1 core, 512 MB memory, 8 GB rootfs.
- Single network interface eth0 on vmbr1, IP 10.0.1.20/24, gw 10.0.1.1.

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

### 13.2 Tailscale on the host — `ansible/roles/tailscale-host/`

- Install Tailscale on the Proxmox host.
- `tailscale up --authkey {{ vault_tailscale_authkey }} --advertise-routes=10.0.1.0/24 --accept-routes=false --hostname=pve`.
- Subnet route covers ntfy at 10.0.1.20 and Guardian's webhook at 10.0.1.1:9443. One advertise covers both.
- Manual step (documented in `docs/runbooks/PHASE_7B_NOTES.md`): approve the subnet route in the Tailscale admin console.

**Why subnet routing requires `ip_forward=1`.** A packet arriving on `tailscale0` destined for `10.0.1.20` (ntfy) or `10.0.1.1` (Guardian's webhook on eth1) is bound for an address that lives on a veth inside another LXC, *not* on a host-owned IP. The host kernel must move that packet from `tailscale0` to `vmbr1` to deliver it — that is forwarding by definition, regardless of the host being directly attached to `vmbr1`. Reference: [Tailscale subnet routers](https://tailscale.com/kb/1019/subnets) explicitly require IP forwarding on Linux subnet routers.

The architecture compensates by enforcing inter-bridge isolation at the nftables `forward` chain (§7.1) rather than at the global `ip_forward` sysctl. The chain has `policy drop`; the only relevant accept is `iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept`. No tailnet → vmbr0 (LAN) accept, no tailnet → vmbr2 (Ollama bridge) accept, no LXC → LXC across bridges, no LXC → LAN. Verify with the §13.6 step that `pct exec 201 -- curl http://10.0.1.20` still fails (OpenClaw → ntfy is blocked by the LXC-201 egress rule from Phase 5; the new tailnet accept is interface-scoped to `tailscale0` and doesn't match).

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

Implementation: POST to `{base_url}/{topic}` with the payload as headers (ntfy's "header-based" API where actions go in `X-Actions` and priority in `X-Priority`) or as a JSON body via the `Content-Type: application/json` form. The JSON form is cleaner; use it. Auth via HTTP Basic.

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

- From the host: `curl -u guardian:<pass> -d "test" http://10.0.1.20/claw-approval` returns ntfy ack.
- From phone (Tailscale connected, subnet route approved): same `curl` works against `http://10.0.1.20/claw-approval`. Phone shows the notification (or operator sees it in the subscribed ntfy app).
- From phone: `curl https://10.0.1.1:9443/healthz -k` → reaches a placeholder Guardian endpoint that returns 200 OK (add a stub healthz route in Phase 7b for this verification; it stays in 7c). The `-k` is required because the cert is self-signed; phone trust comes via CA install in 7c.
- **Critical** — `pct exec 201 -- curl http://10.0.1.20` → no route. The Phase 5 nftables rule restricts OpenClaw to destination 10.0.1.1, so 10.0.1.20 is unreachable.
- Smoke test the notifier from inside Guardian: `pct exec 200 -- /usr/local/bin/guardian-test publish-notification --topic claw-approval --message "test from 7b"` (operator helper binary, optional). If the helper isn't worth building, use the curl test above.

### 13.7 Common failure modes

- Phone subnet route doesn't take effect: route not approved in Tailscale admin console. Manual step.
- Tailnet -> ntfy/webhook fails despite the subnet route being approved: check `sysctl net.ipv4.ip_forward` returns 1 (set in Phase 1; if it reverted to 0, `/etc/sysctl.d/10-zerotrust.conf` didn't apply), and check `nft list chain inet zerotrust forward` shows the explicit `iifname "tailscale0" oifname "vmbr1"` accept rule. tcpdump on `tailscale0` then `vmbr1` to see where the packet is being dropped.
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

**Healthz endpoint:** `/healthz` returns 200 OK with no auth requirement, used by 13.6's verification step. `/ca` serves the CA cert with no auth (it's public anyway).

### 14.5 TLS for the webhook

Self-signed cert generated at provision time. Generation command (in the Ansible role):

```bash
openssl req -x509 -newkey ed25519 -nodes \
  -keyout /etc/guardian/webhook-key.pem \
  -out /etc/guardian/webhook-cert.pem \
  -days 3650 \
  -subj "/CN=guardian-webhook" \
  -addext "subjectAltName=IP:10.0.1.1,DNS:pve.<your-tailnet>.ts.net"
```

CA cert is the same file (self-signed). Distribute to phone:

1. Operator opens `https://10.0.1.1:9443/ca` from phone (Tailscale connected). Browser downloads cert.
2. Install in iOS via Settings → General → VPN & Device Management → install profile, then trust under Settings → General → About → Certificate Trust Settings. Android: Settings → Security → Install from storage → CA certificate.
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

- iOS doesn't auto-fire ntfy actions to self-signed HTTPS endpoints (even after CA install): user opens notification and taps action explicitly. Document in runbook. Alternative (not v1): terminate webhook TLS via Caddy on host with Let's Encrypt against a public domain pointed at Tailscale.
- Anthropic API version drift: pin `api_version = "2023-06-01"`; manually smoke-test before bumping.
- Approval stuck because waiter dropped without DB write: every transition writes DB *first*, then fires waiter. DB write fails → no waiter fire → next sweep catches via `expires_at`.
- TCP connection dies during long approval wait: TCP keepalive on the OpenClaw → Guardian socket. No middleboxes in the direct path.
- Multiple Guardian processes: don't. SQLite WAL handles concurrent readers; approval state machine assumes single writer. systemd `Type=simple` with `RestartSec=5` doesn't overlap.

### 14.12 PHASE_7C_NOTES.md

End with `docs/runbooks/PHASE_7C_NOTES.md`. Capture: webhook token rotation procedure, CA cert install steps that worked on your phone OS version, any state-machine edge cases hit during testing.

---

## 15. Phase 8 — Hardening, observability, restart recovery

**Goal:** Production-grade operational posture.

### 15.1 Log rotation and retention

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
- Histograms: `guardian_request_duration_seconds{classification}`, `guardian_approval_wait_seconds{phase, decision}`.
- Gauge: `guardian_pending_approvals{phase}`.

### 15.3 Runbooks — `docs/runbooks/`

- **01-update-guardian.md**: build new binary on workstation, snapshot LXC 200, copy binary, reload service, smoke test, rollback procedure.
- **02-rotate-frontier-key.md**: edit ansible-vault, apply guardian role, no service restart needed (Guardian re-reads secrets on SIGHUP — implement in `config.rs`).
- **03-audit-forensics.md**: SQL queries for "what did OpenClaw do in last 24h," "all denied requests," "hash chain integrity check," "approval response times." Include canned queries.
- **04-restart-recovery.md**: kill -9 Guardian during pending approval; observe ntfy re-publish on restart; document expected behavior.
- **05-disaster-recovery.md**: full wipe-and-restore. Steps: snapshot ZFS root pool, destroy four LXCs, `terraform destroy`, reinstall Proxmox if needed, `terraform apply` then `ansible-playbook site.yml`. Restore audit DB from off-host backup if desired. **Note:** the IaC is the source of truth; audit logs and approval history are operational state that's expected to be lost on full wipe. Document this explicitly. **Phone re-trust:** `terraform destroy && apply` regenerates LXC 200's filesystem, which means the self-signed webhook TLS keypair is regenerated on first Ansible apply (§14.5). The previously-installed CA cert on the operator's phone no longer matches. After DR: fetch the new CA from `https://10.0.1.1:9443/ca` (Tailscale-connected phone), reinstall, re-trust under iOS Settings → General → About → Certificate Trust Settings (or Android equivalent). A future improvement (out of scope for v1) would be persisting the cert/key in an ansible-vault blob or a host-side bind-mount so re-provisioning preserves the existing keypair; until then, treat phone re-trust as a documented manual DR step.
- **06-add-frontier-provider.md**: e.g., adding Google Gemini. File changes, config additions, test additions.

### 15.4 Required unit tests

- `metrics::tests`: counters increment correctly under request flow; histograms record observed durations; metrics endpoint returns Prometheus text format.
- `audit::tests` extended: SIGUSR1 reopens file handle (use temp file, send signal via unix-signal API in test, verify writes go to fresh file).
- `config::tests` extended: SIGHUP reload picks up new secrets without service restart; reload while request in flight doesn't corrupt that request's auth check (uses snapshot of config from request start).

### 15.5 Verifications

- `curl http://127.0.0.1:9090/metrics` from inside LXC 200 returns metrics with expected names.
- `journalctl -u guardian --since '1 hour ago' | wc -l` is bounded under normal load.
- Test rotation in a staging environment: append marker to audit.jsonl, kill -USR1, append second marker, verify markers in different files.
- Disaster recovery rehearsal (do this once before relying on it): `terraform destroy && terraform apply && ansible-playbook site.yml`. System should come up in <30 minutes; only manual step is re-pulling the Ollama model.

### 15.6 Common failure modes

- ZFS snapshot pile-up: per-LXC clones via ZFS. Set retention: keep 3 most recent pre-update snapshots per LXC, delete older. Document in 01-update-guardian.md.
- `/metrics` accidentally exposed: binds 127.0.0.1; nftables doesn't filter loopback inside an LXC. Acceptable since metrics labels carry no secrets — but if you ever add request bodies as labels (don't), this calculus changes.

---

## 16. Phase 9 — Operator workflow consolidation

**Goal:** Repository documentation and entry points sufficient for a future operator (you, in 6 months) to use without the chat history.

### 16.1 README.md

The artifact you are reading. Contains:
- Purpose and threat model (§1).
- Conventions (§2).
- Architecture overview (§4).
- Per-phase summary linking to runbooks.
- Build instructions: how to build Guardian, apply Terraform, apply Ansible.
- Disaster recovery summary linking to full runbook.
- Out-of-scope statement (§17).

### 16.2 justfile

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

### 16.3 ansible/site.yml

Top-level orchestration, in dependency order:

```yaml
- import_playbook: playbooks/host.yml
- import_playbook: playbooks/guardian.yml
- import_playbook: playbooks/ollama.yml
- import_playbook: playbooks/ntfy.yml
- import_playbook: playbooks/openclaw.yml
```

OpenClaw last because it depends on Guardian's LLM endpoint being responsive at startup.

### 16.4 Verifications

- `just test-guardian` passes from clean checkout.
- `just terraform-apply` from clean checkout (with IaC variables filled) brings up four LXCs.
- `just ansible-apply` configures all to working state.
- `just deploy-guardian` rolls out new Guardian binary.
- README is sufficient for another senior engineer to get to a working build without questions.

---

## 17. Out of scope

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
- DNS-rebinding mitigation across successive CONNECTs to the same hostname. Guardian's DNS resolver rejects RFC1918/loopback/link-local/CGNAT in resolution results (§4.2/§11.2), and the CONNECT proxy resolves once per connection then connects to the resolved address — so any single CONNECT is safe. The unhandled case is an attacker-controlled hostname using TTL=0 records that resolve to a public IP on first lookup, then to an RFC1918 IP on the next. Under the §1 threat model (non-targeted attacker, single OpenClaw instance, no high-value assets on 10.0.0.0/8 reachable from 10.0.1.10), this is a tolerated gap. See §18 for the mitigation slot.

## 18. Future iterations

Worth knowing where these slot in, not implementing in v1:

- **HMAC-signed webhook URLs**: easy add; URL routing unchanged; replace token query param with HMAC over (request_id || expires_at), validated in `api::approval`.
- **Log shipping**: useful only beyond a single host. Slot: replace `tracing_journald` with a network sink.
- **Metric-based alerting**: Prometheus + alertmanager when manual dashboard checking gets old.
- **Rate limiting per client key**: out of scope for one user. Slot: `api::auth::rate_limit` module.
- **Caching of deterministic prompts**: see [LumaDock's discussion](https://lumadock.com/tutorials/openclaw-api-proxy-setup) for the pattern. Useful for cost control if frontier usage grows. Slot: `api::llm::cache` module, keyed by content_hash + model.
- **VFIO/GPU passthrough to a VM** instead of LXC for Ollama: only worth pursuing if a kernel CVE in your threat model becomes specific. ROCm 7.2 + gfx1151 inside a KVM guest is currently uncharted; revisit when ROCm officially supports gfx1151.
- **Approval-with-modification**: user could edit the request before approving (e.g., redact a system prompt). Significant UX work; not v1.
- **DNS-rebinding mitigation**: cache resolved-and-verified IPs for the hostname's TTL (with a minimum TTL floor, e.g. 60s) and reject mid-cache resolution flips. Slot: `proxy::dns::resolved_cache` module storing `(hostname, ip, expires_at)` tuples; CONNECT path consults the cache before re-resolving. Out of scope for v1 under current threat model (§17).

---

## 19. References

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

## 20. Operator quick reference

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
| Approve via curl (manual fallback) | `curl -X POST https://10.0.1.1:9443/approve/<id>?token=<token> -k` |
| Deny via curl with message | `curl -X POST https://10.0.1.1:9443/deny/<id>?token=<token> -d '{"message":"..."}' -H 'Content-Type: application/json' -k` |
| Inspect approval state | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT request_id, phase, model, created_at FROM approvals ORDER BY created_at DESC LIMIT 10;'` |
| Verify hash chain | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;' | <verify each row's prev_hash == previous row's self_hash>` |
