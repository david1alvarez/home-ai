# Phase 3 — Ollama LXC (on AI host)

**Goal:** Standalone privileged LXC at `10.0.3.10` on the AI host, running Ollama with ROCm acceleration on the iGPU. Reachable from Caddy at `10.0.3.1`. Outbound internet egress on `eth1` (VLAN 40) for `ollama pull`. Privileged status is the deliberate trade — see §8.1 rationale.

## 8.1 IaC: Terraform (`terraform/ai/containers.tf`)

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

## 8.2 IaC: Ansible — `roles/ollama/`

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

## 8.3 Egress firewall on Ollama (`ansible/roles/nftables-ai/`)

Extends the AI host's nftables ruleset with a per-LXC chain restricting Ollama's outbound:

```nft
table inet zerotrust {
    # ... existing chains from section-2.md §7.4 ...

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

The **vmbr1-side veth** of Ollama is not constrained in this chain — Caddy ↔ Ollama is L2 within the bridge, and the bridge netfilter pin (see `section-1.md` §6.2 step 4) keeps that traffic from traversing the kernel filter at all. The input chain on the AI host (`section-2.md` §7.4) covers any traffic that does reach the host stack from `vmbr1`.

## 8.4 Verifications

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

## 8.5 Common failure modes

- `kfd` permission denied: cgroup major number wrong. Verify with `ls -l /dev/kfd` on host and adjust the `lxc.cgroup2.devices.allow` entry.
- ROCm reports "no GPU agents found": HSA override missing or wrong value.
- Ollama bound to 0.0.0.0 (or to `eth1`): some versions ignore `OLLAMA_HOST`. Verify with `ss -tlnp | grep 11434` inside the LXC; if bound to anything other than `10.0.3.10`, the systemd override didn't take. Check `systemctl cat ollama.service`.
- `ollama pull` hangs: VLAN 40 firewall rule misconfigured at UniFi. Verify with `pct exec 302 -- curl -v https://ollama.com` — should connect.
