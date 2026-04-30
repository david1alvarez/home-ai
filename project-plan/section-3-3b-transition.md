# Section 3 → Section 3b Transition

Checkpoint between Phase 3 (Ollama LXC) and Phase 3b (Caddy front-end LXC).

## What exists at this boundary

**Sandbox host:** Unchanged from end of Phase 2 (bridges + nftables baseline, no LXCs).

**AI host (`pve-ai`):**
- Bridges and host-level nftables baseline as established in Phase 2.
- LXC 302 (Ollama): privileged, 4 cores, 8192 MB RAM, 32 GB rootfs.
  - eth0 on `vmbr1`, IP 10.0.3.10/24, gw 10.0.3.1.
  - eth1 on `vmbr0` tag 40, static 10.10.40.20/24, gw 10.10.40.1, DNS 10.10.40.1.
  - Default route on eth1.
  - GPU passthrough via `lxc.cgroup2.devices.allow` (majors 226, 235) + bind-mounts `/dev/kfd`, `/dev/dri`.
  - ROCm runtime installed inside the container.
  - Ollama running as systemd service, bound to `10.0.3.10:11434`. Override: `OLLAMA_HOST=10.0.3.10:11434`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `HSA_OVERRIDE_GFX_VERSION=11.5.1`.
  - Default model pulled (`qwen2.5:72b-instruct-q4_K_M` or whatever `ollama_default_model` was set to).
- nftables on AI host extended with `ollama_egress` chain (priority -100, policy drop): allows Ollama→10.10.40.1, Ollama→non-RFC1918 via vmbr0.40, established return; drops everything else with rate-limited logging.

**Listening ports (AI host):**
- LXC 302: `10.0.3.10:11434` (Ollama).

**Firewall posture:** Ollama can reach UniFi (10.10.40.1) and the public internet via VLAN 40 only; no LAN reach (UniFi rule 8 + nftables egress chain). No path from any consumer VLAN to Ollama directly.

## Verification commands

From the AI host:

```bash
pct exec 302 -- curl http://10.0.3.10:11434/api/tags         # model list
pct exec 302 -- ss -tlnp | grep 11434                         # only 10.0.3.10:11434
pct exec 302 -- rocm-smi                                      # iGPU present, VRAM allocated when model loaded

pct exec 302 -- curl -X POST http://10.0.3.10:11434/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
       "messages":[{"role":"user","content":"reply with just the word ok"}]}'
# Returns valid OpenAI-format response.

curl http://10.10.40.20:11434                                 # fails or hangs (Ollama not on eth1)
```

From a workstation on VLAN 30:

```bash
curl http://10.0.3.10:11434                                   # no route (host-only bridge)
curl http://10.10.40.20:11434                                 # blocked at UniFi (rule 8)
```

## Open assumptions for Phase 3b

- LXC 302 is up and responsive; Caddy will proxy to `10.0.3.10:11434` over `vmbr1`.
- `vmbr1` on the AI host carries no uplink; the only peers will be Caddy (LXC 304, eth2 = 10.0.3.1) and Ollama (eth0 = 10.0.3.10).
- The Caddy Cloudsmith Debian repo is reachable from the AI host's WAN (for the package install — done via the host's own management interface, not LXC 304).
- ansible-vault contains `vault_caddy_token_guardian` and `vault_caddy_token_homeassistant` (or these will be generated on first apply via `openssl rand -hex 32`).
- The Caddy leaf cert with SANs `DNS:ollama-frontend.lan, IP:10.10.20.30, IP:10.10.30.30` will be generated on first apply with 3-year validity.
