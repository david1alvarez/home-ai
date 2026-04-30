# Section 2 → Section 3 Transition

Checkpoint between Phase 2 (Bridges and host-level firewall) and Phase 3 (Ollama LXC).

## What exists at this boundary

**Sandbox host (`pve-sandbox`):**
- Bridges: `vmbr0` (VLAN-aware trunk on physical NIC, vids 10 20), `vmbr1` (host-only, no port).
- Mgmt sub-interface: `vmbr0.10` static 10.10.10.1/24, gateway 10.10.10.1.
- nftables `inet zerotrust` table active with three chains: `input` (drops SSH from `vmbr1` and `vmbr0.20`, allows established from `vmbr1`, drops everything else from container bridges), `forward` (policy drop, allows established + tailnet→vmbr1 to 10.0.1.0/24), `output` (policy accept). No per-container chains yet.

**AI host (`pve-ai`):**
- Bridges: `vmbr0` (VLAN-aware trunk, vids 20 30 40), `vmbr1` (host-only).
- Mgmt sub-interface: `vmbr0.40` static 10.10.40.1/24, gateway 10.10.40.1.
- nftables `inet zerotrust` table active: `input` (drops SSH from `vmbr1`, `vmbr0.20`, `vmbr0.30`, allows established, drops other inbound from non-mgmt sources), `forward` (policy drop, only established/related accepted), `output` (policy accept).

**Containers:** None permanent. Throwaway test container 999 (used for verifications) destroyed after Phase 2 completes.

**Listening ports:** SSH on host mgmt interfaces only.

**Firewall posture:** Host-level baseline applied; no per-LXC chains yet. Inter-bridge isolation enforced by `forward` policy `drop`.

## Verification commands

On each host:

```bash
nft list ruleset                    # zerotrust table present, three chains, forward policy drop
ip -br addr                         # vmbr0 up, vmbr1 up, vmbr0.<vlan> mgmt sub-interface up

# Rules survive reboot:
reboot
# wait, then re-run nft list ruleset
```

Throwaway test from sandbox host:

```bash
pct create 999 local:vztmpl/debian-12-standard.tar.zst \
  --hostname test-vmbr1 --memory 256 \
  --net0 name=eth0,bridge=vmbr1,ip=10.0.1.99/24,gw=10.0.1.1 \
  --unprivileged 1
pct start 999
pct exec 999 -- ping -c1 -W2 10.10.10.1   # vmbr1 → mgmt VLAN: should fail
pct exec 999 -- ping -c1 -W2 10.10.20.30  # vmbr1 → AI host Caddy: should fail
pct stop 999 && pct destroy 999
```

Throwaway test from AI host (analogous, dest `10.0.3.99/24` gw `10.0.3.1`):

```bash
pct exec 999 -- ping -c1 -W2 10.10.40.1   # should fail
pct exec 999 -- ping -c1 -W2 10.10.20.20  # should fail
```

## Open assumptions for Phase 3

- The AI host's iGPU (`gfx1151`, Radeon 8060S) is recognized by ROCm and `/dev/kfd` and `/dev/dri/renderD128` exist on the host.
- The major numbers for `kfd` and `drm` on the AI host are 235 and 226 respectively; if `ls -l /dev/kfd /dev/dri/renderD128` shows different majors, the Phase 3 LXC config must be adjusted.
- `vmbr1` on the AI host is host-only (no uplink). Caddy ↔ Ollama traffic will be L2 within `vmbr1`.
- VLAN 40 firewall rule 7 at UniFi permits Ollama → WAN; rule 8 drops VLAN 40 → RFC1918.
- Outbound WAN bandwidth is sufficient to pull a ~40 GB model on first-time `ollama pull`.
