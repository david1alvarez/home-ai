# Phase 2 — Bridges and host-level firewall

**Goal:** On each host, create the bridges from [conventions.md](conventions.md) and apply the host-level nftables ruleset that enforces inter-bridge isolation. After this phase, no LXCs exist yet; verifications use throwaway test containers.

## 7.0 UniFi precondition recheck

Before applying host-side configuration, verify the UniFi-side rules from [conventions.md](conventions.md) are in place:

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

## 7.1 Sandbox host — `/etc/network/interfaces`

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

## 7.2 AI host — `/etc/network/interfaces`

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

## 7.3 Sandbox host — nftables (`ansible/roles/nftables-sandbox/files/zerotrust-host.nft`)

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

## 7.4 AI host — nftables (`ansible/roles/nftables-ai/files/zerotrust-host.nft`)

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

## 7.5 Verifications (per host)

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
