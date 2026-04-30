# Section 1 → Section 2 Transition

Checkpoint between Phase 1 (Per-host base) and Phase 2 (Bridges and host-level firewall).

## What exists at this boundary

**Hosts:** Both `pve-sandbox` and `pve-ai` running Proxmox VE 9.x on Debian Trixie with ZFS-on-root.

- Common packages installed: `nftables`, `apparmor-utils`, `apparmor-profiles`, `dirmngr`, `gnupg2`, `vim`, `tmux`, `curl`, `iproute2`, `ethtool`, `tcpdump`. Running kernel held with `apt-mark`.
- `chrony` active and synchronized on each host.
- Sysctls applied: `net.ipv4.ip_forward = 1` (sandbox) / `0` (ai); `net.ipv6.conf.all.forwarding = 0`; `kernel.dmesg_restrict = 1`; bridge-netfilter call-iptables disabled.
- Operator SSH pubkey in `/root/.ssh/authorized_keys` on each host.

**AI host extras:**
- Kernel cmdline includes `amd_iommu=on iommu=pt amdgpu.ppfeaturemask=0xffffffff` (set via `proxmox-boot-tool`).
- ROCm 7.2 installed: `rocm-hip-runtime`, `rocm-smi-lib`, `amdgpu-dkms`. `rocminfo` shows `gfx1151` (~110 GiB allocatable).

**Containers:** None.

**Listening ports:** SSH on the host management interfaces only.

**Firewall posture:** Host-level nftables not yet configured. Default policy on all chains is `accept`.

## Verification commands

From the operator workstation:

```bash
ssh root@pve-sandbox uname -a    # Debian Trixie kernel
ssh root@pve-ai uname -a         # Debian Trixie kernel

ssh root@pve-sandbox pveversion  # 9.x
ssh root@pve-ai pveversion       # 9.x

ssh root@pve-sandbox zpool status   # ONLINE
ssh root@pve-ai zpool status        # ONLINE

ssh root@pve-sandbox sysctl net.ipv4.ip_forward                     # 1
ssh root@pve-ai sysctl net.ipv4.ip_forward                          # 0
ssh root@pve-sandbox sysctl net.bridge.bridge-nf-call-iptables      # 0 or "unknown key"

ssh root@pve-ai 'rocminfo | grep -A2 "Agent 2"'   # gfx1151, Radeon 8060S Graphics

ansible -i ansible/inventory.yml all -m ping       # pong from both hosts
```

## Open assumptions for Phase 2

- The Beelink's actual NIC name (e.g., `enp1s0` vs whatever `ip -br link` shows) and the Framework Desktop's NIC name (e.g., `enp2s0`) have been identified and the Ansible templates updated to reference the real names.
- Each host carries exactly one physical NIC, configured as a trunk port on the UniFi side carrying the appropriate VLAN tags (10+20 for sandbox; 20+30+40 for AI).
- ROCm DKMS built cleanly against `proxmox-headers-$(uname -r)` on the AI host. `amdgpu` loads on boot.
- No live LXCs exist yet — Phase 2 will create throwaway test containers for verifications, then destroy them.
