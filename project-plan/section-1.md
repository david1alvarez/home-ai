# Phase 1 — Per-host base

**Goal:** Two Proxmox VE 9 hosts on Debian Trixie, with stable hostnames, root SSH key from the operator's workstation, ZFS root pool, NTP synchronization (chrony), kernel-cmdline IOMMU configuration on the AI host, and baseline sysctls applied. Hosts can be reached from the operator's workstation via SSH on their respective management VLAN.

This phase is split across `ansible/roles/sandbox-host-base/` and `ansible/roles/ai-host-base/`. Common tasks live in `ansible/roles/host-base-common/` and are pulled in via `import_role` from each. The AI host additionally installs ROCm via `ansible/roles/rocm/`. The sandbox host additionally installs Tailscale via `ansible/roles/tailscale-host/` (covered in `section-7b.md` since the configuration is meaningful there).

## 6.1 One-time manual steps (not IaC)

Per host:

1. Assemble the machine. On the AI host (Framework Desktop), enter BIOS: enable IOMMU, enable virtualization extensions, disable Secure Boot (ROCm DKMS doesn't sign reliably).
2. Install Proxmox VE 9.x to internal NVMe with ZFS-on-root. Hostname `pve-sandbox` or `pve-ai`. Place each on its respective management VLAN (10 or 40 from [conventions.md](conventions.md)).
3. From workstation, generate SSH key per host (`id_ed25519_pve_sandbox`, `id_ed25519_pve_ai`); install pubkey via the Proxmox web console.
4. Provision an `ansible` service user on each host for `proxmox_pct_remote` — passwordless sudo scoped to `/usr/sbin/pct`, separate SSH key. Verify with `ssh ansible@pve-sandbox sudo /usr/sbin/pct list` returning the LXC list non-interactively. Same for `pve-ai`.
5. SSH in as root on each host. Disable enterprise repo, enable no-subscription repo. Run `apt update && apt full-upgrade`.
6. Initialize the IaC repo on workstation: `git init zerotrust-claw`, commit the directory skeleton from [repo-layout.md](repo-layout.md).

## 6.2 Common host bootstrap — `ansible/roles/host-base-common/`

Tasks the role applies to both hosts:

1. Install packages: `nftables`, `apparmor-utils`, `apparmor-profiles`, `dirmngr`, `gnupg2`, `vim`, `tmux`, `curl`, `iproute2`, `ethtool`, `tcpdump`. Hold the running kernel with `apt-mark hold "proxmox-kernel-$(uname -r)"`. Note: Proxmox renamed kernel packages from `pve-kernel-*` to `proxmox-kernel-*` starting with PVE 8; PVE 9 continues this on Debian Trixie.

2. Confirm `chrony` is installed and active (`systemctl status chrony`). PVE installs and enables it by default; the `section-7c.md` approval state machine assumes correct host time for `expires_at` calculations and the 12-hour timeout. Unprivileged LXCs inherit `CLOCK_REALTIME` from the host, so this is the only place clock sync needs verification.

3. Sysctls (write to `/etc/sysctl.d/10-zerotrust.conf`):

   ```
   # Sandbox host: 1 (required by Tailscale subnet routing — section-7b.md).
   # AI host: 0 (no host-routed cross-bridge traffic, no Tailscale).
   net.ipv4.ip_forward = {{ host_ip_forward }}
   net.ipv6.conf.all.forwarding = 0
   kernel.dmesg_restrict = 1
   ```

   Templated per-host. `host_ip_forward` is `1` for the sandbox host, `0` for the AI host. Inter-bridge isolation is enforced by the nftables `forward` chain (`section-2.md`), not by this sysctl.

   > A previous draft set `kernel.unprivileged_userns_clone = 1`. The Debian downstream patch backing that sysctl is on track to be dropped in Trixie ([debian-kernel #1024186](https://lists.debian.org/debian-kernel/2022/11/msg00258.html)); upstream Linux made unprivileged user namespaces default-on years ago. PVE 9 is on Trixie, so the line is at best a no-op and may emit "unknown key" warnings during `sysctl --system`. Dropped. Verify with `sysctl kernel.unprivileged_userns_clone` after install: missing key is the expected outcome.

4. **Disable bridge netfilter call-iptables.** When Linux's `br_netfilter` module is loaded with `bridge-nf-call-iptables=1`, bridge-internal frames traverse iptables/nftables FORWARD. Combined with `forward` policy `drop` (`section-2.md`), this causes silent drops of L2 traffic that should bypass the kernel filter. Pin off:

   ```
   # /etc/sysctl.d/11-bridge-netfilter.conf
   net.bridge.bridge-nf-call-iptables = 0
   net.bridge.bridge-nf-call-ip6tables = 0
   net.bridge.bridge-nf-call-arptables = 0
   ```

   The `br_netfilter` module is sometimes loaded transitively by Proxmox's network stack; without this pin, an apparently-working ruleset can break later when the module gets loaded. Apply with `sysctl --system` and verify with `sysctl net.bridge.bridge-nf-call-iptables` (returns `0` or "unknown key" if the module isn't loaded — both acceptable).

5. Install the operator's SSH key in `/root/.ssh/authorized_keys`.

## 6.3 Sandbox-host-specific tasks — `ansible/roles/sandbox-host-base/`

Sets `host_ip_forward = 1`. Configures `/etc/network/interfaces` with the bridges and VLAN mgmt sub-interface from `section-2.md` §7.1.

## 6.4 AI-host-specific tasks — `ansible/roles/ai-host-base/`

Sets `host_ip_forward = 0`.

1. Set kernel cmdline via `proxmox-boot-tool`: `amd_iommu=on iommu=pt amdgpu.ppfeaturemask=0xffffffff`. IOMMU on for future flexibility; full power-management feature exposure works around clock-locking bugs documented at [ROCm#5750](https://github.com/ROCm/ROCm/issues/5750).

2. Add ROCm 7.2 apt repository (`https://repo.radeon.com/rocm/apt/...`) with its GPG key. Install `rocm-hip-runtime`, `rocm-smi-lib`, `amdgpu-dkms`. AMD's official support matrix doesn't list `gfx1151`, but ROCm 7.2 detects it correctly per [tinycomputers.io's writeup](https://tinycomputers.io/posts/upgrading-rocm-7.0-to-7.2-on-amd-strix-halo-gfx1151.html).

3. Configure `/etc/network/interfaces` with the bridges and VLAN mgmt sub-interface from `section-2.md` §7.2.

## 6.5 Verifications

- `ssh root@pve-sandbox uname -a` and `ssh root@pve-ai uname -a` both return Debian Trixie kernel versions.
- `pveversion` on each returns 9.x.
- `zpool status` on each returns `ONLINE`.
- `sysctl net.ipv4.ip_forward` returns `1` on sandbox, `0` on AI.
- `sysctl net.bridge.bridge-nf-call-iptables` returns `0` (or reports "unknown key", which is acceptable — the module isn't loaded).
- On AI host: `rocminfo | grep -A2 'Agent 2'` shows `gfx1151`, marketing name `Radeon 8060S Graphics`, ~110 GiB allocatable.
- From workstation: `ansible -i ansible/inventory.yml all -m ping` succeeds for both hosts.

## 6.6 Common failure modes

- ROCm install fails with "kernel headers not found": Proxmox's headers package is `proxmox-headers-$(uname -r)`, not `linux-headers-*`. ROCm DKMS must be told this explicitly (set `KERNELDIR` env or symlink).
- `amdgpu` doesn't load on boot: `dmesg | grep -i amdgpu`, often a firmware blob issue. `apt install --reinstall linux-firmware-amd-graphics` (package name varies; verify at apply time).
- `sysctl --system` warns "unknown key net.bridge.bridge-nf-call-iptables": the `br_netfilter` module isn't loaded, so the sysctl key doesn't exist yet. The line is preserved in `/etc/sysctl.d/` and will take effect if the module ever gets loaded — that's the entire point of pinning it now.
