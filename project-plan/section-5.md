# Phase 5 — OpenClaw LXC

**Goal:** OpenClaw running as a systemd service in LXC 201 on the sandbox host. Configured to use Guardian's LLM endpoint as its only model provider. AppArmor and seccomp profiles applied. Egress firewall on the LXC's veth restricts traffic to 10.0.1.1 only. OpenClaw can answer a basic prompt using the local LLM (which transits Guardian → Caddy → Ollama under the hood).

## 10.1 IaC: Terraform (`terraform/sandbox/containers.tf`)

LXC 201: unprivileged, 4 cores, 6144 MB memory, 32 GB rootfs. Single network interface eth0 on `vmbr1`, IP 10.0.1.10/24, gw 10.0.1.1, DNS 10.0.1.1. Features: `nesting = 1`, `keyctl = 0`. Start order: depends on LXC 200 (Terraform `depends_on`).

OpenClaw has zero physical-NIC reach by construction. `vmbr1` is a host-only bridge (see `section-2.md` §7.1) — no uplink — so even if every nftables rule failed, there is no L2 path from this LXC to any LAN, the AI host, or any VLAN.

## 10.2 AppArmor profile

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

## 10.3 Seccomp profile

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

## 10.4 LXC config additions

Ansible role `openclaw-lxc` appends to `/etc/pve/lxc/201.conf`:

```
lxc.apparmor.profile: lxc-openclaw
lxc.seccomp.profile: /var/lib/lxc/openclaw.seccomp
```

Then `pct stop 201 && pct start 201`. Verifies `aa-status` shows the profile applied.

## 10.5 Host-side egress firewall for OpenClaw

`ansible/roles/nftables-sandbox/files/zerotrust-host.nft` extended:

```nft
table inet zerotrust {
    # ... existing chains from section-2.md §7.3 ...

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

## 10.6 OpenClaw install — `ansible/roles/openclaw/`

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

   Channels and skills are empty in Phase 5. Model name doesn't yet use `local/` and `frontier/` prefixes — the classifier comes in Phase 7a (see `section-7a.md`), and this template is updated then.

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

## 10.7 Verifications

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

## 10.8 Common failure modes

- OpenClaw refuses to start with HOME or workspace permission errors: `setup` was run as a different user than the service. Re-run as `openclaw`.
- AppArmor denies legitimate writes during startup: switch profile to `complain` mode (`aa-complain lxc-openclaw`), reproduce, run `aa-logprof`, accept suggestions, return to `enforce`. Document profile diff in role's `files/`.
- Seccomp denies an unexpected syscall: `dmesg | grep audit` on host or `journalctl -k` for `audit: type=1326`. Prefer narrowing the denylist over wholesale removal — the io_uring family must remain denied.
- nftables rule doesn't match: `pct config 201 | grep net0` for actual veth name; verify the `openclaw_veth` Ansible fact matches what `bridge link show master vmbr1` reports.
