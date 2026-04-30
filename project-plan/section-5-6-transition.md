# Section 5 → Section 6 Transition

Checkpoint between Phase 5 (OpenClaw LXC) and Phase 6 (Guardian forward proxy + DNS).

## What exists at this boundary

**Sandbox host:**
- LXC 200 (Guardian) as established in Phase 4.
- LXC 201 (OpenClaw): unprivileged, 4 cores, 6144 MB RAM, 32 GB rootfs.
  - Single eth0 on `vmbr1`, IP 10.0.1.10/24, gw 10.0.1.1, DNS 10.0.1.1.
  - AppArmor profile `lxc-openclaw` loaded and applied (denies `sys_admin`/`sys_module`/`net_admin`/`net_raw`/`bpf`/`perfmon`/`sys_ptrace`/etc., denies mount/pivot_root/remount, denies writes to `/proc/sys/**` and most of `/sys`).
  - Seccomp profile `/var/lib/lxc/openclaw.seccomp` applied (denylist: io_uring family, keyctl/add_key/request_key, bpf, perf_event_open, ptrace family, userfaultfd, kcmp, module ops, mount/umount2/pivot_root, etc.).
  - LXC config (`/etc/pve/lxc/201.conf`) augmented with `lxc.apparmor.profile: lxc-openclaw` and `lxc.seccomp.profile: /var/lib/lxc/openclaw.seccomp`.
  - Node.js 20.x + pnpm at pinned version (`packageManager` in OpenClaw's package.json).
  - `openclaw` system user (uid 1000), home `/var/lib/openclaw`, OpenClaw cloned to `/opt/openclaw` at pinned tag, `pnpm install --frozen-lockfile` complete, `pnpm openclaw setup` complete.
  - `/var/lib/openclaw/.openclaw/openclaw.json` templated: provider `guardian` pointing at `http://10.0.1.1:4000` with `apiKey: claw-junk-001`. Default model `guardian/qwen2.5:72b-instruct-q4_K_M` (no prefix yet — added in Phase 7a).
  - systemd unit `openclaw.service` running as `openclaw` user with `HTTP_PROXY=http://10.0.1.1:8080`, `HTTPS_PROXY=http://10.0.1.1:8080`, `NO_PROXY=10.0.1.1`, hardened (NoNewPrivileges, ProtectSystem strict, etc.).
- nftables `openclaw_egress` chain (priority -100, policy drop): allows OpenClaw veth → 10.0.1.1 on TCP {4000, 8080, 53} + UDP 53; established return; everything else dropped with rate-limited logging. The host-side veth name was discovered post-creation via `lxc-info`.

**AI host:** Unchanged.

**Listening ports (sandbox):** LXC 200 `10.0.1.1:4000` (LLM endpoint only — `:8080`, `:53`, `:9443` not yet listening).

**Firewall posture:** OpenClaw has zero physical-NIC reach by construction (vmbr1 no uplink). Even if every nftables rule failed, no L2 path to LAN, AI host, or any VLAN. OpenClaw's only successful outbound path is via Guardian on TCP 4000.

## Verification commands

```bash
aa-status | grep lxc-openclaw                                   # profile loaded, container PIDs confined
pct exec 201 -- bash -c 'cat /proc/self/status | grep Seccomp'  # Seccomp: 2

# Denied syscall (io_uring_setup, syscall 425 on x86_64):
pct exec 201 -- python3 -c \
  'import ctypes; libc = ctypes.CDLL("libc.so.6"); print(libc.syscall(425))'   # -1 with EPERM

# Network reachability — OpenClaw can reach Guardian; can't bypass it:
pct exec 201 -- curl -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models    # 200
pct exec 201 -- curl http://192.168.1.1                                                          # no route
pct exec 201 -- curl http://10.10.20.30:443                                                      # no route (CRITICAL)
pct exec 201 -- curl http://10.0.3.10:11434/v1/models                                            # no route (CRITICAL)
pct exec 201 -- curl https://github.com                                                          # fails (:8080 not listening)

systemctl --quiet is-active openclaw.service                    # exit 0

# End-to-end:
pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main \
  -m "Reply with just the word ok"
# Valid response from the local model. Audit log shows
# RequestReceived → UpstreamRequested(ollama-frontend) → UpstreamResponded → ResponseReturned.
```

## Open assumptions for Phase 6

- `:8080` HTTP_PROXY and `:53` DNS env wiring are already in place on OpenClaw — Phase 6 just needs to make Guardian listen on those ports for the wiring to start working.
- `CAP_NET_BIND_SERVICE` will be added to Guardian's systemd unit so it can bind `:53`.
- The hard-deny network list (RFC1918, loopback, link-local, CGNAT, IPv6 ULA/link-local) is a code constant in `policy.rs`, not configurable. Phase 6 must not allow `policy.toml` to override it.
- `/etc/resolv.conf` inside LXC 201 already points at `10.0.1.1` (set via the LXC's DNS field at provision time).
- Hickory crates (`hickory-server`, `hickory-resolver`, `hickory-proto`) are at version `0.24` — Phase 6 adds them. If newer versions are required, verify the resolver's CNAME-chain semantics match the v0.24 behavior the plan assumes.
