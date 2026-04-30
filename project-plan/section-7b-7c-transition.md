# Section 7b → Section 7c Transition

Checkpoint between Phase 7b (ntfy + Tailscale + notifier trait) and Phase 7c (Approval state machine + webhook + recovery).

## What exists at this boundary

**Sandbox host:**
- LXC 203 (ntfy): unprivileged, 1 core, 512 MB RAM, 8 GB rootfs. Single eth0 on `vmbr1`, IP 10.0.1.20/24, gw 10.0.1.1.
  - ntfy installed at pinned version. `/etc/ntfy/server.yml` configured: `base-url: http://10.0.1.20`, `listen-http: :80`, `auth-default-access: deny-all`, signup disabled.
  - Topic `claw-approval` configured: `guardian` admin (publisher), `phone` read (subscriber). Credentials from ansible-vault.
  - `ntfy.service` enabled and running.
- Sandbox Proxmox **host** running Tailscale:
  - `tailscale up --authkey ... --advertise-routes=10.0.1.0/24 --accept-routes=false --hostname=pve-sandbox`.
  - Operator has approved the subnet route in the Tailscale admin console.
- LXC 200 (Guardian):
  - `src/approval/notifier.rs` defines `Notifier` trait + `NtfyNotifier` implementation.
  - `Arc<dyn Notifier>` instantiated at startup but no consumer (intentional — consumer arrives in Phase 7c).
  - `/etc/guardian/config.toml` extended with `[approval.ntfy]` (base_url, topic, auth_user, priority_request, priority_response).
  - `/etc/guardian/secrets.toml` extended with `[approval.ntfy].auth_password`.
  - Stub `/healthz` route on `:9443` (added so Phase 7b can verify webhook reachability via Tailscale before the full webhook lands in 7c).

**AI host:** Unchanged.

**Listening ports (sandbox):**
- LXC 200: `:4000`, `:8080`, `:53` (TCP+UDP), and stub `:9443` (TLS, healthz only).
- LXC 203: `10.0.1.20:80` (ntfy).

**Firewall posture:**
- Unchanged from Phase 6 plus the new tailnet→vmbr1 forward rule from Phase 2 (`iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept`) is now functional with Tailscale up on the host.
- OpenClaw still cannot reach 10.0.1.20 (ntfy) — its egress chain only permits 10.0.1.1.
- Phone (Tailscale-connected) reaches ntfy on `http://10.0.1.20/claw-approval` and Guardian's webhook on `https://10.0.1.1:9443/healthz`.

## Verification commands

From sandbox host:

```bash
curl -u guardian:<pass> -d "test" http://10.0.1.20/claw-approval     # ntfy ack
```

From phone (Tailscale connected, subnet route approved):

```bash
curl -u guardian:<pass> -d "phone test" http://10.0.1.20/claw-approval
# Phone shows the notification (or operator sees it in subscribed app).

curl https://10.0.1.1:9443/healthz -k                                 # 200 OK
```

From LXC 201 (must FAIL):

```bash
pct exec 201 -- curl http://10.0.1.20                                  # no route — CRITICAL
```

Sandbox host sanity:

```bash
sysctl net.ipv4.ip_forward                                             # 1
nft list chain inet zerotrust forward | grep tailscale0                # explicit accept rule present
```

## Open assumptions for Phase 7c

- Phone has Tailscale connected and the subnet route active.
- Operator will install Guardian's self-signed CA on the phone (via `https://10.0.1.1:9443/ca` after Phase 7c lands) and enable trust per the device OS's documentation.
- The webhook TLS keypair (`/etc/guardian/webhook-{cert,key}.pem`) will be generated on first apply with 10-year validity and SAN `IP:10.0.1.1, DNS:pve-sandbox.<your-tailnet>.ts.net`.
- The webhook bearer token (`vault_guardian_webhook_token`) will be 32-byte hex generated at provision time, validated via `subtle::ConstantTimeEq`.
- Host clock on sandbox is correct and `chrony` is active — Phase 7c's expires_at, sweep loop, 12-hour timeout, and 60-second idempotency window all depend on it.
- ntfy is reachable from Guardian (LXC 200 → LXC 203 over `vmbr1`). If publish fails, Phase 7c's `submit_request` still succeeds (row persisted) but logs a warning.
- Phone iOS / Android may not auto-fire ntfy POST actions to self-signed HTTPS endpoints; user-tap fallback is acceptable.
