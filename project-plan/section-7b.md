# Phase 7b — ntfy + Tailscale + notifier trait

**Goal:** Self-hosted ntfy reachable from the operator's phone via Tailscale subnet routing. Guardian's `Notifier` trait and ntfy implementation exist, but no Guardian code consumes them yet. This phase is purely additive infrastructure plus a stub trait — the consumer arrives in 7c.

**Prerequisites:** Phase 7a complete. Operator has a Tailscale account.

Tailscale runs only on the **sandbox host**. The AI host has no Tailscale and no role in the approval flow.

## 13.1 ntfy LXC (LXC 203)

`terraform/sandbox/containers.tf` extended:
- Unprivileged, 1 core, 512 MB memory, 8 GB rootfs.
- Single network interface eth0 on `vmbr1`, IP 10.0.1.20/24, gw 10.0.1.1.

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

## 13.2 Tailscale on the sandbox host — `ansible/roles/tailscale-host/`

- Install Tailscale on the sandbox Proxmox host (`pve-sandbox`).
- `tailscale up --authkey {{ vault_tailscale_authkey }} --advertise-routes=10.0.1.0/24 --accept-routes=false --hostname=pve-sandbox`.
- Subnet route covers ntfy at 10.0.1.20 and Guardian's webhook at 10.0.1.1:9443. One advertise covers both.
- Manual step (documented in `docs/runbooks/PHASE_7B_NOTES.md`): approve the subnet route in the Tailscale admin console.

**Why subnet routing requires `ip_forward=1`.** A packet arriving on `tailscale0` destined for `10.0.1.20` (ntfy) or `10.0.1.1` (Guardian's webhook on eth2) is bound for an address that lives on a veth inside another LXC, *not* on a host-owned IP. The host kernel must move that packet from `tailscale0` to `vmbr1` to deliver it — that is forwarding by definition, regardless of the host being directly attached to `vmbr1`. Reference: [Tailscale subnet routers](https://tailscale.com/kb/1019/subnets) explicitly require IP forwarding on Linux subnet routers. This is why `section-1.md` sets `ip_forward=1` on the sandbox host (and `=0` on the AI host, which doesn't need it).

The architecture compensates by enforcing inter-bridge isolation at the nftables `forward` chain (see `section-2.md` §7.3) rather than at the global `ip_forward` sysctl. The chain has `policy drop`; the only relevant accept is `iifname "tailscale0" oifname "vmbr1" ip daddr 10.0.1.0/24 accept`. No tailnet → vmbr0 (LAN), no tailnet → VLAN sub-interfaces, no LXC → LXC across bridges, no LXC → LAN. Verify that `pct exec 201 -- curl http://10.0.1.20` still fails (OpenClaw → ntfy is blocked by the LXC-201 egress rule from `section-5.md` §10.5; the new tailnet accept is interface-scoped to `tailscale0` and doesn't match).

## 13.3 Notifier trait — `src/approval/notifier.rs`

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

Implementation: POST to `{base_url}/{topic}` with the payload as JSON via `Content-Type: application/json`. (ntfy also supports a header-based form where actions go in `X-Actions` and priority in `X-Priority`; the JSON form is cleaner.) Auth via HTTP Basic.

## 13.4 Configuration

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

## 13.5 Required unit tests

- `notifier::tests` (with wiremock as fake ntfy):
  - `publish` sends correct POST body with auth header.
  - Action URLs structured correctly.
  - Server 5xx returns error.
  - Server 401 returns error with auth-failure variant.

## 13.6 Verifications

- From the sandbox host: `curl -u guardian:<pass> -d "test" http://10.0.1.20/claw-approval` returns ntfy ack.
- From phone (Tailscale connected, subnet route approved): same `curl` works against `http://10.0.1.20/claw-approval`. Phone shows the notification (or operator sees it in the subscribed ntfy app).
- From phone: `curl https://10.0.1.1:9443/healthz -k` → reaches a placeholder Guardian endpoint that returns 200 OK (add a stub healthz route in Phase 7b for this verification; it stays in 7c). The `-k` is required because the cert is self-signed; phone trust comes via CA install in 7c.
- **Critical** — `pct exec 201 -- curl http://10.0.1.20` → no route. The `section-5.md` §10.5 nftables rule restricts OpenClaw to destination 10.0.1.1, so 10.0.1.20 is unreachable.
- Smoke test the notifier from inside Guardian: `pct exec 200 -- /usr/local/bin/guardian-test publish-notification --topic claw-approval --message "test from 7b"` (operator helper binary, optional). If the helper isn't worth building, use the curl test above.

## 13.7 Common failure modes

- Phone subnet route doesn't take effect: route not approved in Tailscale admin console. Manual step.
- Tailnet → ntfy/webhook fails despite the subnet route being approved: check `sysctl net.ipv4.ip_forward` returns 1 on the sandbox host (set in `section-1.md`; if it reverted to 0, `/etc/sysctl.d/10-zerotrust.conf` didn't apply), and check `nft list chain inet zerotrust forward` shows the explicit `iifname "tailscale0" oifname "vmbr1"` accept rule. tcpdump on `tailscale0` then `vmbr1` to see where the packet is being dropped.
- ntfy ACL rejects publish: user didn't get admin role on the topic. Re-run `ntfy user add` with `--role admin` and target topic explicitly.

## 13.8 PHASE_7B_NOTES.md

End with `docs/runbooks/PHASE_7B_NOTES.md`. Capture: which Tailscale ACL is in place, whether the IP-forward fallback was needed, and the ntfy topic ACL configuration.
