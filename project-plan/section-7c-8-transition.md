# Section 7c → Section 8 Transition

Checkpoint between Phase 7c (Approval state machine + webhook + recovery) and Phase 8 (Hardening, observability, restart recovery).

## What exists at this boundary

**Sandbox host:**
- LXC 200 (Guardian): full approval flow operational.
  - `src/approval/mod.rs` with `ApprovalManager`, `ApprovalPhase` state machine, `CanonicalRequestBody` newtype enforcing canonicalization at one point, dedup on `(content_hash, idempotency_window_secs)`, persistent waiters via `DashMap<Uuid, Vec<oneshot::Sender<ApprovalEvent>>>`.
  - `src/api/approval.rs` mounted on a separate axum router on `10.0.1.1:9443` (TLS): `POST /approve/{request_id}`, `POST /deny/{request_id}`, `POST /approve_response/{request_id}`, `POST /deny_response/{request_id}`, `GET /healthz`, `GET /ca`. Token validated via `subtle::ConstantTimeEq`; mismatch → 401.
  - Self-signed webhook TLS at `/etc/guardian/webhook-{cert,key}.pem`, 10-year validity, SAN `IP:10.0.1.1, DNS:pve-sandbox.<tailnet>.ts.net`.
  - SQLite migration `0003_approvals.sql` applied (table `approvals` with phase/provider/model/content_hash/request_body/response_body/timestamps/notification IDs).
  - `handle_frontier` replaces Phase 7a stub: canonicalize → submit_request → block on receiver (12h timeout) → forward to upstream on approve → submit_response → block on receiver → return upstream body / synthetic denial / 408 timeout.
  - `recover_on_startup` re-publishes pending notifications that predate restart by >60s.
  - `sweep_expirations` runs every 60 seconds, flips expired rows.
  - `/etc/guardian/config.toml` extended with `[approval]` (webhook_listen, webhook_base_url, tls cert/key paths, default_timeout_hours=12, idempotency_window_secs=60, sweep_interval_secs=60).
  - `/etc/guardian/secrets.toml` includes `[approval].webhook_token` (32-byte hex).
- LXC 201 (OpenClaw): `openclaw.json` cleaned up — "DIRECT in 7a" annotations removed; frontier models are now gated end-to-end.

**AI host:** Unchanged.

**Listening ports (sandbox):**
- LXC 200: `:4000` LLM endpoint, `:8080` HTTP proxy, `:53` DNS (UDP+TCP), `:9443` TLS webhook.
- LXC 203: `10.0.1.20:80` ntfy.

**Phone state:** CA cert from `https://10.0.1.1:9443/ca` installed and trusted; `https://10.0.1.1:9443/healthz` succeeds without `-k`.

**Firewall posture:** Unchanged from Phase 7b. The webhook is reachable only from the tailnet via the existing `iifname tailscale0 oifname vmbr1 ip daddr 10.0.1.0/24 accept` forward rule.

## Verification commands

End-to-end with a real frontier call:

1. Invoke OpenClaw with `guardian/frontier/anthropic/claude-sonnet-4-5`. Agent thread blocks.
2. Phone receives ntfy notification with summary + Approve/Deny buttons.
3. Tap Approve → webhook ack.
4. Audit log: `request_received → policy_evaluated(frontier) → approval_request_submitted → approval_request_approved → upstream_requested(anthropic) → upstream_responded`.
5. Phone receives second notification (response approval).
6. Tap Approve → OpenClaw's blocked thread receives response.
7. SQLite `approvals` table: row in phase `resp_approved` with both bodies stored.

Edge cases:

```bash
# Wrong token:
curl -X POST 'https://10.0.1.1:9443/approve/<id>?token=wrong' -k                # 401

# Idempotency: invoke same body twice within 60s; both wait on same row; single approve resolves both.

# Restart: invoke, get notification, `systemctl restart guardian` before approving.
# Pending row persists. ntfy re-publish on startup if older than 60s.

# Canonicalization: two invocations with identical logical body but reordered JSON keys → same content_hash, single approval row.

# Timeout: set default_timeout_hours = 0.01 (36s) in test config, don't respond → OpenClaw receives 408, row in phase `expired`.

# ntfy unreachable: pct stop 203, invoke. submit_request still succeeds; warning logged. Manual webhook approval works. Bring ntfy back; sweep retries publish.
```

## Open assumptions for Phase 8

- All five LXCs (200, 201, 203 on sandbox; 302, 304 on AI) are operational. Phase 8 adds rotation/observability without changing functional behavior.
- `ServerConfig` in `src/config.rs` will gain a `metrics_listen` field (e.g., `127.0.0.1:9090`); the `metrics` and `metrics-exporter-prometheus` crates will be added.
- Guardian will register a SIGUSR1 handler (audit-log rotation reopen) and SIGHUP handler (config reload picking up new secrets without service restart). Reload while a request is in flight uses a snapshot of config from request start to avoid corrupting that request's auth check.
- Caddy reopens log files on `systemctl reload caddy`; logrotate `postrotate` on the AI host invokes that.
- ZFS snapshot retention will be capped at 3 most recent pre-update snapshots per LXC.
- The 9 runbooks in `docs/runbooks/` (01-update-guardian.md through 09-add-trusted-consumer.md) will be authored in this phase.
- DR rehearsal will be performed once before relying on it; phone re-trust of a regenerated webhook CA is a documented manual DR step in v1.
