# Phase 8 — Hardening, observability, restart recovery

**Goal:** Production-grade operational posture across both hosts.

## 15.1 Log rotation and retention

### Sandbox host (`ansible/roles/guardian/`)

- `/etc/systemd/journald.conf.d/guardian.conf`:

  ```ini
  [Journal]
  SystemMaxUse=2G
  MaxFileSec=1week
  MaxRetentionSec=90day
  ```

- logrotate for `/var/lib/guardian/audit.jsonl`: weekly, 12 weeks retention, compress, owner guardian. Append-only file requires Guardian to reopen handle on SIGUSR1; implement signal handler in `audit.rs` (`tokio::signal::unix::signal(SignalKind::user_defined1())`).

### AI host

- `/etc/logrotate.d/caddy` — daily, 14 days retention, owner caddy. Caddy reopens log files on the systemd unit's `ExecReload` (mapped to `caddy reload --force`); the logrotate `postrotate` invokes `systemctl reload caddy`.
- `/etc/logrotate.d/ollama` — Ollama's own logs go to journald; cap with `SystemMaxUse=2G` in `/etc/systemd/journald.conf.d/ollama.conf`.

### Snapshot helpers per host

- Sandbox: `/usr/local/sbin/sandbox-snapshot` → `pct snapshot {200,201,203} pre-update-$(date +%Y%m%d-%H%M)`.
- AI: `/usr/local/sbin/ai-snapshot` → `pct snapshot {302,304} pre-update-$(date +%Y%m%d-%H%M)`.

## 15.2 Metrics

Config additions in `/etc/guardian/config.toml`:

```toml
[server]
# llm_listen already present from Phase 4
metrics_listen = "127.0.0.1:9090"
```

`ServerConfig` struct in `src/config.rs` gains the new field:

```rust
pub struct ServerConfig {
    pub llm_listen: SocketAddr,
    pub metrics_listen: SocketAddr,    // Phase 8
}
```

Cargo.toml additions:

```toml
metrics = "0.23"
metrics-exporter-prometheus = "0.15"
```

`src/metrics.rs`:
- Mount `/metrics` on `metrics_listen` (127.0.0.1:9090).
- Use `metrics` + `metrics-exporter-prometheus`.
- Counters: `guardian_requests_total{classification, route, outcome}`, `guardian_approval_decisions_total{phase, decision}`, `guardian_upstream_errors_total{provider}`.
- Multi-host-relevant counters:
  - `guardian_upstream_tls_handshake_errors_total{upstream="ollama-frontend"}` — early-warning for cert drift between hosts.
  - `guardian_upstream_auth_errors_total{upstream="ollama-frontend"}` — early-warning for bearer drift between hosts.
- Histograms: `guardian_request_duration_seconds{classification}`, `guardian_approval_wait_seconds{phase, decision}`, `guardian_upstream_request_duration_seconds{upstream}` (Ollama latency now includes a network leg; useful to baseline).
- Gauge: `guardian_pending_approvals{phase}`.

Caddy emits its own access log; for parity, instrument the AI host with `prometheus-node-exporter` on the host (loopback only) and parse Caddy's JSON log into a `vector` or `promtail` sidecar if you later want centralized observability. Out of scope for v1 — see [future-iterations.md](future-iterations.md).

## 15.3 Runbooks — `docs/runbooks/`

- **01-update-guardian.md**: build new binary on workstation, snapshot LXC 200, copy binary, reload service, smoke test, rollback procedure.
- **02-rotate-frontier-key.md**: edit ansible-vault, apply guardian role, no service restart needed (Guardian re-reads secrets on SIGHUP — implement in `config.rs`).
- **03-audit-forensics.md**: SQL queries for "what did OpenClaw do in last 24h," "all denied requests," "hash chain integrity check," "approval response times." Include canned queries.
- **04-restart-recovery.md**: kill -9 Guardian during pending approval; observe ntfy re-publish on restart; document expected behavior.
- **05-disaster-recovery.md**: full wipe-and-restore across both hosts. Steps: snapshot ZFS root pools, destroy all five LXCs, run `terraform destroy` in both roots (`terraform/sandbox/` and `terraform/ai/`), reinstall Proxmox if needed, `terraform apply` in both roots, then `ansible-playbook site.yml`. **Ordering matters:** AI host first (Caddy regenerates leaf cert and stages it via the `host_vars` slurp); sandbox host second (Guardian pins the staged cert). The IaC is the source of truth; audit logs and approval history are operational state that's expected to be lost on full wipe. Document this explicitly. **Phone re-trust:** wipe-and-restore regenerates LXC 200's filesystem, which means the self-signed webhook TLS keypair is regenerated on first Ansible apply (see `section-7c.md` §14.5). The previously-installed CA cert on the operator's phone no longer matches. After DR: fetch the new CA from `https://10.0.1.1:9443/ca` (Tailscale-connected phone), reinstall, re-trust per the device's current OS flow. A future improvement (out of scope for v1) would be persisting the cert/key in an ansible-vault blob or a host-side bind-mount so re-provisioning preserves the existing keypair; until then, treat phone re-trust as a documented manual DR step. Restore audit DB from off-host backup if desired.
- **06-add-frontier-provider.md**: e.g., adding Google Gemini. File changes, config additions, test additions.
- **07-rotate-caddy-bearer.md**: Generate new tokens via `openssl rand -hex 32`. Update vault. Run `roles/caddy` on AI host (Caddy reloads via systemd handler). Run `roles/guardian` on sandbox host (Guardian re-reads secrets on SIGHUP — ensure your `config.rs` reload handler covers `secrets.toml`). End-to-end smoke test: trigger an OpenClaw local-LLM call. Roll back by restoring previous vault commit.
- **08-rotate-caddy-tls.md**: Re-generate cert (`creates: ...` Ansible idiom requires removing the old cert first to force re-creation). Re-stage to Guardian via the `host_vars` slurp pattern. Apply both roles in the standard order (AI first, sandbox second). Verify Guardian accepts new cert in `journalctl -u guardian`. Rollback by reverting both roles in tandem.
- **09-add-trusted-consumer.md**: Generate a token. Add a new vault var. Add a new site block in the Caddyfile template (with its own `bind` and matcher). Apply `roles/caddy`. On the consumer side: install the Caddy leaf cert in their trust store (or distribute via Ansible if it's another managed host). Add UniFi firewall rule for the new client's IP. Verify with the consumer's own client.

## 15.4 Required unit tests

- `metrics::tests`: counters increment correctly under request flow; histograms record observed durations; metrics endpoint returns Prometheus text format.
- `audit::tests` extended: SIGUSR1 reopens file handle (use temp file, send signal via unix-signal API in test, verify writes go to fresh file).
- `config::tests` extended: SIGHUP reload picks up new secrets without service restart; reload while request in flight doesn't corrupt that request's auth check (uses snapshot of config from request start).

## 15.5 Verifications

- `curl http://127.0.0.1:9090/metrics` from inside LXC 200 returns metrics with expected names.
- `journalctl -u guardian --since '1 hour ago' | wc -l` is bounded under normal load.
- Test rotation in a staging environment: append marker to audit.jsonl, kill -USR1, append second marker, verify markers in different files.
- Disaster recovery rehearsal (do this once before relying on it): full wipe-and-restore across both hosts. System should come up in <60 minutes; only manual steps are the Ollama model pull, the Tailscale subnet-route approval, and phone re-trust of the new webhook CA.

## 15.6 Common failure modes

- ZFS snapshot pile-up: per-LXC clones via ZFS. Set retention: keep 3 most recent pre-update snapshots per LXC, delete older. Document in 01-update-guardian.md.
- `/metrics` accidentally exposed: binds 127.0.0.1; nftables doesn't filter loopback inside an LXC. Acceptable since metrics labels carry no secrets — but if you ever add request bodies as labels (don't), this calculus changes.
- DR ordering mistake: someone applies `roles/guardian/` before `roles/caddy/` on a fresh wipe. The guardian role's cert-staging step (see `section-4.md` §9.7 step 5) fails-fast with a clear error pointing to "AI host first." The `site.yml` ordering (see `section-9.md` §16.3) makes this hard to hit accidentally if you use the documented apply commands.
