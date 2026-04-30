# Section 8 → Section 9 Transition

Checkpoint between Phase 8 (Hardening, observability, restart recovery) and Phase 9 (Operator workflow consolidation).

## What exists at this boundary

**Sandbox host:**
- LXC 200 (Guardian):
  - `/etc/systemd/journald.conf.d/guardian.conf` capping journal at 2 GB / 1 week files / 90 days retention.
  - logrotate for `/var/lib/guardian/audit.jsonl` weekly, 12 weeks, owner guardian. Guardian reopens handle on SIGUSR1 (handler in `audit.rs`).
  - Metrics endpoint on `127.0.0.1:9090/metrics`. `ServerConfig.metrics_listen` field added. Counters/histograms/gauges per `section-8.md` §15.2 (request totals, approval decisions, upstream errors, TLS handshake errors, auth errors, durations, pending approvals gauge).
  - SIGHUP reload handler in `config.rs` re-reads secrets without restart; in-flight requests use a snapshot from request start.
- `/usr/local/sbin/sandbox-snapshot` helper running `pct snapshot {200,201,203} pre-update-$(date ...)`.

**AI host:**
- `/etc/logrotate.d/caddy` daily, 14 days, owner caddy; `postrotate` runs `systemctl reload caddy`.
- `/etc/systemd/journald.conf.d/ollama.conf` capping ollama journal at 2 GB.
- `/usr/local/sbin/ai-snapshot` helper running `pct snapshot {302,304} pre-update-$(date ...)`.

**`docs/runbooks/`:** 9 runbooks authored — 01-update-guardian, 02-rotate-frontier-key, 03-audit-forensics (canned SQL queries), 04-restart-recovery, 05-disaster-recovery (full wipe-and-restore, AI host first then sandbox, phone re-trust documented), 06-add-frontier-provider, 07-rotate-caddy-bearer, 08-rotate-caddy-tls, 09-add-trusted-consumer.

**Listening ports (sandbox):** Unchanged plus `127.0.0.1:9090` (metrics, loopback only).

**Firewall posture:** Unchanged. Metrics endpoint is loopback-only; nftables doesn't filter loopback inside an LXC.

**ZFS snapshots:** Retention policy in place — keep 3 most recent pre-update per LXC.

**DR rehearsal:** Performed at least once. End-to-end wipe-and-restore came up in <60 minutes; manual steps were the Ollama model pull, Tailscale subnet-route approval, and phone re-trust of the new webhook CA.

## Verification commands

```bash
# Metrics:
pct exec 200 -- curl http://127.0.0.1:9090/metrics                 # Prometheus text format with expected names

# Bounded log volume:
pct exec 200 -- bash -c 'journalctl -u guardian --since "1 hour ago" | wc -l'   # bounded under normal load

# Audit rotation:
pct exec 200 -- bash -c 'echo "marker1" >> /var/lib/guardian/audit.jsonl
                          systemctl kill -s USR1 guardian
                          echo "marker2" >> /var/lib/guardian/audit.jsonl
                          ls -la /var/lib/guardian/'
# marker1 in rotated file, marker2 in new audit.jsonl.

# Snapshot helpers:
ssh root@pve-sandbox /usr/local/sbin/sandbox-snapshot
ssh root@pve-ai /usr/local/sbin/ai-snapshot
```

DR rehearsal (do this once before relying on it):

```bash
# Snapshot ZFS root pools first (out of band).
# Destroy all five LXCs, run terraform destroy in both roots.
# terraform apply in both, then ansible-playbook site.yml.
# Time-to-running is ≤ 60 minutes; manual steps are limited to model pull,
# subnet route approval, phone re-trust.
```

## Open assumptions for Phase 9

- Phase 9 is purely consolidation — no new behavior. It adds the operator-facing entry points (`README.md` at the root of the IaC repo, `justfile`, `ansible/site.yml`, `ansible/inventory.yml`) and verifies that running them from a clean checkout reproduces the entire system without chat-history context.
- The `bpg/proxmox` provider's LXC schema is current (its release notes have been re-checked before pinning a version in `terraform/{sandbox,ai}/providers.tf`).
- The two Terraform roots have separate state files; loss of one doesn't affect the other. Operator backs up state out of band (recommended: encrypted S3-compatible bucket via the `s3` backend).
- `site.yml` runs the playbooks in dependency order: AI host first (so Caddy generates the leaf cert and stages it via `host_vars` slurp), sandbox host second (so Guardian pins the staged cert).
- The README content rolls up §1–§4 (purpose/threat model, conventions, architecture) plus build instructions plus DR summary plus out-of-scope, and is sufficient for a senior engineer to bring up the system without questions.
