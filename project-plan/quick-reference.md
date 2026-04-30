# Operator quick reference

| Task | Command |
|---|---|
| Build Guardian | `just build-guardian` |
| Run all tests | `just test-guardian` |
| Provision LXCs (both hosts) | `just terraform-apply` |
| Provision LXCs (sandbox only) | `just terraform-apply-sandbox` |
| Provision LXCs (AI only) | `just terraform-apply-ai` |
| Apply config (both hosts, ordered) | `just ansible-apply` |
| Apply config (AI only) | `just ansible-apply-ai` |
| Apply config (sandbox only) | `just ansible-apply-sandbox` |
| Deploy new Guardian | `just deploy-guardian` |
| Snapshot all | `just snapshot-all` |
| View recent audit (Guardian) | `just audit-recent` |
| View recent access log (Caddy) | `just caddy-access-recent` |
| Test ntfy | `just ntfy-test` |
| Tail Guardian logs | `just guardian-logs` |
| Tail Caddy logs | `just caddy-logs` |
| Tail Ollama logs | `just ollama-logs` |
| Approve via curl (manual fallback) | `curl -X POST https://10.0.1.1:9443/approve/<id>?token=<token> -k` |
| Deny via curl with message | `curl -X POST https://10.0.1.1:9443/deny/<id>?token=<token> -d '{"message":"..."}' -H 'Content-Type: application/json' -k` |
| Inspect approval state | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT request_id, phase, model, created_at FROM approvals ORDER BY created_at DESC LIMIT 10;'` |
| Verify hash chain | `pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;' \| <verify each row's prev_hash == previous row's self_hash>` |
| Rotate Caddy bearer | `docs/runbooks/07-rotate-caddy-bearer.md` |
| Rotate Caddy TLS | `docs/runbooks/08-rotate-caddy-tls.md` |
| Add new trusted consumer | `docs/runbooks/09-add-trusted-consumer.md` |
