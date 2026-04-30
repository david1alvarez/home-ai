# Section 4 → Section 5 Transition

Checkpoint between Phase 4 (Guardian skeleton) and Phase 5 (OpenClaw LXC).

## What exists at this boundary

**Sandbox host (`pve-sandbox`):**
- LXC 200 (Guardian): unprivileged, 4 cores, 4096 MB RAM, 16 GB rootfs.
  - eth0 on `vmbr0` tag 10 (DHCP reservation 10.10.10.20).
  - eth1 on `vmbr0` tag 20, static 10.10.20.20/24, no gateway.
  - eth2 on `vmbr1`, static 10.0.1.1/24, no gateway.
  - `guardian` system user (uid 1000); `/etc/guardian/` (root:guardian 0750) and `/var/lib/guardian/` (guardian:guardian 0700) created.
  - `guardian` binary at `/usr/local/bin/guardian` (mode 0755).
  - Pinned Caddy leaf cert at `/etc/guardian/ollama-frontend-ca.pem` (mode 0644).
  - `/etc/hosts` entry: `10.10.20.30 ollama-frontend.lan`.
  - `/etc/guardian/config.toml` (mode 0640): `llm_listen = "10.0.1.1:4000"`, upstream `https://ollama-frontend.lan:443`, pinned cert, db path, audit log path.
  - `/etc/guardian/secrets.toml` (mode 0400, owner guardian): `clients.keys` with `claw-junk-001 = openclaw`, upstream bearer token from vault.
  - SQLite database at `/var/lib/guardian/guardian.db` with migration `0001_audit.sql` applied (table `audit_log`, indexes on request_id/ts/event_type).
  - JSONL audit mirror at `/var/lib/guardian/audit.jsonl`.
  - systemd unit `guardian.service` enabled and active. Hardened: NoNewPrivileges, ProtectSystem strict, ProtectHome, PrivateTmp, PrivateDevices, ProtectKernelTunables/Modules/ControlGroups, RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX, MemoryDenyWriteExecute, capabilities bounded to none.

**AI host:** Unchanged from end of Phase 3b.

**Containers (sandbox):** LXC 200 only.

**Listening ports (sandbox):** LXC 200 → `10.0.1.1:4000` (LLM endpoint).

**Firewall posture:** Same baseline as Phase 2 plus Caddy/Ollama on AI host. No per-LXC chains for Guardian on the sandbox host — Guardian's ingress (from OpenClaw on `vmbr1`, which doesn't exist yet) and egress (to Caddy via `vmbr0.20`) traverse the `forward` chain's default-drop policy plus any cross-VLAN paths permitted by UniFi rule 2.

## Verification commands

```bash
pct exec 200 -- systemctl --quiet is-active guardian.service    # exit 0
pct exec 200 -- journalctl -u guardian --no-pager -n 50          # clean startup, "migrations applied: 1", no TLS errors

# From the host: end-to-end through Guardian → Caddy → Ollama
curl -s -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models | jq
# Returns Ollama's model list

curl -s -H 'Authorization: Bearer claw-junk-001' \
  -H 'Content-Type: application/json' \
  http://10.0.1.1:4000/v1/chat/completions \
  -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
       "messages":[{"role":"user","content":"reply with just the word ok"}]}'
# Valid OpenAI-format response.

curl http://10.0.1.1:4000/v1/models                              # 401, structured body

# Audit log + hash chain
pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db \
  'SELECT seq, event_type, request_id FROM audit_log ORDER BY seq DESC LIMIT 10;'
pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db \
  'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;'
# Each row N>1 has prev_hash matching row N-1's self_hash.

pct exec 200 -- openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'
# DNS:ollama-frontend.lan, IP:10.10.20.30, IP:10.10.30.30
```

## Open assumptions for Phase 5

- LXC 200 is up and exposing `10.0.1.1:4000`. Phase 5 OpenClaw will configure this as its only model provider.
- Pinned cert validation works end-to-end: Guardian accepts Caddy's leaf because the SAN includes the IP it's connecting to.
- `vmbr1` is the only path between the not-yet-existing OpenClaw LXC and Guardian. OpenClaw's only outbound destinations will be `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53` (the latter two not yet listening — that's expected; OpenClaw's web fetches and DNS queries will fail until Phase 6).
- AppArmor and seccomp tooling (`apparmor_parser`, the LXC seccomp profile path) are present on the sandbox host (installed in Phase 1's common bootstrap).
- Node.js 20.x and pnpm 9.15.0 (or the configured `pnpm_version`) will be installed inside LXC 201 by the `openclaw` role; nothing on the host depends on them.
