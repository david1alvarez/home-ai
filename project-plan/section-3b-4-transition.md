# Section 3b → Section 4 Transition

Checkpoint between Phase 3b (Caddy front-end LXC) and Phase 4 (Guardian skeleton).

## What exists at this boundary

**Sandbox host:** Unchanged from end of Phase 2.

**AI host:**
- LXC 302 (Ollama) running as established in Phase 3.
- LXC 304 (Caddy): unprivileged, 1 core, 512 MB RAM, 4 GB rootfs.
  - eth0 on `vmbr0` tag 20, static 10.10.20.30/24, no gateway, no DNS.
  - eth1 on `vmbr0` tag 30, static 10.10.30.30/24, no gateway, no DNS.
  - eth2 on `vmbr1`, static 10.0.3.1/24, no gateway, no DNS.
  - No default route (Caddy never initiates outbound).
  - Caddy 2.x installed from Cloudsmith repo, running as systemd unit with hardening overrides.
  - Self-signed leaf cert at `/etc/caddy/certs/ollama-frontend.pem` with SANs `DNS:ollama-frontend.lan, IP:10.10.20.30, IP:10.10.30.30`. Three-year validity.
  - Caddyfile templated with two `https://` site blocks (10.10.20.30:443 with `@guardian` matcher, 10.10.30.30:443 with `@ha` matcher), bearer-token auth via `header_regexp`, only `/v1/*` paths reverse-proxied to `http://10.0.3.10:11434`. Strips inbound Authorization on upstream hop. Adds `X-Consumer` header.
  - Access log JSON-formatted at `/var/log/caddy/access.log`.
- nftables `caddy_filter` chain added (priority -100, policy drop): inbound 443 on Caddy's veths from VLAN 20 / VLAN 30, outbound to Ollama over `vmbr1`, established return, everything else drops with rate-limited logging.

**Cross-host artifact staged:**
- `ansible/host_vars/pve-sandbox/ollama-frontend-ca.pem` — the public leaf cert from LXC 304, slurped to localhost during the `caddy` role and ready for the `guardian` role to copy into LXC 200.

**Listening ports:**
- AI host: LXC 302 `10.0.3.10:11434`; LXC 304 `10.10.20.30:443`, `10.10.30.30:443`, `127.0.0.1:2019` (Caddy admin).

**Firewall posture:** Caddy reachable on TCP 443 from VLAN 20 (Guardian, once provisioned) and VLAN 30 (Home Assistant, future). UniFi rule 6 blocks VLAN 30 → VLAN 20 endpoints; rule 9 blocks VLAN 10 → AI host directly.

## Verification commands

```bash
ssh root@pve-ai pct exec 304 -- systemctl --quiet is-active caddy   # exit 0

openssl s_client -connect 10.10.20.30:443 -showcerts < /dev/null 2>&1 | grep -E '(subject|CN)'
# CN=ollama-frontend.lan, with SANs IP:10.10.20.30, IP:10.10.30.30

curl -k -H 'Authorization: Bearer wrong' https://10.10.20.30/v1/models      # 401
curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models   # 200, Ollama model list
curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/api/tags    # 403

# Cross-VLAN isolation, from a workstation on VLAN 30:
curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models   # blocked at UniFi
```

Verify the staged cert exists locally:

```bash
ls -l ansible/host_vars/pve-sandbox/ollama-frontend-ca.pem        # mode 0644
openssl x509 -in ansible/host_vars/pve-sandbox/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'
# DNS:ollama-frontend.lan, IP:10.10.20.30, IP:10.10.30.30
```

## Open assumptions for Phase 4

- The staged Caddy leaf cert at `ansible/host_vars/pve-sandbox/ollama-frontend-ca.pem` will be byte-identical to whatever Caddy presents at TLS handshake time. (The `caddy` role and `guardian` role must run in the same `site.yml` invocation with AI host first.)
- Guardian's bearer token (`vault_caddy_token_guardian`) is identical between Caddy's allowlist and Guardian's `secrets.toml`.
- The DNS name `ollama-frontend.lan` will be resolved via `/etc/hosts` on Guardian (templated by the `guardian` role to `10.10.20.30 ollama-frontend.lan`).
- LXC 304 listens only on its tagged-VLAN interfaces; no path from `vmbr1` consumer-side or the LAN.
- Rust toolchain 1.83+ is available on the workstation for building Guardian; the `guardian` Ansible role expects the binary at `guardian/target/release/guardian`.
