# Phase 3b — Caddy front-end LXC (on AI host)

**Goal:** Caddy 2.x in unprivileged LXC 304 on the AI host, terminating TLS on VLAN 20 and VLAN 30, validating bearer tokens against an allowlist, reverse-proxying authenticated requests to Ollama on `10.0.3.10:11434`. No `/api/...` (Ollama-native) paths exposed; only `/v1/...` (OpenAI-compat).

## 8b.1 IaC: Terraform (`terraform/ai/containers.tf`)

LXC 304:
- `unprivileged = true`.
- 1 core, 512 MB memory, 4 GB rootfs on `local-zfs`.
- Three network interfaces:
  - `net0`: bridge `vmbr0`, tag 20, IP `10.10.20.30/24`, no gateway, no DNS.
  - `net1`: bridge `vmbr0`, tag 30, IP `10.10.30.30/24`, no gateway, no DNS.
  - `net2`: bridge `vmbr1`, IP `10.0.3.1/24`, no gateway, no DNS.
- Features: `nesting = 0`, `keyctl = 0`.
- Start at boot.
- Start order depends on LXC 302 (Terraform `depends_on`).

No default route. Caddy never initiates outbound. All traffic to Caddy is inbound on a tagged-VLAN interface; the only outbound Caddy makes is reverse-proxy traffic to `10.0.3.10:11434` via `vmbr1`, which is L2.

## 8b.2 IaC: Ansible — `roles/caddy/`

1. Install Caddy from the official Cloudsmith repo for Debian Trixie ([Caddy install docs](https://caddyserver.com/docs/install#debian-ubuntu-raspbian)). Pin via Ansible variable `caddy_version`.
2. The `caddy` system user is created by the Debian package; do not pre-create.
3. Generate self-signed leaf cert on first apply (idempotent — skip if files exist):

   ```yaml
   - name: Generate Caddy self-signed cert
     command: |
       openssl req -x509 -newkey rsa:2048 -nodes \
         -keyout /etc/caddy/certs/ollama-frontend.key \
         -out /etc/caddy/certs/ollama-frontend.pem \
         -days 1095 -subj "/CN=ollama-frontend.lan" \
         -addext "subjectAltName=DNS:ollama-frontend.lan,IP:10.10.20.30,IP:10.10.30.30"
     args:
       creates: /etc/caddy/certs/ollama-frontend.pem
   ```

   Three-year validity. Cert rotation runbook is `docs/runbooks/08-rotate-caddy-tls.md`.

4. Read the cert (not the key) from the AI host and stage it into the local checkout for Guardian's role to consume on the sandbox host. The cert is public material — no encryption needed:

   ```yaml
   - name: Slurp leaf cert
     slurp:
       src: /etc/caddy/certs/ollama-frontend.pem
     register: caddy_cert

   - name: Stage cert into host_vars/pve-sandbox/ for the guardian role
     delegate_to: localhost
     copy:
       content: "{{ caddy_cert.content | b64decode }}"
       dest: "{{ playbook_dir }}/host_vars/pve-sandbox/ollama-frontend-ca.pem"
       mode: '0644'
   ```

   Subsequent plays in the same `site.yml` run pick this up automatically — no second invocation required. The Guardian role copies it into LXC 200 at `/etc/guardian/ollama-frontend-ca.pem` (see `section-4.md` §9.6).

5. Generate per-consumer bearer tokens on first apply (one per consumer) using `openssl rand -hex 32`. Stash in ansible-vault: `vault_caddy_token_guardian`, `vault_caddy_token_homeassistant`. Hex output has no regex metacharacters, so it slots into the `header_regexp` matcher safely. Token rotation runbook: `docs/runbooks/07-rotate-caddy-bearer.md`.

6. Template `/etc/caddy/Caddyfile`:

   ```caddyfile
   {
       # Disable automatic HTTPS — we use a manually-managed self-signed cert.
       auto_https off
       # Admin API on loopback only (default, but explicit).
       admin 127.0.0.1:2019
       # Access log — JSON for grep-ability + structured ingest later.
       log {
           output file /var/log/caddy/access.log {
               roll_size 100MiB
               roll_keep 12
           }
           format json
           level INFO
       }
   }

   # Sandbox-side listener (Guardian).
   # `bind` pins this site to a specific IP — without it, both sites would
   # listen on 0.0.0.0:443 and route by SNI, defeating per-VLAN segregation.
   https://10.10.20.30:443 {
       bind 10.10.20.30
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       # Named matcher: anchored exact-match on the bearer token. Regex
       # metacharacters are safe because the token is hex.
       @guardian header_regexp Authorization "^Bearer {{ vault_caddy_token_guardian }}$"

       # Authenticated path: only /v1/* is allowed through. The inline path
       # matcher on `handle` is required because Caddyfile parsing rejects
       # named matchers defined inside `handle`/`route` blocks
       # (caddyserver/caddy#3745, #3646). The shape is therefore:
       #   handle @auth { handle /v1/* { ... } handle { 403 } }
       # not handle @auth { @v1 path /v1/* ; handle @v1 { ... } }
       handle @guardian {
           handle /v1/* {
               # Strip inbound Authorization before reverse-proxying.
               request_header -Authorization
               reverse_proxy http://10.0.3.10:11434 {
                   header_up Host {http.reverse_proxy.upstream.hostport}
                   header_up X-Consumer guardian
                   transport http {
                       dial_timeout 5s
                       response_header_timeout 600s
                   }
               }
           }
           handle {
               respond "Forbidden: only /v1/* paths are exposed by this gateway" 403
           }
       }

       # Catch-all: bad/missing token.
       handle {
           respond "Unauthorized" 401
       }
   }

   # Trusted-consumer listener (Home Assistant + future).
   https://10.10.30.30:443 {
       bind 10.10.30.30
       tls /etc/caddy/certs/ollama-frontend.pem /etc/caddy/certs/ollama-frontend.key

       @ha header_regexp Authorization "^Bearer {{ vault_caddy_token_homeassistant }}$"

       handle @ha {
           handle /v1/* {
               request_header -Authorization
               reverse_proxy http://10.0.3.10:11434 {
                   header_up Host {http.reverse_proxy.upstream.hostport}
                   header_up X-Consumer homeassistant
                   transport http {
                       dial_timeout 5s
                       response_header_timeout 600s
                   }
               }
           }
           handle {
               respond "Forbidden: only /v1/* paths are exposed by this gateway" 403
           }
       }

       handle {
           respond "Unauthorized" 401
       }
   }
   ```

   Tokens are templated from vault. Adding a new consumer = new vault var, new `@matcher` and site block (use `docs/runbooks/09-add-trusted-consumer.md`).

   **Reload semantics:** Caddy does not watch the Caddyfile. After templating, the role's handler runs `systemctl reload caddy`, which the official systemd unit maps to `caddy reload --force`. This is graceful — in-flight requests complete on the old config. The role uses a `notify: reload caddy` handler hooked to the template task.

7. Drop a systemd override at `/etc/systemd/system/caddy.service.d/override.conf`:

   ```ini
   [Service]
   # Caddy package default already runs as `caddy` user with reasonable hardening,
   # but pin a few extras:
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   ReadWritePaths=/var/log/caddy
   ```

8. Enable and start `caddy.service`. Subsequent template changes use the reload handler from step 6.

## 8b.3 Egress firewall on Caddy

Extends the AI host's nftables ruleset with a per-LXC chain. Caddy should:
- Accept inbound on its tagged-VLAN interfaces on TCP 443 only.
- Initiate outbound only to `10.0.3.10:11434` over `vmbr1`.
- Reject anything else.

```nft
table inet zerotrust {
    chain caddy_filter {
        type filter hook forward priority -100; policy drop;

        # Caddy receives inbound on its veths on vmbr0.20 and vmbr0.30.
        # Inbound to Caddy on TCP 443 only (the rest is dropped at UniFi too,
        # but defense-in-depth).
        iifname "vmbr0.20" oifname "<caddy_veth0>" tcp dport 443 accept
        iifname "vmbr0.30" oifname "<caddy_veth1>" tcp dport 443 accept

        # Established return
        iifname "<caddy_veth0>" oifname "vmbr0.20" ct state established,related accept
        iifname "<caddy_veth1>" oifname "vmbr0.30" ct state established,related accept

        # Caddy → Ollama (vmbr1, L2 — but explicit forward chain entry for
        # consistency if the topology changes).
        iifname "<caddy_veth2>" oifname "vmbr1" ip daddr 10.0.3.10 tcp dport 11434 accept
        iifname "vmbr1" oifname "<caddy_veth2>" ct state established,related accept

        # Everything else from Caddy → drop with logging
        iifname { "<caddy_veth0>", "<caddy_veth1>", "<caddy_veth2>" } \
            log prefix "caddy-blocked: " level info limit rate 10/minute drop
    }
}
```

veths discovered at apply time (same pattern as Ollama's chain).

## 8b.4 Verifications

- Caddy is running:
  ```
  ssh root@pve-ai pct exec 304 -- systemctl --quiet is-active caddy
  ```
  Exit 0.
- TLS handshake works:
  ```bash
  openssl s_client -connect 10.10.20.30:443 -showcerts < /dev/null 2>&1 | grep -E '(subject|CN)'
  # CN=ollama-frontend.lan, with SANs IP:10.10.20.30, IP:10.10.30.30
  ```
- Bad bearer is rejected:
  ```bash
  curl -k -H 'Authorization: Bearer wrong' https://10.10.20.30/v1/models
  # 401 Unauthorized
  ```
- Good bearer reaches Ollama:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models
  # 200 with Ollama's model list, OpenAI-format
  ```
- Disallowed path returns 403:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/api/tags
  # 403, "Forbidden: only /v1/* paths are exposed by this gateway"
  ```
- Consumer attribution in access log:
  ```bash
  ssh root@pve-ai pct exec 304 -- jq -r '.request.headers."X-Consumer"' /var/log/caddy/access.log | sort -u
  # Should show only consumer names that have been seen, e.g. ["guardian"].
  # X-Consumer is added by Caddy on the upstream hop, not present in inbound logs;
  # the inbound log's `request.uri` plus the matched `@guardian`/`@ha` matcher
  # is the attribution. See Caddy's log fields for "matcher" labels.
  ```
  Adjust the verification to whatever Caddy's actual JSON log structure includes — the key point is per-request attribution exists.
- Cross-VLAN isolation: from a workstation on VLAN 30:
  ```bash
  curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30/v1/models
  # Should fail at UniFi firewall (rule 6).
  ```
  We use Guardian's token here intentionally to demonstrate the network path is blocked even when the token would otherwise authenticate — VLAN routing is enforced at the UniFi firewall before Caddy sees the request. Even with the right token, VLAN 30 cannot reach the VLAN 20 Caddy listener.

## 8b.5 Common failure modes

- **Cert SAN mismatch:** Guardian's reqwest validation requires the SNI hostname to be in the cert SAN. The cert generation in §8b.2 step 3 includes both DNS:`ollama-frontend.lan` and IP SANs. If Guardian connects via IP, the IP SAN matches; if via hostname, the DNS SAN matches.
- **Caddy can't read cert/key:** mode of `/etc/caddy/certs/ollama-frontend.key` must be 0400 owned by `caddy`. Check with `ls -l /etc/caddy/certs/`.
- **Long-running requests time out at Caddy:** 70B inference can run for minutes. The `response_header_timeout 600s` in the transport config covers up to 10 min. Adjust if your model is slower.
- **Streaming chunks arrive late:** Caddy buffers responses by default. For SSE streaming (which OpenAI clients use), set `flush_interval -1` in the reverse_proxy block. Add this if you observe streaming-chunk delays:
  ```caddyfile
  reverse_proxy http://10.0.3.10:11434 {
      flush_interval -1
      ...
  }
  ```

## 8b.6 Home Assistant integration note

Home Assistant's [core Ollama integration](https://www.home-assistant.io/integrations/ollama/) speaks Ollama's *native* API at `/api/...`, not `/v1/...`. Since Caddy exposes only `/v1/...`, HA users have two options:

1. **Recommended:** HA's [OpenAI Conversation integration](https://www.home-assistant.io/integrations/openai_conversation/) configured with custom `base_url` set to `https://10.10.30.30:443/v1` and `api_key` set to the bearer token. This is supported natively in HA core.
2. The `extended_openai_conversation` HACS custom component, which adds function-calling for HA control alongside custom base URL support.

The HA system has to trust Caddy's self-signed cert. Two paths:
- Add the cert as a trusted CA on the HA system. The exact mechanism differs between HA OS, HA Container, and HA Supervised — consult [Home Assistant documentation](https://www.home-assistant.io/docs/) for the current path on your installation. (HA Container and HA Supervised generally support dropping a PEM into `/etc/ssl/certs/` and running `update-ca-certificates`; HA OS requires shell access via the SSH add-on.)
- (Less secure, OK for personal use) set `verify_ssl: false` on the integration config.

Document the chosen path in `docs/runbooks/09-add-trusted-consumer.md`.
