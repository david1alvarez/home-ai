# Section 6 → Section 7a Transition

Checkpoint between Phase 6 (Guardian forward proxy + DNS) and Phase 7a (Classifier + frontier clients).

## What exists at this boundary

**Sandbox host:**
- LXC 200 (Guardian): now exposes three listeners.
  - `10.0.1.1:4000` — OpenAI-compat LLM endpoint (Phase 4 functionality, unchanged).
  - `10.0.1.1:8080` — HTTP forward proxy. Handles GET/POST/etc. (absolute-form URL) and CONNECT (HTTPS tunneling). Evaluates `HostPolicy`; hard-denies RFC1918, loopback, link-local, CGNAT, IPv6 ULA/link-local. 403 with structured body on policy deny. CONNECT uses `hyper::server::conn::http1::Builder` with `Connection::with_upgrades()` + `tokio::io::copy_bidirectional`.
  - `10.0.1.1:53` UDP+TCP — DNS resolver. Forwards to 1.1.1.1 + 9.9.9.9 in parallel via hickory-resolver, first wins. Rewrites resolved IPs in hard-deny ranges to NXDOMAIN. Returns NXDOMAIN on policy deny.
- `/etc/guardian/policy.toml` templated: `default = "allow"`, deny `*.shady-domain.tld`, allow GitHub/npmjs/pypi.
- systemd unit gains `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` for binding `:53`.
- SQLite migration `0002_audit_classifications.sql` recorded as applied (no schema change; documents new event_type/classification values).
- Audit log now records `policy_evaluated`, `dns_query`, `dns_response`; classifications include `local_llm`, `web_proxy_http`, `web_proxy_https`, `dns`.

**LXC 201 (OpenClaw):** Now has working outbound web fetch via the proxy and working DNS via `:53`. Existing systemd `HTTP_PROXY` / `HTTPS_PROXY` env vars start producing the intended effect.

**AI host:** Unchanged.

**Listening ports (sandbox):** `10.0.1.1:{4000, 8080, 53/tcp, 53/udp}`.

**Firewall posture:** Unchanged from Phase 5. OpenClaw's egress chain already permits TCP {4000, 8080, 53} + UDP 53 to 10.0.1.1. The hard-deny in Guardian's policy engine prevents OpenClaw from using the forward proxy or DNS to reach Caddy at `10.10.20.30` directly.

## Verification commands

From inside LXC 201:

```bash
curl https://github.com -o /dev/null -s -w '%{http_code}\n'                # 200
curl https://shady-domain.tld -o /dev/null -s -w '%{http_code}\n'           # 403
curl http://192.168.1.1                                                     # 403 (hard-deny)
curl http://10.10.20.30                                                     # 403 (hard-deny — CRITICAL)
dig github.com @10.0.1.1                                                    # valid A records
dig shady-domain.tld @10.0.1.1                                              # NXDOMAIN
dig router.lan @10.0.1.1                                                    # NXDOMAIN; no upstream query
dig ollama-frontend.lan @10.0.1.1                                           # NXDOMAIN (not a public name)
```

From inside LXC 200:

```bash
ss -tulnp                                                                   # listeners on :4000, :8080, :53 (TCP+UDP)
```

End-to-end with web access:

```bash
pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main \
  -m "Fetch the title of the github.com homepage"
# Returns the actual title.
```

## Open assumptions for Phase 7a

- Three reqwest clients will exist in Guardian after Phase 7a: the existing OllamaClient (pinned cert, no system roots), the existing forward-proxy client (system roots), and the new shared frontier client (system roots, used by both AnthropicClient and OpenAiClient). Configurations for each must not bleed into the others.
- `secrets.toml` will gain `[upstream.frontier.anthropic] api_key = "sk-ant-..."` and `[upstream.frontier.openai] api_key = "sk-..."`. Operator has API keys ready to encrypt into ansible-vault.
- Phase 7a is intentionally short-lived; OpenClaw must not be left running unsupervised in this phase because frontier calls go direct without approval and retries will spend real money.
- The Anthropic Messages API version is pinned at `"2023-06-01"`; the translator handles that version's response shape (content blocks, stop_reason, usage fields).
- OpenAI Chat Completions API at `https://api.openai.com/v1/chat/completions` accepts the OpenAI-format body byte-for-byte (no transform needed).
