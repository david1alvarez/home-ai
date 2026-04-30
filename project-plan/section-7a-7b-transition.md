# Section 7a → Section 7b Transition

Checkpoint between Phase 7a (Classifier + frontier clients) and Phase 7b (ntfy + Tailscale + notifier trait).

## What exists at this boundary

**Sandbox host:**
- LXC 200 (Guardian) extended:
  - New module `src/classifier.rs` parsing `local/<model>` and `frontier/<provider>/<model>`.
  - New module tree `src/llm/frontier/{mod,anthropic,openai}.rs` with the `FrontierClient` trait, `FrontierClients` registry, `AnthropicClient` (translates OpenAI ↔ Messages API), `OpenAiClient` (pass-through).
  - `src/api/llm.rs` `chat_completions` handler restructured to dispatch on `LlmRoute`. Frontier route currently calls upstream **directly with no approval gate** — Phase 7a behavior, replaced in Phase 7c.
  - `/etc/guardian/config.toml` extended: `[upstream.frontier.anthropic]` (base_url, api_version `2023-06-01`), `[upstream.frontier.openai]` (base_url).
  - `/etc/guardian/secrets.toml` extended: frontier provider API keys (`vault_anthropic_api_key`, `vault_openai_api_key`) wrapped in `secrecy::SecretString`.
- LXC 201 (OpenClaw) `openclaw.json` updated:
  - Model list now uses prefixes: `local/qwen2.5:72b-instruct-q4_K_M`, `frontier/anthropic/claude-sonnet-4-5`, `frontier/openai/gpt-4.1`.
  - Default model: `guardian/local/qwen2.5:72b-instruct-q4_K_M`.
  - Frontier model labels still note "DIRECT in 7a, gated in 7c"; the annotations are removed in Phase 7c.

**AI host:** Unchanged.

**Listening ports:** Unchanged from Phase 6.

**Firewall posture:** Unchanged. Guardian's frontier reqwest client uses VLAN 10 (sandbox-mgmt-egress) for outbound to api.anthropic.com / api.openai.com; UniFi rule 10 (default permitted egress for VLAN 10 to WAN) covers this.

## Verification commands

From inside LXC 201, with secrets.toml populated with real keys:

```bash
pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw \
  openclaw agent --agent main --model guardian/frontier/anthropic/claude-sonnet-4-5 \
  -m "Reply with just the word ok"
# Valid response from Anthropic. Audit shows upstream_requested(anthropic) + upstream_responded.

# Same with frontier/openai/gpt-4.1.

pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw \
  openclaw agent --agent main --model guardian/local/qwen2.5:72b-instruct-q4_K_M \
  -m "ok"
# Local model still works.

# Bad model name:
curl -s -H 'Authorization: Bearer claw-junk-001' -H 'Content-Type: application/json' \
  http://10.0.1.1:4000/v1/chat/completions \
  -d '{"model":"qwen2.5:72b","messages":[{"role":"user","content":"x"}]}'
# 400 with guardian_classifier_missing_prefix.
```

## Open assumptions for Phase 7b

- Operator has a Tailscale account with an auth key; `vault_tailscale_authkey` is staged in ansible-vault.
- Tailscale runs on the sandbox **Proxmox host** (`pve-sandbox`), not inside any LXC. The host-side `tailscale-host` Ansible role is what installs it.
- The host's `net.ipv4.ip_forward = 1` (set in Phase 1) is required for subnet routing; if it has reverted, Tailscale subnet route → vmbr1 fails.
- `vault_ntfy_guardian_password` and `vault_ntfy_phone_password` are staged in ansible-vault.
- `Notifier` trait in `src/approval/notifier.rs` will be wired but no Guardian code consumes it in Phase 7b — the consumer is Phase 7c.
- The `claw-approval` ntfy topic is single-tenant; no other clients will publish/subscribe.
- The operator will manually approve the `--advertise-routes=10.0.1.0/24` subnet route in the Tailscale admin console after the host runs `tailscale up`.
- Phase 7a is **NOT** safe to leave running unsupervised — OpenClaw retries frontier failures and will burn real API credit. Phase 7b doesn't fix that; only Phase 7c does.
