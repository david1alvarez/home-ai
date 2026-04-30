# Architecture overview

## Trust tiers

**Trusted** (green): both Proxmox hosts, Guardian, ntfy, Caddy. These run code under direct operator control with no path for prompt-injected instructions to influence their behavior. The hosts have full power over their respective guests by definition; Guardian is the security boundary on the sandbox host; ntfy is a notification fanout with auth; Caddy is a stateless TLS-terminating reverse proxy on the AI host.

**Semi-trusted** (yellow): Ollama. Runs sensitive compute (model weights, ~110 GiB of unified memory in use) but doesn't process attacker-controlled instructions in any actionable way — its job is inference on whatever bytes Caddy (and ultimately Guardian) forwards. On `vmbr1`, Caddy is Ollama's only inbound peer; Ollama additionally has outbound-only egress on VLAN 40 for `ollama pull`. A compromised Ollama gives the attacker GPU and memory plus that outbound internet path; it cannot reach the consumer VLANs (no route — its `eth0` is on a host-only bridge with Caddy as the only peer; its `eth1` on VLAN 40 has UniFi rule 8 dropping any RFC1918 destination). The exfiltration capacity is real but the lateral-movement surface is closed by the bridge topology and UniFi rules, not by software alone.

**Untrusted** (red): OpenClaw. The direct prompt-injection surface. Skills, web content, and cloud LLM responses can all carry adversarial instructions. Everything OpenClaw does is treated as potentially malicious unless gated.

## Component responsibilities

**Guardian** (sandbox host, LXC 200) has five user-facing functions:

1. **OpenAI-compat LLM endpoint** (`:4000`). Single entrypoint for all LLM calls from OpenClaw. Classifies the request by model name (`local/*` vs `frontier/<provider>/*`), routes accordingly. Local routes are forwarded to Caddy on the AI host over the sandbox-to-AI VLAN, with Guardian's bearer token in the Authorization header. Frontier routes go through approval gating then directly out to the public internet via VLAN 10.
2. **HTTP forward proxy** (`:8080`). All web fetches from OpenClaw go through here. Applies host allowlist/denylist policy; hard-denies RFC1918 / loopback / link-local destinations regardless of policy. Returns structured 403 JSON bodies on deny.
3. **DNS resolver** (`:53`). All hostname resolution from OpenClaw goes through here. Same policy engine; rewrites resolved IPs in the hard-deny ranges to NXDOMAIN.
4. **Approval webhook** (`:9443`). User-facing only; bound to Guardian's eth2 (10.0.1.1) and reachable from the user's phone via Tailscale subnet routing (the sandbox host runs `tailscaled` and advertises the `10.0.1.0/24` route). Bearer-token auth; URLs delivered via ntfy push notifications.
5. **Audit log**. Hash-chained append-only log over every routed request, every policy decision, every approval transition. SQLite is the source of truth; JSONL mirror for grep-ability.

**OpenClaw** (sandbox host, LXC 201) runs the agent loop. Its only outbound destinations are `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53/udp`, and `10.0.1.1:53/tcp`. The host nftables egress rule on its veth enforces this; the LXC has no route or interface that could reach the AI host directly.

**ntfy** (sandbox host, LXC 203) publishes notifications to subscribed clients (the user's phone via Tailscale). Its only publisher is Guardian; its only subscriber is the user's phone. OpenClaw cannot reach ntfy — the host nftables rule restricts OpenClaw to destination 10.0.1.1.

**Caddy** (AI host, LXC 304) terminates TLS for the local-LLM API. It exposes one OpenAI-compatible endpoint on `:443` on each of two ingress interfaces (VLAN 20 and VLAN 30). Validates the `Authorization: Bearer` header against an allowlist of tokens, one per consumer; rejects anything else with 401. Strips the inbound Authorization header on the upstream hop (Ollama doesn't need it; reduces leak surface in logs). Reverse-proxies `/v1/...` requests to `http://10.0.3.10:11434/v1/...` via the host-only `vmbr1`. No `/api/...` (Ollama-native) paths are exposed externally — this is a deliberate single-endpoint surface and is documented for consumers in `section-3b.md`. Writes per-request access logs with consumer attribution. Stateless: no DB, no UI, no plugins beyond stock Caddy.

**Ollama** (AI host, LXC 302) runs inference. Its only inbound peer is Caddy on `10.0.3.1` (Caddy's eth2). Listens on `10.0.3.10:11434`. iGPU is shared in via cgroup device passthrough (privileged LXC — see `section-3.md` §8.1). Outbound on `eth1` (VLAN 40) for `ollama pull` only.

## Request flows

### Local LLM (no approval)

OpenClaw sends `POST http://10.0.1.1:4000/v1/chat/completions` with `Authorization: Bearer claw-junk-001` and a body specifying `model: "local/qwen2.5:72b-instruct-q4_K_M"`. Guardian:

1. Validates the OpenClaw client key.
2. Classifies the model name as local.
3. Opens a TLS connection to `https://ollama-frontend.lan:443/v1/chat/completions` (resolved via `/etc/hosts` to `10.10.20.30`), with `Authorization: Bearer <guardian-caddy-token>`. Cert validation pins to the leaf in `/etc/guardian/ollama-frontend-ca.pem`.
4. Streams the body to Caddy.
5. Caddy validates the Authorization header against its bearer allowlist, attributes to consumer `guardian`, strips Authorization, reverse-proxies to `http://10.0.3.10:11434/v1/chat/completions`.
6. Ollama produces the response (streaming or buffered).
7. Caddy pipes the response back; Guardian pipes back to OpenClaw byte-for-byte.

Audit events on Guardian: `request_received`, `upstream_requested` (with upstream=`ollama-frontend`), `upstream_responded`, `response_returned`. Caddy's access log captures one line: timestamp, `consumer=guardian`, request path, bytes, status, duration.

### Frontier LLM (gated)

For frontier-model calls, Guardian holds the connection while ntfy notifies the user's phone. The user approves or denies via the webhook on `:9443`. On approve, Guardian calls Anthropic or OpenAI directly via the sandbox-mgmt-egress VLAN (10) — frontier traffic does not touch the AI host. On deny, Guardian returns a structured error to OpenClaw. On a 12-hour timeout, Guardian returns 408. Full state machine in `section-7c.md`.

### Web fetch and DNS

Both go through Guardian's `:8080` and `:53`. Hard-deny ranges (RFC1918, loopback, link-local, CGNAT, ULA) always apply, regardless of policy configuration. **Important consequence:** OpenClaw cannot reach `10.10.20.30` (Caddy) directly via the forward proxy or DNS even if it tried — the hard-deny on 10/8 catches it. The only way OpenClaw's traffic reaches Ollama is through Guardian's `:4000` LLM endpoint, which is not subject to the policy engine's hard-deny rules (it's a backend connection initiated by Guardian, not a forwarded request). Full proxy and resolver behavior in `section-6.md`.
