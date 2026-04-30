# Phase 6 — Guardian HTTP forward proxy + DNS

**Goal:** Guardian listens on `:8080` (HTTP/HTTPS forward proxy) and `:53` UDP+TCP (DNS). Both apply allow/deny policy with hard-deny on RFC1918, loopback, link-local, CGNAT. Structured 403 responses on deny. OpenClaw can fetch allowed external URLs and resolve allowed hostnames.

The hard-deny on RFC1918 is the security property that prevents OpenClaw from circumventing Guardian's LLM endpoint to reach Caddy directly via the forward proxy. Even though Caddy lives at `10.10.20.30`, that's inside `10.0.0.0/8` and is unreachable through Guardian's proxy under any policy configuration.

## 11.1 New crate dependencies

```toml
hickory-server = "0.24"
hickory-resolver = "0.24"
hickory-proto = "0.24"
ipnet = { version = "2", features = ["serde"] }
http = "1"
```

## 11.2 New modules

`src/policy.rs`:

```rust
#[derive(Debug, Clone)]
pub struct HostPolicy {
    deny: Vec<HostPattern>,
    allow: Vec<HostPattern>,
    default: PolicyAction,
    hard_deny_nets: Vec<ipnet::IpNet>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction { Allow, Deny, Approval }

#[derive(Debug, Clone)]
pub struct HostPattern { /* glob patterns: "github.com", "*.github.com" */ }

#[derive(Debug, Serialize)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub reason: String,
    pub matched_pattern: Option<String>,
    pub allowed_patterns: Option<Vec<String>>,
}

impl HostPolicy {
    pub fn from_config(p: &PolicyConfig) -> anyhow::Result<Self>;
    pub fn evaluate_host(&self, host: &str) -> PolicyDecision;
    pub fn evaluate_addr(&self, addr: IpAddr) -> PolicyDecision;
}
```

Evaluation order (documented in rustdoc):

1. If addr is in `hard_deny_nets`, deny — not configurable.
2. If host matches any `deny` pattern, deny.
3. If host matches any `allow` pattern, allow.
4. Fall back to `default`.

The hard-deny networks list, derived once at startup as a code constant in `policy.rs`:

- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` — RFC1918.
- `127.0.0.0/8` — loopback.
- `169.254.0.0/16` — link-local (catches IMDS-style exploits).
- `100.64.0.0/10` — CGNAT (catches Tailscale's default range).
- `::1/128`, `fc00::/7`, `fe80::/10` — IPv6 equivalents.

Not configurable from `policy.toml`. Override would defeat the invariant.

`src/proxy/mod.rs` and `src/proxy/forward.rs`:

```rust
pub async fn run(state: AppState) -> anyhow::Result<()>;
```

Behavior:

- For non-CONNECT (HTTP): parse absolute-form URL from request line. Evaluate `HostPolicy` against host. On allow, forward via `reqwest::Client` with no body modification, stream response back. On deny, return 403 with structured body.
- For CONNECT (HTTPS tunneling): parse `host:port` from request URI. Evaluate policy. On allow, open TCP connection to target, run `tokio::io::copy_bidirectional` between client and upstream sockets. On deny, respond `HTTP/1.1 403 Forbidden\r\n` with structured JSON body.
- All cases: audit `RequestReceived`, `UpstreamRequested`, `UpstreamResponded`, `ResponseReturned` with classification `web_proxy_http` or `web_proxy_https`. For HTTPS, capture host + port + bytes-up + bytes-down only — Guardian doesn't see plaintext.

Implementation note: axum doesn't handle CONNECT well. Use `hyper::server::conn::http1::Builder` directly with `Connection::with_upgrades()`. This is the only place in Guardian where we drop below axum's abstraction.

The reqwest client used here is a third instance, separate from the Ollama client (see `section-4.md` §9.3) and the frontier clients (see `section-7a.md`). It uses system roots — outbound forward-proxy traffic must validate against WebPKI for arbitrary public sites.

`src/dns.rs`:

```rust
pub async fn run(state: AppState) -> anyhow::Result<()>;
```

Behavior:

- Listen UDP+TCP on `:53` bound to eth2 (10.0.1.1).
- Receive query, extract qname, strip trailing dot.
- Evaluate `HostPolicy` against the bare hostname.
- On allow: forward via hickory-resolver to 1.1.1.1 and 9.9.9.9 in parallel, first response wins. Inspect response A/AAAA records — if any in `hard_deny_nets`, rewrite to NXDOMAIN.
- On deny: return NXDOMAIN.
- Audit with classification `dns`, capturing qname, qtype, decision, resolved IPs.

`src/api/mod.rs` extended: `main` now uses `tokio::try_join!` over three listeners (LLM endpoint, HTTP proxy, DNS).

## 11.3 Migration `0002_audit_classifications.sql`

No schema change. Documents new event_type and classification values introduced in Phase 6:

```sql
-- This migration adds no schema. It documents valid values introduced in Phase 6.
--
-- event_type ∈ {
--   'request_received', 'upstream_requested', 'upstream_responded',
--   'response_returned', 'error',
--   'policy_evaluated',
--   'dns_query', 'dns_response'
-- }
--
-- classification ∈ {
--   NULL,                                  -- Phase 4 only
--   'local_llm',                           -- Ollama via Caddy
--   'web_proxy_http', 'web_proxy_https',
--   'dns'
-- }
SELECT 1;  -- no-op, satisfies migration runner
```

## 11.4 Policy config

`/etc/guardian/policy.toml`:

```toml
[host_policy]
default = "allow"

[[host_policy.deny]]
pattern = "*.shady-domain.tld"
reason = "known phishing TLD"

[[host_policy.allow]]
pattern = "github.com"

[[host_policy.allow]]
pattern = "*.github.com"

[[host_policy.allow]]
pattern = "raw.githubusercontent.com"

[[host_policy.allow]]
pattern = "registry.npmjs.org"

[[host_policy.allow]]
pattern = "pypi.org"

# extend as needs emerge
```

`default = "allow"` lets OpenClaw work without an exhaustive curated allowlist. Tighten over time. The hard-deny networks are not in this file — they're code constants.

## 11.5 IaC

`ansible/roles/guardian/` extended:
- Template `/etc/guardian/policy.toml` from variables.
- Restart Guardian after policy changes (handler).

LXC 200 systemd unit needs `CAP_NET_BIND_SERVICE` for :53:

```ini
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## 11.6 Required unit tests

- `policy::tests`:
  - Pattern matching: exact, wildcard prefix (`*.foo.com`), wildcard suffix.
  - Hard-deny network match takes precedence over allow.
  - Case-insensitive hostname comparison.
  - Bare IP literals as host trigger `evaluate_addr` not `evaluate_host`.
  - Decision returns matched pattern.
- `proxy::tests` (with wiremock):
  - HTTP GET to allowed host forwards and returns.
  - HTTP GET to denied host returns 403 with structured body containing allowlist.
  - CONNECT to allowed `host:443` succeeds.
  - CONNECT to RFC1918 returns 403 even if explicitly allowlisted.
  - CONNECT to `10.10.20.30:443` (Caddy on AI host) returns 403 — verifies the policy correctly classifies the AI host's IP as in the hard-deny range.
- `dns::tests` (with local stub upstream):
  - Query for allowed name forwards and returns A record.
  - Query for denied name returns NXDOMAIN.
  - Query for allowed name resolving to RFC1918 returns NXDOMAIN.
  - CNAME chains evaluated against policy at the final A record's IP.

## 11.7 Verifications

From inside LXC 201:

- `curl https://github.com -o /dev/null -s -w '%{http_code}\n'` → 200, audit log captures the call.
- `curl https://shady-domain.tld -o /dev/null -s -w '%{http_code}\n'` → 403, audit shows `policy_evaluated` denial.
- `curl http://192.168.1.1` → 403 (hard-deny range, even with no policy entry).
- `curl http://10.10.20.30` → 403 (hard-deny range catches AI host's Caddy IP — verifies the OpenClaw-can't-bypass-Guardian invariant).
- `dig github.com @10.0.1.1` returns valid A records.
- `dig shady-domain.tld @10.0.1.1` returns NXDOMAIN.
- `dig router.lan @10.0.1.1` (or your local TLD) returns NXDOMAIN; verify with tcpdump on Guardian that no upstream query was made for `.lan`.
- `dig ollama-frontend.lan @10.0.1.1` — interesting case. The hostname is in `/etc/hosts` *on Guardian itself* (see `section-4.md` §9.5) for Guardian's own resolution, but `/etc/hosts` is not consulted by hickory's recursive resolver path. The query goes upstream, gets NXDOMAIN (not a public name), and returns NXDOMAIN to OpenClaw. OpenClaw cannot resolve that hostname. Good.
- Audit log shows expected event sequences.
- `ss -tulnp` inside LXC 200 shows listeners on `10.0.1.1:4000`, `10.0.1.1:8080`, `10.0.1.1:53` (TCP+UDP).
- End-to-end with web access: `pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw openclaw agent --agent main -m "Fetch the title of the github.com homepage"` returns a response containing the actual title.

## 11.8 Common failure modes

- Guardian can't bind :53: missing `CAP_NET_BIND_SERVICE`. The hardened unit drops all caps; you have to add this one back.
- DNS queries hang inside OpenClaw: `/etc/resolv.conf` not pointing at 10.0.1.1, or container created before vmbr1 was up.
- `curl https://...` fails with TLS errors: almost always a policy issue, not TLS. Guardian doesn't terminate TLS for forward-proxy traffic; check Guardian logs for the policy decision.
- CGNAT range blocks legitimate Tailscale: don't run Tailscale inside any LXC. Tailscale runs on the sandbox Proxmox host and advertises `10.0.1.0/24`; the user's phone reaches Guardian's webhook (10.0.1.1:9443 on eth2) and ntfy (10.0.1.20) via that subnet route. OpenClaw has no Tailscale interface and no route off vmbr1 — the host nftables forward chain (see `section-2.md` §7.3) drops anything not in the explicit tailnet→vmbr1 accept path.
