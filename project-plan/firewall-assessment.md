# Firewall assessment — Guardian proxy/DNS vs. off-the-shelf alternatives

This document records a structured critique and validation of the custom firewall logic
planned for Guardian (Phase 6). It was written prior to implementation as a design
checkpoint. The question under review: should the HTTP forward proxy (`:8080`) and DNS
resolver (`:53`) be implemented as custom Rust code inside Guardian, or replaced with
mature off-the-shelf tools (Squid, CoreDNS, Unbound, etc.)?

The analysis is split into (1) what the plan requires that off-the-shelf tools must match,
(2) per-component feasibility, and (3) a recommendation with rationale.

---

## What the plan actually requires

Guardian's "firewall" is two subsystems that share a single policy engine:

**HTTP forward proxy (`:8080`, `section-6.md`):**
- CONNECT support for HTTPS tunneling (OpenClaw's HTTPS fetches go through CONNECT).
- Glob-based hostname allow/deny policy loaded from `policy.toml`.
- Hard-deny on RFC1918, loopback, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`),
  and IPv6 equivalents — as non-configurable code constants, not policy file entries.
- Structured JSON 403 bodies on deny (contains `allowed_patterns` for agent introspection).
- Every request writes four events to Guardian's hash-chained SQLite audit log
  (`request_received`, `upstream_requested`, `upstream_responded`, `response_returned`).

**DNS resolver (`:53`, `section-6.md`):**
- Glob-based hostname policy (same logic as the proxy, same `HostPolicy` instance).
- On allow: forward to 1.1.1.1 / 9.9.9.9 in parallel, first wins.
- Post-resolution IP filtering: inspect A/AAAA records; if any land in the hard-deny
  ranges, return NXDOMAIN even if the hostname was policy-allowed. This defends against
  split-horizon exploits and CNAME-chain bypasses.
- On deny: NXDOMAIN, no upstream query.
- Every query writes to the audit log with classification `dns`.

**The critical invariant tying both together:**
Both subsystems run the same `HostPolicy` instance, loaded once at startup. A hostname
that is allowed by the proxy is also allowed by DNS, and vice versa. Divergence between
the two would produce undefined behavior (e.g., a host that resolves but whose connections
are blocked, or vice versa). The shared-instance design enforces this at the type level.

---

## Off-the-shelf candidates

### HTTP forward proxy — Squid

Squid is the canonical mature HTTP forward proxy. It has been in production use since 1996
and is widely deployed in enterprise zero-trust egress filtering.

**What Squid covers:**

- CONNECT for HTTPS tunneling: native, well-tested, handles streaming bodies.
- IP range blocking via `acl HARDDENIED dst 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
  169.254.0.0/16 100.64.0.0/10` + `http_access deny HARDDENIED`. This is the functional
  equivalent of the plan's hard-deny code constants.
- Glob/regex hostname ACLs via `acl` with `dstdomain` or `url_regex`.
- Policy defaults: `http_access allow` / `deny` ordering gives the same `default = "allow"`
  or `default = "deny"` semantics as `policy.toml`.
- Access logging: mature, highly configurable.

**What Squid does not cover out of the box:**

1. **Structured JSON 403 bodies.** Squid returns an HTML error page on deny. Whether
   OpenClaw actually parses the deny body or just checks the HTTP status code is
   unspecified in the plan. If it is status-code-only, this is a non-issue. If the agent
   logic reads `allowed_patterns` from the JSON body to inform retry decisions, Squid's
   HTML deny pages break that. This should be verified in OpenClaw's tool implementation
   before committing to Squid.

2. **Guardian audit log integration.** This is the primary structural problem. Squid logs
   to its own access log (`/var/log/squid/access.log`) in its own format. Guardian's audit
   log is a hash-chained SQLite table; events written by a separate process cannot be
   inserted into the chain without going through `Audit::record()`. Options:
   - **Sidecar consumer:** a thread inside Guardian tails Squid's access log, parses
     entries, and calls `Audit::record()`. This reintroduces custom code, adds latency to
     audit writes, and creates a TOCTOU window where a request completes before its audit
     event is written.
   - **Decouple audit boundary:** accept that Squid's access log and Guardian's audit chain
     are separate artifacts. This is a genuine security regression — the tamper-evident
     property of the chain no longer covers web proxy traffic.
   - **Redesign audit scope:** treat the hash chain as covering only LLM events (local and
     frontier) and approval decisions, and use Squid's own log for proxy traffic. This is
     architecturally coherent but requires deliberately scoping down what the chain covers,
     which should be an explicit decision rather than an incidental one.

3. **Policy consistency with the DNS resolver.** Squid's ACLs and the DNS resolver's
   allow/deny lists are separate configuration artifacts. If policy is updated (a new
   hostname added to the allow list), both must be updated atomically. A deployment window
   where Squid allows a host that DNS still blocks, or vice versa, is operationally
   awkward. The current design avoids this by using one `HostPolicy` instance. With Squid,
   policy synchronization becomes an Ansible concern (a single template generating both the
   Squid ACL file and the DNS filter config).

**Verdict on Squid for the proxy:** Technically feasible. The hard-deny IP range blocking
and glob hostname filtering are well within Squid's capabilities. The audit log integration
is the deciding factor. If the audit boundary is consciously redesigned (LLM events on the
chain, proxy events in Squid's log), Squid is a reasonable choice for the proxy component
and removes a non-trivial block of Rust code. If maintaining a single tamper-evident log
covering all three traffic types (LLM, web proxy, DNS) is a hard requirement, Squid is
not a drop-in replacement without a sidecar.

---

### DNS resolver — CoreDNS, Unbound

**CoreDNS:**
CoreDNS is a pluggable DNS server in wide production use (it is the default resolver in
Kubernetes). The `acl` plugin supports per-zone and per-host allow/block rules.

What CoreDNS covers: hostname-level allow/deny via the `acl` plugin. Forwarding to
upstream resolvers via the `forward` plugin. Per-query logging via `log` plugin.

What CoreDNS does not cover without a custom plugin:
- **Post-resolution IP filtering.** The `acl` plugin operates on the query name, not on
  the resolved answer. A query for `allowed-host.example.com` that resolves to
  `10.0.0.1` (RFC1918) would be forwarded by CoreDNS without the NXDOMAIN rewrite. The
  plan's `evaluate_addr` check on returned A/AAAA records is the defense against
  split-horizon and CNAME-chain exploits. CoreDNS's `rewrite` plugin can rewrite
  responses but is not designed for the pattern "inspect returned IPs and conditionally
  rewrite to NXDOMAIN." A custom plugin would be required, which is non-trivial Go code.
- **Shared policy with the proxy.** Same concern as with Squid: separate config files,
  separate operational path.

**Unbound:**
Unbound is a validating, recursive resolver. Its `private-address` directive blocks
responses containing RFC1918/loopback/link-local addresses — close to what the plan
requires. However, it does not cover CGNAT (`100.64.0.0/10`) by default (it is in
Unbound's list as of version 1.17, but requires explicit configuration). More critically,
Unbound's `private-address` feature is a blocklist of IP ranges applied to returned
records — exactly what the plan needs. Combined with Unbound's `access-control` for
hostname-level allow/deny, this is the closest off-the-shelf match to the DNS subsystem's
requirements.

What Unbound does not cover:
- The `access-control` directive controls which *clients* can query the resolver, not which
  *hostnames* are allowed. Hostname-level allow/deny policy requires response policy zones
  (RPZ) in Unbound, which adds configuration complexity.
- Audit log: Unbound logs queries but not in a format that integrates with Guardian's chain.

**Verdict on off-the-shelf DNS:** Unbound with `private-address` and RPZ comes closest,
but still requires custom configuration to replicate the full behavior, and the audit
integration problem is identical to the Squid case. A custom `hickory-server` implementation
for the DNS subsystem is justified: the logic is small (the evaluation order documented in
`section-6.md §11.2` is four cases), the hard-deny set is a code constant rather than
configuration, and the audit integration is native. The DNS component is the weaker
candidate for off-the-shelf replacement.

---

## Recommendation

**HTTP forward proxy:** The decision hinges on the audit boundary. If the project accepts
splitting proxy-traffic audit records from LLM/approval audit records, Squid is a sound
choice — mature, battle-tested for this exact use case, and eliminates the hyper/axum
CONNECT handling complexity noted in `section-6.md §11.2`. If unified tamper-evident audit
coverage is a hard requirement, keep the custom Rust implementation.

**DNS resolver:** Keep the custom `hickory-server` implementation. The post-resolution IP
filtering requirement is the differentiator; no off-the-shelf resolver handles it without
a custom plugin at roughly equivalent implementation cost.

**Policy consistency:** Whether or not Squid is adopted for the proxy, the policy
evaluation logic (`HostPolicy`) is reusable — its `evaluate_host` and `evaluate_addr`
methods can be called from both the Squid sidecar (for audit reingestion) and the DNS
resolver. The `HostPolicy` crate module should remain the canonical policy engine
regardless of which process fronts the HTTP traffic.

---

## What the custom implementation has that no off-the-shelf tool provides

The following are genuine advantages of the custom approach that are not replicated by
any currently available off-the-shelf solution:

1. **Unified tamper-evident audit chain.** All three traffic types (LLM, web proxy, DNS)
   in a single hash-chained log, with integrity verifiable by any party who can read the
   SQLite file. Off-the-shelf tools produce separate, unchained logs.

2. **Two-phase LLM approval (request + response).** Not a firewall function, but the
   reason Guardian must be a custom process at all. No existing proxy product holds a
   connection while a user approves it on their phone, then also holds the upstream
   response for a second approval round. This requirement is the architectural anchor
   that makes the custom Rust binary the right foundation.

3. **Shared `HostPolicy` instance across proxy and DNS.** Type-system enforcement of
   policy consistency. No dual-config drift possible at compile time.

4. **CGNAT hard-deny.** `100.64.0.0/10` blocks Tailscale's default address range,
   preventing a class of attacks where an injected instruction tries to reach the operator's
   Tailscale device via the agent's forward proxy. Squid can be configured to block this
   range, but it is not a default and is easily omitted. The code constant is harder to
   accidentally misconfigure.

---

## Decision record

This assessment was written before implementation. The outcome of the review:

- [ ] **Adopt Squid for proxy, keep custom DNS** — requires explicit decision to split
  audit boundary, and Ansible-owned policy sync between Squid ACLs and DNS filter config.
- [ ] **Keep fully custom implementation** — preserves unified audit chain and shared
  policy instance; adds the hyper CONNECT implementation complexity noted in §11.2.
- [ ] **Adopt Squid for proxy, redesign audit scope** — formally scope the hash chain to
  LLM/approval events only; document this as an intentional design boundary in
  `purpose-and-threat-model.md`.

The operator should resolve this before Phase 6 implementation begins. Update this file
with the chosen option and the rationale.
