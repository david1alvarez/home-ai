# Future iterations

Worth knowing where these slot in, not implementing in v1:

- **HMAC-signed webhook URLs**: easy add; URL routing unchanged; replace token query param with HMAC over (request_id || expires_at), validated in `api::approval`.
- **Log shipping**: useful with two hosts. Slot: replace `tracing_journald` with a network sink on the sandbox host; ship Caddy's JSON access log via vector/promtail on the AI host. Aggregate at a central Loki or similar.
- **Metric-based alerting**: Prometheus + alertmanager when manual dashboard checking gets old. Notable cross-host alerts: TLS handshake errors (cert drift), upstream auth errors (bearer drift), Ollama pull failures.
- **Rate limiting per consumer at Caddy**: out of scope for one user. Slot: Caddy's `limits` directive scoped per matcher block, or a tiny custom Caddy module.
- **Caching of deterministic prompts**: see [LumaDock's discussion](https://lumadock.com/tutorials/openclaw-api-proxy-setup) for the pattern. Useful for cost control if frontier usage grows. Slot: `api::llm::cache` module on Guardian, keyed by content_hash + model.
- **VFIO/GPU passthrough to a VM** instead of LXC for Ollama: only worth pursuing if a kernel CVE in your threat model becomes specific. ROCm 7.2 + gfx1151 inside a KVM guest is currently uncharted; revisit when ROCm officially supports gfx1151.
- **Approval-with-modification**: user could edit the request before approving. Significant UX work; not v1.
- **DNS-rebinding mitigation**: cache resolved-and-verified IPs for the hostname's TTL. Slot: `proxy::dns::resolved_cache` module storing `(hostname, ip, expires_at)` tuples.
- **Replace Caddy with a custom Rust shim**: if you want unified audit semantics across both hosts, a tiny Axum service mirroring Guardian's pattern makes sense. Caddy's stock attack surface is already small, so the win here is uniformity, not security.
- **UniFi IaC**: `unifi-controller` Ansible modules exist; bringing the VLAN/firewall config into the repo would close the "manual precondition" gap.
- **Automatic cert renewal between hosts**: a small step-ca instance on the sandbox host as a private CA; Caddy on the AI host requests certs via ACME against it. Eliminates the "rotate every 3 years and re-distribute" runbook in favor of a handful of weeks-long certs.
- **Separate Caddy LXC per consumer VLAN**: if VLAN 30's consumer set grows large, splitting Caddy into two LXCs (one per VLAN) tightens blast radius. Currently a single LXC with two ingress interfaces is fine for the small consumer set described.
