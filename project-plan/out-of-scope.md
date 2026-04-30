# Out of scope

This plan does not cover:

- Framework Desktop physical assembly. Beelink (or whichever) sandbox-host physical assembly.
- Proxmox install media creation, on either host.
- Existing Tailscale tenant setup. The `tailscale-host` role assumes you have a Tailscale account and auth key.
- Backup strategy beyond Proxmox ZFS snapshots. Off-host backup of `/var/lib/guardian/guardian.db` and Caddy's access logs is recommended but not implemented.
- Secret management beyond ansible-vault + restrictive-mode TOML files. No HashiCorp Vault, no SOPS.
- HMAC-signed webhook URLs (a possible alternative to the bearer-token query-string scheme; not selected for v1).
- TLS termination via public CA (Caddy + Let's Encrypt). The webhook uses self-signed TLS over Tailscale; Caddy's leaf cert is self-signed and pinned.
- Streaming frontier responses. By design, frontier requests are forced to `stream: false` to enable response approval.
- Sandbox-escape testing. Required, but tracked separately and does not require this plan's context.
- Observability beyond per-host logs and Guardian's local Prometheus endpoint. No central log shipping, no cross-host metrics aggregation.
- DNS-rebinding mitigation across successive CONNECTs to the same hostname. Tolerated gap under the threat model in [purpose-and-threat-model.md](purpose-and-threat-model.md). See [future-iterations.md](future-iterations.md).
- **Automated UniFi configuration.** VLAN definitions and firewall rules are a precondition (see [conventions.md](conventions.md), `section-2.md` §7.0). UniFi's API has tooling — `unifi-cli`, the Network Application controller — but bringing it under Terraform/Ansible is not in v1 scope. The required state is documented; verify by hand.
- **Automated cert-pin sync between hosts.** This plan stages the Caddy leaf cert via Ansible's slurp+copy pattern through localhost. A Vault-style central secret broker would be cleaner. Out of v1 scope.
- **Per-key rate limiting at Caddy.** Stock Caddy supports request limits via the `limits` directive, but a multi-tenant rate limit across consumers needs more thought. Out of v1 scope.
- **Multi-AI-host scaling.** This plan has exactly one AI host. Adding a second (e.g., for redundancy or model-class separation) requires Caddy-side load-balancing or a separate Caddy per host. Out of v1 scope.
- **Centralized audit across both hosts.** Guardian's audit log lives on the sandbox host; Caddy's access log lives on the AI host. Cross-correlation requires manual log fetch or a future shipping pipeline.
