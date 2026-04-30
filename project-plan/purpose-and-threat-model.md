# Purpose and threat model

OpenClaw is an autonomous agent: long-running, action-oriented, self-driven across sessions. It reads files, browses the web, runs subprocesses, calls LLMs (cloud and local), and acts on its own outputs. Its primary security failure mode is prompt injection — adversarial content embedded in a document, web page, or skill payload steering the agent into actions the user did not intend. See [arxiv.org/2603.12644v1](https://arxiv.org/html/2603.12644v1) (FASA / ClawGuard) for a published taxonomy of OpenClaw threats.

This system treats every output of OpenClaw and the LLMs it consults as untrusted. Trust is granted by Guardian — a Rust process with no LLM logic — at clearly-defined choke points: the LLM provider endpoint, the HTTP forward proxy, and the DNS resolver. Frontier-model calls additionally require explicit per-call user approval delivered to the user's phone via self-hosted ntfy.

**In scope:**
- Sandboxing OpenClaw's runtime in an unprivileged LXC with hardened AppArmor and seccomp profiles, on a dedicated sandbox host.
- Forcing all OpenClaw egress through Guardian; blocking all LAN access from OpenClaw including the cross-host AI link.
- Routing every LLM call through Guardian, including the local model. Guardian reaches the local model only over the sandbox-to-AI crosslink VLAN, terminated at Caddy on the AI host with bearer auth + TLS leaf-cert pinning.
- Holding frontier-model calls for user approval up to 12 hours via ntfy.
- Audit log with hash-chain integrity on the sandbox host (Guardian); access log with bearer-token attribution on the AI host (Caddy).
- Disaster recovery via Terraform + Ansible per host, with separate state files.
- Multi-tenant access to the AI host: Guardian on the sandbox-to-AI VLAN, Home Assistant (and additional future consumers) on the trusted-consumer VLAN. Each consumer has its own bearer token, distributed via Ansible.

**Threat model:** non-targeted; one standard CVE in the Linux kernel or in OpenClaw should not lead to LAN compromise or unauthorized frontier-model spending. Compromise of the AI host (Ollama or Caddy) gives the attacker GPU/memory and outbound internet (for `ollama pull`) but no path to Guardian's secrets, OpenClaw's workspace, or the sandbox host's filesystem. This plan is not designed to withstand a nation-state-grade adversary or a targeted 0-day.

**Out of scope:** see [out-of-scope.md](out-of-scope.md).
