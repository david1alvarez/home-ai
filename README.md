# home-ai

A personal Zero-Trust home-lab deployment for running [OpenClaw](https://github.com/openclaw/openclaw) — an autonomous Node/TypeScript LLM agent — without exposing the rest of the home network to the prompt-injection risk that LLM agents inherently carry.

OpenClaw runs in a hardened, unprivileged LXC on a dedicated Proxmox **sandbox** host. All of its egress (LLM calls, web fetches, DNS) is forced through a Rust security proxy ("Guardian") that classifies, audits, and gates every outbound action. The local LLM (Ollama) lives on a separate Proxmox **AI** host with a Ryzen AI Max 395 / 128 GB unified memory, reached through a TLS-terminating Caddy front-end with bearer-token authentication. Frontier-model calls (Anthropic, OpenAI) require explicit per-call user approval delivered by self-hosted ntfy push.

This repository holds the build plan and (eventually) the Terraform, Ansible, and Rust source for the full deployment.

## Authors

- David Alvarez
- Brian Alvarez

## Copyright

© 2026 David Alvarez and Brian Alvarez. All rights reserved.

No license is granted for use, modification, or redistribution of this repository or its contents, in whole or in part, without prior written permission from the authors.

## Repository orientation

- `CLAUDE.md` — orientation document for Claude Code sessions; the entry point if you (or an agent) are new to the repo.
- `project-plan/` — the active build plan, broken into per-phase section files, per-boundary transition checkpoints, and cross-cutting reference docs.
- `project-overview/` — historical plan versions (`v1`–`v6`); `v6` is the canonical version that drives `project-plan/`.
