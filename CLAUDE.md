# CLAUDE.md

Orientation document for Claude Code sessions working in this repository.

## What this repo is

A personal Zero-Trust home-lab deployment for OpenClaw (an autonomous LLM agent treated as untrusted) gated behind a Rust "Guardian" proxy on a dedicated Proxmox sandbox host, with a separate Proxmox AI host running Ollama behind a TLS-terminating Caddy front-end. The repository will eventually hold Terraform, Ansible, and Rust source; for now it holds the build plan only.

## Directory map

| Path | Purpose |
|---|---|
| `README.md` | Public landing page for GitHub. Project description, authors, copyright. No implementation detail. |
| `CLAUDE.md` | This file. Orientation and editing rules for future Claude Code sessions. |
| `project-overview/` | Historical plan versions `zerotrust-claw-build-plan-v1.md` … `v6.md`. **`v6` is the canonical source-of-truth for the build plan and has been vetted (see `regression-analysis.md`).** v1–v5 are read-only history — do not edit them and do not derive work from them. An architectural shift occured between v4 and v5, separating the project from a single-machine design to a dual-machine design. |
| `project-plan/` | The v6 plan broken into discrete, individually-loadable files (see below). The split has been verified faithful to v6 (see `transposition-review.md`). |
| `regression-analysis.md` | The completed v1 → v6 regression analysis. Records what got better, what was deliberately changed at the v4/v5 boundary, and what (if anything) was lost. Read-only reference. |
| `transposition-review.md` | The completed `project-plan/` ↔ v6 fidelity audit. Confirms each breakout file matches its v6 source range. Read-only reference. |

### Layout of `project-plan/`

Files break down into four groups:

- **Cross-cutting reference** — these are referenced by every section, so loading is targeted:
  - `purpose-and-threat-model.md` — why this system exists and what attacker model it defends against (v6 §1).
  - `conventions.md` — hosts, LXC IDs, VLANs, bridges, listening ports, filesystem paths (v6 §2). The most-referenced doc.
  - `repo-layout.md` — Terraform / Ansible / Rust crate / runbook tree (v6 §3).
  - `architecture.md` — trust tiers, component responsibilities, request flows (v6 §4).
- **Per-phase section files** — one per implementation phase, faithful to v6's phase identifiers (preserves sub-letters for phases 3b, 7a, 7b, 7c so v6 cross-references stay unambiguous):
  - `section-0.md` (Bootstrap) → `section-9.md` (Operator workflow consolidation).
- **Per-boundary transition files** — checkpoints between consecutive phases. Each describes the state of the world at that boundary, the verification commands proving the prior phase landed, and the assumptions the next phase relies on:
  - `section-N-M-transition.md` (e.g., `section-3-3b-transition.md`, `section-7a-7b-transition.md`).
- **Appendix reference** — historical/operational reference, not phase-specific:
  - `out-of-scope.md` (v6 §17).
  - `future-iterations.md` (v6 §18).
  - `references.md` (v6 §19).
  - `quick-reference.md` (v6 §20) — operator command cheat sheet.

## How to work on a phase

When asked to implement or review work for a given phase N:

1. Load `section-N.md` for the phase content.
2. Load the **inbound** transition file (`section-(N-1)-N-transition.md`) to confirm the pre-state assumptions hold.
3. Load the **outbound** transition file (`section-N-(N+1)-transition.md`) — this is the post-condition you're aiming for.
4. Pull in `conventions.md`, `architecture.md`, `repo-layout.md` only when the section actually needs them. Most sections refer to specific tables (e.g., the VLAN map, the listening-ports table) rather than the whole reference doc.
5. Treat transition files as **immutable session checkpoints**. Changing one requires auditing every dependent section to prevent expectation drift — the `section-0-1-transition.md` placeholder originally captured this rule and it still applies.

## Branch and PR workflow

All Claude-proposed changes to plan documents go through a PR flow:

1. **Working branch:** `claude`. Claude makes all edits and commits on this branch. Do not commit directly to `main`.
2. **PR target:** `main`. Open a GitHub PR from `claude` → `main` for operator review and discussion. The PR description should summarize what changed and why.
3. **Operator review:** Plan changes are discussed out of band before merging. The PR is the written record of the proposal.
4. **After merge:** Claude rebases or resets `claude` to `main` before starting the next change set. Do not accumulate unrelated changes across multiple sessions on the same branch.
5. **Assessment documents** (`project-plan/*-assessment.md`) are a recognized file type for design checkpoint documents that are not phase sections or transition files. They follow the same `<name>-assessment.md` naming convention and are proposed via PR like any other plan change.

One consequence of the single-source-of-truth rule: if a PR amends a `project-plan/` breakout file, the same amendment must also be applied to `project-overview/zerotrust-claw-build-plan-v6.md` in the same commit. PRs that drift the breakouts from v6 will not be merged.

## Editing rules

- **Single source of truth:** `project-overview/zerotrust-claw-build-plan-v6.md`. v6 has been thoroughly vetted (regression analysis v1 → v6 + transposition review against `project-plan/`); treat it as authoritative. The split files in `project-plan/` are derivations. If they drift from v6, the v6 file wins until reconciled.
- **The `project-plan/` breakouts must stay aligned with v6.** Any alteration to a breakout file — content edits, restructuring, splitting, merging, renaming — must be verified against the full v6 plan first. Confirm the change either (a) reflects v6 verbatim, or (b) is a deliberate v6 amendm