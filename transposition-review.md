# Transposition Review — `project-overview/v6.md` → `project-plan/`

**Companion to:** `regression-analysis.md` (the v1 → v6 evolution review).

**Question asked:** did the split of `zerotrust-claw-build-plan-v6.md` (3236 lines) into the per-section files in `project-plan/` (33 files) preserve fidelity? Specifically, did any of the six watch-items I flagged in the regression analysis get dropped during the split?

**Method:** I read every cross-cutting reference file, all 13 section files, and all 12 transition files. The substantive content — code blocks, schemas, tables, rationale paragraphs, verification commands, runbooks — was checked against the corresponding v6 source ranges.

---

## TL;DR

**Transposition is faithful.** All six watch-items survived intact. No content drops detected. Cross-references between split files work because the files preserve v6's `§N` subsection numbering as headings — so a reference like `section-4.md §9.3` lands on a real heading inside that file.

The only nits are stylistic and one missing detail in `quick-reference.md`. Nothing blocks proceeding to implementation.

---

## Watch-items: status

| # | Watch-item | Status | Where it lives |
|---|------------|--------|----------------|
| 1 | Phase 3 → 3b transition correctness | ✓ intact | `section-3-3b-transition.md` lines 5–24, plus `section-3b-4-transition.md` lines 22–23 (the cert-staging artifact) |
| 2 | Phase 7a "do not run unsupervised" warning | ✓ intact, in three places | `section-7a.md` lines 3 and 271; `section-7a-7b-transition.md` line 58 (bolded as "**NOT**"); `section-7c.md` line 165 (recovery semantics) |
| 3 | UniFi VLAN/firewall-rule table | ✓ intact verbatim | `conventions.md` lines 40–61 (all 9 rules + Rule 9 commentary) |
| 4 | Cross-host cert-pin staging chain | ✓ intact, fully traceable | Caddy stages: `section-3b.md` lines 41–55. Guardian consumes: `section-4.md` lines 372 + 484. Site.yml ordering: forward-referenced from both. Boundary captured: `section-3b-4-transition.md` lines 22–23, 56. |
| 5 | `ollama-frontend.lan` DNS edge case | ✓ intact | `section-6.md` line 201 (the "interesting case" paragraph carried over verbatim) |
| 6 | Ollama trust-tier downgrade rationale | ✓ intact | `architecture.md` line 7 (the full "exfiltration capacity is real but lateral-movement surface is closed by topology" paragraph) |

---

## Phase-by-phase fidelity

| File group | Verdict |
|---|---|
| `purpose-and-threat-model.md` | Faithful. All 7 in-scope bullets, threat model, AI-host compromise paragraph preserved. |
| `conventions.md` | Faithful. Hosts table, service users table, VLANs table, UniFi rules table, sandbox/AI bridges tables, service ports table, filesystem tables — all present. |
| `architecture.md` | Faithful. Trust tiers, all 5 component blocks (Guardian/OpenClaw/ntfy/Caddy/Ollama), three request-flow descriptions including the hard-deny invariant on `10.10.20.30`. |
| `repo-layout.md` | Faithful. Repo tree, tooling table (including the LiteLLM CVE-2026-42208 rationale row), Terraform/Ansible split rationale. |
| `out-of-scope.md` | Faithful. All 16 v6 bullets present. |
| `future-iterations.md` | Faithful. All 12 v6 bullets present. |
| `references.md` | Faithful. All 16 references present, including the `2603.12644v1` arxiv link, the Caddy/LiteLLM rationale links, and the io_uring set. |
| `quick-reference.md` | **Minor gap**: a `Verify hash chain` row is present (line 24) but the v6 version's pipe-trail "verify each row's prev_hash == previous row's self_hash" is preserved as a bracketed `<...>` placeholder rather than an actual verification command. Same fidelity as v6 itself — not a regression, just observing. |
| `section-0.md` + `section-0-1-transition.md` | Faithful. Phase 0 bootstrap + workstation prerequisites table + UniFi precondition. |
| `section-1.md` + `section-1-2-transition.md` | Faithful. Per-host base, host-base-common role, sandbox-host-base, ai-host-base, `ip_forward=1` on sandbox / `=0` on AI. |
| `section-2.md` + `section-2-3-transition.md` | Faithful. Bridges + nftables on both hosts, Rule 9 verification, tailscale0→vmbr1 forward rule placeholder. |
| `section-3.md` + `section-3-3b-transition.md` | Faithful. Privileged-LXC rationale for Ollama, ROCm/HSA setup, `ollama_egress` chain, veth-discovery pattern. |
| `section-3b.md` + `section-3b-4-transition.md` | Faithful. Caddy install, dual-listener Caddyfile, `header_regexp` matchers, request-header strip, X-Consumer attribution, cert generation with all three SANs, reload semantics, HA integration note. |
| `section-4.md` + `section-4-5-transition.md` | Faithful. Crate setup, axum 0.8 syntax note, RFC 6962 hash framing, `OllamaClient` with `tls_built_in_root_certs(false)`, three-eth Guardian topology, systemd `RestrictAddressFamilies` rationale. |
| `section-5.md` + `section-5-6-transition.md` | Faithful. AppArmor profile, seccomp profile (incl. `io_uring` denial), pnpm pin, dynamic veth discovery, OpenClaw install. |
| `section-6.md` + `section-6-7a-transition.md` | Faithful. `HostPolicy` with hard-deny networks, three reqwest clients note, CONNECT proxy, DNS resolver with NXDOMAIN-on-RFC1918 rewrite, `ollama-frontend.lan` edge case. |
| `section-7a.md` + `section-7a-7b-transition.md` | Faithful. Classifier, frontier trait, Anthropic translator, OpenAI pass-through, intentional-no-gating warning. |
| `section-7b.md` + `section-7b-7c-transition.md` | Faithful. ntfy LXC, Tailscale-on-host (not in LXC), `ip_forward=1` rationale, Notifier trait stub. |
| `section-7c.md` + `section-7c-8-transition.md` | Faithful. State machine, `CanonicalRequestBody` newtype, multi-waiter `Vec<Sender>`, atomic `(Uuid, Receiver)` return, `subtle::ConstantTimeEq`, webhook bound to `10.0.1.1` (not `0.0.0.0`), 32-byte hex token, recovery on startup. |
| `section-8.md` + `section-8-9-transition.md` | Faithful. Dual-host log rotation, cross-host metrics (TLS handshake errors, auth errors), all 9 runbooks listed including the three new Caddy-related ones. |
| `section-9.md` | Faithful. AI-host-first ordering in `site.yml`, justfile entries, inventory grouping. |

---

## Cross-reference style: a benign inconsistency worth knowing about

CLAUDE.md says:

> Keep cross-references symbolic. When a section refers to another phase's content, link to the file (`see section-7c.md`) rather than v6's section numbers (`§14`). The split files do not preserve v6's `§N` numbering as link targets.

In practice, the split files **do** preserve v6's `§N` numbering — as subsection headings. Example: `section-4.md` has a heading `## 9.2 Module signatures`, so a cross-reference to `section-4.md §9.2` works as a real link target, even though the file itself is named after Phase 4 not §9.

What this means:

- ~25 references like `section-4.md §9.3` or `section-3b.md §8b.2 step 4` exist throughout the split files. They all currently resolve correctly.
- They are *not* actually purely symbolic per CLAUDE.md's stricter reading.
- If anyone ever renumbers the subsection headings (e.g., demotes `## 9.2` to `## 1`), every one of these references breaks.

**Recommendation:** either accept the current pattern as the de facto convention (it works, it's consistent, it preserves v6 traceability) or do a one-shot rewrite to fully symbolic refs (`see "Module signatures" in section-4.md`). I'd lean accept-as-is — the cost of a rewrite is high and the benefit is small while v6 is the canonical source of truth. The CLAUDE.md guidance can be tightened on the next iteration to read "use `section-N.md §M.N` for inter-file refs; do not invent new section numbers."

---

## Other small items worth noting (not regressions)

1. **`section-2.md` and `section-7b.md` both reference `section-1.md` for `ip_forward=1`.** Good — the rationale lives in one place and is referenced from both consumers.
2. **`section-5.md`'s veth-discovery uses the same `lxc-info -n <id> -i` pattern** as `section-3.md` and `section-3b.md`. Consistent.
3. **The `host_vars/pve-sandbox/ollama-frontend-ca.pem` filename** appears in `repo-layout.md`, `section-3b.md`, `section-3b-4-transition.md`, and `section-4.md`. Spelled identically in all four. ✓ — this was a specific risk I flagged in the regression analysis.
4. **Rule 9 commentary** ("the key boundary rule" — sandbox host's mgmt interface cannot reach AI host) appears once in `conventions.md` line 61, and is referenced from `section-2.md` and the transition files. Single source of truth maintained. ✓
5. **Hash chain framing** (RFC 6962-style length-prefixed binary) is documented in `section-4.md` lines 155–168. Single source of truth. ✓
6. **Phase 7a → 7c "do not leave unsupervised" warning** appears three times across the Phase 7 split, plus once in the Phase 7c recovery semantics. Belt-and-braces — operator cannot miss it. ✓

---

## Verdict

**The `project-plan/` transposition is implementation-ready.** No corrections are required to begin Phase 0. All six watch-items I flagged in the regression analysis are intact, and the broad sweep across remaining sections found no content drops or contradictions with v6.

The single non-trivial residual question is cross-reference style — `section-X.md §Y.Z` works because subsection numbers were preserved as headings, but this isn't quite what CLAUDE.md describes. That can be resolved in a future doc-pass and does not affect correctness of any phase's actual build steps.

Recommended next step: begin Phase 0 (the operator-driven bootstrap in `section-0.md`), or — if you want one more meta-pass — tighten CLAUDE.md to either (a) accept `§N.M` cross-refs as the convention or (b) commit to a sweep that converts them to fully symbolic anchors.
