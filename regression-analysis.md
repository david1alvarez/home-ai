# Regression Analysis — v1 → v6 Build Plan

**Question asked:** going from `zerotrust-claw-build-plan-v1.md` through `v6.md`, were the revisions productive? Have we lost any key functionality (especially anything unexpected)?

**Scope rule:** intermediate regressions that were fixed by v6 are not counted. Only the *net* v1 → v6 delta matters here.

---

## TL;DR

The revisions are **net productive**. v6 is strictly stronger than v1 on every dimension I checked: threat model is sharper, security boundaries are doubled (topology + policy), the Guardian core logic is hardened (canonicalization newtype, multi-waiter approvals, length-prefixed hash framing, TLS leaf-pinning, constant-time crypto via `subtle`), phasing is more testable (Phase 7 split into 7a/7b/7c), and operations gained the dual-host runbooks needed for the new topology.

**No core functionality was lost.** The only deliberate "loss" is single-host simplicity, traded for the explicitly-requested ability to expose the local LLM to other consumers (Home Assistant et al.) without dragging them through OpenClaw's gating regime — which is the architectural goal stated in the v4 → v5 shift.

The handful of items I'd flag for review are documentation-quality risks during the project-plan transposition, not regressions in the plan itself. They're listed at the end.

---

## What got materially better (v1 → v6)

### 1. Threat-model framing is sharper

| | v1 | v6 |
|---|---|---|
| In-scope bullets | 6 | 7 (adds: multi-tenant access to AI host with per-consumer bearer tokens) |
| Trust delta acknowledgement | implicit | explicit "Trust delta from v4" paragraph: Ollama now has outbound internet for `ollama pull`; mitigation called out (UniFi rule 8, host-only `vmbr1`) |
| Compromise scenarios | one-liner | distinguishes "compromise of AI host" vs "compromise of sandbox host"; spells out what each gives the attacker |

The v6 model is honest about what got weaker (Ollama is no longer fully air-gapped) and what offsets that weakness (topology + UniFi belt-and-braces). v1 left this as the reader's exercise.

### 2. Defense-in-depth is now topology-enforced, not policy-enforced

v1 relied on `nftables` policy on the host to keep OpenClaw away from the LAN. v6 puts OpenClaw on a host-only bridge (`vmbr1`) **with no uplink at all**. The plan explicitly states: *"Even if every nftables rule failed, OpenClaw could not reach the LAN or the AI host: the L2 path does not exist."* That's a meaningful upgrade — a single nftables config bug in v1 would have been a LAN-leak; in v6 it's a no-op.

The same pattern shows up in three more places:

- The hard-deny on RFC1918 in the forward proxy now has an explicit invariant ("OpenClaw cannot reach Caddy at `10.10.20.30` even by trying — `10/8` catches it"), backed by a verification command in Phase 6.
- UniFi Rule 9 prevents the sandbox host's *own* management interface from reaching the AI host, even if Guardian is bypassed.
- Ollama's outbound `ollama pull` interface (VLAN 40) is firewalled to "WAN only, no RFC1918" at the UniFi layer.

### 3. Guardian core logic is hardened

These are the substantive code-level changes between v1's Phase 4/7 spec and v6's:

- **Hash chain framing** moved from naive string concatenation to RFC 6962-style length-prefixed binary framing (`u64_be(seq) || u64_be(ts) || u32_be(len) || bytes || prev_hash`). Prevents framing-ambiguity attacks where two different event payloads could collide on the same hash.
- **`CanonicalRequestBody` newtype** — constructible only via `from_raw()`. The type system now enforces that the canonicalization pipeline (parse → force `stream:false` → recursive key-sort → reserialize without whitespace) is the single point of computing the content hash. v1 left this as a "caller pre-canonicalizes" convention.
- **Atomic submit + receiver**: v1's `submit_request → Uuid` followed by a separate `await_request_decision(uuid)` had a race window where the row could be decided before the waiter registered. v6 returns `(Uuid, oneshot::Receiver)` from `submit_request` in one shot.
- **Multi-waiter support**: v6 stores `Vec<oneshot::Sender>` per row, so concurrent requests that dedup onto the same `content_hash` all get notified on a single decision. v1 didn't model this.
- **Constant-time token comparison**: explicit `subtle::ConstantTimeEq` in v6 vs. v1's hand-wave "constant-time compare."
- **TLS leaf-cert pinning** for the Guardian → Caddy hop: `tls_built_in_root_certs(false)` plus pinned cert only — no WebPKI dependency on the LAN.
- **Three reqwest clients** (Ollama-pinned, frontier-system-roots, forward-proxy-system-roots) instead of one. Each has the cert/auth posture appropriate to its destination.

### 4. Phasing is more testable

v1 had a monolithic Phase 7 that bundled the classifier, frontier clients, and the approval state machine. v6 splits it into:

- **7a** — classifier + frontier clients with **no gating**. The plan flags this as intentionally unsafe ("don't run unsupervised") and is purely a milestone where you can exercise the frontier-client translation logic against real Anthropic/OpenAI without the approval surface complicating debugging.
- **7b** — ntfy + Tailscale + the `Notifier` trait + a stub. No consumer wires up to it yet.
- **7c** — wires 7a and 7b together, gates everything.

Each split is independently verifiable. v1 had no equivalent intermediate state.

### 5. Operations matured to match the topology

| | v1 | v6 |
|---|---|---|
| Phases | 1–9 | 0–9 (Phase 0 = bootstrap formalised) |
| Runbooks | 6 | 9 (adds Caddy bearer rotation, Caddy TLS rotation, add-trusted-consumer) |
| Disaster-recovery ordering | n/a | explicit: AI host first (Caddy regenerates leaf cert) → sandbox host (Guardian pins it) |
| Phone CA re-trust after DR | unaddressed | runbook step |
| Cross-host metrics | n/a | `guardian_upstream_tls_handshake_errors_total`, `..._auth_errors_total` (early warning for cert/bearer drift) |
| Terraform state | single root | per-host roots, isolated state files |

### 6. Future-iterations table aged correctly

All seven v1 future-work items are still slotted in v6 (`api::auth::rate_limit`, `api::llm::cache`, VFIO/GPU passthrough, approval-with-modification, etc.), with the same module-path notation. v6 adds five more (DNS-rebinding mitigation, UniFi IaC, automatic cert renewal between hosts, separate Caddy-per-VLAN, "replace Caddy with a Rust shim for unified audit"). Nothing dropped.

One semantic shift worth noting: v1's "rate limiting per client key" lived inside Guardian (one client = OpenClaw). v6 reframes this as "rate limiting per consumer at Caddy" because the multi-tenant boundary moved to the AI host. That's a relocation, not a loss.

---

## What was deliberately changed (v4 → v5 architectural shift)

This is the explicit intent the operator stated and has the largest blast radius, so it warrants its own pass.

**Before (v1–v4):** single Proxmox host. Two host-only bridges (`vmbr1`, `vmbr2`). Ollama on `vmbr2`, fully air-gapped — Guardian its only peer, no internet. Single tenant (OpenClaw). Three LXC IDs in 200-block.

**After (v5–v6):** two Proxmox hosts (`pve-sandbox`, `pve-ai`). Ollama moves to AI host behind a Caddy front-end (LXC 304). VLAN 20 trunks Guardian to Caddy (TLS + bearer + leaf-pinning). VLAN 30 exposes Caddy to other consumers (Home Assistant, future). VLAN 40 lets Ollama do `ollama pull` outbound. Sandbox-host LXCs in 200-block, AI-host LXCs in 300-block.

**What this gains:**
- HA (and any future consumer) can reach the local LLM without going through Guardian's approval gate, which is OpenClaw-specific. The user explicitly called this out as the motivation for the split.
- Cleaner blast-radius story per host: lose the AI host, OpenClaw is degraded but Guardian's audit chain and approval state are intact.
- Per-host Terraform state — losing one host's state file doesn't poison the other.

**What this costs:**
- Ollama is no longer fully air-gapped. It has outbound internet on VLAN 40. v6 mitigates this with UniFi Rule 8 (no RFC1918 reach from VLAN 40), so a compromised Ollama gets WAN egress but no lateral movement onto the consumer VLANs.
- Two cross-host secrets to rotate: the bearer token from Guardian to Caddy, and Caddy's TLS leaf cert (which Guardian pins). v6 adds runbooks 07 and 08 to cover this.
- More moving parts: Caddy LXC, two extra VLANs, UniFi precondition.

The trade is explicit, documented, and defended. Ollama's reduced isolation is the only place where v6 is *less* defensive than v1, and it's a knowing trade for the multi-tenant goal — not an accident.

---

## What was lost (audited, with findings)

I went through every section of v1 looking for things that disappear in v6. Net findings:

**Nothing material lost.** Specifically:

- AppArmor profile for OpenClaw: identical between v1 and v6 (verified rule-by-rule).
- Seccomp profile for OpenClaw: identical (including the `io_uring` denial — see references for rationale).
- Audit event types (`request_received`, `upstream_requested`, `upstream_responded`, `response_returned`, policy decisions, approval transitions): all present in v6, plus new `consumer_attribution` semantics on Caddy's side.
- SQLite migrations (`0001_audit.sql`, `0002_audit_classifications.sql`, `0003_approvals.sql`): all present, schemas unchanged.
- Approval state machine phases (`req_pending → resp_pending → done`, `denied`, `expired`): all present.
- 12-hour approval timeout, periodic sweep: present.
- Hash-chain integrity: present and strengthened (RFC 6962 framing).
- Disaster recovery via Terraform + Ansible: present and improved with per-host ordering.
- Streaming-disabled-for-frontier rule: still in scope, still in `out-of-scope` for streaming responses. Unchanged.
- The `out-of-scope` list mostly grew. The one item that *moved* is "Multi-host operation" — v1 listed it as out of scope, v6 brought it into scope.

**One nuance worth flagging:**

v1's references include a LiteLLM ↔ OpenClaw integration link as a positive pattern. v6 explicitly removes that and replaces it with a CVE-2026-42208 citation as the rationale for *not* using LiteLLM. This is intentional — an upstream CVE landed during the planning iterations and the design responded to it. Worth knowing if the project-plan transposition references LiteLLM anywhere; it should not.

**One semantic loss that the user may or may not care about:**

v1's threat-model bullet "Multi-user operation. Single operator, single OpenClaw instance." is preserved in v6 *for OpenClaw*, but v6 introduces multi-tenancy at the Caddy layer. That's not a contradiction — OpenClaw remains single-tenant; the LLM endpoint is multi-tenant. But a casual reader of v1 might miss that v6 has split "users" into "OpenClaw is one tenant" and "consumers of the local LLM are many tenants." The project-plan files need to be precise about which "user" is meant in each section.

---

## Things to watch when comparing against `project-plan/`

These aren't regressions in v6, but they are likely places where the split into per-section files in `project-plan/` could lose fidelity:

1. **Phase 3b vs. Phase 3.** v6 inserts `## 8b. Phase 3b — Caddy front-end LXC` between Phase 3 (Ollama) and Phase 4 (Guardian). The `project-plan/` directory has a `section-3b.md` and a `section-3-3b-transition.md`, which preserves this. Verify the inbound transition (`section-3-3b-transition.md`) correctly captures the post-Phase-3 state — Ollama is up but unreachable until Caddy lands.

2. **Phase 7 split (7a/7b/7c).** v6's three sub-phases each end with a `PHASE_7X_NOTES.md` file (an in-tree note documenting the deliberately-incomplete intermediate state). The `project-plan/` files are `section-7a.md`, `section-7b.md`, `section-7c.md` plus their transitions. Check that the transition files (`section-7a-7b-transition.md`, `section-7b-7c-transition.md`) carry forward the "Phase 7a leaves the system intentionally ungated — do not run unsupervised" warning, because losing that note in the split would be a real regression.

3. **VLAN/firewall-rule table.** This table in v6 §2.3 is referenced by Phase 2, Phase 3, Phase 3b, Phase 5, and Phase 8. If `project-plan/conventions.md` doesn't include the full UniFi-rules table verbatim, downstream sections that say "see Rule 9" will break. Verify the table is present in full.

4. **Cross-host cert-pin staging.** v6 has a specific dance: Caddy generates a self-signed leaf cert; Ansible slurps it into `host_vars/pve-sandbox/ollama-frontend-ca.pem`; Guardian role consumes it. This pattern shows up in §3 (repo layout), §8b (Caddy role), §9 (Guardian role), §16 (site.yml ordering). All three call sites must agree, and if any of the split files describes one without the others, the integration breaks.

5. **`ollama-frontend.lan` hostname resolution.** v6 §11 has a subtle note about `/etc/hosts` not being consulted by hickory's recursive resolver path, so OpenClaw's DNS query for `ollama-frontend.lan` correctly returns NXDOMAIN. This is a single-paragraph correctness argument in a long phase — easy to drop in transposition. Worth checking.

6. **Ollama trust-tier downgrade rationale.** v6 §4.1 spends a paragraph explaining why Ollama is still "semi-trusted" despite gaining outbound internet. If `project-plan/architecture.md` shortens this, the regression analysis loses the most important defensive-reasoning paragraph in the whole plan.

---

## Verdict

The v1 → v6 evolution is the rare planning iteration that's strictly better at the end than at any intermediate point: every change either (a) responded to an external constraint (CVE-2026-42208, multi-tenant requirement) or (b) tightened a security or testability invariant (canonicalization newtype, multi-waiter, RFC 6962 framing, Phase 7 split). The architectural shift between v4 and v5 is large but well-defended, and v6 properly absorbs it without leaving any v4-era invariant unmaintained.

Recommendation: proceed with the `project-plan/` transposition review, focusing on the six watch-items above. None of them are bugs in v6 — they're places where the per-section split is most likely to drop a load-bearing sentence.
