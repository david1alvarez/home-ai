# Phase 7c — Approval state machine + webhook + recovery

**Goal:** Wire 7a and 7b together. Guardian holds frontier requests pending user approval (up to 12 hours), prompts via ntfy, accepts approvals/denials via the TLS webhook, recovers state across restarts, and delivers responses (or denials, or timeouts) back to OpenClaw. End-to-end gated frontier call.

**Prerequisites:** Phases 7a and 7b complete.

**Time-source assumption.** All time-sensitive logic in this phase — `expires_at` calculations, the 60-second sweep loop, the 12-hour default timeout, the 60-second idempotency window — depends on the host clock being correct and the LXC inheriting it. PVE's chrony (verified in `section-1.md` §6.2) plus unprivileged LXC inheritance of `CLOCK_REALTIME` satisfies this. If Guardian is ever moved to a KVM guest with `kvm-clock` drift, or to a host without active NTP, expect non-obvious approval-flow misbehavior (premature expiry, retries that don't dedupe). Guardian uses `chrono::Utc::now()` exclusively; no reliance on monotonic clock for cross-restart durations because pending rows persist absolute timestamps.

## 14.1 New crate dependencies

```toml
hmac = "0.12"
dashmap = "6"
tokio-rustls = "0.26"
rustls-pemfile = "2"
subtle = "2"
```

(`async-trait`, `url`, `secrecy` already added in earlier phases.)

## 14.2 Approval state machine — `src/approval/mod.rs`

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPhase {
    ReqPending,
    ReqApproved,
    ReqDenied,
    RespPending,
    RespApproved,
    RespDenied,
    Expired,
    DeliveryFailed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingApproval {
    pub request_id: Uuid,
    pub phase: ApprovalPhase,
    pub provider: FrontierProvider,
    pub model: String,
    pub content_hash: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub deny_message: Option<String>,
}

pub struct ApprovalManager {
    pool: DbPool,
    config: Arc<ApprovalConfig>,
    notifier: Arc<dyn Notifier>,
    waiters: Arc<DashMap<Uuid, Vec<oneshot::Sender<ApprovalEvent>>>>,
}

#[derive(Debug, Clone)]
pub enum ApprovalEvent {
    RequestApproved,
    RequestDenied { message: Option<String> },
    ResponseApproved,
    ResponseDenied { message: Option<String> },
    Expired,
}

impl ApprovalManager {
    pub async fn new(pool: DbPool, config: Arc<ApprovalConfig>,
                    notifier: Arc<dyn Notifier>) -> anyhow::Result<Self>;

    /// Persist pending approval, push notification. Returns the request_id
    /// AND the receiver to await on, atomically. The caller awaits the
    /// receiver while holding its HTTP connection.
    ///
    /// Idempotent on (content_hash, recent window): if a pending row with
    /// the same content_hash exists within `idempotency_window_secs`,
    /// returns the existing row's request_id and a fresh receiver attached
    /// to that row. Multiple waiters per row are supported.
    ///
    /// The `CanonicalRequestBody` newtype is constructible only via
    /// `CanonicalRequestBody::from_raw`, which runs the canonicalization
    /// pipeline. The type system therefore enforces a single
    /// canonicalization point — callers cannot pass un-canonicalized bytes.
    pub async fn submit_request(
        &self,
        provider: FrontierProvider,
        model: &str,
        body: &CanonicalRequestBody,
        summary: ApprovalSummary,
    ) -> anyhow::Result<(Uuid, oneshot::Receiver<ApprovalEvent>)>;

    pub async fn submit_response(
        &self,
        request_id: Uuid,
        body: &[u8],
        summary: ApprovalSummary,
    ) -> anyhow::Result<oneshot::Receiver<ApprovalEvent>>;

    /// Webhook handlers — invoked from api::approval. These transition
    /// the row's phase via UPDATE WHERE phase = <expected>, then fire
    /// every registered sender for the row. Zero-rows-affected on the
    /// UPDATE is an error and no waiters fire.
    pub async fn approve_request(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_request(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;
    pub async fn approve_response(&self, request_id: Uuid) -> anyhow::Result<()>;
    pub async fn deny_response(&self, request_id: Uuid, message: Option<String>)
        -> anyhow::Result<()>;

    /// Periodic sweep — flips expired rows, fires Expired to all waiters.
    pub async fn sweep_expirations(&self) -> anyhow::Result<()>;

    /// On startup: re-publish pending notifications that predate the last
    /// seen timestamp. Pre-restart waiters are gone — their connections
    /// died — but pending rows persist. New retries from OpenClaw deduplicate
    /// via content_hash and attach fresh receivers to the existing rows.
    pub async fn recover_on_startup(&self) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalSummary {
    pub provider: String,
    pub model: String,
    pub message_count: usize,
    pub estimated_input_tokens: usize,
    pub system_prompt_excerpt: Option<String>,
    pub last_user_message_excerpt: Option<String>,
}
```

**`content_hash` canonicalization.** The hash is the dedup key. It's computed over a canonicalized form of the request body, not the raw bytes:

1. Deserialize the original body to `serde_json::Value`.
2. Force `stream` to `false` (insert if missing).
3. Sort all object keys recursively (walk the tree; `serde_json::Value` doesn't sort by default).
4. Serialize back to bytes with no whitespace.
5. SHA-256.

This way, OpenClaw retries with `stream: true` on the original body land on the same hash as the first attempt with `stream: false`, and retries with the same content but reordered JSON keys also dedupe correctly.

**Newtype-enforced canonicalization.** The contract "caller canonicalizes" is too easy to bypass with a `body: &[u8]` signature. Use a newtype constructible only via the canonicalization function:

```rust
/// Wraps a request body that has been through `canonicalize_request_body`.
/// The only constructor runs the pipeline; downstream callers cannot
/// fabricate a `CanonicalRequestBody` from arbitrary bytes.
#[derive(Debug, Clone)]
pub struct CanonicalRequestBody(Bytes);

impl CanonicalRequestBody {
    pub fn from_raw(raw: &[u8]) -> Result<Self, ApiError> {
        Ok(Self(canonicalize_request_body(raw)?))
    }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    pub fn content_hash(&self) -> [u8; 32] { sha2::Sha256::digest(&self.0).into() }
}

// Internal helper. NOT pub — the only public path is through the newtype.
fn canonicalize_request_body(raw: &[u8]) -> Result<Bytes, ApiError>;
```

`submit_request` takes `&CanonicalRequestBody`; `handle_frontier` constructs one with `CanonicalRequestBody::from_raw(&body)?`. The type system now enforces a single canonicalization point. Tests on `from_raw` must include cases where stream is true/false/missing/non-boolean (the last returns error), plus JSON-key-order equivalence producing identical bytes.

`waiters` ties webhook callbacks to in-flight HTTP handlers. Map value is `Vec<oneshot::Sender<ApprovalEvent>>` — multiple receivers per row (from concurrent dedupe-matched submissions) all fire. Webhook transition: take the entire vector out for that key, send to each sender; receivers that were dropped just produce a quiet send error.

After Guardian restart, in-flight handlers are gone. Pending rows persist. New retries from OpenClaw match the existing row via dedup and attach fresh waiters. If user already approved before retry, the row is in `ReqApproved` and the handler proceeds directly.

## 14.3 Migration `0003_approvals.sql`

```sql
CREATE TABLE approvals (
    request_id    TEXT PRIMARY KEY,
    phase         TEXT NOT NULL,
    provider      TEXT NOT NULL,
    model         TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    request_body  BLOB NOT NULL,
    response_body BLOB,
    deny_message  TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    notification_id_request  TEXT,
    notification_id_response TEXT
);

CREATE INDEX idx_approvals_phase       ON approvals(phase);
CREATE INDEX idx_approvals_content     ON approvals(content_hash, created_at);
CREATE INDEX idx_approvals_expires_at  ON approvals(expires_at)
    WHERE phase IN ('req_pending', 'resp_pending');
```

`request_body` stores the canonicalized bytes (stream:false, sorted keys) that go upstream. The user approves what gets sent. `response_body` stores the full buffered response.

## 14.4 Webhook handlers — `src/api/approval.rs`

Webhook listener runs on `10.0.1.1:9443` with TLS. Mounted on a *separate* axum router from the LLM endpoint — different listening socket, different middleware stack.

**HTTP method: POST.** All four state-changing endpoints take POST. Tap-from-notification works because ntfy actions specify `method: "POST"` (see `section-7b.md` §13.3). Manual curl examples in [quick-reference.md](quick-reference.md) use `-X POST`. Route registration uses axum 0.8 path syntax (`{request_id}`, not `:request_id`):

```rust
pub fn routes() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/approve/{request_id}",  axum::routing::post(approve_request))
        .route("/deny/{request_id}",     axum::routing::post(deny_request))
        .route("/approve_response/{request_id}", axum::routing::post(approve_response))
        .route("/deny_response/{request_id}",    axum::routing::post(deny_response))
        .route("/healthz", axum::routing::get(healthz))
        .route("/ca",      axum::routing::get(serve_ca_cert))
}

async fn approve_request(
    State(state): State<AppState>,
    Path(request_id): Path<Uuid>,
    Query(params): Query<TokenQuery>,
) -> Result<Json<ApprovalAck>, ApiError>;

async fn deny_request(
    State(state): State<AppState>,
    Path(request_id): Path<Uuid>,
    Query(params): Query<TokenQuery>,
    body: Option<Json<DenyBody>>,
) -> Result<Json<ApprovalAck>, ApiError>;

// Symmetric for response approval/denial.

#[derive(Deserialize)]
struct TokenQuery { token: String }

#[derive(Deserialize)]
struct DenyBody { message: Option<String> }

#[derive(Serialize)]
struct ApprovalAck {
    request_id: Uuid,
    new_phase: ApprovalPhase,
}
```

**Token validation:** constant-time compare against `state.config.approval.webhook_token`. Use `subtle::ConstantTimeEq` (add `subtle = "2"` to deps). Mismatch → 401 with no body content (no information about whether request_id exists). Token is a 32-byte random hex value generated at provision time, stored in `secrets.toml`.

**Healthz endpoint:** `/healthz` returns 200 OK with no auth requirement, used by the `section-7b.md` §13.6 verification step. `/ca` serves the CA cert with no auth (it's public anyway).

## 14.5 TLS for the webhook

Self-signed cert generated at provision time. Generation command (in the Ansible role):

```bash
openssl req -x509 -newkey ed25519 -nodes \
  -keyout /etc/guardian/webhook-key.pem \
  -out /etc/guardian/webhook-cert.pem \
  -days 3650 \
  -subj "/CN=guardian-webhook" \
  -addext "subjectAltName=IP:10.0.1.1,DNS:pve-sandbox.<your-tailnet>.ts.net"
```

CA cert is the same file (self-signed). Distribute to phone:

1. Operator opens `https://10.0.1.1:9443/ca` from phone (Tailscale connected). Browser downloads cert.
2. Install on iOS via the iOS profile-installation flow, then enable trust per Apple's current documentation for installed root certs. Android: per the OS's "Install from storage" / "CA certificate" flow.
3. After install, `https://10.0.1.1:9443/healthz` succeeds without `-k`.

Document this in `docs/runbooks/PHASE_7C_NOTES.md`.

## 14.6 LLM endpoint — final `handle_frontier`

Replaces the Phase 7a stub. Full version with two-phase approval:

```rust
async fn handle_frontier(
    state: &AppState,
    request_id: Uuid,
    provider: FrontierProvider,
    model: &str,
    body: Bytes,
) -> Result<Response, ApiError> {
    // 1. Canonicalize body via the only constructor.
    let body = CanonicalRequestBody::from_raw(&body)?;

    // 2. Build user-facing summary.
    let summary = build_approval_summary(body.as_bytes(), provider, model)?;

    // 3. Submit pending approval (dedup-aware). Returns request_id and
    //    a receiver bound to that row. Multiple concurrent dedupe-matched
    //    callers all get distinct receivers attached to the same row.
    let (req_id, rx) = state.approval.submit_request(
        provider, model, &body, summary
    ).await?;

    // 4. Block until decision or 12h timeout.
    match rx.await? {
        ApprovalEvent::RequestApproved => { /* continue */ }
        ApprovalEvent::RequestDenied { message } => {
            return Ok(deny_request_response(req_id, message));
        }
        ApprovalEvent::Expired => {
            return Ok(timeout_response(req_id));
        }
        _ => unreachable!("unexpected event for request phase"),
    }

    // 5. Forward to upstream with real key.
    let upstream_body = state.frontier.for_provider(provider)
        .chat_completions(model, Bytes::copy_from_slice(body.as_bytes()))
        .await?;

    // 6. Submit response approval — returns receiver for the response phase.
    let resp_summary = build_response_summary(&upstream_body, provider)?;
    let rx = state.approval.submit_response(
        req_id, &upstream_body, resp_summary
    ).await?;

    // 7. Block again.
    match rx.await? {
        ApprovalEvent::ResponseApproved => {
            Ok((StatusCode::OK, upstream_body).into_response())
        }
        ApprovalEvent::ResponseDenied { message } => {
            Ok(synthetic_denial_response(req_id, message, provider))
        }
        ApprovalEvent::Expired => {
            Ok(timeout_response(req_id))
        }
        _ => unreachable!("unexpected event for response phase"),
    }
}
```

Helper specifications:

- `CanonicalRequestBody::from_raw(raw: &[u8]) -> Result<Self, ApiError>`: parse JSON to `serde_json::Value`, force `"stream": false`, recursively sort all object keys, reserialize with no whitespace. The wrapped bytes are what get stored in `request_body`, summarized for the user, hashed for `content_hash`, sent upstream. Tests must include cases where stream is true, false, missing, or non-boolean (return error), plus JSON-key-order equivalence producing identical bytes and identical `content_hash()` output.
- `build_approval_summary(body, provider, model) -> ApprovalSummary`: extract `messages`, count entries, find last role=user message (truncate content to 500 chars), find first role=system message (truncate to 200 chars). Token estimate: byte length / 4.
- `deny_request_response(req_id, message)`: return 403 with `{"error":{"type":"guardian_request_denied_by_user","message":"...","request_id":"..."}}`.
- `synthetic_denial_response(req_id, message, provider)`: return 200 with OpenAI-format chat completion whose assistant message is `"Response denied by user. Note: <message or empty>"`. `id` is `"claw-denied-<req_id>"`, `usage` is all zeros, `finish_reason` is `"stop"`.
- `timeout_response(req_id)`: 408 Request Timeout with structured body. OpenClaw retries dedup within `idempotency_window_secs`; beyond that, fresh approval.

## 14.7 Config additions

`/etc/guardian/config.toml`:

```toml
[approval]
webhook_listen = "10.0.1.1:9443"
webhook_base_url = "https://10.0.1.1:9443"
tls_cert_path = "/etc/guardian/webhook-cert.pem"
tls_key_path  = "/etc/guardian/webhook-key.pem"
default_timeout_hours = 12
idempotency_window_secs = 60
sweep_interval_secs = 60
```

`/etc/guardian/secrets.toml`:

```toml
[approval]
webhook_token = "<32-byte hex, generated at provision>"
```

## 14.8 IaC

`ansible/roles/guardian/`:
- Generate webhook TLS cert+key on first apply (idempotent — skip if files exist).
- Generate webhook token on first apply (32-byte hex from `/dev/urandom`), store in ansible-vault, template into secrets.toml.
- Push updated config and secrets, restart Guardian.

Update OpenClaw's `openclaw.json` template to remove the "DIRECT in 7a" annotations (now gated).

## 14.9 Required unit tests

- `approval::tests`: full state machine — `submit_request → approve_request → ReqApproved`, waiter receives `RequestApproved`; deny with message → `ReqDenied`; 12h timeout via test-clock advance → `Expired`; concurrent `submit_request` with same content_hash within window returns same request_id with distinct receivers; approve after deny returns error (state machine refuses); restart simulation: insert pending row, drop manager, reconstruct, call `recover_on_startup`, verify ntfy re-publish attempted and pending row queryable.
- `api::approval::tests`: valid token + valid request_id → 200 + transitions; invalid token → 401; valid token + unknown request_id → 404; valid token + wrong-phase request_id → 409.
- `api::llm::tests`: frontier model name routes to `handle_frontier`; `CanonicalRequestBody::from_raw` correctly modifies bodies with stream true/false/missing; equivalent JSON with reordered keys produces identical canonical bytes and identical content_hash.

## 14.10 Verifications

End-to-end with a real frontier call:

1. From OpenClaw, invoke agent with model `guardian/frontier/anthropic/claude-sonnet-4-5`. Agent thread blocks.
2. Phone receives ntfy notification: system prompt excerpt, last user message excerpt, model, two action buttons.
3. Tap Approve. Phone sees ack from webhook.
4. Audit log shows: `request_received → policy_evaluated (frontier) → approval_request_submitted → approval_request_approved → upstream_requested (anthropic) → upstream_responded`.
5. Phone receives second ntfy notification with response excerpt.
6. Tap Approve. OpenClaw's blocked thread receives response and continues.
7. SQLite `approvals` table: one row in phase `resp_approved` with both bodies stored.

Also verify:

- **Deny-request:** invoke, deny on phone. OpenClaw receives 403 with structured body.
- **Deny-response:** invoke, approve request, deny response. OpenClaw receives synthetic 200 with denial text. Verify agent reasons appropriately.
- **Timeout:** set `default_timeout_hours = 0.01` (36s) in test config, don't respond. OpenClaw receives 408. SQLite row in phase `expired`.
- **Restart:** invoke, get notification, before approving `systemctl restart guardian`. Verify pending row persists with phase `req_pending`. ntfy re-publish on Guardian startup if notification predates restart by >60s. OpenClaw's connection died; fresh retry deduplicates to same row; phone approval resolves new connection.
- **Idempotency:** invoke same body twice within 60s. Both connections wait on same approval row. Single approve resolves both.
- **Wrong token:** `curl -X POST https://10.0.1.1:9443/approve/<id>?token=wrong -k` → 401.
- **ntfy unreachable:** `pct stop 203`, invoke. submit_request succeeds (row persisted) but logs publish failure warning. Manual approval via direct webhook still works. Audit shows failed publish (not silent). Bring ntfy back; sweep retries publish.
- **Canonicalization:** invoke same logical body twice — once with `{"model":"...","messages":[...]}`, once with `{"messages":[...],"model":"..."}`. Same content_hash, single approval row.

## 14.11 Common failure modes

- iOS doesn't auto-fire ntfy actions to self-signed HTTPS endpoints (even after CA install): user opens notification and taps action explicitly. Document in runbook. Alternative (not v1): terminate webhook TLS via Caddy on the sandbox host with Let's Encrypt against a public domain pointed at Tailscale.
- Anthropic API version drift: pin `api_version = "2023-06-01"`; manually smoke-test before bumping.
- Approval stuck because waiter dropped without DB write: every transition writes DB *first*, then fires waiter. DB write fails → no waiter fire → next sweep catches via `expires_at`.
- TCP connection dies during long approval wait: TCP keepalive on the OpenClaw → Guardian socket. No middleboxes in the direct path.
- Multiple Guardian processes: don't. SQLite WAL handles concurrent readers; approval state machine assumes single writer. systemd `Type=simple` with `RestartSec=5` doesn't overlap.

## 14.12 PHASE_7C_NOTES.md

End with `docs/runbooks/PHASE_7C_NOTES.md`. Capture: webhook token rotation procedure, CA cert install steps that worked on your phone OS version, any state-machine edge cases hit during testing.
