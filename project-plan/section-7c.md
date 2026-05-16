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

    /// Periodic sweep — flips expired rows, fires Expired to all waiters,
    /// sends reminder and expiry notifications. Called every
    /// `sweep_interval_secs` (default 60s).
    ///
    /// In a single sweep pass:
    /// 1. **Reminder pass** — SELECT rows WHERE phase IN ('req_pending',
    ///    'resp_pending') AND reminder_sent_at IS NULL AND
    ///    created_at <= now() - reminder_after_secs. For each: publish ntfy
    ///    reminder, then UPDATE reminder_sent_at = now(). Reminder publish
    ///    failure is logged and not retried in this pass (next sweep catches
    ///    it because reminder_sent_at is still NULL).
    /// 2. **Expiry pass** — SELECT rows WHERE phase IN ('req_pending',
    ///    'resp_pending') AND expires_at <= now(). For each: UPDATE phase =
    ///    'expired', fire all waiters with `ApprovalEvent::Expired`, publish
    ///    ntfy expiry notification. Expiry publish failure is logged; the
    ///    waiter fires regardless (OpenClaw gets 408; user is just not
    ///    notified).
    ///
    /// Both passes run in the same sweep invocation. Order matters:
    /// reminder pass first so a row that ages through both thresholds in one
    /// interval gets a reminder notification before the expiry notification.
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
    decided_by    TEXT,         -- 'operator' in v1; extensible for multi-approver
    decision_reason TEXT,       -- optional free-text justification recorded on approve/deny
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    reminder_sent_at TEXT,      -- NULL until first reminder fires; prevents duplicate sends
    notification_id_request  TEXT,
    notification_id_response TEXT
);

CREATE INDEX idx_approvals_phase       ON approvals(phase);
CREATE INDEX idx_approvals_content     ON approvals(content_hash, created_at);
CREATE INDEX idx_approvals_expires_at  ON approvals(expires_at)
    WHERE phase IN ('req_pending', 'resp_pending');
CREATE INDEX idx_approvals_reminder    ON approvals(reminder_sent_at, created_at)
    WHERE phase IN ('req_pending', 'resp_pending');
```

`request_body` stores the canonicalized bytes (stream:false, sorted keys) that go upstream. The user approves what gets sent. `response_body` stores the full buffered response.

`decided_by` and `decision_reason` are written by the webhook handler on every approve/deny transition. In v1, `decided_by` is always `"operator"` (single-user system, token auth). The fields are present from day one so the schema does not need migration when multi-approver support is added later. `reminder_sent_at` is `NULL` on creation and set to the UTC timestamp of the first reminder notification; the sweep uses this to guarantee at-most-one reminder per pending row.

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
    body: Option<Json<ApproveBody>>,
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
struct ApproveBody { reason: Option<String> }

#[derive(Deserialize)]
struct DenyBody { message: Option<String>, reason: Option<String> }

#[derive(Serialize)]
struct ApprovalAck {
    request_id: Uuid,
    new_phase: ApprovalPhase,
}

All four approve/deny handlers write `decided_by = "operator"` and `decision_reason` (from the optional JSON body) to the row on the same transaction as the phase transition. If the JSON body is absent or `reason` is null, `decision_reason` is stored as NULL. The ntfy action URLs in `section-7b.md` use simple GET/POST taps with no body, so `reason` is NULL for tap-sourced decisions; it is available for curl-based manual actions per [quick-reference.md](quick-reference.md).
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
reminder_after_secs = 14400   # 4 hours; set to 0 to disable reminders
```

**Notification message specs** (for both initial and reminder ntfy messages — see `section-7b.md` §13.3 for the ntfy publish format):

| Trigger | ntfy title | ntfy body | Actions |
|---|---|---|---|
| Request submitted | `Guardian: approve frontier call?` | `[provider/model] — [last user message excerpt]` | Approve (POST /approve/{id}), Deny (POST /deny/{id}) |
| Reminder (4 h elapsed) | `Guardian: approval still pending` | `[provider/model] submitted [X] hours ago — expires in [Y] hours` | Approve (POST /approve/{id}), Deny (POST /deny/{id}) |
| Response submitted | `Guardian: approve LLM response?` | `[provider/model] — [response excerpt]` | Approve (POST /approve_response/{id}), Deny (POST /deny_response/{id}) |
| Expiry | `Guardian: approval expired` | `[provider/model] — no action taken; OpenClaw received 408` | (none) |

The expiry notification has no action buttons — the workflow is already closed. Its purpose is to close the loop for the operator so the expired request is not silently lost.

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

- `approval::tests`: full state machine — `submit_request → approve_request → ReqApproved`, waiter receives `RequestApproved`; deny with message → `ReqDenied`; 12h timeout via test-clock advance → `Expired`; concurrent `submit_request` with same content_hash within window returns same request_id with distinct receivers; approve after deny returns error (state machine refuses); restart simulation: insert pending row, drop manager, reconstruct, call `recover_on_startup`, verify ntfy re-