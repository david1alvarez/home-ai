# Phase 7a — Classifier + frontier clients (no gating yet)

**Goal:** Guardian routes LLM requests by model-name prefix. `local/*` pass through to Ollama (via Caddy on the AI host). `frontier/<provider>/*` reach the upstream API directly with the real key — **no approval flow yet**. This is intentional: Phase 7a debugs the upstream client, especially the OpenAI ↔ Anthropic format translator, in isolation from the state-machine complexity that comes in Phase 7c. Don't run Phase 7a in a state where OpenClaw is unsupervised. The goal is a verifiable code path; gating arrives in 7c.

**Prerequisites:** Phase 6 complete (HTTP proxy and DNS working).

## 12.1 New crate dependencies

Add to `guardian/Cargo.toml`:

```toml
async-trait = "0.1"
url = { version = "2", features = ["serde"] }
```

(Other crates needed for 7c — `hmac`, `dashmap`, `tokio-rustls`, `rustls-pemfile` — are added in `section-7c.md`.)

## 12.2 Classifier — `src/classifier.rs`

```rust
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmRoute {
    Local { backend: LocalBackend, model: String },
    Frontier { provider: FrontierProvider, model: String },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalBackend { Ollama }

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FrontierProvider { Anthropic, Openai }

pub fn classify(model_field: &str) -> Result<LlmRoute, ClassifyError>;

#[derive(thiserror::Error, Debug)]
pub enum ClassifyError {
    #[error("model name missing required prefix (local/* or frontier/<provider>/*): {0}")]
    MissingPrefix(String),
    #[error("unknown frontier provider: {0}")]
    UnknownProvider(String),
    #[error("model name malformed: {0}")]
    Malformed(String),
}
```

Rules: model field is slash-separated. First segment is `local` or `frontier`. For `local`, second segment is the model id (no nested slashes — Ollama tags use `:`). For `frontier`, second segment is provider (`anthropic`, `openai`), remainder is the upstream model name. Examples:

- `local/qwen2.5:72b-instruct-q4_K_M` → `Local { Ollama, "qwen2.5:72b-instruct-q4_K_M" }`
- `frontier/anthropic/claude-sonnet-4-5` → `Frontier { Anthropic, "claude-sonnet-4-5" }`
- `qwen2.5:72b` (no prefix) → `MissingPrefix` error → 400 to client.

## 12.3 Frontier client trait — `src/llm/frontier/mod.rs`

```rust
use bytes::Bytes;
use secrecy::SecretString;

#[async_trait::async_trait]
pub trait FrontierClient: Send + Sync {
    /// Send `body` (an OpenAI-compat chat completion request body, after any
    /// canonicalization) to the upstream provider. Returns the upstream's
    /// response, fully buffered. Streaming is NOT supported here — Guardian
    /// always sets stream:false on frontier requests in 7c. Phase 7a may
    /// pass through whatever stream value is set; do not rely on it.
    async fn chat_completions(&self, model: &str, body: Bytes)
        -> Result<Bytes, FrontierError>;
}

#[derive(thiserror::Error, Debug)]
pub enum FrontierError {
    #[error("upstream HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream returned status {status}: {body}")]
    UpstreamStatus { status: u16, body: String },
    #[error("response transformation failed: {0}")]
    Transform(String),
}

pub struct FrontierClients {
    pub anthropic: Arc<AnthropicClient>,
    pub openai: Arc<OpenAiClient>,
}

impl FrontierClients {
    pub fn for_provider(&self, p: FrontierProvider) -> Arc<dyn FrontierClient>;
    /// Constructs both clients with a shared reqwest::Client that uses the
    /// system trust store. Note: this is a DIFFERENT instance than the one
    /// in OllamaClient (section-4.md §9.3), which uses only the pinned Caddy cert.
    pub fn new(config: &FrontierConfig) -> anyhow::Result<Self>;
}
```

## 12.4 Anthropic client — `src/llm/frontier/anthropic.rs`

```rust
pub struct AnthropicClient {
    http: reqwest::Client,
    api_key: SecretString,
    base_url: Url,                // https://api.anthropic.com
    api_version: String,          // "2023-06-01"
}

impl AnthropicClient {
    pub fn new(http: reqwest::Client, config: &AnthropicConfig) -> Self;
}

#[async_trait::async_trait]
impl FrontierClient for AnthropicClient {
    async fn chat_completions(&self, model: &str, body: Bytes)
        -> Result<Bytes, FrontierError>;
}
```

The implementation translates between OpenAI Chat Completions and Anthropic's Messages API:

**Request transform (OpenAI → Anthropic):**
1. Deserialize body to `OpenAiChatRequest`.
2. Extract `messages`. The first message with `role: "system"` becomes Anthropic's top-level `system: String`. Remaining messages keep their role (`user` / `assistant`) and content.
3. Translate parameters: `max_tokens` (required by Anthropic, default 4096 if absent), `temperature`, `top_p`, `stop` → `stop_sequences`.
4. Set the chosen model name verbatim — caller already passed Anthropic's model id.
5. POST to `{base_url}/v1/messages` with headers `x-api-key: <key>`, `anthropic-version: <version>`, `content-type: application/json`.

**Response transform (Anthropic → OpenAI):**
1. Anthropic's response has `content: [ContentBlock]`. Concatenate text blocks.
2. Map `stop_reason` → `finish_reason`: `end_turn` → `"stop"`, `max_tokens` → `"length"`, `stop_sequence` → `"stop"`, `tool_use` → `"tool_calls"`.
3. Build OpenAI `ChatCompletion` shape: `id` from Anthropic's `id` (prefixed `claw-anthropic-`), `model` from request, single `choices[0]` with the assistant message and `finish_reason`, `usage` mapped from Anthropic's `input_tokens`/`output_tokens`.
4. Tool-use round-tripping is out of scope for v1 — if Anthropic returns `tool_use` content blocks, error with `Transform("tool_use round-trip not implemented in v1")`. OpenClaw's tool calls go through OpenAI-compat tool fields; if a frontier model uses tools natively, that's a v2 feature.

Document this in the module's rustdoc with at least one fully-worked example pair (request before/after, response before/after).

## 12.5 OpenAI client — `src/llm/frontier/openai.rs`

```rust
pub struct OpenAiClient {
    http: reqwest::Client,
    api_key: SecretString,
    base_url: Url,                // https://api.openai.com
}
```

OpenAI's API is OpenAI-compat by definition. Implementation is mostly pass-through: POST to `{base_url}/v1/chat/completions` with `Authorization: Bearer <key>` and `Content-Type: application/json`. No body or response transform. Map non-2xx to `UpstreamStatus`.

## 12.6 Wiring into the LLM endpoint — `src/api/llm.rs`

Phase 4's `chat_completions` handler is restructured. Phase 7a behavior (no gating yet — frontier goes direct to upstream):

```rust
async fn chat_completions(
    State(state): State<AppState>,
    Extension(request_id): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let _client = state.auth.validate(&headers)?;
    let req: ChatCompletionRequest = serde_json::from_slice(&body)?;
    let route = classify(&req.model)?;

    match route {
        LlmRoute::Local { backend: LocalBackend::Ollama, model } => {
            forward_to_ollama(&state, request_id, &model, body).await
        }
        LlmRoute::Frontier { provider, model } => {
            // Phase 7a: direct upstream call, no approval gate.
            let client = state.frontier.for_provider(provider);
            let resp = client.chat_completions(&model, body).await?;
            state.audit.record(/* upstream_responded */).await?;
            Ok((StatusCode::OK, resp).into_response())
        }
    }
}
```

This will be replaced wholesale by `handle_frontier()` in Phase 7c. The Phase 7a version exists only long enough to debug the frontier clients.

`forward_to_ollama` calls `state.ollama.chat_completions_stream(body)`, which already handles the bearer + pinned-cert TLS to Caddy as set up in `section-4.md` §9.3.

## 12.7 Config additions

`/etc/guardian/config.toml`:

```toml
[upstream.frontier.anthropic]
base_url = "https://api.anthropic.com"
api_version = "2023-06-01"

[upstream.frontier.openai]
base_url = "https://api.openai.com"
```

`/etc/guardian/secrets.toml`:

```toml
[clients.keys]
"claw-junk-001" = "openclaw"

[upstream.ollama]
bearer_token = "<from vault: vault_caddy_token_guardian>"

[upstream.frontier.anthropic]
api_key = "sk-ant-..."

[upstream.frontier.openai]
api_key = "sk-..."
```

Use `secrecy::SecretString` to wrap keys at deserialization. The `Debug` impl for `SecretString` redacts; this matters for logs.

## 12.8 IaC

`ansible/roles/guardian/`:
- Update `secrets.toml` template to include frontier provider keys (sourced from ansible-vault `vault_anthropic_api_key` etc.).
- Update `config.toml` template with the upstream blocks.
- Restart Guardian after.

`ansible/roles/openclaw/`: update `openclaw.json` template. Model list now uses prefixes:

```json
{
  "models": {
    "providers": {
      "guardian": {
        "baseUrl": "http://10.0.1.1:4000",
        "apiKey": "claw-junk-001",
        "api": "openai-completions",
        "models": [
          { "id": "local/qwen2.5:72b-instruct-q4_K_M", "name": "Local 72B" },
          { "id": "frontier/anthropic/claude-sonnet-4-5",
            "name": "Anthropic Sonnet (DIRECT in 7a, gated in 7c)" },
          { "id": "frontier/openai/gpt-4.1",
            "name": "OpenAI GPT-4.1 (DIRECT in 7a, gated in 7c)" }
        ]
      }
    }
  },
  "agents": {
    "defaults": {
      "model": { "primary": "guardian/local/qwen2.5:72b-instruct-q4_K_M" }
    }
  }
}
```

Default stays local. The "DIRECT in 7a" notes get cleaned up when 7c lands.

## 12.9 Required unit tests

- `classifier::tests`: well-formed `local/...` and `frontier/...` parse correctly; no-prefix returns `MissingPrefix`; unknown provider returns `UnknownProvider`; nested slashes in model name handled (frontier model paths can be multi-segment).
- `llm::frontier::anthropic::tests`: round-trip transformation — fixture OpenAI input → Anthropic format (verify exact JSON shape) → mock Anthropic response (use wiremock) → OpenAI output (verify shape and content). System prompt extraction. Multi-turn. `max_tokens` defaulting. Tool-use round-trip returns `Transform` error.
- `llm::frontier::openai::tests`: pass-through preserves body byte-for-byte (checksum); auth header attached; non-2xx status mapped to `UpstreamStatus`.

## 12.10 Verifications

- From inside LXC 201, with `secrets.toml` populated with real keys (operator step, encrypted via vault):
  ```bash
  pct exec 201 -- runuser -u openclaw -- pnpm --dir /opt/openclaw \
    openclaw agent --agent main --model guardian/frontier/anthropic/claude-sonnet-4-5 \
    -m "Reply with just the word ok"
  ```
  Returns a valid response from Anthropic. Audit log shows `upstream_requested` to `anthropic` and `upstream_responded`.
- Same with `frontier/openai/gpt-4.1`.
- Local model still works: `guardian/local/qwen2.5:72b-instruct-q4_K_M`.
- Bad model name `qwen2.5:72b` (no prefix) returns 400 with structured `guardian_classifier_missing_prefix` body.

## 12.11 Common failure modes

- Anthropic returns 401: `secrets.toml` mode wrong (must be 0400 owned by guardian) or key wrong. Check `journalctl -u guardian` — config-load mode check fires before auth.
- Anthropic-format translator off-by-one on `system` extraction: write the failing test fixture into `tests/fixtures/`. The bug class is "first system message vs all system messages" — Anthropic accepts only one top-level `system`; if the OpenAI body has multiple system messages, concatenate with `\n\n`.
- OpenClaw retries cause cost: Phase 7a has no idempotency. Don't leave OpenClaw running unsupervised in 7a — it will retry on every error and spend real money. This is the biggest reason 7a is short-lived; 7c adds dedup.

## 12.12 PHASE_7A_NOTES.md

End the phase by writing `docs/runbooks/PHASE_7A_NOTES.md` summarizing decisions and any deviations from this spec.
