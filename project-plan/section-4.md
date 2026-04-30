# Phase 4 — Guardian skeleton

**Goal:** Guardian binary running in LXC 200 on the sandbox host. Single function exposed: OpenAI-compat LLM endpoint on `10.0.1.1:4000`, transparently proxying to Caddy on the AI host at `https://ollama-frontend.lan:443/v1/chat/completions` with bearer auth and pinned TLS leaf-cert validation. SQLite-backed audit log with hash-chain integrity. No policy logic, no approvals, no HTTP proxy, no DNS yet.

## 9.1 Crate setup

`guardian/Cargo.toml`:

```toml
[package]
name = "guardian"
version = "0.1.0"
edition = "2021"
rust-version = "1.83"

[dependencies]
tokio = { version = "1", features = ["full"] }
axum = { version = "0.8", features = ["macros", "tokio"] }
tower = "0.5"
tower-http = { version = "0.6", features = ["trace", "timeout"] }
hyper = { version = "1", features = ["full"] }
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls", "stream", "json"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
figment = { version = "0.10", features = ["toml", "env"] }
sqlx = { version = "0.8", features = ["runtime-tokio", "sqlite", "macros", "migrate"] }
thiserror = "1"
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
tracing-journald = "0.3"
uuid = { version = "1", features = ["v4", "serde"] }
sha2 = "0.10"
hex = "0.4"
chrono = { version = "0.4", features = ["serde"] }
bytes = "1"
futures = "0.3"
secrecy = "0.8"

[dev-dependencies]
tokio-test = "0.4"
wiremock = "0.6"
```

**Version notes for fresh-write callers (Claude Code).** axum 0.8 changed path parameter syntax from `/:single` and `/*many` to `/{single}` and `/{*many}` — the old syntax produces a panic, not a silent miss ([axum 0.8.0 release post](https://tokio.rs/blog/2025-01-01-announcing-axum-0-8-0)). Every route registration in this plan uses the new syntax. The `Path<Uuid>` extractor itself is unchanged. Other crates were refreshed to current stable versions as of April 2026; if any have moved further, prefer the changelog over blind `~>` bumps. The `bpg/proxmox` Terraform provider in particular has a fast-moving LXC schema — check the changelog before bumping major versions.

`guardian/rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.83.0"
components = ["rustfmt", "clippy"]
profile = "minimal"
```

(axum 0.8 requires rustc 1.75+; pinning 1.83 leaves headroom for the dependencies listed above.)

## 9.2 Module signatures

`src/main.rs` — entry point. Public function `async fn main() -> anyhow::Result<()>`. Responsibilities: initialize tracing (journald layer + env filter), load config, init storage, construct `AppState`, build router, bind, run until shutdown signal. No business logic.

`src/config.rs`:

```rust
#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    pub storage: StorageConfig,
    pub audit: AuditConfig,
    pub clients: ClientsConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    pub llm_listen: SocketAddr,
    // metrics_listen added in Phase 8
}

#[derive(Debug, Deserialize, Clone)]
pub struct UpstreamConfig { pub ollama: OllamaConfig }

#[derive(Debug, Deserialize, Clone)]
pub struct OllamaConfig {
    /// TLS endpoint of Caddy on the AI host. Must match the cert SAN.
    pub base_url: Url,
    pub timeout_secs: u64,
    /// Path to the pinned PEM leaf cert (Caddy's). Loaded once at startup.
    pub pinned_cert_pem: PathBuf,
    /// Bearer token Guardian sends to Caddy.
    pub bearer_token: SecretString,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StorageConfig { pub db_path: PathBuf }

#[derive(Debug, Deserialize, Clone)]
pub struct AuditConfig { pub log_path: PathBuf }

#[derive(Debug, Deserialize, Clone)]
pub struct ClientsConfig {
    /// Maps client API keys to logical client names.
    pub keys: HashMap<String, String>,
}

pub fn load() -> anyhow::Result<Config>;
```

`load()`: figment merges `/etc/guardian/config.toml` with `/etc/guardian/secrets.toml`, with env var overrides via `GUARDIAN_` prefix. Both files mode-checked at load: `secrets.toml` must be 0400 owned by `guardian`, panic on startup if not.

`src/storage.rs`:

```rust
pub type DbPool = sqlx::SqlitePool;

pub async fn init(db_path: &Path) -> anyhow::Result<DbPool>;
```

Init creates the file if missing with mode 0600, runs migrations from `migrations/`. PRAGMAs at startup: `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`.

`src/audit.rs`:

```rust
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub request_id: Uuid,
    pub event_type: AuditEventType,
    pub classification: Option<String>,
    pub upstream: Option<String>,
    pub model: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    RequestReceived,
    UpstreamRequested,
    UpstreamResponded,
    ResponseReturned,
    Error,
}

pub struct Audit { /* private: tokio::Mutex over file handle + DbPool */ }

impl Audit {
    pub fn new(log_path: &Path, pool: DbPool) -> anyhow::Result<Self>;
    pub async fn record(&self, event: AuditEvent) -> anyhow::Result<()>;
}
```

`record()` is the only mutating method. Atomic operation: serialize event to JSON, compute `self_hash` per the framing below, insert in a SQLite transaction, append to JSONL. The JSONL append is best-effort (warn on failure); SQLite is the source of truth.

**Hash construction.** Length-prefixed binary framing, per RFC 6962 §2.1's domain-separated leaf-hashing pattern:

```
self_hash = SHA-256(
      u64_be(seq)
   || u64_be(ts_micros)
   || u32_be(len(event_json_bytes)) || event_json_bytes
   || (prev_hash_bytes if seq > 1 else 32 zero bytes)
)
```

Where `||` is byte concatenation, `u64_be` and `u32_be` are big-endian fixed-width encodings, `event_json_bytes` is the UTF-8 serialization of the event JSON (no whitespace, sorted keys for determinism — same canonicalization rule as `content_hash`), and `prev_hash_bytes` is the raw 32-byte digest of the previous row's `self_hash` (NOT its hex form). The SQLite column stores the hex form; the chain function decodes hex to bytes when reading the previous row. Length-prefixing prevents framing-ambiguity attacks where embedded delimiters in `event_json` could collide with structural separators. The 32-zero-byte sentinel for `seq=1` is fixed and documented; it must not be `NULL`-as-empty-string.

Concurrency: hash chain construction must be serialized. Implement with a `tokio::Mutex<(u64, Option<[u8; 32]>)>` holding `(last_seq, last_self_hash_bytes)`. Take the mutex in `record()`. Don't try optimistic concurrency — the chain doesn't tolerate gaps.

`src/api/mod.rs`:

```rust
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: DbPool,
    pub audit: Arc<Audit>,
    pub ollama: Arc<OllamaClient>,
}

pub fn router(state: AppState) -> axum::Router;
```

Mounts `/v1/chat/completions` and `/v1/models` under `api::llm::routes()`. Adds tower-http trace middleware and a request-id middleware (extract from `X-Request-Id` header or generate UUID v4, propagate via extension).

Note that there are now TWO reqwest clients in Guardian — one inside `OllamaClient` for the local-LLM upstream (pinned to Caddy's leaf cert, no system roots), and a separate one for frontier-model calls (Phase 7a, system roots) — see §9.3. They cannot share an instance because the trust stores are different.

`src/api/llm.rs`:

```rust
pub fn routes() -> axum::Router<AppState>;

async fn chat_completions(
    State(state): State<AppState>,
    Extension(request_id): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError>;

async fn list_models(
    State(state): State<AppState>,
) -> Result<Json<ModelList>, ApiError>;
```

Phase 4 behavior of `chat_completions`:

1. Validate `Authorization: Bearer <key>` against `state.config.clients.keys`. Missing/unknown → 401 + audit `Error`.
2. Parse body as JSON to extract the `model` field. Don't parse the rest — pass body through opaquely.
3. Audit `RequestReceived` with `model`.
4. Forward to `{ollama.base_url}/v1/chat/completions` via `state.ollama.chat_completions_stream(body)`. The OllamaClient handles TLS pinning and bearer-auth attachment.
5. Audit `UpstreamRequested` with `upstream = "ollama-frontend"`.
6. On response: stream or buffer per upstream's response. Audit `UpstreamResponded`.
7. Pipe back to client. Audit `ResponseReturned`.

`ApiError`:

```rust
#[derive(thiserror::Error, Debug)]
pub enum ApiError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("upstream error: {0}")]
    Upstream(#[from] reqwest::Error),
    #[error("internal: {0}")]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError { /* maps to HTTP status + structured JSON */ }
```

Structured error body shape:

```json
{
  "error": {
    "type": "guardian_unauthorized",
    "message": "client key not recognized",
    "request_id": "<uuid>"
  }
}
```

The `guardian_` prefix on `type` lets log queries distinguish Guardian-originated errors from upstream errors.

## 9.3 OllamaClient construction — `src/llm/mod.rs` and `src/llm/ollama.rs`

`src/llm/ollama.rs`:

```rust
pub struct OllamaClient {
    http: reqwest::Client,
    base_url: Url,
    bearer: SecretString,
}

impl OllamaClient {
    /// Constructs the client with a private trust store containing only the
    /// pinned Caddy leaf cert. Frontier-model clients (Phase 7a) MUST use a
    /// separate `reqwest::Client` instance with system roots.
    pub fn new(config: &OllamaConfig) -> anyhow::Result<Self> {
        let cert_bytes = std::fs::read(&config.pinned_cert_pem)?;
        let cert = reqwest::Certificate::from_pem(&cert_bytes)?;
        let http = reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()?;
        Ok(Self {
            http,
            base_url: config.base_url.clone(),
            bearer: config.bearer_token.clone(),
        })
    }

    pub async fn chat_completions_stream(
        &self,
        body: Bytes,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let url = self.base_url.join("/v1/chat/completions").expect("static path");
        self.http
            .post(url)
            .header("authorization", format!("Bearer {}", self.bearer.expose_secret()))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
    }

    pub async fn list_models(&self) -> Result<ModelList, reqwest::Error>;
}
```

Returning `reqwest::Response` lets the handler decide whether to stream or buffer.

The `tls_built_in_root_certs(false)` knob is the security property: Guardian's client to Caddy trusts **only** the pinned leaf, not any public CA. A compromised public CA cannot mint a cert that this client would accept. Frontier-model clients keep system roots — they need WebPKI for `api.anthropic.com` — and live in a separate `reqwest::Client` instance, constructed in `section-7a.md`.

## 9.4 SQLite migration `0001_audit.sql`

```sql
CREATE TABLE audit_log (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,         -- ISO-8601 UTC, ms precision
    request_id     TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    classification TEXT,
    upstream       TEXT,
    model          TEXT,
    metadata       TEXT NOT NULL,         -- JSON
    prev_hash      TEXT,                  -- hex SHA-256, NULL for first row
    self_hash      TEXT NOT NULL          -- hex SHA-256
);

CREATE INDEX idx_audit_request_id ON audit_log(request_id);
CREATE INDEX idx_audit_ts         ON audit_log(ts);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);
```

## 9.5 Config files

`/etc/guardian/config.toml` (mode 0640, root:guardian):

```toml
[server]
llm_listen = "10.0.1.1:4000"
# metrics_listen added in Phase 8

[upstream.ollama]
base_url = "https://ollama-frontend.lan:443"
timeout_secs = 600
pinned_cert_pem = "/etc/guardian/ollama-frontend-ca.pem"

[storage]
db_path = "/var/lib/guardian/guardian.db"

[audit]
log_path = "/var/lib/guardian/audit.jsonl"
```

`/etc/guardian/secrets.toml` (mode 0400, owner guardian):

```toml
[clients.keys]
"claw-junk-001" = "openclaw"

[upstream.ollama]
bearer_token = "<from vault: vault_caddy_token_guardian>"
```

`/etc/hosts` on Guardian (templated by `roles/guardian/`):

```
10.10.20.30  ollama-frontend.lan
```

This is the simplest hostname-resolution path. No DNS dependency for the most critical upstream.

## 9.6 IaC: Terraform

LXC 200: unprivileged, 4 cores, 4096 MB memory, 16 GB rootfs, three network interfaces:
- eth0 on vmbr0 with VLAN tag 10 (DHCP reservation 10.10.10.20)
- eth1 on vmbr0 with VLAN tag 20, static 10.10.20.20/24, no gateway
- eth2 on vmbr1, static 10.0.1.1/24, no gateway

Features: `nesting = 0`, `keyctl = 0`. Start at boot.

## 9.7 IaC: Ansible — `roles/guardian/`

1. Create `guardian` system user, uid 1000, no shell, home `/var/lib/guardian`.
2. Install runtime packages: `ca-certificates`, `libssl3`, `sqlite3`.
3. Create `/etc/guardian/` (root:guardian 0750), `/var/lib/guardian/` (guardian:guardian 0700).
4. Copy `guardian` binary from local build artifact (`guardian/target/release/guardian` on the workstation) to `/usr/local/bin/guardian`, mode 0755 root:root. The role does NOT build — it expects the binary present locally. Document the build command in the README.
5. Copy the staged Caddy leaf cert from `host_vars/pve-sandbox/ollama-frontend-ca.pem` (placed there by the `caddy` role on the AI host, see `section-3b.md` §8b.2 step 4) into LXC 200 at `/etc/guardian/ollama-frontend-ca.pem`, mode 0644 root:root. This task fails-fast if the staged file is missing — the AI host's `caddy` role must run first in the same playbook invocation, which `site.yml` (see `section-9.md` §16.3) ensures.
6. Template `/etc/hosts` entry for `ollama-frontend.lan`.
7. Template `/etc/guardian/config.toml` from variables.
8. Template `/etc/guardian/secrets.toml` from ansible-vault-encrypted variables (including `vault_caddy_token_guardian`), mode 0400 owner guardian.
9. Drop systemd unit `/etc/systemd/system/guardian.service`:

   ```ini
   [Unit]
   Description=Guardian zero-trust LLM proxy
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=guardian
   Group=guardian
   ExecStart=/usr/local/bin/guardian
   Restart=on-failure
   RestartSec=5

   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   PrivateDevices=yes
   ProtectKernelTunables=yes
   ProtectKernelModules=yes
   ProtectControlGroups=yes
   # Restrict to the address families Guardian's deps actually use.
   # Validated against: tokio (AF_INET/AF_INET6), reqwest+rustls
   # (AF_INET/AF_INET6), tracing-journald (AF_UNIX), sqlx-sqlite
   # (file I/O, no socket), hickory-server/resolver (AF_INET/AF_INET6).
   # Adding a dep that uses AF_NETLINK (interface enumeration, route
   # lookups, some metrics crates) will EPERM at runtime — extend
   # this list and re-validate before merging.
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
   RestrictNamespaces=yes
   LockPersonality=yes
   MemoryDenyWriteExecute=yes
   RestrictRealtime=yes
   SystemCallArchitectures=native
   ReadWritePaths=/var/lib/guardian

   CapabilityBoundingSet=
   AmbientCapabilities=

   [Install]
   WantedBy=multi-user.target
   ```

   Capabilities are bounded to none in Phase 4. Phase 6 adds `CAP_NET_BIND_SERVICE` for :53.

10. Enable and start `guardian.service`.

## 9.8 Required unit tests

- `audit::tests`:
  - `record` produces a correct hash chain across multiple events.
  - Concurrent `record` calls produce a valid serialized chain (no holes, no duplicate seq).
  - JSONL file content matches SQLite content row-for-row.
- `config::tests`:
  - Loading with a missing required field fails with a descriptive error.
  - Mode check rejects `secrets.toml` with mode != 0400.
  - Env var overrides apply.
  - Missing `secrets.toml` is fatal.
- `api::llm::tests` (using wiremock as fake Caddy):
  - Valid auth + valid body forwards verbatim with bearer attached and returns response unchanged.
  - Missing auth returns 401 with structured body.
  - Upstream 5xx returns 502 with structured body.
  - Streaming response is forwarded byte-for-byte (compare hashes).
- `llm::ollama::tests`:
  - Client construction with the pinned cert succeeds.
  - Client rejects an upstream presenting a different self-signed cert (use a wiremock with a different cert; assert the request fails with a TLS error).
  - System roots are NOT trusted: an attempted connection to a real public HTTPS endpoint with a public cert fails. (This test requires network egress in CI; gate behind a feature flag if needed.)
  - Bearer is included in every outbound request.
  - Request body forwarded verbatim to upstream URL.
  - Timeout configurable.
  - Connection error mapped to `ApiError::Upstream`.
- `storage::tests`:
  - Migrations apply on a fresh DB.
  - Opening an existing DB doesn't re-run migrations.
  - PRAGMAs are set.

## 9.9 Verifications

- `systemctl --quiet is-active guardian.service` exits 0 inside LXC 200.
- `journalctl -u guardian.service --no-pager -n 50` shows clean startup, including `migrations applied: 1`. No TLS handshake errors.
- From the host: `curl -s -H 'Authorization: Bearer claw-junk-001' http://10.0.1.1:4000/v1/models | jq` returns the same model list as `curl -k -H "Authorization: Bearer $VAULT_GUARDIAN_TOKEN" https://10.10.20.30:443/v1/models` executed from a workstation on VLAN 20.
- From the host:
  ```bash
  curl -s -H 'Authorization: Bearer claw-junk-001' \
    -H 'Content-Type: application/json' \
    http://10.0.1.1:4000/v1/chat/completions \
    -d '{"model":"qwen2.5:72b-instruct-q4_K_M",
         "messages":[{"role":"user","content":"reply with just the word ok"}]}'
  ```
  Returns valid OpenAI-format response. End-to-end latency includes the cross-host TCP+TLS round-trip (~1-2 ms over gigabit LAN) plus inference time. The Guardian-induced overhead is dominated by the TLS handshake on the first request; subsequent requests reuse the connection via reqwest's pool.
- `curl http://10.0.1.1:4000/v1/models` (no auth) returns 401 with structured body.
- Inside LXC 200: `sqlite3 /var/lib/guardian/guardian.db 'SELECT seq, event_type, request_id FROM audit_log ORDER BY seq DESC LIMIT 10;'` shows events from the test calls.
- Hash chain integrity:
  ```bash
  sqlite3 /var/lib/guardian/guardian.db \
    'SELECT seq, prev_hash, self_hash FROM audit_log ORDER BY seq;'
  ```
  For any row N>1, that row's `prev_hash` equals row N-1's `self_hash`. Validated by the `audit::tests` unit test.
- Inside LXC 200: `openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'` shows DNS:`ollama-frontend.lan` and IP entries `10.10.20.30`, `10.10.30.30`.

## 9.10 Common failure modes

- Binary fails to start with permission denied opening the SQLite file: directory ownership wrong. The Ansible role must create directories with explicit chown before installing the binary.
- `tracing_journald` panics: unprivileged LXC missing the journald socket. Proxmox 9 unprivileged LXCs handle this by default, but if it fails, `journalctl --user` from inside the container should work first.
- **TLS handshake error: "unknown CA"**: the pinned cert at `/etc/guardian/ollama-frontend-ca.pem` doesn't match what Caddy is presenting. Re-run `roles/caddy/` on the AI host (idempotent — re-stages the cert), then re-run `roles/guardian/` to pick up the new pinned PEM.
- **TLS handshake error: "hostname mismatch"**: the SNI hostname (from the URL) isn't in the cert SAN. Caddy's cert (see `section-3b.md` §8b.2) includes `DNS:ollama-frontend.lan,IP:10.10.20.30,IP:10.10.30.30`. Verify with `openssl x509 -in /etc/guardian/ollama-frontend-ca.pem -text -noout | grep -A1 'Subject Alt'`.
- **401 from Caddy on upstream call**: bearer token mismatch. Vault values for `vault_caddy_token_guardian` must be byte-identical between `roles/caddy/` (templating Caddyfile) and `roles/guardian/` (templating Guardian's secrets.toml). Check both. Re-render with `ansible-vault view ansible/group_vars/all/vault.yml`.
- **Connect timeout from Guardian to Caddy**: UniFi rule 2 (in [conventions.md](conventions.md)) misconfigured, or VLAN-20 tag wrong on Guardian's eth1. Verify with `pct exec 200 -- curl -kv https://10.10.20.30:443` from inside LXC 200 — should reach the TLS layer (and fail bearer auth, returning 401).
- Audit log hash chain inconsistency under concurrent load: this is the test case. Implementation must serialize hash construction via the mutex described in §9.2.
