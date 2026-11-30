# iicp-client · Rust SDK

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Protocol](https://img.shields.io/badge/IICP-v1.9-indigo.svg)](https://github.com/RobLe3/IICP)
[![crates.io](https://img.shields.io/badge/crates.io-iicp--client-orange?logo=rust)](https://crates.io/crates/iicp-client)

Use the open AI mesh from your Rust app. Install the client, send an intent,
and get a routed response from an IICP node.

You do **not** need to run a node to try the client path. Consume first,
provide later.

```
urn:iicp:intent:llm:chat:v1  →  discover  →  select  →  submit
```

IICP supplies intent resolution and provider eligibility/selection. MCP, A2A,
HTTP or another negotiated binding may then execute the selected task. See the
public [protocol positioning](https://github.com/RobLe3/IICP/blob/main/standards/IICP_PROTOCOL_POSITIONING.md)
and [adjacent-protocol comparison](https://github.com/RobLe3/IICP/blob/main/standards/PROTOCOL_COMPARISON_2026-08-15.md).

## Engineering status

The Rust consumer/provider SDK was one of six components in the [original PRE-1 integration campaign](https://github.com/RobLe3/iicp-qualification/blob/2741222c39e9b6574ac758287a52e662f47819d5/reports/FINAL-QUALIFICATION-SUMMARY.md). Its receipts apply to the frozen artifacts and assigned configurations, not to subsequent changes on this branch.
For changes after the frozen campaign, see the [September–November engineering report](https://github.com/RobLe3/iicp-qualification/blob/main/reports/QUALITY-PROGRESS-2026-09-TO-2026-11.md).

Development source [refuses unverified public relay routes](https://github.com/RobLe3/iicp-client-rust/pull/193) and [tests recovery grace after confirmed relay binding](https://github.com/RobLe3/iicp-client-rust/pull/194). An advertised endpoint is not proof of a reachable relay. Before the freeze, [dispatch ticket recovery](https://github.com/RobLe3/iicp-client-rust/pull/177) limited retries to classified connection-establishment failures, not timeouts or HTTP responses. These checks do not establish the cause of every historical connection failure. The [Windows prepared-home correction](https://github.com/RobLe3/iicp-client-rust/pull/184) and [maintained dependency floors](https://github.com/RobLe3/iicp-client-rust/pull/192) address separate portability and dependency concerns. The corrected successor still needs candidate-bound regression and qualification evidence.

## Install

```bash
cargo add iicp-client
```

Or add to `Cargo.toml` directly:

```toml
[dependencies]
iicp-client = "0.7.110"
```

## One-line test

Install the CLI and ask the mesh:

```bash
cargo install iicp-client --version 0.7.110 --locked
iicp-node query "Hello, mesh."
```

What good looks like:

```bash
iicp-node --help       # shows query, serve, proxy, mcp-gateway, credits, ...
which iicp-node        # points to your Cargo bin directory
iicp-node --version    # prints iicp-node 0.7.110 or newer
```

The query command contacts the public directory, discovers a matching live node,
routes your prompt, and prints the response. No account, API key, or local node
is required for this consumer path.

Privacy note: the selected remote node can read the prompt it executes. IICP-CX
keeps key-ready transport/relay paths confidential, but it is not
executor-blind inference. For sensitive data, use local/browser inference or a
fail-closed routing profile.

## MCP gateway safety

`iicp-node mcp-gateway --tools format_json,summarize_text` advertises only the
tools you name. Shell, file, network, browser, credential, system-control and
regulated-decision tools are denied by default. Enabling one requires all four
controls: `--allow-dangerous-tools`, `--authz-policy ID`, `--sandbox container`
and `--audit-redaction` (equivalent `IICP_MCP_*` environment variables exist).
Policy receipts include risk/decision metadata and argument counts, never tool
arguments, prompts, credentials or response content.

## Use from Rust

```rust
use iicp_client::{ChatMessage, ClientConfig, IicpClient};

#[tokio::main]
async fn main() -> iicp_client::Result<()> {
    let client = IicpClient::new(ClientConfig::default())?;
    let reply = client.chat(
        vec![ChatMessage { role: "user".into(), content: "Hello, mesh.".into() }],
        None,
    ).await?;

    println!("{}", reply.choices[0].message.content);
    Ok(())
}
```

## Runtime self-description

Compatible `chat()` calls now add a small system context by default. It tells
the selected service that the request arrived through IICP, names the active
intent and client version, and distinguishes the service from IICP itself.
Candidate-specific model facts are included only when the active route supplies
them. The context is rebuilt on fallback, never includes endpoints, tokens,
node identities, candidate sets or scores, and is not a prompt-injection
security boundary.

The `iicp-node query` command uses the same context for its default
`llm:chat:v1` intent while preserving its routing policy and source-node
metadata. A custom non-chat `--intent` remains a raw task and receives no
injected text.

Raw `submit()` calls and non-chat intents are unchanged. Use
`chat_with_runtime_identity` when an application must disable the context or
require a supported system-instruction channel:

```rust
use iicp_client::runtime_identity::{RuntimeIdentityMode, RuntimeIdentityOptions};

let mut identity = RuntimeIdentityOptions::default();
identity.mode = RuntimeIdentityMode::Disabled; // or Required
let reply = client.chat_with_runtime_identity(messages, None, Some(identity)).await?;
```

## Do I need to run a node?

No. Running a node is only needed when you want to provide compute or tools to
the mesh. Start as a client; run a node later when you want to contribute.

## Routing policy profiles

The client applies routing policy **after prompt-free discovery and before the
prompt is sent**. Defaults stay adoption-friendly but keyless plaintext is still
refused.

```bash
iicp-node query "Hello" --routing-profile standard        # default encrypted mesh
iicp-node query "Secret" --routing-profile sensitive      # fail closed: no remote executor
iicp-node query "Hello" --routing-profile eu-restricted   # EU/EEA regions only
iicp-node query "Hello" --routing-profile strict-policy   # requires no-retention manifest
```

```rust
use iicp_client::{ChatOptions, RoutingPolicy, RoutingProfile};

let reply = client.chat(
    vec![ChatMessage { role: "user".into(), content: "Hello".into() }],
    Some(ChatOptions {
        routing_policy: Some(RoutingPolicy {
            profile: RoutingProfile::EuRestricted,
            ..Default::default()
        }),
        ..Default::default()
    }),
).await?;
```

For stricter deployments, require a minimum policy-manifest identity level
before any prompt leaves the client. This keeps the default open mesh behavior
unchanged, but lets controllers fail closed on self-attested or rotated/revoked
providers.

```rust
let reply = client.chat(
    vec![ChatMessage { role: "user".into(), content: "Hello".into() }],
    Some(ChatOptions {
        routing_policy: Some(RoutingPolicy {
            required_manifest_identity_level: Some("operator_bound".into()),
            ..Default::default()
        }),
        ..Default::default()
    }),
).await?;
```

### Route constraints and consumer authentication

`ChatOptions::model` now constrains both provider discovery and provider
execution. Region, QoS, reputation, browser access, and profile requirements
are projected through one route-constraint path for ticketed discovery, legacy
discovery, and fallback. Route-only fields are skipped when serializing the
provider task envelope.

Set `ClientConfig::consumer_auth_mode` to `"required"` when a workload must
not silently fall back to anonymous dispatch if consumer-token acquisition
fails. The default remains `"optional"`; `"disabled"` skips token
acquisition.

### Experimental local candidate rankers

Library users may attach a `CandidateRanker` when they need to test a learned
or application-specific ordering policy. The client calls it only after the
normal endpoint, availability, confidentiality, and routing-policy checks.
The ranker receives a redacted `CandidateEvidenceV0` list and may select one
listed reference or decline. A decline leaves the configured IICP selection
strategy unchanged. A ranker error or unknown reference fails before provider
dispatch.

Rust, Python and TypeScript implement the same experimental client contract and
test it against the shared `candidate-ranker-v0` fixture. This is not a wire
profile or default. Tickets, consumer authorization, payload confidentiality,
retries, and dispatch remain inside `IicpClient`. The generic interface does
not send request content to an external service; an application-owned adapter
must define and secure any such boundary itself.

## Migrate from existing AI tools

Direct call:

```rust
// Before: call one vendor endpoint directly.
// After: ask IICP to discover and route by capability.
let reply = client.chat(
    vec![ChatMessage { role: "user".into(), content: "Summarize this document.".into() }],
    None,
).await?;
```

Existing OpenAI-compatible tools:

```bash
cargo install iicp-client --version 0.7.110 --locked --features proxy
iicp-node proxy
export OPENAI_BASE_URL=http://127.0.0.1:9483/v1
```

Then point LangChain, Cursor, liteLLM or another OpenAI-compatible tool at that
base URL. Full guide: <https://iicp.network/docs/proxy>

## Keep provider nodes current

The current public release line is **0.7.110**. Upgrade through your package
manager before troubleshooting an older installation. Routing profiles can
refuse remote dispatch before a prompt leaves the client; use `sensitive` for
local-only work, `eu-restricted` for EU/EEA routing, or `strict-policy` when a
no-retention policy manifest is required.

Provider nodes run an hourly official-registry check by default
(`IICP_AUTO_UPDATE=1`, `IICP_AUTO_UPDATE_INTERVAL_S=3600`; minimum 300s).
Failed candidates use persisted, bounded retry backoff (up to 24 hours) instead
of being reinstalled every check. The non-sensitive retry status is stored under
`$IICP_HOME/state/update-status.json`; `IICP_UPDATE_STATE_FILE` overrides that
path for managed or test environments.
When crates.io publishes a newer stable release, `serve` preserves the running
binary's compiled feature set during its exact, locked reinstall and then
re-execs the node so identity and cached node tokens are preserved. Compiling
`iicp-tcp` does not enable the experimental native listener.

If an older supervised node does not update itself, perform one manual upgrade
and restart through its normal supervisor. For Docker, use a restart policy
such as `--restart unless-stopped` so verified recovery can restart cleanly.


Or for the latest unreleased code:

```toml
[dependencies]
iicp-client = { git = "https://github.com/RobLe3/iicp-client-rust" }
```

---

## Architecture — consumer or provider?

This SDK covers **both** sides of the IICP protocol:

| Role | What you do | Type |
|------|-------------|------|
| **Consumer** | Send AI tasks to the mesh; discover and submit | `IicpClient` |
| **Provider** | Run a node, register with the directory, serve tasks | `IicpNode` |

Consumer and provider can run in the same process. For production provider nodes backed by Ollama/vLLM, see [iicp.network/docs/node-setup](https://iicp.network/docs/node-setup).

---

## Library quickstart

`chat()` discovers the best node and submits the task internally (SDK-01) — no
manual node selection needed.

```rust
use iicp_client::{ChatMessage, ChatOptions, ClientConfig, IicpClient};

#[tokio::main]
async fn main() -> iicp_client::Result<()> {
    let client = IicpClient::new(ClientConfig::default())?;

    let reply = client.chat(
        vec![
            ChatMessage { role: "system".into(), content: "You are a helpful assistant.".into() },
            ChatMessage { role: "user".into(),   content: "What is IICP?".into() },
        ],
        Some(ChatOptions { timeout_ms: Some(30_000), ..Default::default() }),
    ).await?;

    println!("{}", reply.choices[0].message.content);
    Ok(())
}
```

Need the discovered nodes directly? Call `discover` yourself — the third
argument is an optional W3C `traceparent` for trace propagation:

```rust
let nodes = client.discover("urn:iicp:intent:llm:chat:v1", None, None).await?;
let node  = nodes.nodes.into_iter().next().expect("no nodes available");
```

---

## Use as a local API proxy (OpenAI / Ollama / Anthropic compat)

Run a local gateway that speaks the OpenAI, Ollama, and Anthropic HTTP APIs and routes
every request across the IICP mesh — point any tool you already use at it, no code changes.

```bash
cargo install iicp-client --version 0.7.110 --locked --features proxy
iicp-node proxy                       # → http://127.0.0.1:9483

export OPENAI_BASE_URL=http://127.0.0.1:9483/v1   # OpenAI SDK / LangChain / Cursor / liteLLM
export OLLAMA_HOST=http://127.0.0.1:9483          # Open WebUI / Continue.dev / aider / Jan
```

Loopback-only consumer (never registers with the directory). The proxy is behind the
`proxy` Cargo feature (kept out of `default` so library builds stay lean). Override the
port with `--port` / `IICP_PROXY_PORT`; co-host next to a node with
`iicp-node serve --with-proxy`. Every response carries `Server: iicp-proxy`. Full guide:
<https://iicp.network/docs/proxy>

## Configuration

```rust
use iicp_client::ClientConfig;

let config = ClientConfig {
    directory_url : "https://iicp.network/api".into(),  // IICP directory
    timeout_ms    : 30_000,                              // max 120 000 (SDK-04)
    region        : Some("eu-central".into()),           // prefer nodes in region
    node_token    : None,                                // optional auth token
    ..Default::default()
};
```

| Field | Default | Description |
|-------|---------|-------------|
| `directory_url` | `"https://iicp.network/api"` | IICP directory endpoint |
| `timeout_ms` | `30000` | Request timeout — max 120 000 ms |
| `region` | `None` | Preferred node region |
| `routing_policy` | `RoutingPolicy::default()` | Pre-dispatch remote-routing gate; use `Sensitive`, `EuRestricted`, `StrictPolicy`, or an explicit debug override for special cases |
| `node_token` | `None` | Bearer token for authenticated nodes |
| `routing_epsilon` | `0.05` | ε-greedy exploration probability — with this probability a random node is selected instead of the top-ranked one, promoting discovery of new providers; `0.0` disables; override with `IICP_ROUTING_EPSILON` |

---

## Discover options

```rust
use iicp_client::DiscoverOptions;

let nodes = client.discover(
    "urn:iicp:intent:llm:chat:v1",
    Some(DiscoverOptions {
        region        : Some("eu-central".into()),
        model         : Some("phi3:mini".into()),
        min_reputation: Some(0.7),
        limit         : Some(5),
        browser_usable_only: None,
    }),
    None, // optional W3C traceparent
).await?;
```

---

## Error handling

```rust
use iicp_client::IicpError;

match client.submit(request).await {
    Ok(resp) => println!("{:?}", resp),
    Err(IicpError::Protocol { code, message, status }) =>
        eprintln!("[{code}] {message}  (HTTP {status})"),
    Err(e) => eprintln!("Error: {e}"),
}
```

Error codes match the [IICP error reference](https://iicp.network/docs/error-reference).

---

## Serving as a node — handler contract

When you run a serving node (`IicpNode::serve`), your handler returns the **inner result
value**; `serve()` wraps it in the `TaskResponse.result` envelope for you. Do **not** return
an already-wrapped `{"result": ...}` value — that double-nests the response and breaks
cross-flavour interop with the Python/TS SDKs (response shape must be `{"result": {...}}`).

The `backends::invoke_backend` / `openai_compat::invoke` helpers return a
`{"result": ...}` consumer envelope, so when using them as a serve handler, unwrap the
inner value first:

```rust
let v = iicp_client::backends::invoke_backend("openai_compat", &opts, &req.intent, &req.payload)
    .await
    .unwrap_or_else(|e| serde_json::json!({"error_code": 500, "error_message": e}));
// serve() re-wraps in TaskResponse.result — return the inner value to stay single-level.
Ok(v.get("result").cloned().unwrap_or(v))
```

### Backends — pick an inference engine

`iicp-node serve` (and the `backends::invoke_backend` dispatch) supports named
backend engines, selected with `--backend-type` / `IICP_BACKEND_TYPE`
(default `openai_compat`):

| `--backend-type` | Speaks | Typical backend |
|------------------|--------|-----------------|
| `openai_compat` | OpenAI `/v1/*` | Ollama, LM Studio, any OpenAI-compatible server |
| `meshllm` | Stable chat over local OpenAI `/v1` | MeshLLM at `http://localhost:9337/v1` |
| `vllm` | OpenAI `/v1/*` | vLLM OpenAI server (default port 8000) |
| `llamacpp` | OpenAI `/v1/*` | llama.cpp `llama-server` (default port 8080) |
| `anthropic` | Anthropic Messages API (`POST /v1/messages`) | Anthropic API → first-class Claude |

### MeshLLM

MeshLLM is a local OpenAI-compatible backend. Start its local gateway, then choose
one advertised model explicitly (the stable IICP profile serves chat only):

```bash
iicp-node serve --backend-type meshllm --model <meshllm-model-id>
```

The upstream experimental `mesh` ensemble is never selected automatically. Use it
only with an explicit `--model mesh --experimental` opt-in.

MeshLLM remains the local inference runtime. IICP uses its local OpenAI-compatible
gateway for task execution and does not publish MeshLLM peer or topology details
through IICP discovery.

The `anthropic` backend translates the IICP `llm:chat:v1` task into an Anthropic
Messages request and translates the reply back to the OpenAI chat-completion
shape — so a Claude-backed node looks identical to any other node to IICP
clients. It hoists system-role messages into the top-level `system` param, sends
`x-api-key` + `anthropic-version` headers, and defaults `max_tokens` (Anthropic
requires it). With no `--backend-url` override it targets `https://api.anthropic.com/v1`.

```bash
# Serve Claude as an IICP node
iicp-node serve \
  --backend-type anthropic \
  --model claude-opus-4-8 \
  --backend-api-key "$ANTHROPIC_API_KEY"
# or set IICP_BACKEND_TYPE / IICP_BACKEND_API_KEY in the environment
```

The API key comes from `--backend-api-key` (env `IICP_BACKEND_API_KEY`). For the
OpenAI-compatible backends this is sent as a Bearer token; for `anthropic` it is
sent as the `x-api-key` header.

### Input modalities — text, image, audio

A node advertises the input modalities each model accepts under
`capabilities[].input_modalities`, detected from the model name (conservative
name-pattern matching, ADR-046 / #408 / #414):

| Model name contains | Advertised modalities |
|---------------------|-----------------------|
| `vl` / `vision` / `llava` | `["text", "image"]` |
| `audio` / `voxtral` | `["text", "audio"]` |
| `omni` | `["text", "image", "audio"]` |
| anything else | `["text"]` |

Each modality is a modality of chat, not a separate intent. A single node hosting
several models advertises one capability object per `(intent, input_modalities)`
group, so a text model and a vision model on the same node surface as distinct
capabilities. Image and audio are passed through OpenAI-style content parts
(`text` and `image_url` blocks); the `anthropic` backend maps `image_url` parts
(data-URL or remote URL) into native Anthropic image content blocks.

### Listen port — default 9484, auto-increment (v0.7.5+)

The unassigned project-default port **9484** is the default listen port
(`IICP_PORT`, `--port`); it is not an IANA-assigned IICP service port.
The `iicp-node` binary auto-increments to the next free port when 9484 is already
in use, so several nodes on one host don't need hand-picked ports — first binds
9484, second 9485, third 9486, etc. Each node gets its own port (hence its own NAT
pinhole); multiple models on one node share that single port. Auto-increment is
skipped when you pass an explicit `--public-endpoint`.

---

### Experimental native TCP boundary

Provider nodes serve the supported HTTP task path by default. The native TCP
draft is not part of the coordinated stable or production support baseline.
Even when the `iicp-tcp` feature is compiled, the listener is mounted and its
`transport_endpoint` is registered only after this explicit development opt-in:

```bash
IICP_ENABLE_EXPERIMENTAL_NATIVE_TCP=1 iicp-node serve --node my-node
```

Automatic derivation is limited to direct `http://` endpoints and produces a
plaintext `iicp://` endpoint. An `https://` endpoint is never rewritten to
`iicpsec://`: an HTTPS reverse proxy or Quick Tunnel does not prove a native
TLS route. Generated launchd and systemd units omit the setting by default and
preserve it only when the operator supplied a valid explicit value.

---

## NAT traversal — automatic (v0.7.3+)

Since v0.7.3, NAT detection runs automatically on every `iicp-node serve` startup — no flags
needed. Requires the `nat` feature (UPnP detection):

```toml
[dependencies]
iicp-client = { version = "0.7", features = ["nat"] }
# For the experimental relay substrate (CGNAT fallback): add "iicp-tcp"
iicp-client = { version = "0.7", features = ["nat", "iicp-tcp"] }
```

| Tier | When | What happens |
|------|------|-------------|
| **0** | VPS/cloud (public IP on NIC) or `IICP_PUBLIC_ENDPOINT` set | Registers directly |
| **1a** | Home router with UPnP, no CGNAT | Port-forward via UPnP → register WAN IP |
| **1b** | CGNAT + IPv6 + AddPinhole works | Registers IPv6 with firewall rule |
| **1c** | CGNAT + IPv6 + AddPinhole fails (FRITZ!Box error 606) | Registers IPv6 + logs guidance |
| **3** | CGNAT + no usable IPv6 | Opens a Quick Tunnel if available; otherwise no automatic public route |
| **4** | Nothing worked | Serves locally with operator guidance |

### Environment-specific behaviour

**Docker bridge (`-p 8020:8020`)** — UPnP is skipped (reaches Docker NAT, not home router).
The official image includes `cloudflared`, so without a public endpoint it first tries a
zero-account Quick Tunnel. The image also sets `IICP_SUPERVISED=1`, so
with Docker restart policy enabled a confirmed tunnel-dead state exits visibly and lets
Docker restart the node. For stable direct hosting, set `IICP_PUBLIC_ENDPOINT`:
```bash
docker run --restart unless-stopped \
           -e IICP_PUBLIC_ENDPOINT=http://your-host:8020 \
           -e IICP_BACKEND_URL=http://host.docker.internal:11434 \
           -p 8020:8020 my-iicp-node
```

**CGNAT without usable IPv6:** if no public route can be verified, the SDK
does not advertise a private endpoint or choose a relay from discovery metadata.

### Running a relay-capable node (relay operator)

```rust
use iicp_client::{IicpNode, NodeConfig};

let mut config = NodeConfig::new("relay", "https://relay.example.com",
                                 "urn:iicp:intent:llm:chat:v1");
config.relay_capable = true; // enable the experimental listener (requires iicp-tcp)
config.relay_accept_port = 9485;
let node = IicpNode::new(config);
```

Relay workers request short-lived directory-signed bind tickets when they have a saved node
token. Relay operators can enforce them with `IICP_RELAY_REQUIRE_BIND_TICKET=1` and the
directory's Ed25519 verification key in `IICP_RELAY_BIND_TICKET_PUBLIC_KEY`. Keep strict mode
enabled on public relays; unsigned compatibility mode is intended only for staged migration.

Automatic relay election is unavailable until the SDK can verify a fresh native
worker endpoint. Reachable HTTP(S) health or task endpoints and a local relay
listener do not supply that proof. Explicit experimental worker configuration
and its existing bind checks are unchanged.

### Opt-out / override

```bash
IICP_AUTO_DETECT_NAT=false              # disable detection entirely
IICP_PUBLIC_ENDPOINT=http://x.x.x.x:8020  # trust this endpoint
IICP_TUNNEL=0                           # opt out of Quick Tunnel fallback
IICP_TUNNEL_CREATE_MIN_INTERVAL_S=120   # host-wide Quick Tunnel create pacing
IICP_TUNNEL_CREATE_JITTER_MAX_S=15       # randomized suffix after shared deadlines
IICP_TUNNEL_WAIT_FOR_CAPACITY=1          # default: wait through local/provider cooldowns
IICP_TUNNEL_DEAD_POLICY=auto             # auto|retry|exit|log-only (unrecoverable dead-state policy)
IICP_SUPERVISED=1                        # set by generated services/Docker so supervisors can restart
IICP_AUTO_UPDATE=1                       # hourly provider self-update; set 0 to disable
IICP_AUTO_UPDATE_INTERVAL_S=3600         # update cadence in seconds; minimum 300
IICP_RELAY_WORKER_ENDPOINT=host:9485    # explicitly configured experimental relay
```

When several nodes on one host wake or recover together, they share a local creation
lease and cooldown state. A node waits until the authoritative deadline, then adds a
small randomized delay before attempting its own Quick Tunnel. This prevents a restart
storm without advertising an unverified direct route. Set
`IICP_TUNNEL_WAIT_FOR_CAPACITY=0` only for diagnostics that need the raw cooldown error.

### Publish a signed node policy

Operators can describe public handling rules in a local JSON file and have the client sign it
with their existing operator identity before registration:

```bash
iicp-node serve --node my-node --policy-manifest ~/.iicp/node-policy.json
# or: IICP_POLICY_MANIFEST_FILE=~/.iicp/node-policy.json
```

The source file stays local. The registration contains the public policy document, its public
operator key, timestamps, and detached Ed25519 signature—never the operator secret. The same
signed document is reused during recovery re-registration, so policy does not disappear when
a tunnel rotates. A signed declaration is tamper-evident operator evidence, not a legal or
privacy certification.

---

## Operator identity

Your **operator identity** is an ed25519 keypair — its public key *is* your `operator_id` (the
directory stores it as `operator_pubkey`). One identity spans every node you run: it binds them to
you (nodes show **`Operated by <your name>` ✓**), earns a
[founder ordinal](https://iicp.network/founders), and rolls each node's credits into one operator
wallet. Your `display_name` is the public, mutable handle; your contact stays local.

```bash
iicp-node init                       # create your key-backed identity (~/.iicp/operator.json)
iicp-node serve --node mynode        # signs an operator→node delegation; binds the node to you
iicp-node operator rename "NewName"  # change your public display_name (signed)
iicp-node operator encrypt           # password-encrypt the secret at rest ($IICP_OPERATOR_PASSPHRASE)
iicp-node operator decrypt           # remove at-rest encryption
```

**The key is the identity** — whoever holds `~/.iicp/operator.json` controls it (its nodes, ordinal,
and wallet); there is no central recovery. Back it up (encrypted), never commit or share it; lose it
and the identity, with its founder ordinal, is gone.

Full guide: **[iicp.network/docs/operator-identity](https://iicp.network/docs/operator-identity)**

### Operator data rights

You can request a portable, redacted record of the operator metadata held by a compatible directory without uploading your private identity key:

```bash
iicp-node operator dsr export --output ~/iicp-operator-export.json
```

The client obtains a short-lived challenge and signs it locally. The receipt excludes the private key, node tokens, prompt content, and contact details; it is saved owner-only on Unix. `restrict` and `anonymize` are explicit, confirmed requests and do not erase retention records that a directory must keep for security, fraud prevention, or legal obligations. See the [operator rights guide](https://iicp.network/operator/rights).

---

## SDK conformance

| Rule | Description | Status |
|------|-------------|--------|
| SDK-01 | discover → select → submit pipeline | ✓ |
| SDK-02 | `task_id` auto-generated (UUID v4) | ✓ |
| SDK-03 | Intent URN pattern validation (regex) | ✓ |
| SDK-04 | `timeout_ms` capped at 120 000 ms | ✓ |
| SDK-05 | Retry on transient errors (429 / 502 / 503 / 504) | ✓ |
| SDK-06 | W3C `traceparent` propagation (shared across discover + submit) | ✓ |

Conformance tier: `iicp:sdk:v1` (spec S.14) · [Request a badge](https://iicp.network/conformance)

---

## Opt-in protocol research APIs

`dispatch_ticket_trust` verifies pre-normative v2 tickets against a
caller-supplied trust bundle. `service_lifecycle` provides a bounded reference
store, a `LifecyclePersistence` storage port, and an explicitly mounted Axum
router. The non-default `lifecycle-sqlite` feature adds a content-minimized,
single-host transactional adapter; it is not a distributed store. None of
these APIs is used by normal discovery, submission or node serving. They are
unstable research surfaces and must not be treated as deployed protocol
guarantees.

---

## Development

```bash
cargo test          # run the unit suite
cargo clippy        # lint
cargo build --release
cargo run --example quickstart
```

---

## Links

- [Protocol specification](https://github.com/RobLe3/IICP) — normative IICP documents
- [Agent bootstrap guide](https://github.com/RobLe3/IICP/blob/main/docs/agent-bootstrap.md) — connect a consumer or provider agent
- [Implementation registry](https://github.com/RobLe3/IICP/blob/main/IMPLEMENTATIONS.md) — supported and preview components
- [Node setup guide](https://iicp.network/docs/node-setup) — run your own node
- [CLI examples](https://iicp.network/docs/cli-examples) — copyable `iicp-node` tasks and operator recipes
- [Error reference](https://iicp.network/docs/error-reference) — all error codes
- [iicp-client-python](https://github.com/RobLe3/iicp-client-python) — Python SDK
- [iicp-client-typescript](https://github.com/RobLe3/iicp-client-typescript) — TypeScript SDK

---

Apache 2.0 · [iicp.network](https://iicp.network)

### Canonical runtime configuration (development candidate)

Generate and validate the same canonical configuration through the headless
wizard:

```bash
# Public preset, printed as a machine-readable report
iicp-node config wizard --mode public

# Private trust domain; the credential remains in the referenced environment
# variable and is never copied into the configuration file
iicp-node config wizard \
  --mode private \
  --directory-url https://directory.example/api \
  --directory-authority did:key:directory \
  --trust-domain example.internal \
  --membership-env IICP_MEMBERSHIP \
  --output ~/.iicp/runtime-private.json

# Prompted mode uses the same projection and validator
iicp-node config wizard --interactive
```

Invalid private and local-only combinations are reported before a file is
written. Federated-private configuration can be inspected, but remains invalid
for execution until the Phase 6 evidence gate passes. See
[`docs/CUG_CONFIG_WIZARD.md`](docs/CUG_CONFIG_WIZARD.md) for the future GUI
boundary.

The Rust runtime exposes one versioned JSON configuration authority for CLI,
headless automation and a future wizard or GUI. It is additive and does not
enable restricted-domain operation by itself.

```bash
iicp-node config schema
iicp-node config validate --file runtime-config.json
iicp-node config effective --mode private \
  --trust-domain example.internal \
  --directory-authority did:key:directory
```

Precedence is `CLI > environment > configuration file > preset/default`.
`public` preserves the current defaults. `private`, `federated_private` and
`local_only` reject incomplete or contradictory controls before network or
runtime startup. Portable configuration contains typed secret references, not
node tokens, HMAC keys, enrollment tokens or private keys. The committed schema
is `schemas/runtime-config-v1.schema.json`.

Restricted peer admission is a separate, fail-closed layer for private and
federated-private modes. It verifies per-peer membership rather than treating
directory selection or gossip introduction as authority. See
[`docs/RESTRICTED_PEER_ADMISSION.md`](docs/RESTRICTED_PEER_ADMISSION.md) for the
secret-reference boundary, refusal behavior and current limitations.
Provider-specific read and mutation support is listed in
[`docs/SECRET_REFERENCES.md`](docs/SECRET_REFERENCES.md).

Native builds can opt in to verified local-directory candidate discovery. In a
canonical configuration, set `directory.local_discovery_enabled` to `true`,
keep `directory.url` null and pin `directory.authority_id` to the expected DID.
The existing private-mode membership and trust-domain fields remain required.

```bash
iicp-node serve --config runtime-private.json
```

The resolver browses `_iicp-dir._tcp.local.` for at most one second, fetches no
credentials with the descriptor, validates TLS, the signed descriptor, its DID
document and the configured directory authority, then selects deterministically.
The first implementation binds HTTPS to the locally observed addresses and
accepts only an API endpoint on that same discovered origin; it does not follow
redirects or use multicast discovery as trust.
Verified results are cached only in the current process and never beyond the
descriptor expiry or five minutes. The cache key includes the operating mode
and pinned directory authority, so a trust-policy change cannot reuse an entry.
The DNS-SD library does not expose received record TTLs; no longer lifetime is
inferred from DNS-SD, and a future resolver change must shorten the bound when a
record TTL becomes available. CLI output reports the discovery, verification,
trust and selection stages without printing descriptor or address metadata.
An explicit directory URL suppresses multicast. Private mode fails closed when
no trusted candidate is available; local-only mode never performs the query.
The feature is compiled into the standard CLI but remains disabled by default.

The research client and runtime APIs support authenticated restricted-directory
discovery, registration, bootstrap, dispatch-ticket and consumer-token
operations. The shared context accepts only a typed `SecretRef`, requires the
canonical Profile request for client routing, refuses redirects, validates each
operation's bounded directory-decision projection and marks returned candidates
with non-serialized eligibility provenance. This remains a pre-normative,
opt-in surface: complete CUG support still requires directory lifecycle parity,
CIP inheritance, cross-SDK parity and black-box isolation evidence.

### Shell completion

Generate completion for your shell without reading node, operator, or network state:

```bash
iicp-node completion bash
iicp-node completion zsh
iicp-node completion fish
iicp-node completion powershell
```

Evaluate the output in your shell startup file or redirect it to the shell's normal completion directory.
