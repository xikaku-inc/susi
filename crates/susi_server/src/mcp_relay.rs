//! MCP relay. FusionHub instances dial in over a WebSocket; MCP clients reach
//! the hubs of their own account through `/mcp` with an OAuth 2.1 access token.

use crate::*;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Form;
use axum::response::Response;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

const ACCESS_TTL_SECS: i64 = 3600;
const REFRESH_TTL_DAYS: i64 = 90;
const CODE_TTL: StdDuration = StdDuration::from_secs(60);
const HUB_CALL_TIMEOUT: StdDuration = StdDuration::from_secs(100);
const HUB_PING: StdDuration = StdDuration::from_secs(25);
const HUB_RECHECK: StdDuration = StdDuration::from_secs(600);
const MAX_HUBS_PER_USER: usize = 16;
const OAUTH_WINDOW: StdDuration = StdDuration::from_secs(60);
const OAUTH_MAX_ATTEMPTS: usize = 30;
const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Default)]
pub(crate) struct RelayState {
    /// Connected hubs by owning username.
    hubs: Mutex<HashMap<String, Vec<Arc<Hub>>>>,
    /// Hub id each user picked with `select_hub`.
    selected: Mutex<HashMap<String, String>>,
    /// Pending authorization codes by SHA-256 of the code.
    codes: Mutex<HashMap<String, CodeGrant>>,
    attempts: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

struct Hub {
    id: String,
    label: String,
    tx: mpsc::Sender<String>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    next_id: AtomicU64,
}

struct CodeGrant {
    client_id: String,
    username: String,
    redirect_uri: String,
    code_challenge: String,
    expires: Instant,
}

impl Hub {
    /// Send one JSON-RPC request down the tunnel and wait for its response.
    async fn call(&self, message: &Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, tx);
        let frame = json!({ "id": id, "message": message }).to_string();
        let answer = match self.tx.send(frame).await {
            Ok(()) => tokio::time::timeout(HUB_CALL_TIMEOUT, rx).await.ok().and_then(Result::ok),
            Err(_) => None,
        };
        if answer.is_none() {
            self.pending.lock().remove(&id);
        }
        answer
            .filter(|v| !v.is_null())
            .ok_or_else(|| format!("FusionHub '{}' did not answer", self.label))
    }

    fn resolve(&self, frame: &str) {
        let Ok(mut frame) = serde_json::from_str::<Value>(frame) else {
            return;
        };
        let waiter = frame["id"].as_u64().and_then(|id| self.pending.lock().remove(&id));
        if let Some(waiter) = waiter {
            let _ = waiter.send(frame["message"].take());
        }
    }
}

// ---------------------------------------------------------------------------
// Hub tunnel
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct HubQuery {
    id: String,
    #[serde(default)]
    label: String,
}

pub(crate) async fn handle_hub(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HubQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_password_changed(&state, &principal)?;
    if q.id.is_empty() || q.id.len() > 128 || q.label.len() > 128 {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid hub id"));
    }
    Ok(ws.on_upgrade(move |socket| serve_hub(state, principal.username, headers, q, socket)))
}

async fn serve_hub(
    state: Arc<AppState>,
    username: String,
    headers: HeaderMap,
    q: HubQuery,
    mut socket: WebSocket,
) {
    let (tx, mut rx) = mpsc::channel::<String>(32);
    let hub = Arc::new(Hub {
        label: if q.label.is_empty() { q.id.clone() } else { q.label },
        id: q.id,
        tx,
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
    });
    {
        let mut hubs = state.mcp.hubs.lock();
        let list = hubs.entry(username.clone()).or_default();
        list.retain(|h| h.id != hub.id);
        if list.len() < MAX_HUBS_PER_USER {
            list.push(hub.clone());
        }
    }
    log::info!("MCP hub '{}' connected for {}", hub.label, username);

    let mut ping = tokio::time::interval(HUB_PING);
    let mut recheck = tokio::time::interval(HUB_RECHECK);
    recheck.tick().await;
    let mut last_seen = Instant::now();
    loop {
        tokio::select! {
            Some(frame) = rx.recv() => {
                if socket.send(Message::Text(frame.into())).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(msg)) => {
                    last_seen = Instant::now();
                    if let Message::Text(text) = msg {
                        hub.resolve(&text);
                    }
                }
            },
            _ = ping.tick() => {
                if last_seen.elapsed() > HUB_PING * 3
                    || socket.send(Message::Ping(Bytes::new())).await.is_err()
                {
                    break;
                }
            }
            // Keep the session alive while the hub is, and drop the hub once
            // the session is revoked.
            _ = recheck.tick() => {
                if validate_principal(&headers, &state).is_err() {
                    break;
                }
            }
        }
    }

    hub.pending.lock().clear();
    let mut hubs = state.mcp.hubs.lock();
    if let Some(list) = hubs.get_mut(&username) {
        list.retain(|h| !Arc::ptr_eq(h, &hub));
        if list.is_empty() {
            hubs.remove(&username);
        }
    }
    log::info!("MCP hub '{}' disconnected for {}", hub.label, username);
}

/// The hub a request of this user goes to: the selected one, else the only one.
fn target_hub(state: &AppState, username: &str) -> Result<Arc<Hub>, String> {
    let hubs = state.mcp.hubs.lock();
    let list = hubs.get(username).map(Vec::as_slice).unwrap_or_default();
    let selected = state.mcp.selected.lock().get(username).cloned();
    if let Some(hub) = list.iter().find(|h| Some(&h.id) == selected.as_ref()) {
        return Ok(hub.clone());
    }
    match list {
        [] => Err("No FusionHub is online for this account. Start FusionHub, sign in to \
                   the workspace and turn on remote access."
            .into()),
        [hub] => Ok(hub.clone()),
        _ => Err(format!(
            "Several FusionHub instances are online: {}. Call select_hub with one of them.",
            list.iter().map(|h| h.label.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

// ---------------------------------------------------------------------------
// MCP endpoint
// ---------------------------------------------------------------------------

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
}

fn tool_text(id: &Value, text: &str, is_error: bool) -> Value {
    rpc_result(id, json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
}

fn gateway_tools() -> [Value; 2] {
    [
        json!({
            "name": "list_hubs",
            "description": "List the FusionHub instances of this account that are online, and which one the other tools act on.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "select_hub",
            "description": "Choose which online FusionHub instance the other tools act on. Needed only when several are online.",
            "inputSchema": {
                "type": "object",
                "properties": { "hub": { "type": "string", "description": "Hub name or id from list_hubs" } },
                "required": ["hub"]
            }
        }),
    ]
}

fn public_base(state: &AppState, headers: &HeaderMap) -> String {
    if !state.magic_link_base_url.is_empty() {
        return state.magic_link_base_url.trim_end_matches('/').to_owned();
    }
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    format!(
        "{}://{}",
        header("x-forwarded-proto").unwrap_or("http"),
        header("host").unwrap_or("localhost")
    )
}

pub(crate) async fn handle_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let username = token.and_then(|t| state.db.lock().oauth_access_user(&hash_token(t)).ok().flatten());
    let Some(username) = username else {
        let challenge = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            public_base(&state, &headers)
        );
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, challenge)]).into_response();
    };
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // Notifications and responses need no answer; hubs keep no session state.
    let (Some(method), Some(id)) = (msg["method"].as_str(), msg.get("id").filter(|v| !v.is_null()))
    else {
        return StatusCode::ACCEPTED.into_response();
    };

    let target = target_hub(&state, &username);
    let response = match method {
        "ping" => rpc_result(id, json!({})),
        "initialize" => {
            let hub_answer = match &target {
                Ok(hub) => hub.call(&msg).await.ok(),
                Err(_) => None,
            };
            hub_answer.unwrap_or_else(|| {
                let asked = msg["params"]["protocolVersion"].as_str().unwrap_or_default();
                let version = PROTOCOL_VERSIONS.iter().find(|v| **v == asked).unwrap_or(&PROTOCOL_VERSIONS[0]);
                rpc_result(id, json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {}, "resources": {} },
                    "serverInfo": { "name": "fusionhub", "title": "FusionHub", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": target.as_ref().err(),
                }))
            })
        }
        "tools/list" => {
            let mut response = match &target {
                Ok(hub) => hub.call(&msg).await.ok(),
                Err(_) => None,
            }
            .filter(|r| r["result"]["tools"].is_array())
            .unwrap_or_else(|| rpc_result(id, json!({ "tools": [] })));
            if let Some(tools) = response["result"]["tools"].as_array_mut() {
                tools.extend(gateway_tools());
            }
            response
        }
        "tools/call" => match msg["params"]["name"].as_str() {
            Some("list_hubs") => {
                let current = target.as_ref().ok().map(|h| h.id.as_str());
                let hubs: Vec<Value> = state
                    .mcp
                    .hubs
                    .lock()
                    .get(&username)
                    .into_iter()
                    .flatten()
                    .map(|h| json!({ "hub": h.label, "id": h.id, "selected": Some(h.id.as_str()) == current }))
                    .collect();
                tool_text(id, &Value::from(hubs).to_string(), false)
            }
            Some("select_hub") => {
                let wanted = msg["params"]["arguments"]["hub"].as_str().unwrap_or_default();
                let found = state
                    .mcp
                    .hubs
                    .lock()
                    .get(&username)
                    .into_iter()
                    .flatten()
                    .find(|h| h.id == wanted || h.label == wanted)
                    .map(|h| (h.id.clone(), h.label.clone()));
                match found {
                    Some((hub_id, label)) => {
                        state.mcp.selected.lock().insert(username, hub_id);
                        tool_text(id, &format!("Selected '{}'", label), false)
                    }
                    None => tool_text(id, &format!("No online hub named '{}'", wanted), true),
                }
            }
            _ => match &target {
                Ok(hub) => hub.call(&msg).await.unwrap_or_else(|e| tool_text(id, &e, true)),
                Err(e) => tool_text(id, e, true),
            },
        },
        _ => match &target {
            Ok(hub) => hub.call(&msg).await.unwrap_or_else(|e| rpc_error(id, &e)),
            Err(e) => rpc_error(id, e),
        },
    };
    Json(response).into_response()
}

// ---------------------------------------------------------------------------
// OAuth 2.1 authorization server (public clients, PKCE, dynamic registration)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_resource_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<Value> {
    let base = public_base(&state, &headers);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
    }))
}

pub(crate) async fn handle_server_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<Value> {
    let base = public_base(&state, &headers);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

fn oauth_error(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": code }))).into_response()
}

fn check_oauth_rate_limit(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    check_ip_rate_limit(
        &state.mcp.attempts,
        client_ip(peer, headers),
        OAUTH_WINDOW,
        OAUTH_MAX_ATTEMPTS,
        "OAuth",
        "Too many requests, try again later",
    )
}

/// Redirect targets a client may register: HTTPS, or HTTP on loopback for
/// native apps.
fn redirect_uri_allowed(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    uri.len() <= 512
        && url.fragment().is_none()
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

#[derive(Deserialize)]
pub(crate) struct RegisterRequest {
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: String,
}

pub(crate) async fn handle_register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    if let Err(e) = check_oauth_rate_limit(&state, peer, &headers) {
        return e.into_response();
    }
    if req.redirect_uris.is_empty()
        || req.redirect_uris.len() > 8
        || !req.redirect_uris.iter().all(|u| redirect_uri_allowed(u))
    {
        return oauth_error("invalid_redirect_uri");
    }
    let name: String = req.client_name.trim().chars().take(80).collect();
    let name = if name.is_empty() { "MCP client".to_owned() } else { name };
    let client_id = uuid::Uuid::new_v4().to_string();
    let uris = Value::from(req.redirect_uris.clone()).to_string();
    if let Err(e) = state.db.lock().insert_oauth_client(&client_id, &name, &uris) {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()).into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": req.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })),
    )
        .into_response()
}

/// Name of a registered client, if `redirect_uri` is one of its own.
fn client_name(state: &AppState, client_id: &str, redirect_uri: &str) -> Option<String> {
    let (name, uris) = state.db.lock().get_oauth_client(client_id).ok().flatten()?;
    let uris: Vec<String> = serde_json::from_str(&uris).ok()?;
    uris.iter().any(|u| u == redirect_uri).then_some(name)
}

#[derive(Deserialize)]
pub(crate) struct AuthorizeParams {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: String,
}

const AUTHORIZE_PAGE: &str = include_str!("oauth_authorize.html");

/// Consent page. The browser's dashboard session approves the request.
pub(crate) async fn handle_authorize(
    State(state): State<Arc<AppState>>,
    Query(p): Query<AuthorizeParams>,
) -> Response {
    // Without a registered redirect target there is nowhere safe to send an error.
    let Some(name) = client_name(&state, &p.client_id, &p.redirect_uri) else {
        return (StatusCode::BAD_REQUEST, "Unknown client or redirect URI").into_response();
    };
    if p.response_type != "code" || p.code_challenge.is_empty() || p.code_challenge_method != "S256" {
        return (StatusCode::BAD_REQUEST, "Unsupported authorization request").into_response();
    }
    let host = url::Url::parse(&p.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let page = AUTHORIZE_PAGE
        .replace("__CLIENT__", &ammonia::clean_text(&name))
        .replace("__HOST__", &ammonia::clean_text(&host));
    ([(header::CACHE_CONTROL, "no-store")], Html(page)).into_response()
}

pub(crate) async fn handle_approve(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(p): Json<AuthorizeParams>,
) -> Result<Json<Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    if principal.source != AuthSource::Jwt {
        return Err(error_response(StatusCode::FORBIDDEN, "Interactive session required"));
    }
    require_password_changed(&state, &principal)?;
    let name = client_name(&state, &p.client_id, &p.redirect_uri)
        .filter(|_| !p.code_challenge.is_empty())
        .ok_or_else(|| error_response(StatusCode::BAD_REQUEST, "Unknown client or redirect URI"))?;

    let code = random_magic_token();
    {
        let mut codes = state.mcp.codes.lock();
        let now = Instant::now();
        codes.retain(|_, g| g.expires > now);
        codes.insert(
            hash_token(&code),
            CodeGrant {
                client_id: p.client_id.clone(),
                username: principal.username.clone(),
                redirect_uri: p.redirect_uri.clone(),
                code_challenge: p.code_challenge,
                expires: now + CODE_TTL,
            },
        );
    }
    audit(&state, &principal.username, "oauth.authorize", &name, &p.client_id);

    let mut redirect = url::Url::parse(&p.redirect_uri)
        .map_err(|_| error_response(StatusCode::BAD_REQUEST, "Invalid redirect URI"))?;
    redirect.query_pairs_mut().append_pair("code", &code);
    if !p.state.is_empty() {
        redirect.query_pairs_mut().append_pair("state", &p.state);
    }
    Ok(Json(json!({ "redirect": redirect.as_str() })))
}

#[derive(Deserialize)]
pub(crate) struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    code_verifier: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    refresh_token: String,
}

pub(crate) async fn handle_token(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(req): Form<TokenRequest>,
) -> Response {
    if let Err(e) = check_oauth_rate_limit(&state, peer, &headers) {
        return e.into_response();
    }
    let access = format!("susi_mcp_{}", random_magic_token());
    let refresh = format!("susi_mcr_{}", random_magic_token());
    let (access_hash, refresh_hash) = (hash_token(&access), hash_token(&refresh));

    let issued = match req.grant_type.as_str() {
        "authorization_code" => {
            // Single use: the code is gone whether or not the exchange succeeds.
            let grant = state.mcp.codes.lock().remove(&hash_token(&req.code));
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(req.code_verifier.as_bytes()));
            match grant {
                Some(g)
                    if g.expires > Instant::now()
                        && g.client_id == req.client_id
                        && g.redirect_uri == req.redirect_uri
                        && g.code_challenge == challenge =>
                {
                    state
                        .db
                        .lock()
                        .insert_oauth_token(&g.client_id, &g.username, &access_hash, &refresh_hash, ACCESS_TTL_SECS, REFRESH_TTL_DAYS)
                        .is_ok()
                }
                _ => false,
            }
        }
        "refresh_token" => state
            .db
            .lock()
            .rotate_oauth_token(&req.client_id, &hash_token(&req.refresh_token), &access_hash, &refresh_hash, ACCESS_TTL_SECS, REFRESH_TTL_DAYS)
            .unwrap_or(false),
        _ => return oauth_error("unsupported_grant_type"),
    };
    if !issued {
        return oauth_error("invalid_grant");
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECS,
            "refresh_token": refresh,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        for ok in ["https://claude.ai/api/mcp/auth_callback", "http://localhost:6274/cb", "http://127.0.0.1/cb"] {
            assert!(redirect_uri_allowed(ok), "{ok}");
        }
        for bad in ["http://example.com/cb", "javascript:alert(1)", "https://a.example/cb#frag", "not a url", "claude://cb"] {
            assert!(!redirect_uri_allowed(bad), "{bad}");
        }
    }
}
