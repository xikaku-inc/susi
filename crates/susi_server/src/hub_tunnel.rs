//! Web UI tunnel. FusionHub instances dial in over a WebSocket carrying yamux;
//! their owner opens the hub's web UI on its own subdomain of the hub domain.

use crate::*;

use std::io;
use std::pin::Pin;
use std::task::{ready, Context as TaskContext, Poll};

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Request;
use axum::response::Response;
use futures_util::{Sink, StreamExt};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TICKET_TTL: StdDuration = StdDuration::from_secs(30);
const SESSION_TTL: StdDuration = StdDuration::from_secs(12 * 3600);
const RECHECK: StdDuration = StdDuration::from_secs(600);
const MAX_HUBS_PER_USER: usize = 16;
const COOKIE: &str = "susi_hub";
const OPEN_PATH: &str = "/__susi/open";

#[derive(Default)]
pub(crate) struct TunnelState {
    /// Connected hubs by slug.
    tunnels: Mutex<HashMap<String, Arc<Tunnel>>>,
    /// One-time tickets and browser sessions by SHA-256 of the token.
    tickets: Mutex<HashMap<String, Grant>>,
    sessions: Mutex<HashMap<String, Grant>>,
}

struct Tunnel {
    username: String,
    id: String,
    label: String,
    control: tokio_yamux::Control,
}

struct Grant {
    slug: String,
    username: String,
    expires: Instant,
}

fn grant(map: &Mutex<HashMap<String, Grant>>, slug: &str, username: &str, ttl: StdDuration) -> String {
    let token = random_magic_token();
    let now = Instant::now();
    let mut map = map.lock();
    map.retain(|_, g| g.expires > now);
    map.insert(
        hash_token(&token),
        Grant { slug: slug.to_owned(), username: username.to_owned(), expires: now + ttl },
    );
    token
}

/// The stable, unguessable host label of one user's hub.
fn slug(state: &AppState, username: &str, id: &str) -> String {
    let mut h = Sha256::new();
    h.update(state.jwt_secret);
    h.update(username.as_bytes());
    h.update([0]);
    h.update(id.as_bytes());
    hex::encode(&h.finalize()[..10])
}

// ---------------------------------------------------------------------------
// Hub side
// ---------------------------------------------------------------------------

/// A WebSocket as the byte stream yamux runs on.
struct WsIo {
    socket: WebSocket,
    pending: Bytes,
}

impl AsyncRead for WsIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let n = buf.remaining().min(self.pending.len());
                buf.put_slice(&self.pending.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match ready!(self.socket.poll_next_unpin(cx)) {
                Some(Ok(Message::Binary(bytes))) => self.pending = bytes,
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
    }
}

impl AsyncWrite for WsIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        socket.start_send(Message::Binary(Bytes::copy_from_slice(buf))).map_err(io::Error::other)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_close(cx).map_err(io::Error::other)
    }
}

#[derive(Deserialize)]
pub(crate) struct TunnelQuery {
    id: String,
    #[serde(default)]
    label: String,
}

pub(crate) async fn handle_tunnel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TunnelQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_password_changed(&state, &principal)?;
    if q.id.is_empty() || q.id.len() > 128 || q.label.len() > 128 {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid hub id"));
    }
    Ok(ws.on_upgrade(move |socket| serve_tunnel(state, principal.username, headers, q, socket)))
}

async fn serve_tunnel(
    state: Arc<AppState>,
    username: String,
    headers: HeaderMap,
    q: TunnelQuery,
    socket: WebSocket,
) {
    let io = WsIo { socket, pending: Bytes::new() };
    let mut session = tokio_yamux::Session::new_client(io, tokio_yamux::Config::default());
    let slug = slug(&state, &username, &q.id);
    let tunnel = Arc::new(Tunnel {
        username,
        label: if q.label.is_empty() { q.id.clone() } else { q.label },
        id: q.id,
        control: session.control(),
    });
    {
        let mut tunnels = state.hubs.tunnels.lock();
        let owned = tunnels.values().filter(|t| t.username == tunnel.username && t.id != tunnel.id).count();
        if owned >= MAX_HUBS_PER_USER {
            return;
        }
        tunnels.insert(slug.clone(), tunnel.clone());
    }
    log::info!("Hub tunnel '{}' connected for {}", tunnel.label, tunnel.username);

    let mut recheck = tokio::time::interval(RECHECK);
    recheck.tick().await;
    loop {
        tokio::select! {
            // Drive the session. The hub never opens streams itself.
            stream = session.next() => if !matches!(stream, Some(Ok(_))) {
                break;
            },
            // Drop the tunnel once the hub's session is revoked.
            _ = recheck.tick() => if validate_principal(&headers, &state).is_err() {
                break;
            },
        }
    }

    let mut tunnels = state.hubs.tunnels.lock();
    if tunnels.get(&slug).is_some_and(|t| Arc::ptr_eq(t, &tunnel)) {
        tunnels.remove(&slug);
    }
    log::info!("Hub tunnel '{}' disconnected for {}", tunnel.label, tunnel.username);
}

// ---------------------------------------------------------------------------
// Dashboard API
// ---------------------------------------------------------------------------

pub(crate) async fn handle_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    let tunnels = state.hubs.tunnels.lock();
    let mut hubs: Vec<_> = tunnels
        .iter()
        .filter(|(_, t)| t.username == principal.username)
        .map(|(slug, t)| json!({ "slug": slug, "id": t.id, "label": t.label }))
        .collect();
    hubs.sort_by(|a, b| a["label"].as_str().cmp(&b["label"].as_str()));
    Ok(Json(json!(hubs)))
}

/// Mint a one-time ticket and return the URL that opens the hub's web UI.
pub(crate) async fn handle_open(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_password_changed(&state, &principal)?;
    let owned = state.hubs.tunnels.lock().get(&slug).is_some_and(|t| t.username == principal.username);
    if !owned || state.hub_domain.is_empty() {
        return Err(error_response(StatusCode::NOT_FOUND, "Hub is not online"));
    }
    let ticket = grant(&state.hubs.tickets, &slug, &principal.username, TICKET_TTL);
    let scheme = if forwarded_https(&headers) { "https" } else { "http" };
    Ok(Json(json!({
        "url": format!("{scheme}://{slug}.{}{OPEN_PATH}?ticket={ticket}", state.hub_domain),
    })))
}

fn forwarded_https(headers: &HeaderMap) -> bool {
    headers.get("x-forwarded-proto").is_some_and(|v| v == "https")
}

// ---------------------------------------------------------------------------
// Browser side
// ---------------------------------------------------------------------------

/// Route requests for a hub subdomain into its tunnel, everything else on.
pub(crate) async fn dispatch(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let slug = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|_| !state.hub_domain.is_empty())
        .and_then(|host| host.strip_suffix(state.hub_domain.as_str())?.strip_suffix('.'))
        .map(str::to_owned);
    match slug {
        Some(slug) => serve(&state, &slug, req).await,
        None => next.run(req).await,
    }
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
}

fn plain(status: StatusCode, text: &'static str) -> Response {
    (status, text).into_response()
}

async fn serve(state: &AppState, slug: &str, req: Request) -> Response {
    if req.uri().path() == OPEN_PATH {
        return open(state, slug, &req);
    }
    let now = Instant::now();
    let username = cookie(req.headers(), COOKIE).and_then(|token| {
        let sessions = state.hubs.sessions.lock();
        let g = sessions.get(&hash_token(token)).filter(|g| g.slug == slug && g.expires > now)?;
        Some(g.username.clone())
    });
    let Some(username) = username else {
        return plain(StatusCode::UNAUTHORIZED, "Open this FusionHub from the workspace dashboard.");
    };
    let tunnel = state.hubs.tunnels.lock().get(slug).filter(|t| t.username == username).cloned();
    let Some(tunnel) = tunnel else {
        return plain(StatusCode::BAD_GATEWAY, "This FusionHub is offline.");
    };
    match proxy(&tunnel, req).await {
        Ok(resp) => resp,
        Err(e) => {
            log::warn!("Hub tunnel '{}': {}", tunnel.label, e);
            plain(StatusCode::BAD_GATEWAY, "This FusionHub did not answer.")
        }
    }
}

/// Trade a one-time ticket for the session cookie of this hub's host.
fn open(state: &AppState, slug: &str, req: &Request) -> Response {
    let ticket = req
        .uri()
        .query()
        .and_then(|q| url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "ticket"))
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let granted = state.hubs.tickets.lock().remove(&hash_token(&ticket));
    let Some(g) = granted.filter(|g| g.slug == slug && g.expires > Instant::now()) else {
        return plain(StatusCode::UNAUTHORIZED, "This link has expired. Open the FusionHub from the workspace dashboard again.");
    };
    let token = grant(&state.hubs.sessions, slug, &g.username, SESSION_TTL);
    let secure = if forwarded_https(req.headers()) { "; Secure" } else { "" };
    let cookie = format!(
        "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
        SESSION_TTL.as_secs()
    );
    (StatusCode::SEE_OTHER, [(header::SET_COOKIE, cookie), (header::LOCATION, "/".to_owned())]).into_response()
}

/// Send one request down a new stream as if a browser on the hub made it.
async fn proxy(tunnel: &Tunnel, mut req: Request) -> anyhow::Result<Response> {
    let headers = req.headers_mut();
    headers.insert(header::HOST, HeaderValue::from_static("localhost"));
    for name in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded"] {
        headers.remove(name);
    }
    let cookies: Vec<&str> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && pair.split_once('=').map_or(*pair, |(k, _)| k) != COOKIE)
        .collect();
    let cookies = cookies.join("; ");
    headers.remove(header::COOKIE);
    if !cookies.is_empty() {
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookies)?);
    }

    let stream = tunnel.control.clone().open_stream().await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn.with_upgrades());

    let downstream = req.headers().contains_key(header::UPGRADE).then(|| hyper::upgrade::on(&mut req));
    let mut resp = sender.send_request(req).await?;
    if let (StatusCode::SWITCHING_PROTOCOLS, Some(downstream)) = (resp.status(), downstream) {
        let upstream = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(down), Ok(up)) = tokio::join!(downstream, upstream) {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(down), &mut TokioIo::new(up)).await;
            }
        });
    }
    Ok(resp.map(Body::new))
}
