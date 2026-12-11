//! Public contact-form endpoint.
//!
//! Hardening stack:
//!   - hidden honeypot field that real browsers leave empty
//!   - Cloudflare Turnstile siteverify (when SUSI_TURNSTILE_SECRET is set)
//!   - per-IP sliding-window rate limit (3 / hour)
//!   - every field mandatory (name, company, email, subject, message)
//!   - recipients come from site settings only, never from the request
//!   - field length caps + minimum body length
//!   - sender email syntactically validated; no HTML in outbound mail body
//!
//! Disabled (returns 503) if no recipient is configured or SMTP isn't.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::sites::{self, SiteConfig};
use crate::website::{resolve_site, SiteQuery, SETTING_CONTACT_EMAIL, SETTING_CONTACT_TOPICS};
use crate::{
    check_ip_rate_limit, client_ip, error_response, AppState, ErrorResponse,
};

const CONTACT_WINDOW: StdDuration = StdDuration::from_secs(3600);
const CONTACT_MAX_PER_HOUR: usize = 3;

const MAX_NAME: usize = 200;
const MAX_COMPANY: usize = 200;
const MAX_EMAIL: usize = 320; // RFC 5321 max
const MAX_SUBJECT: usize = 200;
const MAX_MESSAGE: usize = 8000;
const MIN_MESSAGE: usize = 10;
const MAX_TOPICS: usize = 20;
const MAX_TOPIC_LABEL: usize = 100;

#[derive(Deserialize)]
pub struct ContactRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub message: String,
    /// Inquiry type label; required when the site defines inquiry types.
    #[serde(default)]
    pub topic: String,
    /// Honeypot - must be empty. Real browsers don't fill hidden inputs;
    /// dumb spambots happily fill anything that looks like a form field.
    #[serde(default)]
    pub website: String,
    /// Cloudflare Turnstile token (cf-turnstile-response).
    #[serde(default)]
    pub turnstile_token: String,
}

/// Where a site's contact form delivers: a fallback recipient plus optional
/// inquiry types, each routed to its own address.
struct Routing {
    default_to: String,
    topics: Vec<(String, String)>,
}

impl Routing {
    fn enabled(&self) -> bool {
        !self.default_to.is_empty() || !self.topics.is_empty()
    }

    /// With inquiry types defined the visitor must pick one of them.
    fn recipient(&self, topic: &str) -> Option<&str> {
        if self.topics.is_empty() {
            Some(&self.default_to)
        } else {
            self.topics.iter().find(|(label, _)| label == topic).map(|(_, addr)| addr.as_str())
        }
    }
}

/// Parse the `contact_topics` setting: one `Label = address` per line.
pub(crate) fn parse_topics(raw: &str) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (label, addr) = line.rsplit_once('=')?;
        let (label, addr) = (label.trim(), addr.trim());
        if label.is_empty()
            || label.len() > MAX_TOPIC_LABEL
            || label.chars().any(char::is_control)
            || !is_recipient(addr)
            || out.iter().any(|(l, _)| l == label)
        {
            return None;
        }
        out.push((label.to_string(), addr.to_string()));
    }
    (out.len() <= MAX_TOPICS).then_some(out)
}

pub(crate) fn is_recipient(addr: &str) -> bool {
    is_email_like(addr) && addr.len() <= MAX_EMAIL
}

/// The fallback recipient is the site's `contact_email` setting, then the
/// site definition's contact email, then the global SUSI_CONTACT_TO_ADDR.
fn routing_for(state: &AppState, site: &SiteConfig) -> Routing {
    let setting = |key: &str| {
        state.db.lock().get_site_setting(&sites::setting_key(site, key)).ok().flatten().unwrap_or_default()
    };
    let default_to = [setting(SETTING_CONTACT_EMAIL), site.contact_email.to_string()]
        .into_iter()
        .find(|a| !a.is_empty())
        .unwrap_or_else(|| state.contact_to_addr.clone());
    Routing { default_to, topics: parse_topics(&setting(SETTING_CONTACT_TOPICS)).unwrap_or_default() }
}

pub async fn handle_get_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(sq): Query<SiteQuery>,
) -> Json<serde_json::Value> {
    let routing = match resolve_site(&headers, &sq) {
        Ok(site) => routing_for(&state, site),
        Err(_) => Routing { default_to: state.contact_to_addr.clone(), topics: Vec::new() },
    };
    Json(json!({
        "enabled": routing.enabled() && state.email.is_some(),
        "turnstile_site_key": state.turnstile_site_key,
        "topics": routing.topics.iter().map(|(label, _)| label).collect::<Vec<_>>(),
    }))
}

pub async fn handle_submit(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(sq): Query<SiteQuery>,
    Json(req): Json<ContactRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let site = resolve_site(&headers, &sq)?;
    let routing = routing_for(&state, site);
    if !routing.enabled() || state.email.is_none() {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Contact form is not configured on this server",
        ));
    }

    // Honeypot - silently accept (don't reveal what triggered) but drop.
    if !req.website.trim().is_empty() {
        log::info!("Contact form honeypot tripped");
        return Ok(Json(json!({ "status": "ok" })));
    }

    let ip = client_ip(peer, &headers);
    check_ip_rate_limit(
        &state.contact_attempts,
        ip,
        CONTACT_WINDOW,
        CONTACT_MAX_PER_HOUR,
        "Contact",
        "Too many contact submissions, try again later",
    )?;

    let name = req.name.trim();
    let company = req.company.trim();
    let email = req.email.trim();
    let subject = req.subject.trim();
    let message = req.message.trim();

    if name.is_empty() || name.len() > MAX_NAME {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid name"));
    }
    if company.is_empty() || company.len() > MAX_COMPANY {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid company"));
    }
    if !is_email_like(email) || email.len() > MAX_EMAIL {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid email address"));
    }
    if subject.is_empty() || subject.len() > MAX_SUBJECT {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid subject"));
    }
    if message.len() < MIN_MESSAGE || message.len() > MAX_MESSAGE {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "Message must be between 10 and 8000 characters",
        ));
    }
    let topic = if routing.topics.is_empty() { "" } else { req.topic.trim() };
    let Some(to_addr) = routing.recipient(topic) else {
        return Err(error_response(StatusCode::BAD_REQUEST, "Invalid inquiry type"));
    };

    if !state.turnstile_secret.is_empty() {
        if req.turnstile_token.is_empty() {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "Captcha is required",
            ));
        }
        if !verify_turnstile(&state.http, &state.turnstile_secret, &req.turnstile_token, ip).await {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "Captcha verification failed - please retry",
            ));
        }
    }

    let email_service = state.email.clone().expect("checked above");
    let (subject_tag, topic_line) = if topic.is_empty() {
        (String::new(), String::new())
    } else {
        (format!(" - {}", topic), format!("Type:    {}\n", topic))
    };
    let mail_subject = format!("[{}{}] {}", site.name, subject_tag, subject);
    let body = format!(
        "New contact-form submission\n\
         ---------------------------\n\
         Name:    {name}\n\
         Company: {company}\n\
         Email:   {email}\n\
         Subject: {subject}\n\
         {topic_line}\
         IP:      {ip}\n\n\
         Message:\n\
         {message}\n",
        name = name,
        company = company,
        email = email,
        subject = subject,
        topic_line = topic_line,
        ip = ip,
        message = message,
    );

    // Send as plain text only - no HTML body from untrusted user input.
    // Also set Reply-To indirectly by passing the visitor email in the body;
    // we keep the actual From as the configured server address so SPF/DKIM
    // are valid (visitor's domain wouldn't authorize us as a sender).
    let sender_name = format!("{} Contact", site.name);
    if let Err(e) = email_service
        .send_html_as(&sender_name, to_addr, &mail_subject, &body, &html_escape(&body).replace('\n', "<br>\n"))
        .await
    {
        log::error!("Contact form email send failed: {:#}", e);
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not deliver your message - please email us directly",
        ));
    }

    // No PII in the log line - name/company/email live in the delivered mail,
    // and container logs have no retention story for personal data.
    log::info!("Contact form submission delivered (site {})", site.id);
    Ok(Json(json!({ "status": "ok" })))
}

pub(crate) fn is_email_like(s: &str) -> bool {
    // Intentionally minimal - full RFC 5322 is famously hopeless. We just
    // require a single @ with non-empty parts and a dot in the domain.
    let mut parts = s.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() { return false; }
    if local.is_empty() || domain.is_empty() { return false; }
    if !domain.contains('.') { return false; }
    if s.chars().any(|c| c.is_whitespace() || c == '\r' || c == '\n') { return false; }
    true
}

async fn verify_turnstile(
    http: &reqwest::Client,
    secret: &str,
    token: &str,
    ip: std::net::IpAddr,
) -> bool {
    let mut form = vec![
        ("secret", secret.to_string()),
        ("response", token.to_string()),
    ];
    form.push(("remoteip", ip.to_string()));
    let resp = match http
        .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
        .form(&form)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            log::warn!("Turnstile siteverify request failed: {}", e);
            return false;
        }
    };
    let body = match resp.text().await {
        Ok(b) => b,
        Err(e) => {
            log::warn!("Turnstile siteverify body read failed: {}", e);
            return false;
        }
    };
    let json: serde_json::Value = match serde_json::from_str(&body) {
        Ok(j) => j,
        Err(e) => {
            log::warn!("Turnstile siteverify body parse failed: {}", e);
            return false;
        }
    };
    let ok = json.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    if !ok {
        log::warn!("Turnstile siteverify rejected: {}", json);
    }
    ok
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_route_to_their_own_recipient() {
        let topics = parse_topics("Sales = sales@example.com\n\n Technical support=support@example.com \n").unwrap();
        let routing = Routing { default_to: "info@example.com".into(), topics };
        assert_eq!(routing.recipient("Sales"), Some("sales@example.com"));
        assert_eq!(routing.recipient("Technical support"), Some("support@example.com"));
        assert_eq!(routing.recipient(""), None);
        assert_eq!(routing.recipient("Other"), None);

        let plain = Routing { default_to: "info@example.com".into(), topics: Vec::new() };
        assert_eq!(plain.recipient(""), Some("info@example.com"));
        assert!(!Routing { default_to: String::new(), topics: Vec::new() }.enabled());
    }

    #[test]
    fn malformed_topics_are_rejected() {
        assert_eq!(parse_topics("").unwrap().len(), 0);
        for bad in [
            "Sales",
            "= sales@example.com",
            "Sales = not-an-address",
            "Sales = a@example.com, b@example.com",
            "Sales = a@example.com\nSales = b@example.com",
        ] {
            assert!(parse_topics(bad).is_none(), "{:?} must be rejected", bad);
        }
        let many: String = (0..=MAX_TOPICS).map(|i| format!("T{} = a@example.com\n", i)).collect();
        assert!(parse_topics(&many).is_none());
    }
}
