//! Phase 0 spike: a skeleton OAuth 2.1 authorization server and MCP resource, to see what MCP
//! clients actually send.
//!
//! spike-oauth <site-url> <listen> <log.jsonl>
//!
//! Every request is appended to the log: method, path, query, headers (Authorization redacted to
//! its scheme) and body. The interesting questions (plan section 18): how each client registers,
//! which token endpoint auth it uses, whether it sends resource, what it probes for.
//!
//! Endpoints follow the plan's URL space: RFC 9728 and RFC 8414 documents at the root,
//! everything else under /.nauth/oauth/, and the MCP endpoint at /mcp. State is in memory.

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};

#[derive(Clone)]
struct App {
    site: String,
    log: Arc<Mutex<std::fs::File>>,
    state: Arc<Mutex<Db>>,
}

#[derive(Default)]
struct Db {
    clients: HashMap<String, Value>,
    codes: HashMap<String, Code>,
    access: HashMap<String, String>,
    refresh: HashMap<String, String>,
}

struct Code {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    resource: Option<String>,
}

fn random() -> String {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).unwrap();
    B64.encode(b)
}

fn redact(headers: &HeaderMap) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in headers {
        let v = v.to_str().unwrap_or("?");
        let v = if k == header::AUTHORIZATION {
            v.split(' ').next().unwrap_or("").to_string() + " <redacted>"
        } else {
            v.to_string()
        };
        m.insert(k.to_string(), Value::String(v));
    }
    Value::Object(m)
}

/// Log every request and response status.
async fn log_all(State(app): State<App>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let mut body_text = String::from_utf8_lossy(&bytes).to_string();
    for secret in [
        "code_verifier=",
        "refresh_token=",
        "client_secret=",
        "code=",
    ] {
        if let Some(i) = body_text.find(secret) {
            let end = body_text[i..].find('&').map_or(body_text.len(), |e| i + e);
            body_text.replace_range(i + secret.len()..end, "<redacted>");
        }
    }
    let entry_base = json!({
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query(),
        "headers": redact(&parts.headers),
        "body": body_text,
    });
    let resp = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let mut entry = entry_base;
    entry["status"] = json!(resp.status().as_u16());
    let line = serde_json::to_string(&entry).unwrap();
    println!("{line}");
    writeln!(app.log.lock().unwrap(), "{line}").unwrap();
    resp
}

async fn protected_resource(State(app): State<App>) -> impl IntoResponse {
    axum::Json(json!({
        "resource": app.site,
        "authorization_servers": [app.site],
        "bearer_methods_supported": ["header"],
        "resource_name": "nauth spike",
    }))
}

async fn authorization_server(State(app): State<App>) -> impl IntoResponse {
    let s = &app.site;
    axum::Json(json!({
        "issuer": s,
        "authorization_endpoint": format!("{s}/.nauth/oauth/authorize"),
        "token_endpoint": format!("{s}/.nauth/oauth/token"),
        "registration_endpoint": format!("{s}/.nauth/oauth/register"),
        "revocation_endpoint": format!("{s}/.nauth/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": [],
    }))
}

async fn register(State(app): State<App>, body: Bytes) -> Response {
    let Ok(mut req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_client_metadata"})),
        )
            .into_response();
    };
    let client_id = format!("nauth_client_{}", &random()[..22]);
    // dynamically registered clients are always public, never granted a scope (plan section 8)
    req["client_id"] = json!(client_id);
    req["client_id_issued_at"] = json!(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    );
    req["token_endpoint_auth_method"] = json!("none");
    req.as_object_mut().unwrap().remove("scope");
    req.as_object_mut().unwrap().remove("client_secret");
    app.state
        .lock()
        .unwrap()
        .clients
        .insert(client_id, req.clone());
    (StatusCode::CREATED, axum::Json(req)).into_response()
}

fn error_page(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(format!("<h1>Error</h1><p>{msg}</p>")),
    )
        .into_response()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn authorize_get(State(app): State<App>, req: Request) -> Response {
    let q: HashMap<String, String> = serde_urlencoded_parse(req.uri().query().unwrap_or(""));
    let db = app.state.lock().unwrap();
    let Some(client) = q.get("client_id").and_then(|c| db.clients.get(c)) else {
        return error_page("unknown client");
    };
    let redirect = q.get("redirect_uri").cloned().unwrap_or_default();
    let allowed = client["redirect_uris"]
        .as_array()
        .is_some_and(|r| r.iter().any(|u| u == &json!(redirect)));
    if !allowed {
        return error_page("redirect_uri is not registered for this client (exact match)");
    }
    if q.get("response_type").map(String::as_str) != Some("code")
        || q.get("code_challenge_method").map(String::as_str) != Some("S256")
        || q.get("code_challenge").is_none_or(String::is_empty)
    {
        return error_page("response_type=code and PKCE S256 are required");
    }
    let name = client["client_name"].as_str().unwrap_or("(unnamed client)");
    let hidden: String = q
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}">"#,
                esc(k),
                esc(v)
            )
        })
        .collect();
    Html(format!(
        r#"<!doctype html><title>Allow access</title><h1>Allow {name}?</h1>
<p>It will be sent to <code>{redirect}</code>.</p>
<form method="post" action="/.nauth/oauth/authorize">{hidden}<button name="decision" value="allow">Allow</button></form>"#,
        name = esc(name),
        redirect = esc(&redirect),
    ))
    .into_response()
}

fn serde_urlencoded_parse(s: &str) -> HashMap<String, String> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (c as char).to_string()
            }
            _ => format!("%{c:02X}"),
        })
        .collect()
}

async fn authorize_post(State(app): State<App>, body: Bytes) -> Response {
    let f = serde_urlencoded_parse(&String::from_utf8_lossy(&body));
    if f.get("decision").map(String::as_str) != Some("allow") {
        return error_page("not allowed");
    }
    let mut db = app.state.lock().unwrap();
    let client_id = f.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = f.get("redirect_uri").cloned().unwrap_or_default();
    let Some(client) = db.clients.get(&client_id) else {
        return error_page("unknown client");
    };
    if !client["redirect_uris"]
        .as_array()
        .is_some_and(|r| r.iter().any(|u| u == &json!(redirect_uri)))
    {
        return error_page("redirect_uri mismatch");
    }
    let code = format!("nauth_code_{}", random());
    db.codes.insert(
        code.clone(),
        Code {
            client_id,
            redirect_uri: redirect_uri.clone(),
            challenge: f.get("code_challenge").cloned().unwrap_or_default(),
            resource: f.get("resource").cloned(),
        },
    );
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut target = format!(
        "{redirect_uri}{sep}code={}&iss={}",
        pct_encode(&code),
        pct_encode(&app.site)
    );
    if let Some(state) = f.get("state") {
        target.push_str(&format!("&state={}", pct_encode(state)));
    }
    Redirect::to(&target).into_response()
}

fn token_error(code: &str, desc: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({"error": code, "error_description": desc})),
    )
        .into_response()
}

fn issue(db: &mut Db, client_id: &str) -> Response {
    let access = format!("nauth_access_{}", random());
    let refresh = format!("nauth_refresh_{}", random());
    db.access.insert(access.clone(), client_id.to_string());
    db.refresh.insert(refresh.clone(), client_id.to_string());
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({"access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": refresh})),
    )
        .into_response()
}

async fn token(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let f = serde_urlencoded_parse(&String::from_utf8_lossy(&body));
    if headers.contains_key(header::AUTHORIZATION) {
        println!("  (token request used an Authorization header)");
    }
    let mut db = app.state.lock().unwrap();
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(code) = f.get("code").and_then(|c| db.codes.remove(c)) else {
                return token_error("invalid_grant", "unknown or used code");
            };
            if f.get("client_id") != Some(&code.client_id)
                || f.get("redirect_uri") != Some(&code.redirect_uri)
            {
                return token_error(
                    "invalid_grant",
                    "code not issued to this client and redirect",
                );
            }
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
            if B64.encode(digest.as_ref()) != code.challenge {
                return token_error("invalid_grant", "PKCE verification failed");
            }
            println!(
                "  resource at authorize: {:?}, at token: {:?}",
                code.resource,
                f.get("resource")
            );
            issue(&mut db, &code.client_id)
        }
        Some("refresh_token") => {
            let Some(client_id) = f.get("refresh_token").and_then(|r| db.refresh.remove(r)) else {
                return token_error("invalid_grant", "unknown or used refresh token");
            };
            issue(&mut db, &client_id)
        }
        _ => token_error(
            "unsupported_grant_type",
            "only authorization_code and refresh_token here",
        ),
    }
}

async fn revoke(State(app): State<App>, body: Bytes) -> StatusCode {
    let f = serde_urlencoded_parse(&String::from_utf8_lossy(&body));
    if let Some(t) = f.get("token") {
        let mut db = app.state.lock().unwrap();
        db.access.remove(t);
        db.refresh.remove(t);
    }
    StatusCode::OK
}

fn unauthorized(app: &App) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            format!(
                r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource""#,
                app.site
            ),
        )],
        "",
    )
        .into_response()
}

async fn mcp(State(app): State<App>, method: Method, headers: HeaderMap, body: Bytes) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let client = token.and_then(|t| app.state.lock().unwrap().access.get(t).cloned());
    let Some(client) = client else {
        return unauthorized(&app);
    };
    if method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let id = msg.get("id").cloned();
    let result = match msg["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": msg["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "nauth-spike", "version": "0.0.0"},
        }),
        Some("tools/list") => json!({"tools": [{
            "name": "whoami",
            "description": "Says which OAuth client this token belongs to",
            "inputSchema": {"type": "object", "properties": {}},
        }]}),
        Some("tools/call") => json!({"content": [{"type": "text", "text": format!("token issued to {client}")}]}),
        Some("ping") => json!({}),
        _ if id.is_none() => return StatusCode::ACCEPTED.into_response(),
        _ => return axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}})).into_response(),
    };
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let site = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "http://localhost:4400".into());
    let listen = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:4400".into());
    let log_path = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "oauth-spike.jsonl".into());
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .unwrap();
    let app = App {
        site: site.trim_end_matches('/').to_string(),
        log: Arc::new(Mutex::new(log)),
        state: Arc::default(),
    };
    let router = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server),
        )
        .route("/.nauth/oauth/register", post(register))
        .route(
            "/.nauth/oauth/authorize",
            get(authorize_get).post(authorize_post),
        )
        .route("/.nauth/oauth/token", post(token))
        .route("/.nauth/oauth/revoke", post(revoke))
        .route("/mcp", axum::routing::any(mcp))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(app.clone(), log_all))
        .with_state(app);
    let l = tokio::net::TcpListener::bind(&listen).await.unwrap();
    println!("listening on {listen} as {site}, logging to {log_path}");
    axum::serve(l, router).await.unwrap();
}
