//! SCIM 2.0 users (RFC 7643, RFC 7644) under `{paths.admin}/scim/v2/`, `/auth/admin/scim/v2/` by default.
//!
//! An identity provider uses these endpoints to create, list, replace, deactivate and delete nauth's users.
//! Only the `User` resource is implemented. The one filter is `userName eq "..."`, and `PATCH` changes only
//! `active`. Every endpoint requires an access token with the `nauth:admin` scope.

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::endpoints::Shared;
use crate::model::{SCOPE_ADMIN, User};
use crate::ops::{NewUser, OpError};

type R = Response<Body>;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const MAX_RESULTS: usize = 200;

/// A JSON response with the `application/scim+json` content type and `Cache-Control: no-store`.
fn scim(status: StatusCode, v: &Value) -> R {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A SCIM error body (RFC 7644 section 3.12). `scim_type` is its `scimType`, such as `uniqueness`.
fn scim_error(status: StatusCode, detail: &str, scim_type: Option<&str>) -> R {
    let mut v = json!({"schemas": [ERROR_SCHEMA], "status": status.as_u16().to_string(), "detail": detail});
    if let Some(t) = scim_type {
        v["scimType"] = json!(t);
    }
    scim(status, &v)
}

/// The SCIM error for a failed operation: 404, 409 `uniqueness`, 400 `invalidValue`, or a 500 with the cause
/// logged for a store or crypto error.
fn op_error(e: &OpError) -> R {
    match e {
        OpError::NotFound(_) => scim_error(StatusCode::NOT_FOUND, &e.to_string(), None),
        OpError::Conflict(_) => scim_error(StatusCode::CONFLICT, &e.to_string(), Some("uniqueness")),
        OpError::Invalid(_) => scim_error(StatusCode::BAD_REQUEST, &e.to_string(), Some("invalidValue")),
        OpError::Store(_) | OpError::Crypto(_) => {
            tracing::error!(error = %e, "a SCIM operation failed");
            scim_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error", None)
        }
    }
}

/// Seconds since the epoch as an RFC 3339 UTC time, which SCIM's `meta` uses.
pub fn rfc3339(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// The absolute URL of a SCIM resource; `rest` starts with `/`.
fn scim_url(s: &Shared, rest: &str) -> String {
    s.config.site.url(&format!("{}/scim/v2{rest}", s.config.paths.admin))
}

/// A user as a SCIM `User` resource. `userName` and the one entry in `emails` are both the user's email.
fn resource(s: &Shared, u: &User) -> Value {
    let mut name = json!({});
    if let Some(n) = &u.name {
        name["formatted"] = json!(n);
    }
    if let Some(g) = &u.given_name {
        name["givenName"] = json!(g);
    }
    if let Some(f) = &u.family_name {
        name["familyName"] = json!(f);
    }
    let mut v = json!({
        "schemas": [USER_SCHEMA],
        "id": u.id,
        "userName": u.email,
        "emails": [{"value": u.email, "primary": true}],
        "active": u.active,
        "meta": {
            "resourceType": "User",
            "created": rfc3339(u.created),
            "lastModified": rfc3339(u.updated),
            "location": scim_url(s, &format!("/Users/{}", u.id)),
        },
    });
    if name.as_object().is_some_and(|o| !o.is_empty()) {
        v["name"] = name;
    }
    if let Some(n) = &u.name {
        v["displayName"] = json!(n);
    }
    if let Some(e) = &u.external_id {
        v["externalId"] = json!(e);
    }
    v
}

/// Requires an access token with `nauth:admin`. The error is a 401 in SCIM's error format.
async fn admin(s: &Shared, h: &HeaderMap) -> Result<(), R> {
    match crate::admin::caller(s, h, &[SCOPE_ADMIN]).await {
        Ok(_) => Ok(()),
        Err(_) => {
            let mut r =
                scim_error(StatusCode::UNAUTHORIZED, "an access token with the nauth:admin scope is required", None);
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            Err(r)
        }
    }
}

macro_rules! guard {
    ($s:expr, $h:expr) => {
        if let Err(r) = admin(&$s, &$h).await {
            return r;
        }
    };
}

/// The attributes nauth keeps, from a SCIM user body.
struct Fields {
    email: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    external_id: Option<String>,
    active: Option<bool>,
}

/// A JSON boolean, or the string `true` or `false` in any case.
fn as_bool(v: &Value) -> Option<bool> {
    // some identity providers send "True" and "False" as strings
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Reads the attributes nauth keeps from a SCIM user body. The email is `userName`, or else the primary or
/// first entry of `emails`. The name is `name.formatted`, or else `displayName`, or else the given and family
/// names joined.
fn fields(b: &Value) -> Fields {
    let s = |v: &Value| v.as_str().map(str::to_string).filter(|x| !x.trim().is_empty());
    let email = s(&b["userName"]).or_else(|| {
        let emails = b["emails"].as_array()?;
        let primary = emails.iter().find(|e| e["primary"].as_bool() == Some(true)).or_else(|| emails.first())?;
        s(&primary["value"])
    });
    let given = s(&b["name"]["givenName"]);
    let family = s(&b["name"]["familyName"]);
    let name = s(&b["name"]["formatted"]).or_else(|| s(&b["displayName"])).or_else(|| match (&given, &family) {
        (Some(g), Some(f)) => Some(format!("{g} {f}")),
        (Some(x), None) | (None, Some(x)) => Some(x.clone()),
        (None, None) => None,
    });
    Fields {
        email,
        name,
        given_name: given,
        family_name: family,
        external_id: s(&b["externalId"]),
        active: as_bool(&b["active"]),
    }
}

/// Parses a request body, which must be a JSON object. The error is a 400 `invalidSyntax` response.
fn body_json(body: &[u8]) -> Result<Value, R> {
    match serde_json::from_slice::<Value>(body) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(scim_error(StatusCode::BAD_REQUEST, "the body must be a JSON object", Some("invalidSyntax"))),
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<usize>,
    count: Option<usize>,
}

/// The one filter supported: `userName eq "..."`.
fn parse_filter(f: &str) -> Option<String> {
    let mut parts = f.trim().splitn(3, ' ');
    let (attr, op, value) = (parts.next()?, parts.next()?, parts.next()?.trim());
    if !attr.eq_ignore_ascii_case("userName") || !op.eq_ignore_ascii_case("eq") {
        return None;
    }
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    // a JSON string, so escapes decode
    serde_json::from_str::<String>(&format!("\"{inner}\"")).ok()
}

/// `GET Users`: every user sorted by email, or the one matching `filter`. `startIndex` is 1-based, and `count` is
/// capped at 200.
pub async fn list(State(s): State<Shared>, h: HeaderMap, Query(q): Query<ListQuery>) -> R {
    guard!(s, h);
    let users = match &q.filter {
        Some(f) => {
            let Some(email) = parse_filter(f) else {
                return scim_error(
                    StatusCode::BAD_REQUEST,
                    "only the filter userName eq \"...\" is supported",
                    Some("invalidFilter"),
                );
            };
            match s.auth.ops.user_by_email(&email).await {
                Ok(u) => u.into_iter().collect(),
                Err(e) => return op_error(&e),
            }
        }
        None => match s.auth.ops.list_users().await {
            Ok(u) => u,
            Err(e) => return op_error(&e),
        },
    };
    let total = users.len();
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(MAX_RESULTS).min(MAX_RESULTS);
    let page: Vec<Value> = users.iter().skip(start - 1).take(count).map(|u| resource(&s, u)).collect();
    scim(
        StatusCode::OK,
        &json!({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start, "itemsPerPage": page.len(), "Resources": page}),
    )
}

/// `GET Users/{id}`: one user, or 404.
pub async fn get_user(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    guard!(s, h);
    match s.auth.ops.user(&id).await {
        Ok(Some(u)) => scim(StatusCode::OK, &resource(&s, &u)),
        Ok(None) => scim_error(StatusCode::NOT_FOUND, "no such user", None),
        Err(e) => op_error(&e),
    }
}

/// `POST Users`: creates a user, active unless the body says otherwise. 409 if the email is taken.
pub async fn create(State(s): State<Shared>, h: HeaderMap, body: Bytes) -> R {
    guard!(s, h);
    let b = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let f = fields(&b);
    let Some(email) = f.email else {
        return scim_error(StatusCode::BAD_REQUEST, "userName is required", Some("invalidValue"));
    };
    let new = NewUser {
        email,
        name: f.name,
        given_name: f.given_name,
        family_name: f.family_name,
        picture: None,
        external_id: f.external_id,
        active: f.active.unwrap_or(true),
    };
    match s.auth.ops.create_user(new).await {
        Ok(u) => {
            let mut r = scim(StatusCode::CREATED, &resource(&s, &u));
            if let Ok(v) = HeaderValue::from_str(&scim_url(&s, &format!("/Users/{}", u.id))) {
                r.headers_mut().insert(header::LOCATION, v);
            }
            r
        }
        Err(e) => op_error(&e),
    }
}

/// `PUT Users/{id}`: sets every attribute nauth keeps from the body. An attribute the body leaves out is cleared,
/// and `active` defaults to true.
pub async fn replace(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>, body: Bytes) -> R {
    guard!(s, h);
    let b = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let f = fields(&b);
    let Some(email) = f.email else {
        return scim_error(StatusCode::BAD_REQUEST, "userName is required", Some("invalidValue"));
    };
    if s.auth.ops.user(&id).await.ok().flatten().is_none() {
        return scim_error(StatusCode::NOT_FOUND, "no such user", None);
    }
    let r = s
        .auth
        .ops
        .update_user(&id, move |u| {
            // a replace sets every attribute nauth keeps; what is absent is cleared
            u.email = email;
            u.name = f.name;
            u.given_name = f.given_name;
            u.family_name = f.family_name;
            u.external_id = f.external_id;
            u.active = f.active.unwrap_or(true);
            Ok(())
        })
        .await;
    r.map_or_else(|e| op_error(&e), |u| scim(StatusCode::OK, &resource(&s, &u)))
}

/// `PATCH`: only `active`, as `{"op": "replace", "path": "active", "value": false}` or with the value as
/// `{"active": false}`.
pub async fn patch(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>, body: Bytes) -> R {
    guard!(s, h);
    let b = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !b["schemas"].as_array().is_some_and(|a| a.iter().any(|x| x == PATCH_SCHEMA)) {
        return scim_error(StatusCode::BAD_REQUEST, "not a PatchOp", Some("invalidSyntax"));
    }
    let Some(ops) = b["Operations"].as_array() else {
        return scim_error(StatusCode::BAD_REQUEST, "no Operations", Some("invalidSyntax"));
    };
    let mut active = None;
    for op in ops {
        let kind = op["op"].as_str().unwrap_or("").to_ascii_lowercase();
        if kind != "replace" && kind != "add" {
            return scim_error(StatusCode::BAD_REQUEST, "only replace of active is supported", Some("invalidPath"));
        }
        let v = match op["path"].as_str() {
            Some(p) if p.eq_ignore_ascii_case("active") => as_bool(&op["value"]),
            None => op["value"]
                .as_object()
                .and_then(|o| o.iter().find(|(k, _)| k.eq_ignore_ascii_case("active")))
                .and_then(|(_, v)| as_bool(v)),
            Some(_) => None,
        };
        let Some(v) = v else {
            return scim_error(StatusCode::BAD_REQUEST, "only replace of active is supported", Some("invalidPath"));
        };
        active = Some(v);
    }
    let Some(active) = active else {
        return scim_error(StatusCode::BAD_REQUEST, "no Operations", Some("invalidSyntax"));
    };
    if s.auth.ops.user(&id).await.ok().flatten().is_none() {
        return scim_error(StatusCode::NOT_FOUND, "no such user", None);
    }
    let r = s
        .auth
        .ops
        .update_user(&id, move |u| {
            u.active = active;
            Ok(())
        })
        .await;
    r.map_or_else(|e| op_error(&e), |u| scim(StatusCode::OK, &resource(&s, &u)))
}

/// `DELETE Users/{id}`: deletes the user and revokes every key they hold.
pub async fn delete(State(s): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> R {
    guard!(s, h);
    match s.auth.ops.delete_user(&id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => op_error(&e),
    }
}

/// `GET ServiceProviderConfig`: says that PATCH and filtering are supported, and bulk, sort, ETags and password
/// change are not.
pub async fn service_provider_config(State(s): State<Shared>, h: HeaderMap) -> R {
    guard!(s, h);
    scim(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": MAX_RESULTS},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "An access token from the client credentials grant, with the nauth:admin scope",
                "primary": true,
            }],
            "meta": {"resourceType": "ServiceProviderConfig", "location": scim_url(&s, "/ServiceProviderConfig")},
        }),
    )
}

/// `GET ResourceTypes`: the one resource type, `User`.
pub async fn resource_types(State(s): State<Shared>, h: HeaderMap) -> R {
    guard!(s, h);
    let user = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "User", "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA,
        "meta": {"resourceType": "ResourceType", "location": scim_url(&s, "/ResourceTypes/User")},
    });
    scim(
        StatusCode::OK,
        &json!({"schemas": [LIST_SCHEMA], "totalResults": 1, "startIndex": 1, "itemsPerPage": 1, "Resources": [user]}),
    )
}

/// `GET Schemas`: the `User` schema with the attributes nauth keeps.
pub async fn schemas(State(s): State<Shared>, h: HeaderMap) -> R {
    guard!(s, h);
    let attr = |name: &str, kind: &str, required: bool, unique: &str| {
        json!({"name": name, "type": kind, "multiValued": false, "required": required, "caseExact": false,
               "mutability": "readWrite", "returned": "default", "uniqueness": unique})
    };
    let user = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": USER_SCHEMA, "name": "User", "description": "A person who may sign in",
        "attributes": [
            attr("userName", "string", true, "server"),
            attr("displayName", "string", false, "none"),
            attr("active", "boolean", false, "none"),
            attr("externalId", "string", false, "none"),
            {"name": "name", "type": "complex", "multiValued": false, "required": false, "mutability": "readWrite",
             "returned": "default", "subAttributes": [
                attr("formatted", "string", false, "none"), attr("givenName", "string", false, "none"),
                attr("familyName", "string", false, "none")]},
            {"name": "emails", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite",
             "returned": "default", "subAttributes": [attr("value", "string", false, "none"), attr("primary", "boolean", false, "none")]},
        ],
        "meta": {"resourceType": "Schema", "location": scim_url(&s, &format!("/Schemas/{USER_SCHEMA}"))},
    });
    scim(
        StatusCode::OK,
        &json!({"schemas": [LIST_SCHEMA], "totalResults": 1, "startIndex": 1, "itemsPerPage": 1, "Resources": [user]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_000_000), "2026-12-23T04:26:40Z");
        assert_eq!(rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
    }

    #[test]
    fn filters() {
        assert_eq!(parse_filter("userName eq \"ada@example.com\"").as_deref(), Some("ada@example.com"));
        assert_eq!(parse_filter("username EQ \"a@b.com\"").as_deref(), Some("a@b.com"));
        assert_eq!(parse_filter("userName eq \"a\\\"b@c.com\"").as_deref(), Some("a\"b@c.com"));
        for bad in ["userName co \"a\"", "emails eq \"a\"", "userName eq a", "userName eq \"a", ""] {
            assert!(parse_filter(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn body_fields() {
        let f = fields(
            &json!({"emails": [{"value": "x@y.com"}, {"value": "p@y.com", "primary": true}], "name": {"givenName": "Ada", "familyName": "L"}, "active": "False"}),
        );
        assert_eq!(f.email.as_deref(), Some("p@y.com"));
        assert_eq!(f.name.as_deref(), Some("Ada L"));
        assert_eq!(f.active, Some(false));
    }
}
