//! Phase 0 spike: the logfire crate.
//!
//! Each scenario is its own process because logfire installs a global subscriber.
//! A local OTLP/HTTP receiver listens on 127.0.0.1:4399 and a local "upstream" on 127.0.0.1:4398.
//!
//! Scenarios:
//! - otlp            spans to a plain OTLP endpoint (the local receiver), traceparent to the upstream,
//!                   and an incoming traceparent continued ("respect")
//! - otel-env-only   no token, only OTEL_EXPORTER_OTLP_ENDPOINT set: does logfire export by itself?
//! - headers-leak    logfire's own exporter pointed at the receiver, with OTEL_EXPORTER_OTLP_HEADERS
//!                   set: do those headers ride along on the Logfire export?
//! - logfire         real token from SPIKE_LOGFIRE_TOKEN, to Logfire, endpoint from the token
//! - logfire-bad     an invalid token: does flush report the failure?

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::HeaderMap,
    routing::{get, post},
};
use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::trace::TraceContextExt;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use prost::Message;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

#[derive(Default)]
struct Seen {
    exports: Vec<(HashMap<String, String>, ExportTraceServiceRequest)>,
    upstream_traceparent: Vec<Option<String>>,
}
type Shared = Arc<Mutex<Seen>>;

fn header_map(h: &HeaderMap) -> HashMap<String, String> {
    h.iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_string()))
        .collect()
}

async fn receive(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> &'static str {
    let req = ExportTraceServiceRequest::decode(body).expect("decode OTLP protobuf");
    s.lock().unwrap().exports.push((header_map(&headers), req));
    ""
}

async fn upstream(State(s): State<Shared>, headers: HeaderMap) -> &'static str {
    let tp = headers
        .get("traceparent")
        .map(|v| v.to_str().unwrap().to_string());
    s.lock().unwrap().upstream_traceparent.push(tp);
    "hello"
}

async fn servers(shared: Shared) {
    let r = Router::new()
        .route("/v1/traces", post(receive))
        .with_state(shared.clone());
    let u = Router::new()
        .route("/echo", get(upstream))
        .with_state(shared);
    let rl = tokio::net::TcpListener::bind("127.0.0.1:4399")
        .await
        .unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:4398")
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(rl, r).await.unwrap() });
    tokio::spawn(async move { axum::serve(ul, u).await.unwrap() });
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One "proxied request": a span, optionally continuing an incoming traceparent, which calls the
/// upstream with traceparent injected. Returns (trace_id, span_id) of the span as nauth saw it.
async fn proxied_request(name: &'static str, incoming: Option<&str>) -> (String, String) {
    let span = tracing::info_span!(
        "proxy request",
        spike.case = name,
        http.request.method = "GET",
        url.path = "/echo"
    );
    if let Some(tp) = incoming {
        let carrier = HashMap::from([("traceparent".to_string(), tp.to_string())]);
        let parent =
            opentelemetry_sdk::propagation::TraceContextPropagator::new().extract(&carrier);
        let _ = span.set_parent(parent);
    }
    async {
        let cx = tracing::Span::current().context();
        let sc = cx.span().span_context().clone();
        let mut carrier: HashMap<String, String> = HashMap::new();
        opentelemetry_sdk::propagation::TraceContextPropagator::new()
            .inject_context(&cx, &mut carrier);
        let mut req = reqwest::Client::new().get("http://127.0.0.1:4398/echo");
        for (k, v) in &carrier {
            req = req.header(k, v);
        }
        req.send().await.unwrap().error_for_status().unwrap();
        tracing::info!("upstream answered");
        (sc.trace_id().to_string(), sc.span_id().to_string())
    }
    .instrument(span)
    .await
}

fn finish(ok: bool, what: &str) -> bool {
    println!("  {} {what}", if ok { "ok  " } else { "FAIL" });
    ok
}

#[tokio::main]
async fn main() {
    let scenario = std::env::args().nth(1).expect("scenario");
    let shared: Shared = Arc::default();
    servers(shared.clone()).await;
    println!("== {scenario}");

    let mut builder = logfire::configure()
        .with_console(None)
        .with_service_name("nauth-spike")
        .with_install_panic_handler(false);
    builder = match scenario.as_str() {
        "otlp" => {
            let exporter = logfire::exporters::span_exporter(
                "http://127.0.0.1:4399",
                Some(HashMap::from([(
                    "x-api-key".to_string(),
                    "otel-key".to_string(),
                )])),
            )
            .unwrap();
            builder
                .send_to_logfire(false)
                .with_additional_span_processor(
                    // the plain BatchSpanProcessor exports from its own thread, where reqwest finds no
                    // tokio reactor and panics; the async-runtime one runs on ours
                    opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
                        exporter,
                        opentelemetry_sdk::runtime::Tokio,
                    )
                    .build(),
                )
        }
        "both" => {
            let exporter =
                logfire::exporters::span_exporter("http://127.0.0.1:4399", None).unwrap();
            builder
                .send_to_logfire(true)
                .with_token(std::env::var("SPIKE_LOGFIRE_TOKEN").expect("SPIKE_LOGFIRE_TOKEN"))
                .with_additional_span_processor(
                    opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
                        exporter,
                        opentelemetry_sdk::runtime::Tokio,
                    )
                    .build(),
                )
        }
        "otel-env-only" => builder.send_to_logfire(logfire::config::SendToLogfire::IfTokenPresent),
        "headers-leak" => builder
            .send_to_logfire(true)
            .with_token("pylf_v1_us_notarealtoken")
            .with_advanced_options(
                logfire::config::AdvancedOptions::default().with_base_url("http://127.0.0.1:4399"),
            ),
        "logfire" => builder
            .send_to_logfire(true)
            .with_token(std::env::var("SPIKE_LOGFIRE_TOKEN").expect("SPIKE_LOGFIRE_TOKEN")),
        "logfire-bad" => builder
            .send_to_logfire(true)
            .with_token("pylf_v1_us_0000000000000000000000000000000000000000"),
        other => panic!("unknown scenario {other}"),
    };
    let lf = builder.finish().expect("configure logfire");

    let (own_tid, own_sid) = proxied_request("new-trace", None).await;
    let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (cont_tid, _) = proxied_request("continued", Some(incoming)).await;
    println!("  nauth span: trace_id={own_tid} span_id={own_sid}");

    let flush = lf.force_flush();
    println!("  force_flush: {flush:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let shutdown = lf.shutdown();
    println!("  shutdown: {shutdown:?}");

    let seen = shared.lock().unwrap();
    let tps = &seen.upstream_traceparent;
    let spans: Vec<_> = seen
        .exports
        .iter()
        .flat_map(|(_, r)| &r.resource_spans)
        .flat_map(|rs| &rs.scope_spans)
        .flat_map(|ss| &ss.spans)
        .collect();
    println!(
        "  exports received: {}, spans: {}",
        seen.exports.len(),
        spans.len()
    );
    for s in &spans {
        println!(
            "    span {:?} trace={} span={} parent={}",
            s.name,
            hex(&s.trace_id),
            hex(&s.span_id),
            hex(&s.parent_span_id)
        );
    }
    let headers: Vec<_> = seen.exports.iter().map(|(h, _)| h).collect();
    if let Some(h) = headers.first() {
        let mut keys: Vec<_> = h.keys().collect();
        keys.sort();
        println!("  export headers: {keys:?}");
        for k in ["authorization", "x-api-key", "x-third-party", "user-agent"] {
            if let Some(v) = h.get(k) {
                let shown = if v.len() > 16 {
                    format!("{}...", &v[..16])
                } else {
                    v.clone()
                };
                println!("    {k}: {shown}");
            }
        }
    }

    let mut ok = true;
    ok &= finish(
        tps.first()
            .and_then(Option::as_deref)
            .is_some_and(|tp| tp == format!("00-{own_tid}-{own_sid}-01")),
        &format!(
            "upstream got traceparent naming nauth's span: {:?}",
            tps.first()
        ),
    );
    ok &= finish(
        cont_tid == "4bf92f3577b34da6a3ce929d0e0e4736",
        &format!("incoming traceparent continued: trace {cont_tid}"),
    );
    match scenario.as_str() {
        "otlp" => {
            ok &= finish(
                spans
                    .iter()
                    .any(|s| hex(&s.trace_id) == own_tid && hex(&s.span_id) == own_sid),
                "nauth's span exported to the OTLP endpoint",
            );
            ok &= finish(
                spans.iter().any(|s| {
                    hex(&s.trace_id) == cont_tid && hex(&s.parent_span_id) == "00f067aa0ba902b7"
                }),
                "continued span exported with the caller's span as parent",
            );
            ok &= finish(
                headers
                    .iter()
                    .all(|h| h.get("x-api-key").map(String::as_str) == Some("otel-key")),
                "configured headers sent",
            );
        }
        "otel-env-only" => {
            println!(
                "  (informational) OTEL_EXPORTER_OTLP_ENDPOINT alone exported {} spans",
                spans.len()
            );
        }
        "headers-leak" => {
            println!(
                "  (informational) OTEL_EXPORTER_OTLP_HEADERS on the Logfire export: {}",
                headers.iter().any(|h| h.contains_key("x-third-party"))
            );
        }
        "logfire" => ok &= finish(flush.is_ok(), "flush to Logfire succeeded"),
        "both" => {
            ok &= finish(
                flush.is_ok(),
                "flush to Logfire and the OTLP endpoint succeeded",
            );
            ok &= finish(
                spans.iter().any(|s| hex(&s.span_id) == own_sid),
                "the same span reached the OTLP endpoint",
            );
            ok &= finish(
                headers.iter().all(|h| !h.contains_key("authorization")),
                "the Logfire token was not sent to the OTLP endpoint",
            );
        }
        "logfire-bad" => println!("  (informational) flush with a bad token: {flush:?}"),
        _ => {}
    }
    std::process::exit(i32::from(!ok));
}
