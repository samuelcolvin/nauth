//! Tracing, through the `logfire` crate. Only spans are exported: there are no OpenTelemetry log records.
//!
//! A `tracing` event such as `tracing::info!` is exported as a zero-duration span, a child of the current span
//! when there is one. That is how the `logfire` crate handles events.
//! [`init`] exports spans and events to one place: the collector that `otel.endpoint` or
//! `OTEL_EXPORTER_OTLP_ENDPOINT` names, with the Logfire token as its bearer token when there is one; Logfire, at
//! the region the token names, when there is only a token; and nowhere with neither. Nothing is printed to the
//! terminal. Spans and events below `INFO` are dropped unless `RUST_LOG` asks for them.
//! [`continue_trace`] and [`traceparent`] read and write the W3C `traceparent` header.

use std::collections::HashMap;

use opentelemetry::propagation::TextMapPropagator;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tracing::level_filters::LevelFilter;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::config::Config;

#[derive(Debug, thiserror::Error)]
#[error("telemetry: {0}")]
pub struct TelemetryError(String);

/// Keeps exporters alive; flushes on drop.
pub struct Telemetry {
    logfire: Option<logfire::ShutdownGuard>,
}

impl Telemetry {
    /// Flushes pending spans and logs, then stops the exporters.
    pub fn shutdown(mut self) {
        if let Some(g) = self.logfire.take() {
            let _ = g.shutdown();
        }
    }
}

/// Sets up the span exporter for the one place the spans go. Called once. The spans are recorded in every
/// case, because the `traceparent` sent to the upstream names one.
pub fn init(config: &Config) -> Result<Telemetry, TelemetryError> {
    let mut builder = logfire::configure()
        .with_service_name(&config.service_name)
        .with_service_version(env!("CARGO_PKG_VERSION"))
        .with_install_panic_handler(true)
        // logfire's default with a token is TRACE, which exports every frame that hyper and h2 log
        .with_default_level_filter(LevelFilter::INFO)
        .with_console(None);
    if let Some(environment) = &config.environment {
        builder = builder.with_environment(environment);
    }
    // send_to_logfire is explicit in each case, so no LOGFIRE_* variable decides it
    builder = match destination(config) {
        Destination::Logfire(token) => builder.send_to_logfire(true).with_token(token),
        Destination::Collector { endpoint, headers } => {
            let exporter = logfire::exporters::span_exporter(endpoint, Some(headers))
                .map_err(|e| TelemetryError(format!("OTLP exporter for {endpoint}: {e}")))?;
            // the plain BatchSpanProcessor exports from a thread with no tokio reactor; this one runs on ours
            builder.send_to_logfire(false).with_additional_span_processor(
                opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
                    exporter,
                    opentelemetry_sdk::runtime::Tokio,
                )
                .build(),
            )
        }
        Destination::Nowhere => builder.send_to_logfire(false),
    };
    let lf = builder.finish().map_err(|e| TelemetryError(e.to_string()))?;
    Ok(Telemetry { logfire: Some(lf.shutdown_guard()) })
}

/// Where the spans are exported.
#[derive(Debug, PartialEq, Eq)]
enum Destination<'a> {
    /// the Logfire region that the token names
    Logfire(&'a str),
    /// an OTLP/HTTP collector: its URL without `/v1/traces`, and the headers of each export
    Collector {
        endpoint: &'a str,
        headers: HashMap<String, String>,
    },
    Nowhere,
}

/// The one place the spans go: the endpoint when there is one, with the Logfire token as its bearer token when
/// there is a token too; Logfire, at the region the token names, with only a token; and otherwise nowhere.
fn destination(config: &Config) -> Destination<'_> {
    match (&config.otel, config.logfire_token.as_deref()) {
        (Some(otel), token) => {
            let mut headers: HashMap<String, String> = otel.headers.clone().into_iter().collect();
            if let Some(token) = token {
                headers.insert("Authorization".to_string(), format!("Bearer {token}"));
            }
            Destination::Collector { endpoint: otel.endpoint.trim_end_matches('/'), headers }
        }
        (None, Some(token)) => Destination::Logfire(token),
        (None, None) => Destination::Nowhere,
    }
}

/// Continues a caller's trace (only when `otel.incoming_traceparent = "respect"`).
pub fn continue_trace(span: &tracing::Span, traceparent: &str) {
    let carrier = HashMap::from([("traceparent".to_string(), traceparent.to_string())]);
    let parent = TraceContextPropagator::new().extract(&carrier);
    let _ = span.set_parent(parent);
}

/// The `traceparent` naming `span`, for the upstream; `None` when tracing is off.
pub fn traceparent(span: &tracing::Span) -> Option<String> {
    let cx = span.context();
    let mut carrier: HashMap<String, String> = HashMap::new();
    TraceContextPropagator::new().inject_context(&cx, &mut carrier);
    carrier.remove("traceparent")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::*;
    use crate::config::Env;

    /// An endpoint gets the spans, with the token as its bearer token; a token alone sends them to Logfire.
    #[test]
    fn destinations() {
        let config = |otel: &str, token: Option<&str>| {
            let vars = token.map(|t| ("NAUTH_LOGFIRE_TOKEN".to_string(), t.to_string()));
            let env = Env::from_map(BTreeMap::from_iter(vars));
            Config::parse(&format!("[otel]\n{otel}"), Path::new("nauth.toml"), &env).unwrap()
        };
        let collector = "endpoint = \"http://collector:4318/\"\nheaders = { X-Key = \"v\" }\n";
        let headers =
            |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();

        assert_eq!(destination(&config("", None)), Destination::Nowhere);
        assert_eq!(destination(&config("", Some("tok"))), Destination::Logfire("tok"));
        let want = Destination::Collector { endpoint: "http://collector:4318", headers: headers(&[("X-Key", "v")]) };
        assert_eq!(destination(&config(collector, None)), want);
        let both = headers(&[("X-Key", "v"), ("Authorization", "Bearer tok")]);
        let want = Destination::Collector { endpoint: "http://collector:4318", headers: both };
        assert_eq!(destination(&config(collector, Some("tok"))), want);
    }
}
