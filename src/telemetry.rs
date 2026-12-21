//! Tracing, through the `logfire` crate. Only spans are exported: there are no OpenTelemetry log records.
//!
//! A `tracing` event such as `tracing::info!` is exported as a zero-duration span, a child of the current span
//! when there is one. That is how the `logfire` crate handles events.
//! [`init`] prints spans and events to the console, sends them to Logfire when a token is configured, and
//! exports them to an OTLP collector when `[otel]` or `OTEL_EXPORTER_OTLP_ENDPOINT` names one.
//! [`continue_trace`] and [`traceparent`] read and write the W3C `traceparent` header.

use std::collections::HashMap;

use opentelemetry::propagation::TextMapPropagator;
use opentelemetry_sdk::propagation::TraceContextPropagator;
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

/// Sets up the span exporters, and the console output when `console` is set. Called once: `nauth serve` prints
/// spans and events to the console, and `nauth check` does not, because it prints its own report.
pub fn init(config: &Config, console: bool) -> Result<Telemetry, TelemetryError> {
    // The endpoint comes from [otel] or OTEL_EXPORTER_OTLP_ENDPOINT: the crate does not read the latter.
    let otel_endpoint = config
        .otel
        .as_ref()
        .map(|o| o.endpoint.clone())
        .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok().filter(|s| !s.is_empty()));
    let otel_headers: HashMap<String, String> =
        config.otel.as_ref().map(|o| o.headers.clone().into_iter().collect()).unwrap_or_default();

    let mut builder = logfire::configure()
        .with_service_name("nauth")
        .with_service_version(env!("CARGO_PKG_VERSION"))
        .with_install_panic_handler(true)
        .with_console(
            console.then(|| logfire::config::ConsoleOptions::default().with_min_log_level(tracing::Level::INFO)),
        )
        // explicit, so no LOGFIRE_* variable decides it
        .send_to_logfire(config.logfire_token.is_some());
    if let Some(token) = &config.logfire_token {
        builder = builder.with_token(token.clone());
    }
    if let Some(endpoint) = otel_endpoint {
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let exporter = logfire::exporters::span_exporter(&endpoint, Some(otel_headers))
            .map_err(|e| TelemetryError(format!("OTLP exporter for {endpoint}: {e}")))?;
        // the plain BatchSpanProcessor exports from a thread with no tokio reactor; this one runs on ours
        builder = builder.with_additional_span_processor(
            opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
                exporter,
                opentelemetry_sdk::runtime::Tokio,
            )
            .build(),
        );
    }
    let lf = builder.finish().map_err(|e| TelemetryError(e.to_string()))?;
    Ok(Telemetry { logfire: Some(lf.shutdown_guard()) })
}

/// Continues a caller's trace (only when `tracing.incoming_traceparent = "respect"`).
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
