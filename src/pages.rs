//! The HTML pages nauth serves itself: sign-in, OAuth consent, signed-out and error.
//!
//! The pages are minijinja templates compiled into the binary. A file of the same name in `pages.dir` replaces
//! a template or `nauth.css`. Every page is sent with a CSP that allows no inline script or style.
//! [`Pages::stylesheet`] serves the two stylesheets and the script under `paths.static`.

use std::sync::Arc;

use axum::body::Body;
use http::{HeaderValue, Response, StatusCode, header};
use minijinja::Environment;
use serde::Serialize;

use crate::config::Pages as PagesConfig;

const BUILT_IN: [(&str, &str); 5] = [
    ("base.html", include_str!("pages/base.html")),
    ("login.html", include_str!("pages/login.html")),
    ("consent.html", include_str!("pages/consent.html")),
    ("signed_out.html", include_str!("pages/signed_out.html")),
    ("error.html", include_str!("pages/error.html")),
];
const CSS: &str = include_str!("pages/nauth.css");
const SCRIPT: &str = include_str!("pages/nauth.js");

/// Script and styles only from this site's own files (nauth's are `nauth.js` and the two stylesheets under
/// `paths.static`), never inline; nothing from other origins except images (a logo may be elsewhere).
/// `form-action` is left out on purpose: browsers apply it to the redirect after the consent form, which goes
/// to the client.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https: data:; \
    base-uri 'none'; frame-ancestors 'none'";

#[derive(Debug, thiserror::Error)]
#[error("pages: {0}")]
pub struct PagesError(String);

pub struct Pages {
    env: Environment<'static>,
    pub site_name: String,
    logo: Option<String>,
    login_path: String,
    static_path: String,
    oauth_path: String,
    css: bytes::Bytes,
    theme: bytes::Bytes,
}

#[derive(Debug, Clone, Serialize)]
pub struct Provider {
    pub name: &'static str,
    pub url: String,
}

impl Pages {
    /// Loads the built-in templates, taking any with a file of the same name in `pages.dir` from that file instead.
    /// Renders each page once, so a template that does not parse or render fails here and not during a request.
    pub fn load(config: &PagesConfig, paths: &crate::config::Paths) -> Result<Arc<Self>, PagesError> {
        let mut env = Environment::new();
        // every template is HTML, so every one escapes its variables
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
        env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
        let mut css = CSS.to_string();
        for (name, src) in BUILT_IN {
            let mut text = src.to_string();
            if let Some(dir) = &config.dir {
                let p = dir.join(name);
                if p.exists() {
                    text = std::fs::read_to_string(&p).map_err(|e| PagesError(format!("{}: {e}", p.display())))?;
                }
            }
            env.add_template_owned(name, text).map_err(|e| PagesError(format!("{name}: {e}")))?;
        }
        if let Some(dir) = &config.dir {
            let p = dir.join("nauth.css");
            if p.exists() {
                css = std::fs::read_to_string(&p).map_err(|e| PagesError(format!("{}: {e}", p.display())))?;
            }
        }
        if !crate::config::is_css_colour(&config.accent) {
            return Err(PagesError(format!("pages.accent must be a hex colour like #4f46e5, not {:?}", config.accent)));
        }
        // render every page once now, so a broken override fails at start, not in front of a person
        let pages = Self {
            env,
            site_name: config.name.clone(),
            logo: config.logo.clone(),
            login_path: paths.login.clone(),
            static_path: paths.static_files.clone(),
            oauth_path: paths.oauth(),
            css: css.into(),
            theme: format!(":root {{ --accent: {}; }}\n", config.accent).into(),
        };
        let providers = minijinja::Value::from(minijinja::value::Serde(Vec::<Provider>::new()));
        pages.render("login.html", minijinja::context! { providers, message => "" })?;
        pages.render(
            "consent.html",
            minijinja::context! { client_name => "x", email => "x", redirect_host => "x", request => "x" },
        )?;
        pages.render("signed_out.html", minijinja::context! {})?;
        pages.render("error.html", minijinja::context! { title => "x", message => "x" })?;
        Ok(Arc::new(pages))
    }

    /// Renders the template `name` with `ctx`, plus what every page gets: the site name, the logo, and the
    /// login, static and OAuth paths.
    fn render(&self, name: &str, ctx: minijinja::Value) -> Result<String, PagesError> {
        let base = minijinja::context! {
            site_name => self.site_name.as_str(),
            logo => self.logo.as_deref(),
            login_path => self.login_path.as_str(),
            static_path => self.static_path.as_str(),
            oauth_path => self.oauth_path.as_str(),
        };
        let t = self.env.get_template(name).map_err(|e| PagesError(e.to_string()))?;
        t.render(minijinja::context! { ..base, ..ctx }).map_err(|e| PagesError(format!("{name}: {e}")))
    }

    /// A page as an HTML response with nauth's security headers.
    pub fn page(&self, status: StatusCode, name: &str, ctx: minijinja::Value) -> Response<Body> {
        match self.render(name, ctx) {
            Ok(html) => html_response(status, html),
            Err(e) => {
                tracing::error!(error = %e, "rendering a page failed");
                crate::server::plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }

    /// The error page, with the given status, title and message.
    pub fn error(&self, status: StatusCode, title: &str, message: &str) -> Response<Body> {
        self.page(status, "error.html", minijinja::context! { title, message })
    }

    /// A file under `paths.static`: the two stylesheets and the script.
    pub fn stylesheet(&self, name: &str) -> Option<Response<Body>> {
        let found = match name {
            // cloning the stored bytes copies a pointer, not the text
            "nauth.css" => Some((Body::from(self.css.clone()), "text/css; charset=utf-8")),
            "theme.css" => Some((Body::from(self.theme.clone()), "text/css; charset=utf-8")),
            "nauth.js" => Some((Body::from(SCRIPT), "text/javascript; charset=utf-8")),
            _ => None,
        };
        found.map(|(body, kind)| {
            let mut r = Response::new(body);
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
            h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            r
        })
    }
}

/// An HTML response with the CSP, `Cache-Control: no-store`, `nosniff`, `X-Frame-Options: DENY` and
/// `Referrer-Policy: no-referrer`.
pub fn html_response(status: StatusCode, html: String) -> Response<Body> {
    let mut r = Response::new(Body::from(html));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Paths;

    fn cfg() -> PagesConfig {
        PagesConfig { name: "Example".into(), accent: "#4f46e5".into(), logo: None, dir: None }
    }

    #[test]
    fn escapes() {
        let p = Pages::load(&cfg(), &Paths::default()).unwrap();
        let html = p.render("error.html", minijinja::context! { title => "<b>", message => "\"&'" }).unwrap();
        assert!(html.contains("&lt;b&gt;"));
        assert!(!html.contains("<b>"));
        assert!(html.contains("Secured by nauth"));
    }

    #[test]
    fn override_and_bad_override() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("signed_out.html"), "bye from {{ site_name }}").unwrap();
        let mut c = cfg();
        c.dir = Some(dir.path().to_path_buf());
        let p = Pages::load(&c, &Paths::default()).unwrap();
        assert_eq!(p.render("signed_out.html", minijinja::context! {}).unwrap(), "bye from Example");
        std::fs::write(dir.path().join("login.html"), "{{ nope }}").unwrap();
        assert!(Pages::load(&c, &Paths::default()).is_err(), "an override using an unknown variable fails at start");
    }

    #[test]
    fn configured_paths() {
        let paths = Paths { static_files: "/assets/nauth".into(), login: "/signin".into(), ..Paths::default() };
        let p = Pages::load(&cfg(), &paths).unwrap();
        let ctx = minijinja::context! { client_name => "x", email => "x", redirect_host => "x", request => "x" };
        // minijinja escapes `/` as `&#x2f;` inside attributes, which browsers decode
        let html = p.render("consent.html", ctx).unwrap().replace("&#x2f;", "/");
        assert!(html.contains("<link rel=\"stylesheet\" href=\"/assets/nauth/nauth.css\">"), "{html}");
        assert!(html.contains("<link rel=\"stylesheet\" href=\"/assets/nauth/theme.css\">"));
        assert!(html.contains("<script src=\"/assets/nauth/nauth.js\"></script>"));
        assert!(html.contains("<form method=\"post\" action=\"/signin/oauth/authorize\">"));
        assert!(!html.contains("/auth/"));
    }

    #[test]
    fn accent_checked() {
        let mut c = cfg();
        for bad in ["red", "#12", "#gggggg", "#123456; } body { display: none", ""] {
            c.accent = bad.into();
            assert!(Pages::load(&c, &Paths::default()).is_err(), "{bad}");
        }
        // every form the configuration accepts loads: `nauth check` must not pass what `serve` then refuses
        for good in ["#abc", "#abcd", "#4f46e5", "#4f46e5ff"] {
            c.accent = good.into();
            assert!(Pages::load(&c, &Paths::default()).is_ok(), "{good}");
        }
    }

    #[test]
    fn headers() {
        let p = Pages::load(&cfg(), &Paths::default()).unwrap();
        let r = p.error(StatusCode::FORBIDDEN, "No", "no");
        assert_eq!(r.status(), 403);
        let csp = r.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'none'"));
        // script from this site's files only: never inline, never another origin
        assert!(csp.contains("script-src 'self';"));
        assert!(!csp.contains("unsafe"));
        assert!(!csp.contains("form-action"));
        assert_eq!(r.headers()["x-frame-options"], "DENY");
    }
}
