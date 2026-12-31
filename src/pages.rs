//! The HTML pages nauth serves itself: sign-in, OAuth consent, error, and the 401 of a site with no sign-in page.
//!
//! The pages are minijinja templates compiled into the binary. A file of the same name in `pages.dir` replaces
//! a template or `nauth.css`. The pages load no script, and every page is sent with a CSP that allows none and
//! no inline style. [`Pages::static_file`] serves the stylesheet under `{prefix}/static`, and the favicon that
//! [`Favicon::fetch`] got from `pages.favicon` at start. A `pages.favicon` that is a path is only linked.

use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use minijinja::Environment;
use serde::Serialize;

use crate::config::{Pages as PagesConfig, Theme};

const BUILT_IN: [(&str, &str); 5] = [
    ("base.html", include_str!("pages/base.html")),
    ("login.html", include_str!("pages/login.html")),
    ("consent.html", include_str!("pages/consent.html")),
    ("error.html", include_str!("pages/error.html")),
    ("unauthorized.html", include_str!("pages/unauthorized.html")),
];
const CSS: &str = include_str!("pages/nauth.css");

/// No script at all, and styles only from this site's own files (nauth's is the stylesheet under
/// `{prefix}/static`), never inline; nothing from other origins except images (a logo may be elsewhere).
/// `form-action` is left out on purpose: browsers apply it to the redirect after the consent form, which goes
/// to the client.
const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' https: data:; \
    base-uri 'none'; frame-ancestors 'none'";

/// Sent with every file under `{prefix}/static`. An SVG favicon opened as a page of its own would otherwise run
/// its script with the site's origin.
const FILE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

/// The largest favicon nauth keeps, in bytes: 1 MiB.
const FAVICON_MAX: usize = 1 << 20;

/// The favicon fetched from `pages.favicon`, kept in memory for as long as nauth runs.
pub struct Favicon {
    /// the file name under `{prefix}/static`: `favicon.ico`, `favicon.png` or `favicon.svg`
    pub name: &'static str,
    content_type: &'static str,
    body: Bytes,
}

/// The file name and `Content-Type` nauth serves a favicon with, chosen from the `Content-Type` it was fetched
/// with. `None` for anything but an ICO, PNG or SVG image, which nauth does not serve.
fn favicon_kind(content_type: &str) -> Option<(&'static str, &'static str)> {
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match mime.as_str() {
        "image/x-icon" | "image/vnd.microsoft.icon" => Some(("favicon.ico", "image/x-icon")),
        "image/png" => Some(("favicon.png", "image/png")),
        "image/svg+xml" => Some(("favicon.svg", "image/svg+xml")),
        _ => None,
    }
}

impl Favicon {
    /// Fetches `url` once. The response must be a 200 (`http` follows no redirect) with the `Content-Type` of an
    /// ICO, PNG or SVG image and a body of at most `FAVICON_MAX` bytes.
    pub async fn fetch(http: &crate::outbound::Http, url: &str) -> Result<Self, String> {
        let mut r = http.send(http.get(url), None).await.map_err(|e| format!("{url} could not be fetched: {e}"))?;
        if r.status() != StatusCode::OK {
            return Err(format!("{url} answered {}", r.status()));
        }
        let sent = r.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let Some((name, content_type)) = favicon_kind(&sent) else {
            return Err(format!("{url} has the Content-Type {sent:?}, which is not an ICO, PNG or SVG image"));
        };
        let mut body = Vec::new();
        while let Some(chunk) = r.chunk().await.map_err(|e| format!("{url} could not be read: {e}"))? {
            if body.len() + chunk.len() > FAVICON_MAX {
                return Err(format!("{url} is larger than {FAVICON_MAX} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Self { name, content_type, body: body.into() })
    }

    /// The size of the image in bytes.
    pub fn size(&self) -> usize {
        self.body.len()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("pages: {0}")]
pub struct PagesError(String);

pub struct Pages {
    env: Environment<'static>,
    pub site_name: String,
    heading: String,
    subheading: Option<String>,
    logo: Option<String>,
    login_path: String,
    static_path: String,
    oauth_path: String,
    /// `nauth.css`, with the rule that sets `pages.accent` after it
    css: Bytes,
    /// the `data-theme` attribute of every page; `None` for `auto`, which leaves the choice to the browser
    theme: Option<&'static str>,
    favicon: Option<Favicon>,
    /// what the pages' `<link rel="icon">` names: the fetched favicon under `{prefix}/static`, or the path
    favicon_href: Option<String>,
    /// `pages.secured_by`: whether `base.html` ends with the "Secured by nauth" link
    secured_by: bool,
    /// `site.redirect_to_login`: whether `error.html` links to the sign-in page
    sign_in_page: bool,
    /// `pages.unauthorized_heading`
    unauthorized_heading: String,
    /// `pages.unauthorized_message`
    unauthorized_message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Provider {
    pub name: &'static str,
    pub url: String,
}

/// Writes a `{{ value }}` of a template. A string is escaped for HTML text and for a quoted attribute, as
/// minijinja does, except that `/` is written as it is: minijinja writes `&#x2f;`, which a browser reads the
/// same way. Every attribute in the built-in templates is in double quotes.
fn format_value(
    out: &mut minijinja::Output<'_>,
    state: &mut minijinja::State<'_, '_>,
    value: &minijinja::Value,
) -> Result<(), minijinja::Error> {
    let text = match value.as_str() {
        Some(text) if !value.is_safe() && matches!(state.auto_escape(), minijinja::AutoEscape::Html) => text,
        _ => return minijinja::escape_formatter(out, state, value),
    };
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            c => escaped.push(c),
        }
    }
    out.write_str(&escaped).map_err(minijinja::Error::from)
}

impl Pages {
    /// Loads the built-in templates, taking any with a file of the same name in `pages.dir` from that file instead.
    /// Renders each page once, so a template that does not parse or render fails here and not during a request.
    ///
    /// # Arguments
    /// * `favicon` - what [`Favicon::fetch`] returned for a `pages.favicon` that is a URL, and `None` otherwise
    /// * `sign_in_page` - `site.redirect_to_login`
    pub fn load(
        config: &PagesConfig,
        paths: &crate::config::Paths,
        favicon: Option<Favicon>,
        sign_in_page: bool,
    ) -> Result<Arc<Self>, PagesError> {
        let mut env = Environment::new();
        // every template is HTML, so every one escapes its variables
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
        env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
        env.set_formatter(format_value);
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
        if !crate::config::is_css_color(&config.accent) {
            return Err(PagesError(format!("pages.accent must be a hex color like #4f46e5, not {:?}", config.accent)));
        }
        let favicon_href = match (&config.favicon, &favicon) {
            (Some(path), _) if path.starts_with('/') => Some(path.clone()),
            (_, Some(f)) => Some(format!("{}/{}", paths.static_files(), f.name)),
            _ => None,
        };
        // render every page once now, so a broken override fails at start, not in front of a person
        let pages = Self {
            env,
            site_name: config.name.clone(),
            heading: config.heading.clone(),
            subheading: config.subheading.clone(),
            logo: config.logo.clone(),
            login_path: paths.login(),
            static_path: paths.static_files(),
            oauth_path: paths.oauth(),
            // after the file, so that it replaces the file's own `--accent`
            css: format!("{css}\n:root {{ --accent: {}; }}\n", config.accent).into(),
            theme: match config.theme {
                Theme::Light => Some("light"),
                Theme::Dark => Some("dark"),
                Theme::Auto => None,
            },
            favicon,
            favicon_href,
            secured_by: config.secured_by,
            sign_in_page,
            unauthorized_heading: config.unauthorized_heading.clone(),
            unauthorized_message: config.unauthorized_message.clone(),
        };
        let providers = minijinja::Value::from(minijinja::value::Serde(Vec::<Provider>::new()));
        pages.render("login.html", minijinja::context! { providers, message => "", done => false })?;
        pages.render(
            "consent.html",
            minijinja::context! { client_name => "x", email => "x", redirect_host => "x", request => "x" },
        )?;
        let link = minijinja::context! { text => "x", url => "x" };
        pages.render("error.html", minijinja::context! { title => "x", message => "x", link })?;
        pages.render("unauthorized.html", minijinja::context! { title => "x", message => "x" })?;
        Ok(Arc::new(pages))
    }

    /// Renders the template `name` with `ctx`, plus what every page gets: the site name, the sign-in heading and
    /// subheading, the logo, the theme, the favicon's address, `secured_by`, `sign_in_page`, and the login, static and
    /// OAuth paths.
    fn render(&self, name: &str, ctx: minijinja::Value) -> Result<String, PagesError> {
        let base = minijinja::context! {
            site_name => self.site_name.as_str(),
            heading => self.heading.as_str(),
            subheading => self.subheading.as_deref(),
            logo => self.logo.as_deref(),
            theme => self.theme,
            favicon => self.favicon_href.as_deref(),
            secured_by => self.secured_by,
            sign_in_page => self.sign_in_page,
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

    /// The page with `pages.unauthorized_heading` and `pages.unauthorized_message`, for a browser on a site where
    /// `site.redirect_to_login` is false.
    pub fn unauthorized(&self, status: StatusCode) -> Response<Body> {
        let (title, message) = (self.unauthorized_heading.as_str(), self.unauthorized_message.as_str());
        self.page(status, "unauthorized.html", minijinja::context! { title, message })
    }

    /// The error page, with the given status, title and message.
    pub fn error(&self, status: StatusCode, title: &str, message: &str) -> Response<Body> {
        self.page(status, "error.html", minijinja::context! { title, message, link => () })
    }

    /// The error page with a button that opens another site: `text` is the button's label and `url` its address.
    /// `message` is escaped unless it is a safe string, which is HTML.
    pub fn error_with_link(
        &self,
        status: StatusCode,
        title: &str,
        message: &minijinja::Value,
        (text, url): (&str, &str),
    ) -> Response<Body> {
        let link = minijinja::context! { text, url };
        self.page(status, "error.html", minijinja::context! { title, message, link })
    }

    /// A file under `{prefix}/static`: the stylesheet, or the fetched favicon under the name its type gave it.
    pub fn static_file(&self, name: &str) -> Option<Response<Body>> {
        // cloning the stored bytes copies a pointer, not the text
        let found = match (name, &self.favicon) {
            ("nauth.css", _) => Some((Body::from(self.css.clone()), "text/css; charset=utf-8")),
            (_, Some(f)) if name == f.name => Some((Body::from(f.body.clone()), f.content_type)),
            _ => None,
        };
        found.map(|(body, kind)| {
            let mut r = Response::new(body);
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
            h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(FILE_CSP));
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
        PagesConfig {
            name: "Example".into(),
            heading: "Sign in to Example".into(),
            subheading: None,
            accent: "#4f46e5".into(),
            theme: Theme::Auto,
            logo: None,
            favicon: None,
            secured_by: true,
            unauthorized_heading: "Authorization required".into(),
            unauthorized_message: "unauthorized".into(),
            dir: None,
        }
    }

    /// A context for `error.html`, for a test that needs any page.
    fn error_ctx() -> minijinja::Value {
        minijinja::context! { title => "x", message => "x", link => () }
    }

    /// The 401 page has a padlock when there is no logo to show, and otherwise the logo, once.
    #[test]
    fn logo_replaces_the_padlock() {
        let mut c = cfg();
        let render = |c: &PagesConfig| {
            let ctx = minijinja::context! { title => "x", message => "x" };
            Pages::load(c, &Paths::default(), None, false).unwrap().render("unauthorized.html", ctx).unwrap()
        };
        let html = render(&c);
        assert!(html.contains("<svg") && !html.contains("<img"), "{html}");
        c.logo = Some("/logo.svg".into());
        let html = render(&c);
        assert!(!html.contains("<svg"), "{html}");
        assert_eq!(html.matches("<img class=\"logo\" src=\"/logo.svg\"").count(), 1, "{html}");
    }

    #[test]
    fn escapes() {
        let p = Pages::load(&cfg(), &Paths::default(), None, true).unwrap();
        let html =
            p.render("error.html", minijinja::context! { title => "<b>", message => "\"&'", link => () }).unwrap();
        assert!(html.contains("&lt;b&gt;"));
        assert!(!html.contains("<b>"));
        assert!(html.contains("Secured by nauth"));
    }

    /// Every page ends with the "Secured by nauth" link, and none has it or an empty footer with
    /// `pages.secured_by = false`.
    #[test]
    fn secured_by_link() {
        let consent = || minijinja::context! { client_name => "x", email => "x", redirect_host => "x", request => "x" };
        let login = || {
            let providers = minijinja::Value::from(minijinja::value::Serde(Vec::<Provider>::new()));
            minijinja::context! { providers, message => "", done => false }
        };
        for shown in [true, false] {
            let mut c = cfg();
            c.secured_by = shown;
            let p = Pages::load(&c, &Paths::default(), None, true).unwrap();
            for (name, ctx) in [("error.html", error_ctx()), ("login.html", login()), ("consent.html", consent())] {
                let html = p.render(name, ctx).unwrap();
                assert_eq!(html.matches("Secured by nauth").count(), usize::from(shown), "{name}");
                assert_eq!(html.matches("<footer>").count(), usize::from(shown), "{name}");
                assert_eq!(html.contains("github.com/samuelcolvin/nauth"), shown, "{name}");
            }
        }
    }

    #[test]
    fn override_and_bad_override() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("error.html"), "{{ title }} from {{ site_name }}").unwrap();
        let mut c = cfg();
        c.dir = Some(dir.path().to_path_buf());
        let p = Pages::load(&c, &Paths::default(), None, true).unwrap();
        assert_eq!(p.render("error.html", error_ctx()).unwrap(), "x from Example");
        std::fs::write(dir.path().join("login.html"), "{{ nope }}").unwrap();
        assert!(
            Pages::load(&c, &Paths::default(), None, true).is_err(),
            "an override using an unknown variable fails at start"
        );
    }

    #[test]
    fn configured_paths() {
        let paths = Paths { prefix: "/sso".into() };
        let p = Pages::load(&cfg(), &paths, None, true).unwrap();
        let ctx = minijinja::context! { client_name => "x", email => "x", redirect_host => "x", request => "x" };
        // a `/` is written as it is, not as `&#x2f;`
        let html = p.render("consent.html", ctx).unwrap();
        assert!(html.contains("<link rel=\"stylesheet\" href=\"/sso/static/nauth.css\">"), "{html}");
        assert_eq!(html.matches("rel=\"stylesheet\"").count(), 1, "{html}");
        assert!(!html.contains("&#x2f;"), "{html}");
        assert!(!html.contains("<script"));
        assert!(html.contains("<form method=\"post\" action=\"/sso/login/oauth/authorize\">"));
        assert!(!html.contains("/auth/"));
    }

    /// `pages.theme` is the `data-theme` attribute of the page, and `auto` sets none. No page has a logo or a
    /// mark unless `pages.logo` is set.
    #[test]
    fn theme_and_logo() {
        let mut c = cfg();
        for (theme, tag) in [
            (Theme::Auto, "<html lang=\"en\">"),
            (Theme::Light, "<html lang=\"en\" data-theme=\"light\">"),
            (Theme::Dark, "<html lang=\"en\" data-theme=\"dark\">"),
        ] {
            c.theme = theme;
            let html = Pages::load(&c, &Paths::default(), None, true).unwrap().render("error.html", error_ctx());
            let html = html.unwrap();
            assert!(html.contains(tag), "{html}");
            assert_eq!(html.matches("data-theme").count(), usize::from(theme != Theme::Auto));
            assert!(!html.contains("<img") && !html.contains("class=\"mark\""), "{html}");
        }
        c.logo = Some("/logo.svg".into());
        let html = Pages::load(&c, &Paths::default(), None, true).unwrap().render("error.html", error_ctx());
        assert!(html.unwrap().contains("<img class=\"logo\" src=\"/logo.svg\" alt=\"Example\">"));
    }

    /// The favicon keeps only the type it was fetched with, and anything but an ICO, PNG or SVG image is refused.
    #[test]
    fn favicon_kinds() {
        assert_eq!(favicon_kind("image/png"), Some(("favicon.png", "image/png")));
        assert_eq!(favicon_kind(" Image/PNG ; charset=binary"), Some(("favicon.png", "image/png")));
        assert_eq!(favicon_kind("image/x-icon"), Some(("favicon.ico", "image/x-icon")));
        assert_eq!(favicon_kind("image/vnd.microsoft.icon"), Some(("favicon.ico", "image/x-icon")));
        assert_eq!(favicon_kind("image/svg+xml"), Some(("favicon.svg", "image/svg+xml")));
        for bad in ["", "text/html", "image/jpeg", "image/pngx", "text/html; image/png", "application/octet-stream"] {
            assert_eq!(favicon_kind(bad), None, "{bad}");
        }
    }

    /// A page links the favicon only when there is one, and only its own name under `{prefix}/static` serves it.
    #[test]
    fn favicon_link() {
        let none = Pages::load(&cfg(), &Paths::default(), None, true).unwrap();
        assert!(!none.render("error.html", error_ctx()).unwrap().contains("rel=\"icon\""));
        assert!(none.static_file("favicon.png").is_none());

        let icon = Favicon { name: "favicon.png", content_type: "image/png", body: Bytes::from_static(b"png") };
        assert_eq!(icon.size(), 3);
        let p = Pages::load(&cfg(), &Paths::default(), Some(icon), true).unwrap();
        let html = p.render("error.html", error_ctx()).unwrap();
        assert!(html.contains("<link rel=\"icon\" href=\"/auth/static/favicon.png\">"), "{html}");
        let r = p.static_file("favicon.png").unwrap();
        assert_eq!(r.headers()["content-type"], "image/png");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(r.headers()["content-security-policy"], FILE_CSP);
        assert!(p.static_file("favicon.ico").is_none() && p.static_file("favicon.svg").is_none());
        assert_eq!(p.static_file("nauth.css").unwrap().headers()["content-security-policy"], FILE_CSP);

        // a path is linked as it is, and nauth serves nothing for it
        let mut c = cfg();
        c.favicon = Some("/public/icon.svg".into());
        let p = Pages::load(&c, &Paths::default(), None, true).unwrap();
        let html = p.render("error.html", error_ctx()).unwrap();
        assert!(html.contains("<link rel=\"icon\" href=\"/public/icon.svg\">"), "{html}");
        assert!(p.static_file("icon.svg").is_none() && p.static_file("favicon.svg").is_none());
    }

    /// The one stylesheet is `nauth.css` followed by the rule for `pages.accent`; there is no `theme.css`.
    #[test]
    fn one_stylesheet() {
        let mut c = cfg();
        c.accent = "#ff0000".into();
        let p = Pages::load(&c, &Paths::default(), None, true).unwrap();
        assert_eq!(p.css, format!("{CSS}\n:root {{ --accent: #ff0000; }}\n"));
        assert!(p.static_file("nauth.css").is_some() && p.static_file("theme.css").is_none());
    }

    /// A string is escaped for text and for a quoted attribute, and its `/` is not.
    #[test]
    fn escapes_all_but_slash() {
        let p = Pages::load(&cfg(), &Paths::default(), None, true).unwrap();
        let ctx = minijinja::context! { title => "a/b", message => "<a href=\"/x\" class='y'>&</a>", link => () };
        let html = p.render("error.html", ctx).unwrap();
        assert!(html.contains("a/b"), "{html}");
        assert!(html.contains("&lt;a href=&quot;/x&quot; class=&#x27;y&#x27;&gt;&amp;&lt;/a&gt;"), "{html}");
    }

    /// A template in `pages.dir` can mark a value `safe`, and that value is written without escaping.
    #[test]
    fn safe_is_not_escaped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("error.html"), "{{ title }} {{ message|safe }}").unwrap();
        let mut c = cfg();
        c.dir = Some(dir.path().to_path_buf());
        let p = Pages::load(&c, &Paths::default(), None, true).unwrap();
        let html = p.render("error.html", minijinja::context! { title => "<i>", message => "<b>" }).unwrap();
        assert_eq!(html, "&lt;i&gt; <b>");
    }

    /// The sign-in page shows `pages.heading` as its first line and `pages.subheading` under it, both escaped,
    /// and no second line without a subheading.
    #[test]
    fn heading_and_subheading() {
        let login = |c: &PagesConfig| {
            let providers = vec![Provider { name: "Google", url: "/auth/login/google".into() }];
            let providers = minijinja::Value::from(minijinja::value::Serde(providers));
            let ctx = minijinja::context! { providers, message => "", done => false };
            Pages::load(c, &Paths::default(), None, true).unwrap().render("login.html", ctx).unwrap()
        };
        let mut c = cfg();
        let html = login(&c);
        assert!(html.contains("<h1>Sign in to Example</h1>\n<hr>"), "{html}");
        assert!(!html.contains("<p>"), "{html}");
        c.heading = "Welcome <back>".into();
        c.subheading = Some("Staff & friends".into());
        let html = login(&c);
        assert!(html.contains("<h1>Welcome &lt;back&gt;</h1>\n<p>Staff &amp; friends</p>\n<hr>"), "{html}");
        assert!(!html.contains("Sign in to"), "{html}");
    }

    /// A notice is an alert in the accent color, unless it reports something that worked.
    #[test]
    fn notice_kinds() {
        let p = Pages::load(&cfg(), &Paths::default(), None, true).unwrap();
        let login = |message: &str, done: bool| {
            let providers = minijinja::Value::from(minijinja::value::Serde(Vec::<Provider>::new()));
            p.render("login.html", minijinja::context! { providers, message, done }).unwrap()
        };
        assert!(!login("", false).contains("class=\"notice"));
        assert!(login("No <b>", false).contains("<p class=\"notice\" role=\"alert\">No &lt;b&gt;</p>"));
        assert!(login("Done", true).contains("<p class=\"notice done\" role=\"status\">Done</p>"));
    }

    #[test]
    fn accent_checked() {
        let mut c = cfg();
        for bad in ["red", "#12", "#gggggg", "#123456; } body { display: none", ""] {
            c.accent = bad.into();
            assert!(Pages::load(&c, &Paths::default(), None, true).is_err(), "{bad}");
        }
        // every form the configuration accepts loads: `nauth check` must not pass what `serve` then refuses
        for good in ["#abc", "#abcd", "#4f46e5", "#4f46e5ff"] {
            c.accent = good.into();
            assert!(Pages::load(&c, &Paths::default(), None, true).is_ok(), "{good}");
        }
    }

    #[test]
    fn headers() {
        let p = Pages::load(&cfg(), &Paths::default(), None, true).unwrap();
        let r = p.error(StatusCode::FORBIDDEN, "No", "no");
        assert_eq!(r.status(), 403);
        let csp = r.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'none'"));
        // no script from anywhere: the pages load none, and default-src covers it
        assert!(!csp.contains("script-src"));
        assert!(!csp.contains("unsafe"));
        assert!(!csp.contains("form-action"));
        assert_eq!(r.headers()["x-frame-options"], "DENY");
    }
}
