//! `nauth.schema.json`, the JSON Schema of `nauth.toml`: the schemas of the types with a hand-written `Deserialize`,
//! the generator, and the tests of the file.
//!
//! This is the module `config::config_schema`, compiled only for tests. It is a child of [`super`], in a
//! file beside it, because it needs the private structs of the configuration.

use std::borrow::Cow;

use schemars::generate::SchemaSettings;
use schemars::transform::{RecursiveTransform, Transform as _};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::{Value, json};

use super::*;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/nauth.schema.json");

/// `JsonSchema` for a type, from an expression for its schema.
macro_rules! schema {
    ($type:ty, $schema:expr) => {
        impl JsonSchema for $type {
            fn schema_name() -> Cow<'static, str> {
                stringify!($type).into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                $schema
            }
        }
    };
}

// a space here is one that `str::trim` removes, which includes U+0085
schema!(Span, json_schema!({"type": "string", "pattern": r"^[\s\x85]*0*[1-9][0-9]*[smhd][\s\x85]*$"}));
schema!(CacheSpan, json_schema!({"type": "string", "pattern": r"^[\s\x85]*(0s?|0*[1-9][0-9]*[smhd])[\s\x85]*$"}));
schema!(Hidden, json_schema!({"type": "string"}));
schema!(Headers, json_schema!({"type": "object", "additionalProperties": {"type": "string"}}));
schema!(SignupMode, words::<SignupMode>());
schema!(ReadOrgs, words::<ReadOrgs>());
schema!(IncomingTraceparent, words::<IncomingTraceparent>());
schema!(Theme, words::<Theme>());
schema!(BehindProxy, one_word_of::<BehindProxy>());

/// The words of a setting that has none of them when it is left out.
fn one_word_of<T: Words>() -> Schema {
    let words: Vec<&str> = T::WORDS.iter().map(|(word, _)| *word).collect();
    json_schema!({"type": "string", "enum": words})
}

/// The words of a setting, and the one it has when it is left out.
fn words<T: Words + Default + PartialEq>() -> Schema {
    let mut schema = one_word_of::<T>();
    let default = T::WORDS.iter().find(|(_, value)| *value == T::default()).unwrap().0;
    schema.insert("default".into(), default.into());
    schema
}

// schemars serializes the value of a setting's `default` function
impl serde::Serialize for Span {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&span_text(self.0))
    }
}
impl serde::Serialize for CacheSpan {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&span_text(self.0))
    }
}

/// Every option that a store of some kind accepts, by its names without `aws_`, `google_` or `azure_` before it.
/// They are the names that `FromStr` of the key types in object_store 0.14.3 matches: the crate has no list.
const STORE_OPTIONS: &[&str] = &[
    "access_key",
    "access_key_id",
    "account_key",
    "account_name",
    "allow_http",
    "allow_invalid_certificates",
    "application_credentials",
    "authority_host",
    "authority_id",
    "base_url",
    "bearer_token",
    "bucket",
    "bucket_name",
    "checksum_algorithm",
    "client_id",
    "client_secret",
    "conditional_put",
    "connect_timeout",
    "container_authorization_token_file",
    "container_credentials_full_uri",
    "container_credentials_relative_uri",
    "container_name",
    "copy_if_not_exists",
    "credential_type",
    "default_content_type",
    "default_region",
    "disable_bulk_delete",
    "disable_system_certificates",
    "disable_tagging",
    "encryption_key",
    "endpoint",
    "endpoint_url",
    "endpoint_url_sts",
    "fabric_cluster_identifier",
    "fabric_session_token",
    "fabric_token_service_url",
    "fabric_workload_host",
    "federated_token_file",
    "http1_only",
    "http2_keep_alive_interval",
    "http2_keep_alive_timeout",
    "http2_keep_alive_while_idle",
    "http2_max_frame_size",
    "http2_only",
    "identity_endpoint",
    "imdsv1_fallback",
    "master_key",
    "metadata_endpoint",
    "msi_endpoint",
    "msi_resource_id",
    "object_id",
    "pool_idle_timeout",
    "pool_max_idle_per_host",
    "proxy_ca_certificate",
    "proxy_excludes",
    "proxy_url",
    "randomize_addresses",
    "read_timeout",
    "region",
    "request_payer",
    "role_arn",
    "role_session_name",
    "s3_express",
    "sas_key",
    "sas_token",
    "secret_access_key",
    "server_side_encryption",
    "service_account",
    "service_account_key",
    "service_account_path",
    "session_token",
    "skip_signature",
    "sse_bucket_key_enabled",
    "sse_customer_key_base64",
    "sse_kms_key_id",
    "tenant_id",
    "timeout",
    "token",
    "unsigned_payload",
    "use_azure_cli",
    "use_dualstack_endpoint",
    "use_emulator",
    "use_fabric_endpoint",
    "user_agent",
    "virtual_hosted_style_request",
    "web_identity_token_file",
];

/// The kinds of store that accept the option, such as `S3, Azure`.
fn stores_with(option: &str) -> String {
    let stores = [("s3://b", "S3"), ("gs://b", "Google Cloud Storage"), ("az://b", "Azure")];
    let kinds: Vec<&str> =
        stores.iter().filter(|(url, _)| store_option_known(url, option)).map(|(_, kind)| *kind).collect();
    kinds.join(", ")
}

/// The schema of `nauth.toml`, with only keywords that are in draft 4 of JSON Schema and have the same meaning
/// in later drafts, because Taplo documents support for draft 4. Nothing is behind a `$ref`, beside which those
/// drafts ignore a description.
fn generate() -> Value {
    let settings = SchemaSettings::draft07().with(|s| s.inline_subschemas = true);
    let mut schema = settings.into_generator().into_root_schema_for::<FileConfig>();
    schema.insert("title".into(), "nauth.toml".into());
    schema.insert("description".into(), "The configuration of nauth, an identity-aware reverse proxy.".into());
    // the struct takes any option, and `store_option_known` then checks its name
    let store = schema.pointer_mut("/properties/store").unwrap();
    store["additionalProperties"] = false.into();
    // most options have a second name with a prefix, which the schema allows without a list of them
    store["patternProperties"] = json!({"^(aws|google|azure)_[a-z0-9_]+$": {"type": "string"}});
    for option in STORE_OPTIONS {
        let description = format!("A setting of these kinds of store: {}.", stores_with(option));
        store["properties"][*option] = json!({"type": "string", "description": description});
    }
    RecursiveTransform(|schema: &mut Schema| {
        // a Rust type such as `uint16`, which is no format of JSON Schema
        schema.remove("format");
        // TOML has no null
        if let Some(Value::Array(types)) = schema.get_mut("type") {
            types.retain(|t| t != "null");
            if let [only] = types.as_slice() {
                let only = only.clone();
                schema.insert("type".into(), only);
            }
        }
        if let Some(Value::Array(words)) = schema.get_mut("enum") {
            words.retain(|word| !word.is_null());
        }
    })
    .transform(&mut schema);
    schema.into()
}

/// Whether the committed schema accepts the TOML in `text`.
fn schema_accepts(text: &str) -> bool {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let file: Value = toml::from_str(text).unwrap();
    jsonschema::validator_for(&schema).unwrap().is_valid(&file)
}

/// `nauth.schema.json` is what the structs give. `make schema` sets `NAUTH_WRITE_SCHEMA`, and the test then
/// writes the file.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_is_up_to_date() {
    let text = format!("{}\n", serde_json::to_string_pretty(&generate()).unwrap());
    if std::env::var_os("NAUTH_WRITE_SCHEMA").is_some() {
        std::fs::write(PATH, &text).unwrap();
    }
    let committed = std::fs::read_to_string(PATH).unwrap_or_default();
    assert!(committed == text, "nauth.schema.json is out of date: run `make schema`");
}

/// Every setting has a description, no text in the schema is a link of rustdoc, and no secret has a default.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_describes_every_setting() {
    fn check(name: &str, schema: &Value, seen: &mut usize) {
        for (key, setting) in schema["properties"].as_object().into_iter().flatten() {
            let name = format!("{name}.{key}");
            let description = setting["description"].as_str().unwrap_or_default();
            assert!(!description.is_empty() && !description.contains("[`"), "{name}: {description:?}");
            if key.contains("secret") || key.contains("logfire") {
                assert!(setting.get("default").is_none(), "{name}");
            }
            *seen += 1;
            check(&name, setting, seen);
        }
    }
    let schema = generate();
    let mut seen = 0;
    check("", &schema, &mut seen);
    assert!(seen > 60, "{seen}");
    let text = schema.to_string();
    assert!(!text.contains("$ref") && !text.contains("null"), "{text}");
    let lifetimes = &schema["properties"]["lifetimes"]["properties"];
    assert_eq!(lifetimes["session"]["default"], json!("30d"));
    assert_eq!(schema["properties"]["signup"]["properties"]["mode"]["default"], json!("invite"));
}

#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_accepts_the_examples() {
    assert!(schema_accepts(include_str!("../examples/nauth.toml")));
    assert!(schema_accepts(include_str!("../examples/nauth.full.toml")));
}

/// The schema and nauth accept the same values of `upstream.processes`.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_limits_the_processes() {
    for (processes, want) in [(0, false), (1, true), (256, true), (257, false)] {
        let text = format!("[upstream]\ncommand = [\"a\"]\nprocesses = {processes}\n");
        assert_eq!(Config::parse(&text, Path::new("/nauth.toml"), &Env::default()).is_ok(), want, "{processes}");
        assert_eq!(schema_accepts(&text), want, "{processes}");
    }
}

/// Every option of `[store]` that the schema lists is one that nauth accepts for some kind of store. The schema
/// refuses other names, except those with the prefix of a store.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_lists_the_store_options() {
    for option in STORE_OPTIONS {
        assert!(!stores_with(option).is_empty(), "{option}");
    }
    for (name, nauth, schema) in [
        ("region", true, true),
        ("aws_region", true, true),
        ("aws_endpoint_url_s3", true, true),
        ("google_bucket", true, true),
        ("azure_storage_account_name", true, true),
        ("aws_regions", false, true),
        ("urls", false, false),
        ("uri", false, false),
        ("regions", false, false),
        ("Region", false, false),
        ("gcp_bucket", false, false),
    ] {
        assert_eq!(!stores_with(name).is_empty(), nauth, "nauth: {name}");
        assert_eq!(schema_accepts(&format!("store.{name} = \"x\"")), schema, "schema: {name}");
    }
    assert!(!schema_accepts("store.aws_region = 1"));
}

/// The schema refuses an entry of `site.access` with no `open:` or `auth:`, or whose path has the wrong form, and
/// accepts every entry that nauth does. It does not check percent-encodings or dot segments.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_checks_access_entries() {
    for (entry, nauth, schema) in [
        ("open:/public/*", true, true),
        ("auth:/private", true, true),
        ("open:/", true, true),
        ("open:/*", true, true),
        ("open:/docs*", true, true),
        ("open:/a:b/%20c/é d", true, true),
        ("/favicon.svg", false, false),
        ("", false, false),
        ("open:", false, false),
        ("open:*", false, false),
        ("open:favicon.svg", false, false),
        ("open: /a", false, false),
        (" open:/a", false, false),
        ("Open:/a", false, false),
        ("public:/a", false, false),
        ("open:/*/a", false, false),
        ("open:/a**", false, false),
        ("open:/a?x=1", false, false),
        ("open:/a#b", false, false),
        ("open:/a;b", false, false),
        (r"open:/a\b", false, false),
        ("open:/a/../b", false, true),
        ("open:/%zz", false, true),
    ] {
        assert_eq!(Access::parse(&[entry.into()], |_| false).is_ok(), nauth, "nauth: {entry:?}");
        assert_eq!(schema_accepts(&format!("site.access = ['{entry}']")), schema, "schema: {entry:?}");
    }
    for control in ['\0', '\t', '\n', '\u{1f}', '\u{7f}'] {
        assert!(Access::parse(&[format!("open:/a{control}b")], |_| false).is_err(), "{control:?}");
        let escaped = format!("site.access = [\"open:/a\\u{:04x}b\"]", u32::from(control));
        assert!(!schema_accepts(&escaped), "{escaped}");
    }
}

/// The schema and the structs accept and refuse the same files.
#[test]
#[cfg_attr(miri, ignore = "slow, and tests no code of nauth's that miri could fault")]
fn schema_agrees_with_the_parser() {
    let check = |text: &str, want: bool| {
        assert_eq!(toml::from_str::<FileConfig>(text).is_ok(), want, "parser: {text}");
        assert_eq!(schema_accepts(text), want, "schema: {text}");
    };
    check("", true);
    for (span, session, cache) in [
        ("1s", true, true),
        ("10m", true, true),
        ("0030d", true, true),
        (" 1h ", true, true),
        ("\\t1h\\n", true, true),
        ("\\u00851h\\u3000", true, true),
        ("0s", false, true),
        ("0", false, true),
        (" 0 ", false, true),
        ("00s", false, false),
        ("0m", false, false),
        ("", false, false),
        ("5", false, false),
        ("5 m", false, false),
        ("5M", false, false),
        ("-5m", false, false),
        ("+5m", false, false),
        ("1.5h", false, false),
        ("1h30m", false, false),
        ("5min", false, false),
    ] {
        check(&format!("[lifetimes]\nsession = \"{span}\""), session);
        check(&format!("[limits]\nidle_timeout = \"{span}\""), session);
        check(&format!("[lifetimes]\ncache = \"{span}\""), cache);
    }
    for (setting, words) in [
        ("signup.mode", &["invite", "organizations", "open"][..]),
        ("login.github.read_orgs", &["off", "public", "all"]),
        ("otel.incoming_traceparent", &["ignore", "respect"]),
        ("pages.theme", &["light", "dark", "auto"]),
        ("upstream.behind_proxy", &["cloudflare", "gcp-application-lb", "x-forwarded-for"]),
    ] {
        let client = if setting.starts_with("login") { "login.github.client_id = \"x\"\n" } else { "" };
        for word in words {
            check(&format!("{client}{setting} = \"{word}\""), true);
            check(&format!("{client}{setting} = \"{}\"", word.to_uppercase()), false);
        }
        check(&format!("{client}{setting} = \"\""), false);
        check(&format!("{client}{setting} = true"), false);
    }
    for text in [
        "secret = \"x\"",
        "env_file = \"\"",
        "site.port = 0",
        "site.port = 65535",
        "upstream.command = []",
        "otel.headers = {}",
        "otel.headers = { X-Tenant = \"a\", \"x y\" = \"\" }",
        "[store]\nurl = \"s3://b\"\nregion = \"eu-west-1\"\naccess_key_id = \"x\"",
        "[login.google]\nclient_id = \"x\"\nselect_account = false\nissuer = \"http://127.0.0.1\"",
    ] {
        check(text, true);
    }
    for text in [
        "color = 1",
        "[sites]",
        "site.color = \"red\"",
        "login.gitlab.client_id = \"x\"",
        "[login.google]",
        "secret = 1",
        "secret = [\"x\"]",
        "site = \"https://app.example.com\"",
        "site.port = \"8080\"",
        "site.port = 65536",
        "site.port = -1",
        "site.access = \"open:/*\"",
        "site.access = [1]",
        "upstream.command = \"uv run server.py\"",
        "upstream.websockets = \"true\"",
        "upstream.proxy_addresses = \"10.0.0.0/8\"",
        "upstream.proxy_addresses = [10]",
        "store.region = 1",
        "lifetimes.session = 60",
        "lifetimes.cache = 0",
        "otel.headers = \"X-Tenant=a\"",
        "otel.headers = [\"a\"]",
        "otel.headers = { X-Tenant = 1 }",
        "limits.concurrency = 1.5",
    ] {
        check(text, false);
    }
}
