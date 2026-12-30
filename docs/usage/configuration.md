# Configuration

nauth reads its settings from `nauth.toml`, which holds no secret and can be committed.
This is enough for a site that anyone in one Google Workspace may use:

```toml title="nauth.toml"
#:schema https://raw.githubusercontent.com/samuelcolvin/nauth/main/nauth.schema.json

[site]
url = "https://app.example.com"        # the site's scheme and host come only from here
access = ["open:/healthz"]             # every other path needs a sign-in

[upstream]
command = ["uv", "run", "server.py"]   # or: url = "http://127.0.0.1:9000"

[store]
url = "s3://my-bucket/nauth"           # or gs://, az://, file:///var/lib/nauth

[signup]
mode = "organizations"
domains = ["example.com"]

[login.google]
client_id = "1234.apps.googleusercontent.com"
```

It also needs two secrets in the environment: `NAUTH_SECRET`, which `nauth secret` prints, and
`NAUTH_GOOGLE_CLIENT_SECRET`.
Run `nauth check` to test all of it.

[Settings](../reference/settings.md) lists every setting with its default, from
[`examples/nauth.full.toml`](https://github.com/samuelcolvin/nauth/blob/main/examples/nauth.full.toml).
These pages explain the main ones:

| Table                     | Settings                                                  | Page                                  |
| ------------------------- | --------------------------------------------------------- | ------------------------------------- |
| `[site]`                  | the public URL, the address to bind, which paths are open | [Open and private paths](access.md)   |
| `[upstream]`              | the application, and the headers nauth removes            | [Deployment](deployment.md)           |
| `[store]`                 | where nauth keeps its state                               | [Deployment](deployment.md#the-store) |
| `[signup]`, `[login.*]`   | who may sign in, and how                                  | [Sign-in](sign-in.md)                 |
| `[otel]`                  | where traces go                                           | [Traces](traces.md)                   |
| `[pages]`                 | the look of the sign-in page                              | [below](#the-look-of-nauths-pages)    |
| `[paths]`                 | the prefix of nauth's own paths                           | [below](#nauths-own-paths)            |
| `[lifetimes]`, `[limits]` | how long credentials last, and limits on requests         | [Settings](../reference/settings.md)  |

## Secrets

Secrets come from `NAUTH_*` environment variables, or from an env file, which may hold only `NAUTH_*` keys.
`--env-file` (`-e`) names the env file, or `env_file` at the top of `nauth.toml`, where a relative path is relative to
`nauth.toml`.
With neither, nauth reads `.env.nauth` beside `nauth.toml`, or in the working directory when there is no `nauth.toml`,
if that file is there.
An env file that is named must exist.
A variable in the environment replaces the same variable in the env file.
The env file has `KEY=value` lines and `#` comments.
A value may be in single quotes, taken as written, or double quotes, with `\n`, `\"` and `\\` escapes.
Nothing is expanded, so a `$` in a secret is read as written.
The variables:

| Variable                     | For                                                        |
| ---------------------------- | ---------------------------------------------------------- |
| `NAUTH_SECRET`               | key hashing, signing-key encryption, sign-in state         |
| `NAUTH_STORE_*`              | the store's credentials, e.g. `NAUTH_STORE_ACCESS_KEY_ID`  |
| `NAUTH_GOOGLE_CLIENT_SECRET` | Google sign-in                                             |
| `NAUTH_GITHUB_CLIENT_SECRET` | GitHub sign-in                                             |
| `NAUTH_LOGFIRE_TOKEN`        | sending nauth's traces to Logfire, see [Traces](traces.md) |

`nauth.toml` can hold each of these secrets, for a deployment that cannot set variables.
Avoid it where you can: the file is committed, copied and read more easily than a variable, and the other settings in it
are not secret.
A variable replaces the file's value, and `serve` and `check` warn about each secret they took from the file.

| In `nauth.toml`                                              | In place of                  |
| ------------------------------------------------------------ | ---------------------------- |
| `secret`, before the first table                             | `NAUTH_SECRET`               |
| a key of `[store]` beside `url`, such as `secret_access_key` | `NAUTH_STORE_*`              |
| `client_secret` in `[login.google]`                          | `NAUTH_GOOGLE_CLIENT_SECRET` |
| `client_secret` in `[login.github]`                          | `NAUTH_GITHUB_CLIENT_SECRET` |
| `logfire_token` in `[otel]`                                  | `NAUTH_LOGFIRE_TOKEN`        |

An error about `nauth.toml` gives the number of the line and not its text, because the line may hold a secret.
It can quote a value that has the wrong type, so only `NAUTH_SECRET` is certain to be masked in it.

The store's settings are keys of `[store]` beside `url`.
Each has the name of its `NAUTH_STORE_*` variable without the prefix, in lower case. nauth refuses a key that the kind
of store in `url` does not read, and a directory store reads none.

No `NAUTH_*` variable reaches a process nauth runs.

## Running without a file

`nauth.toml` is optional.
Without `-c` or `NAUTH_CONFIG`, nauth reads `nauth.toml` from the working directory if there is one.
If there is none, every setting has its default, and `serve` takes the upstream from the command line:

```bash
export NAUTH_SECRET=$(nauth secret)
nauth serve -- uv run server.py              # on 0.0.0.0:8080
```

Then in another terminal, with the same `NAUTH_SECRET` and in the same directory:

```bash
nauth admins add Samuel
nauth users add ada@example.com
nauth tokens create ada@example.com --name laptop
```

A file named with `-c` or `NAUTH_CONFIG` must exist.

`serve` also starts without `NAUTH_SECRET`: it generates one and prints it once on stderr, on the line after a warning.
Set that value as `NAUTH_SECRET` for the next run and for `check`, `admins` and `reset-secret`, which do not generate
one.
The value starts with `NAUTH_SECRET_`, as one from `nauth secret` does, and nauth refuses a `NAUTH_SECRET` that does not
start with it or has fewer than 32 characters after it.
In every line nauth prints, it replaces what follows `NAUTH_SECRET_`, up to the next space, with `***`.
So a secret in the wrong setting of `nauth.toml` is not shown in the list of settings or in an error.
The only lines printed without this are the output of `nauth secret` and the secret that `serve` generates.

## Defaults for one machine

Two of the defaults suit only a single machine:

- `site.url` is `http://localhost:<port>`, with the port nauth listens on. nauth answers no request whose `Host` is
  anything else, so a site with another name must set it.
- `store.url` is the directory `nauth-store` beside the configuration file, or in the working directory when there is no
  file.
  It is a `file://` store, for one instance, and the commands must run in the same directory to read it. nauth writes a
  `.gitignore` into every `file://` store that ignores the whole directory, so a store inside a repository is not
  committed.

`--site-url` and `--store` set the two on the command line, for every command, in place of the file's values:

```bash
nauth --site-url https://app.example.com --store s3://my-bucket/nauth serve -- uv run server.py
```

A relative directory in `--store`, such as `file://data`, is under the working directory.
`serve` and `check` print `site.url` and `store.url` at the start, whether or not anything set them.
The commands other than `serve` do not see `serve`'s `--port` or `--listen`, so after `serve --port 9000` with no
`site.url`, give `admins add` the `--site-url` for its key file to have the right port.

## Giving the upstream and the address on the command line

The upstream can be given on the command line instead, after `--`:

```bash
nauth serve -- uv run server.py              # a command to run
nauth serve --processes 4 -- uv run server.py
nauth serve -- http://127.0.0.1:9000         # an application that is already running
```

Everything after `--` is the upstream, and it is a URL when it starts with `http://` or `https://`.
It replaces `url` or `command` under `[upstream]` in the file, which can then be left out, and `--processes` replaces
`upstream.processes`.
The other settings of `[upstream]`, such as `upstream.websockets` and `upstream.behind_proxy`, are read from the file
either way.

The address to bind can be given there too, with `--listen 127.0.0.1:9000` or `--port 9000` (before the `--`).
`--port`, like `site.port` in the file, binds that port on every address, `0.0.0.0`.
`listen` and `port` together are an error, on the command line and in the file.
If the `PORT` environment variable is set, as container platforms set it, it replaces the port of the file's address and
leaves the host alone.
`--listen` and `--port` come before `PORT`.

## Checking the configuration

`nauth serve` and `nauth check` start by printing the setup to stderr: the settings that the file, the command line or
the environment set, with `***` in place of each secret.
`--show-all` prints every setting, with the ones left at their default dimmed.
When the configuration is refused, they print what it sets and then the error.
`check` then tries each part and prints a list on stdout: `✓` for a part that passed, `!` for a warning and `✗` for a
failure.
A part that fails does not stop the ones after it, except that nothing is tried without system certificates, and `check`
exits 1 if any failed:

- the store, by writing to it, which tests the credentials and that it enforces conditional writes.
  With no `NAUTH_STORE_*` variable, an `s3://`, `gs://` or `az://` store is tried with the credentials of the machine,
  as `serve` does.
  No answer within 30 seconds is a failure;
- the client id and secret of Google and GitHub, when they are configured, by sending the provider an authorization code
  that it never issued: a provider that accepts the client answers that the code is wrong.
  A provider that gives no answer, or another one, is a failure too.
  The callback URL is printed and not tested, and neither is anything that a provider decides at a sign-in, such as the
  consent screen or an organization's approval of the app;
- `pages.favicon`, when it is a URL, by fetching it;
- the upstream, given the same way as to `serve`: a URL must answer a request, with any status, and a command's program
  must exist and be executable.
  No upstream at all is a warning.

A warning leaves the exit code at 0.
`serve` also records it on the `nauth launch` span, which covers the start up to the first request.

## Checking the file in an editor

[`nauth.schema.json`](https://github.com/samuelcolvin/nauth/blob/main/nauth.schema.json) is a JSON Schema of
`nauth.toml`.
With it, an editor marks unknown settings, wrong types, unknown words and durations of the wrong form, and shows the
description of each setting.
Name the schema in a comment at the top of the file, followed by an empty line:

```toml
#:schema https://raw.githubusercontent.com/samuelcolvin/nauth/main/nauth.schema.json

[site]
url = "https://app.example.com"
```

[Taplo](https://taplo.tamasfe.dev/configuration/directives.html), which the VS Code extension Even Better TOML uses, and
[Tombi](https://tombi-toml.github.io/tombi/docs/json-schema) read that comment.
The comment can also give a path relative to the file, such as `#:schema ./nauth.schema.json`.
The URL is the schema of the `main` branch, which can have settings that your version of nauth does not.

In `[store]` the schema accepts the options of every kind of store, whichever kind `store.url` names, and any other name
of lower-case letters, digits and underscores that starts with `aws_`, `google_` or `azure_`.
It does not cover rules between settings or the longest duration a setting allows.
`nauth check` tests all of these, and the values of the `NAUTH_*` variables that nauth reads.
It ignores a variable whose name nauth does not know, such as `NAUTH_STORE_REGOIN`.

## nauth's own paths

nauth answers every path under `paths.prefix` itself, signed in or not, so the application never receives them:

| Path                 | What it is                                              |
| -------------------- | ------------------------------------------------------- |
| `/auth/login`        | the sign-in page; the providers' callbacks are under it |
| `/auth/login/oauth/` | the endpoints of the OAuth server                       |
| `/auth/logout`       | a `POST` ends the session                               |
| `/auth/static/`      | the stylesheet and the favicon of nauth's pages         |
| `/auth/admin/`       | the [admin API](admin-api.md)                           |

If the application has a route under `/auth`, set another prefix, made of letters, digits and `-._~`.
Changing it changes the redirect URIs registered with Google and GitHub and the URLs of the OAuth endpoints.

The only other endpoints are under `/.well-known/`, and those are fixed: `jwks.json` and the two OAuth discovery
documents.

## The look of nauth's pages

`[pages]` sets the name, heading, color, theme and logo of the sign-in page and nauth's other pages:

```toml
[pages]
name = "Example"
subheading = "Use your work account."
accent = "#4f46e5"
logo = "https://example.com/logo.svg"
favicon = "/favicon.svg"
```

`pages.favicon` is a URL or a path on the site. nauth fetches a URL once at start, and its pages link the copy it serves
at `/auth/static/favicon.ico`, `favicon.png` or `favicon.svg`, named after the `Content-Type` of the response.
The URL must be `https`, or `http` on loopback, and must answer 200 with an ICO, PNG or SVG image of at most 1 MiB;
nauth follows no redirect.
If the fetch fails, `serve` logs a warning and starts with no favicon, and `check` exits 1.
A path, such as `/favicon.svg`, is an image the application serves: nauth's pages link it and nauth fetches nothing.
`site.access` must open it, because the sign-in page is shown to people who are not signed in.
Use a path for an icon from the application itself, which is not running yet when nauth fetches a URL.
The application's own pages are not changed: `/favicon.ico` still goes to the application.
A template in `pages.dir` gets the favicon's address as `{{ favicon }}`, the path of the static files as `{{ static_path }}`, the sign-in page's as `{{ login_path }}`, the OAuth endpoints' as `{{ oauth_path }}` and `pages.secured_by` as `{{ secured_by }}`.
`error.html` also gets `{{ link }}`, which is none or has a `text` and a `url` for a button to another site.

## Losing `NAUTH_SECRET`

If you lose `NAUTH_SECRET`, set a new one and run `nauth reset-secret --confirm`.
It deletes every session, token, link, OAuth grant, app, admin and signing key, because only the lost secret could use
them, and keeps the users: who is added, who is deactivated and who signed up.
It also deletes the provider tokens kept in each user's record, so nobody is asked about again until they sign in.
Everyone signs in again, admins, tokens and links have to be created again, and `serve` makes a new signing key.
Without `--confirm` the command prints how many of each it would delete and changes nothing.
It refuses to run when the secret it is given made anything in the store, so it cannot empty a store whose secret is not
lost.
A user's email is indexed under the SHA-256 of the address, without a key, so the index does not depend on the secret.
Someone who can list the store's object names can test a guess at an address against it.
A run with another secret cannot read the signing keys in the store and stops with an error, and no key made under the
first secret is valid under it.
The warning is not sent to the traces, but anything that collects nauth's stderr gets the secret, so set `NAUTH_SECRET`
yourself in a deployment.
