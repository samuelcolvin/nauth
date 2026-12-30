# Static sites and single-page apps

## Static site

nauth can put a sign-in in front of files that any web server serves, such as built documentation.
The files need no code, because nauth sends on only the requests it has checked:

```toml title="nauth.toml"
[site]
url = "http://localhost:8080"

[upstream]
command = ["sh", "-c", "exec python3 -m http.server --bind 127.0.0.1 --directory site $PORT"]
```

The `sh -c` is there to read `PORT`, because nauth starts the command without a shell.
If a web server already serves the files, give its address instead: `url = "http://127.0.0.1:9000"`.
In both cases let nobody reach that server except through nauth.

## Single-page app

A single-page app has the same setup, with a server that answers unknown paths with `index.html`:

```toml title="nauth.toml"
[upstream]
command = ["sh", "-c", "exec npx serve --single --listen tcp://127.0.0.1:$PORT dist"]
```

nauth has one upstream, so if the app has an API, one server has to serve both, or pass the API's requests on.

### When the session ends

nauth redirects to the sign-in page only when the browser loads a page.
A `fetch` with no valid session gets a 401 instead, so that the script does not receive the HTML of the sign-in page as
if it were the API's answer.
Send the person to sign in when that happens:

```ts title="api.ts"
/** `fetch` for the site's own API, which goes to the sign-in page when the session has ended. */
export async function api(path: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(path, init)
  // nauth's 401 has this header, and a 401 from the API itself does not
  if (response.status === 401 && response.headers.get('www-authenticate')?.includes('resource_metadata')) {
    const next = encodeURIComponent(location.pathname + location.search)
    location.assign(`/auth/login?next=${next}`)
  }
  return response
}
```

Check for the header, and not only for the status.
`/auth/login` sends a person who is signed in straight back, so a 401 from the API itself would otherwise reload the
page without end.

### Who is signed in

The session cookie is `HttpOnly`, and the JWT goes to the server and not to the browser, so a script can read neither.
Add an endpoint such as `/api/me` that returns the user, as the [FastAPI](fastapi.md) and [Next.js](nextjs.md) pages do.

### Show the app before signing in

To load the app for everyone and require a sign-in only for the API, open the rest of the site:

```toml
[site]
access = ["auth:/api/*", "open:/*"]
```

With `open:/*`, a private page is open under any address that `auth:` does not cover.
[Open and private paths](../usage/access.md) describes what each entry matches.

### Signing out

Submit a form, because `/auth/logout` takes a `POST` and answers with a redirect to the sign-in page:

```html
<form method="post" action="/auth/logout"><button>Sign out</button></form>
```
