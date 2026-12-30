# Tokens and links

A token acts as one user, and works on the paths that it is created for.
It is sent in the `Authorization` header, or it is a link, which has the secret in its URL.

```bash
nauth tokens create ada@example.com --name laptop
nauth tokens create ada@example.com --name ci --path '/api/*' --expires 90d
nauth tokens create ada@example.com --link /reports/q3.pdf --expires 30m --data '{"mode": "view"}'
```

The last one prints `https://app.example.com/reports/q3.pdf?auth=nauth_link_...`.

- `--path` can be repeated.
  A path that ends in `*` stands for every path that starts with the text before it, by the rules of an `open:` entry
  in [`site.access`](access.md): `/api/*` also covers `/api`, and another spelling of a path does not
  match.
  Without `--path`, a token works on every path, and a link only for its own page.
  A link whose page loads images or styles that need a sign-in needs their paths too, and the application has to put
  `?auth=` in their URLs.
- nauth answers its own paths itself, so a token cannot be for one of them.
- A token works until it is revoked unless `--expires` gives a lifetime.
  A link works for 1 hour, or for the lifetime in `--expires`, up to `lifetimes.link_max` (7 days by default).
  If `link_max` is under 1 hour, it is the default too.
- A link works only for `GET` and `HEAD`, and cannot open a WebSocket.
  A token works for every method.
- `--data` is JSON for the application, which gets it as `nauth_link` in the JWT.
- nauth removes the `auth` parameter before forwarding, and a link's responses carry `Referrer-Policy: no-referrer`.
- A token or a link cannot be created for a user who is not active.
