# OAuth and MCP

nauth is the authorization server for its own site.
MCP clients (tested with Claude Code, Codex, claude.ai and ChatGPT) find it from the 401 and register themselves
(RFC 7591).
A registered app has no secret (it is a public client), and its tokens never work for the admin API.
Its redirect URIs are `https`, `http` on loopback, or an application's own scheme (`cursor://`, `com.example.app:/`).
A redirect URI on the site itself is refused, and so is a scheme the browser or the operating system handles, such
as `javascript:`, `file:`, `smb:` or `mailto:`.
A redirect URI whose host ends with a dot (`https://app.example.com./`) is refused too: it names the same host as
the one without the dot, so it would otherwise let the site's own host be registered.
Every authorization shows an Allow page naming the client and the host it will redirect to, and nothing is remembered.
The page and its form answer 403 to a request the browser marks as anything but a page load
(`Sec-Fetch-Mode: navigate` with `Sec-Fetch-Dest: document`), so a script on the application's pages cannot fetch
the page and submit the form.
A malformed authorization request gets an error page, never a redirect, so nauth cannot be used as an open
redirector by a client anyone can register.
nauth has no OAuth scopes: its metadata lists none, and its tokens hold none.
An authorization request may name a scope, which nauth ignores without saying so in the token response.

- Authorization code with PKCE `S256` (required), and refresh tokens that rotate on every use.
  There is no client credentials grant, because an app acts only for a user who allowed it.
- Presenting a used code or an old refresh token deletes the grant with every token in it.
- `resource` (RFC 8707) must be the site URL or a URL under it.
  The site is one resource: an access token is accepted on every path, whatever path `resource` named.
  An application that gives an OAuth client less than the person reads `nauth_via` and `client_id` in the JWT.
- The endpoints are under `/auth/login/oauth/`, and revocation is at `/auth/login/oauth/revoke` (RFC 7009).
