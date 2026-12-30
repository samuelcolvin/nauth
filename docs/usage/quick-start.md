# Quick start

This puts a small Python application behind nauth on your own machine.
It needs `nauth` ([Install](../install.md)) and [uv](https://docs.astral.sh/uv/), which runs the application.

## 1. Write the application

Save this as `server.py`.
It verifies the JWT that nauth sends with each request, and answers with what the JWT says:

```python title="server.py"
# /// script
# requires-python = ">=3.11"
# dependencies = ["fastapi", "pyjwt[crypto]", "uvicorn"]
# ///
import os
from typing import Annotated

import jwt
import uvicorn
from fastapi import FastAPI, Header

ISSUER = os.environ['NAUTH_ISSUER']
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])
app = FastAPI()


@app.get('/')
def whoami(nauth_jwt_assertion: Annotated[str, Header()]) -> dict:
    key = jwks.get_signing_key_from_jwt(nauth_jwt_assertion)
    return jwt.decode(nauth_jwt_assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ['PORT']))
```

nauth sets `PORT`, `NAUTH_ISSUER` and `NAUTH_JWKS_URL` for the application it runs.

## 2. Configure nauth

Save this as `nauth.toml` beside it:

```toml title="nauth.toml"
[site]
url = "http://localhost:8080"
listen = "127.0.0.1:8080"

[upstream]
command = ["uv", "run", "server.py"]
```

Every key that nauth uses is derived from one secret.
Put it in `.env.nauth`, which nauth reads from the same directory:

```bash
echo "NAUTH_SECRET=$(nauth secret)" > .env.nauth
```

Keep `.env.nauth` and `.nauth_key.json`, which the next step writes, out of version control:

```bash
printf '.env.nauth\n.nauth_key.json\n' >> .gitignore
```

## 3. Create an admin and start nauth

```bash
nauth admins add me      # writes .nauth_key.json
nauth serve
```

An admin manages nauth.
An admin is a key and not a user, so it does not open the application.

## 4. Add a user and send a request

In another terminal, in the same directory:

```bash
nauth users add ada@example.com
nauth tokens create ada@example.com --name laptop
```

The second command prints a token once.
Send it to the application:

```bash
curl -H "Authorization: Bearer nauth_token_..." http://localhost:8080/
```

The application answers with the claims of the JWT, among them:

```json
{
  "iss": "http://localhost:8080",
  "email": "ada@example.com",
  "client_id": "nauth-token",
  "nauth_via": "token"
}
```

Without the token, `curl` gets a 401 from nauth and the application receives nothing.

## 5. Sign in with a browser

Create an OAuth client at Google or GitHub, as [Sign-in](sign-in.md#set-up-google-and-github) describes.
For GitHub, set the callback URL to `http://localhost:8080/auth/login/github/callback`.
Then add the client's ID to `nauth.toml`:

```toml
[login.github]
client_id = "Iv1.0123456789abcdef"
```

and its secret to `.env.nauth`:

```bash
NAUTH_GITHUB_CLIENT_SECRET=...
```

Add yourself, with the primary email address of your GitHub account:

```bash
nauth users add you@example.com
```

Restart `nauth serve`, and open <http://localhost:8080>.
nauth shows its sign-in page and then the application.

## Next

- [Configuration](configuration.md): a `nauth.toml` for production, and where secrets go
- [Your application](application.md): what the JWT holds and how to verify it
- [Deployment](deployment.md): stores, containers and proxies
