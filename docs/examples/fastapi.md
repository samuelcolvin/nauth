# FastAPI

nauth runs the application and signs people in, and a FastAPI dependency reads who sent the request.

```toml title="nauth.toml"
[site]
url = "http://localhost:8080"

[upstream]
command = ["uv", "run", "server.py"]
```

## Read the user

`current_user` verifies nauth's JWT.
FastAPI runs a dependency that is not `async` in a thread, so fetching nauth's keys does not block the event loop.

```python title="server.py"
# /// script
# requires-python = ">=3.11"
# dependencies = ["fastapi", "httpx", "pyjwt[crypto]", "uvicorn"]
# ///
import os
from typing import Annotated

import jwt
import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

ISSUER = os.environ['NAUTH_ISSUER']
jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])


class User(BaseModel):
    sub: str
    email: str | None = None
    name: str | None = None
    nauth_via: str


def optional_user(nauth_jwt_assertion: Annotated[str | None, Header()] = None) -> User | None:
    """Who sent the request, or None for a request with no credential, which nauth sends only on an open path."""
    if nauth_jwt_assertion is None:
        return None
    try:
        key = jwks.get_signing_key_from_jwt(nauth_jwt_assertion)
        claims = jwt.decode(nauth_jwt_assertion, key, algorithms=['RS256'], issuer=ISSUER, audience=ISSUER)
    except jwt.PyJWTError as e:
        raise HTTPException(401, 'invalid identity') from e
    return User.model_validate(claims)


def current_user(user: Annotated[User | None, Depends(optional_user)]) -> User:
    if user is None:
        raise HTTPException(401, 'no identity')
    return user


CurrentUser = Annotated[User, Depends(current_user)]
app = FastAPI()


@app.get('/api/me')
def me(user: CurrentUser) -> User:
    return user


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ['PORT']))
```

To require a user on every route, pass the dependency to the application:
`FastAPI(dependencies=[Depends(current_user)])`.
FastAPI's `/docs` and `/openapi.json` need a sign-in too, unless [`site.access`](../usage/access.md) opens them.

## Manage nauth

This route lets some users invite others.
It uses `nauth_admin.py` from [Admin API from code](../usage/admin-api.md#python), and goes in `server.py` above the `if __name__` line:

```python
from nauth_admin import nauth

MANAGERS = {'ada@example.com'}


class Invitation(BaseModel):
    email: str


@app.post('/api/invitations', status_code=201)
def invite(invitation: Invitation, user: CurrentUser) -> dict:
    # nauth does not know what each user may do, so check it here
    if user.email not in MANAGERS:
        raise HTTPException(403, 'you may not invite people')
    response = nauth.post('/users', json={'email': invitation.email})
    if response.status_code == 409:
        raise HTTPException(409, 'this person already has an account')
    response.raise_for_status()
    return {'id': response.json()['id']}
```

nauth sends no email: tell the person to open the site and sign in with that address.
