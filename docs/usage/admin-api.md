# Admin API from code

An application can manage nauth itself: invite people, deactivate them, and create tokens and links.
The admin API is JSON over HTTP, and an admin signs a JWT for each request instead of sending a secret.
[Admin API](../reference/admin-api.md) in the reference lists the endpoints.

## Create a key for the application

```bash
nauth admins add my-app --key-file my-app-key.json
```

**A `read-write` key can delete every user and act as any of them.**
nauth cannot limit a key to some endpoints or users, so check in the application what each person may do before it
sends a request.
Use `--read-only` for an application that only lists users, tokens and sessions.

Give the application the path of the file in a variable, here `ADMIN_KEY_FILE`.
Its name must not start with `NAUTH_`, because nauth does not pass those variables to an application that it runs.

The key file has the URL of the site, so requests go to nauth at its public address.
If [`upstream.behind_proxy`](deployment.md#behind-another-proxy) is set, they have to go through that proxy too.

## Python

This needs `httpx` and `pyjwt[crypto]`:

```python title="nauth_admin.py"
import json
import os
import time
from pathlib import Path

import httpx
import jwt


class AdminKey(httpx.Auth):
    """Signs each request with the key that `nauth admins add` wrote."""

    def __init__(self, path: str) -> None:
        key = json.loads(Path(path).read_text())
        self.api: str = key['url'] + key['admin_path']
        self.id: str = key['id']
        self.private_key: str = key['private_key']

    def auth_flow(self, request: httpx.Request):
        now = int(time.time())
        claims = {'iss': self.id, 'sub': self.id, 'aud': self.api, 'iat': now, 'exp': now + 60}
        request.headers['Authorization'] = f'Bearer {jwt.encode(claims, self.private_key, algorithm="RS256")}'
        yield request


key = AdminKey(os.environ['ADMIN_KEY_FILE'])
nauth = httpx.Client(base_url=key.api, auth=key)
```

In asynchronous code use `httpx.AsyncClient`, which takes the same arguments.

```python title="manage.py"
from nauth_admin import nauth

# add a user
user = nauth.post('/users', json={'email': 'grace@example.com', 'name': 'Grace Hopper'}).raise_for_status().json()

# create a token that works for 90 days on the paths under /api
body = {'user': user['id'], 'send': 'header', 'name': 'ci', 'paths': ['/api/*'], 'expires': '90d'}
token = nauth.post('/tokens', json=body).raise_for_status().json()
print(token['key'])  # shown only now

# create a link that opens one page for 30 minutes
body = {'user': user['id'], 'send': 'url', 'page': '/reports/q3.pdf', 'expires': '30m'}
print(nauth.post('/tokens', json=body).raise_for_status().json()['url'])

# list every user, 500 at a time
params = {'limit': 500}
while True:
    page = nauth.get('/users', params=params).raise_for_status().json()
    for u in page['items']:
        print(u['email'], u['active'])
    if 'next' not in page:
        break
    params['after'] = page['next']

# revoke the token, then stop the user signing in, which revokes everything they hold
nauth.delete(f'/tokens/{token["token"]["id"]}').raise_for_status()
nauth.patch('/users', params={'user': user['id']}, json={'active': False}).raise_for_status()
```

## TypeScript

This needs [`jose`](https://github.com/panva/jose), and runs on a server and never in a browser:

```ts title="nauth-admin.ts"
import { readFile } from 'node:fs/promises'
import { importPKCS8, SignJWT } from 'jose'

async function loadKey() {
  const key = JSON.parse(await readFile(process.env.ADMIN_KEY_FILE!, 'utf8'))
  return { api: key.url + key.admin_path, id: key.id, privateKey: await importPKCS8(key.private_key, 'RS256') }
}

let loaded: ReturnType<typeof loadKey> | undefined

/** Sends a request to nauth's admin API, signed with the key that `nauth admins add` wrote. */
export async function nauthAdmin<T>(method: string, path: string, body?: unknown): Promise<T> {
  const { api, id, privateKey } = await (loaded ??= loadKey())
  const jwt = await new SignJWT()
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(id)
    .setSubject(id)
    .setAudience(api)
    .setIssuedAt()
    .setExpirationTime('60s')
    .sign(privateKey)
  const response = await fetch(api + path, {
    method,
    headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) throw new Error(`nauth answered ${response.status}: ${await response.text()}`)
  // deleting has no response body
  return response.status === 204 ? (undefined as T) : await response.json()
}
```

```ts title="manage.ts"
import { nauthAdmin } from './nauth-admin'

interface User {
  id: string
  email: string
  active: boolean
}

// add a user
const user = await nauthAdmin<User>('POST', '/users', { email: 'grace@example.com', name: 'Grace Hopper' })

// create a token that works for 90 days on the paths under /api
const token = await nauthAdmin<{ key: string; token: { id: string } }>('POST', '/tokens', {
  user: user.id,
  send: 'header',
  name: 'ci',
  paths: ['/api/*'],
  expires: '90d',
})
console.log(token.key) // shown only now

// create a link that opens one page for 30 minutes
const link = await nauthAdmin<{ url: string }>('POST', '/tokens', {
  user: user.id,
  send: 'url',
  page: '/reports/q3.pdf',
  expires: '30m',
})
console.log(link.url)

// list every user, 500 at a time
let after = ''
do {
  const page = await nauthAdmin<{ items: User[]; next?: string }>('GET', `/users?limit=500${after}`)
  for (const u of page.items) console.log(u.email, u.active)
  after = page.next ? `&after=${page.next}` : ''
} while (after)

// revoke the token, then stop the user signing in, which revokes everything they hold
await nauthAdmin('DELETE', `/tokens/${token.token.id}`)
await nauthAdmin('PATCH', `/users?user=${user.id}`, { active: false })
```

## Errors

An error has a JSON body, `{"error": "..."}`:

| Status | Meaning                                                                           |
| ------ | --------------------------------------------------------------------------------- |
| 400    | the request has a value that nauth refuses, such as a path of nauth's own         |
| 401    | no admin signed the request, the admin was removed, or the clocks differ too much |
| 403    | the key is read-only                                                              |
| 404    | there is no such user, token or session                                           |
| 409    | a user with this email address exists already                                     |
