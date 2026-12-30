# Next.js

nauth runs `next start`, and server components, route handlers and server actions read the user from nauth's JWT.
This is for the App Router.

```toml title="nauth.toml"
[site]
url = "http://localhost:8080"

[upstream]
command = ["npx", "next", "start", "--hostname", "127.0.0.1"]
```

nauth passes the port in `PORT`, which `next start` reads.
For `next dev`, change the command and add `websockets = true` under `[upstream]`, because hot reloading uses a
WebSocket.

## Read the user

Install [`jose`](https://github.com/panva/jose), and add:

```ts title="lib/user.ts"
import { createRemoteJWKSet, jwtVerify } from 'jose'
import { headers } from 'next/headers'
import { cache } from 'react'

export interface User {
  id: string
  email?: string
  name?: string
}

let jwks: ReturnType<typeof createRemoteJWKSet> | undefined

/** Who sent the request, or null for a request with no credential, which nauth sends only on an open path. */
export const getUser = cache(async (): Promise<User | null> => {
  const assertion = (await headers()).get('nauth-jwt-assertion')
  if (!assertion) return null
  // read here and not at the top of the file, because `next build` runs without nauth
  const issuer = process.env.NAUTH_ISSUER!
  jwks ??= createRemoteJWKSet(new URL(process.env.NAUTH_JWKS_URL!))
  const { payload } = await jwtVerify(assertion, jwks, { issuer, audience: issuer, algorithms: ['RS256'] })
  return { id: payload.sub!, email: payload.email as string, name: payload.name as string }
})

/** Who sent the request. Throws if nobody is signed in. */
export async function requireUser(): Promise<User> {
  const user = await getUser()
  if (!user) throw new Error('nobody is signed in')
  return user
}
```

`cache` verifies the JWT once for each request, however many components call `getUser`.
A page that calls it is rendered for each request, because it reads the headers.

```tsx title="app/page.tsx"
import { requireUser } from '@/lib/user'

export default async function Home() {
  const user = await requireUser()
  return (
    <main>
      <h1>Hello {user.name ?? user.email}</h1>
      <form method="post" action="/auth/logout">
        <button>Sign out</button>
      </form>
    </main>
  )
}
```

```ts title="app/api/me/route.ts"
import { getUser } from '@/lib/user'

export async function GET() {
  const user = await getUser()
  return user ? Response.json(user) : Response.json({ error: 'nobody is signed in' }, { status: 401 })
}
```

Call `requireUser` in each page, route handler and server action that needs a user.
A check in a layout alone is not enough: Next.js does not render the layout again on every navigation.

## Manage nauth

This server action lets some users invite others.
It uses `nauth-admin.ts` from [Admin API from code](../usage/admin-api.md#typescript), saved in `lib/`:

```ts title="app/invite/actions.ts"
'use server'

import { nauthAdmin } from '@/lib/nauth-admin'
import { requireUser } from '@/lib/user'

const MANAGERS = ['ada@example.com']

export async function invite(form: FormData): Promise<void> {
  // nauth does not know what each user may do, so check it here
  const user = await requireUser()
  if (!user.email || !MANAGERS.includes(user.email)) throw new Error('you may not invite people')
  await nauthAdmin('POST', '/users', { email: String(form.get('email')) })
}
```

```tsx title="app/invite/page.tsx"
import { requireUser } from '@/lib/user'
import { invite } from './actions'

export default async function Invite() {
  await requireUser()
  return (
    <form action={invite}>
      <input name="email" type="email" required />
      <button>Invite</button>
    </form>
  )
}
```

nauth sends no email: tell the person to open the site and sign in with that address.
