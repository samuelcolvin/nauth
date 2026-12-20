// A web app behind nauth, checking the identity JWT. Run with `npx tsx examples/typescript/app.ts`,
// or as nauth's upstream command; nauth sets PORT, NAUTH_ISSUER and NAUTH_JWKS_URL.
import { createServer } from 'node:http'
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose'

const issuer = process.env.NAUTH_ISSUER!
// caches the keys, and fetches them again when a JWT names a key it has not seen (a rotation)
const jwks = createRemoteJWKSet(new URL(process.env.NAUTH_JWKS_URL!))

/** The person (or client) nauth says sent the request; null on a public path. */
async function identity(assertion: string | undefined): Promise<JWTPayload | null> {
  if (!assertion) return null
  const { payload } = await jwtVerify(assertion, jwks, { issuer, audience: issuer, algorithms: ['RS256'] })
  return payload
}

createServer(async (req, res) => {
  try {
    const user = await identity(req.headers['nauth-jwt-assertion'] as string | undefined)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ path: req.url, user }))
  } catch {
    res.writeHead(401).end()
  }
}).listen(Number(process.env.PORT), '127.0.0.1')
