# Credentials

| How it is sent           | Kind               | Created by                                     |
| ------------------------ | ------------------ | ---------------------------------------------- |
| `__Host-nauth` cookie    | session            | signing in with Google or GitHub               |
| `Authorization: Bearer`  | token              | `nauth tokens create`, or the admin API        |
| `Authorization: Bearer`  | OAuth access token | the OAuth flow (MCP clients)                   |
| `?auth=` query parameter | link               | `nauth tokens create --link`, or the admin API |

Each of them acts as one user.
None works for the [admin API](admin-api.md), and an admin's key does not work for the application.

Every key has the form `nauth_<kind>_<id><secret>`.
After the kind a key is letters and digits only.
The last 43 are the secret, which is 256 random bits, and the 32 before them are the key's own id.
In a session the user's id comes first, as 22 characters, and in an OAuth access token, refresh token or code the id
of its grant, which is 32.
`nauth secret` prints `NAUTH_SECRET_` and a value of the same form as the secret.
The store holds an HMAC of the secret, keyed from `NAUTH_SECRET`: for a session in the user's record
(`users/<id>.json`), for the keys of an OAuth grant in the grant's (`grants/<id>.json`), and for a token or a link in
a record of its own (`tokens/<id>.json`).
A user has at most 100 sessions and a grant at most 10 access tokens; one more ends the oldest.
Someone who can read the store gets no usable key.
Someone who can write it cannot make a key, nor publish a signing key (the JWKS is made from the private keys, which
are encrypted under `NAUTH_SECRET`), but can change who has access: records are not signed, so they could change a
user's email or a token's owner, or add an admin.
Give write access to the store only to what you would let administer nauth.
The id ends in a tag, an HMAC of the kind, the user or grant, and the id's random part, also keyed from
`NAUTH_SECRET`.
The tag of a refresh token covers its secret too, so a used one is recognized though its hash is no longer stored.
nauth checks the tag before reading the store, so an id it did not issue costs no store request.
The ids of OAuth apps and of admins carry the same tag.
Each place accepts only its own kinds: a link does not work as a bearer token, and a token does not work in a URL.

A session's record says how it was made: the provider, the `User-Agent` header (its first 200 characters) and the IP
address of the browser.
Behind a proxy that `upstream.behind_proxy` does not name, the address is the proxy's.
Those are personal data, which anyone who can read the store and every admin can see.
They are deleted with the session: when it is ended, or at the user's next sign-in after it has expired.
