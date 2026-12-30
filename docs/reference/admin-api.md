# Admin API

[Admin API from code](../usage/admin-api.md) has clients in Python and TypeScript.

Each request has a JWT that the admin signs, in the `Authorization` header. nauth has no token endpoint for admins.

The JWT is signed with RS256.
`iss` and `sub` are the admin's id, `aud` is the URL of the admin API, and `exp` is at most 60 seconds away. nauth
allows for 30 seconds between its clock and the admin's.
It does not record a JWT, so one works again until it expires.
A request that no admin signed gets a 401, and a read-only admin gets a 403 for every method but `GET`.

## Endpoints

| Endpoint               | Methods                                        |
| ---------------------- | ---------------------------------------------- |
| `/auth/admin/users`    | `GET`, `POST`; `GET`, `PATCH`, `DELETE ?user=` |
| `/auth/admin/tokens`   | `GET`, `POST`; `DELETE /{id}`                  |
| `/auth/admin/sessions` | `GET`; `GET`, `DELETE ?user=`; `DELETE /{id}`  |
| `/auth/admin/keys`     | `GET`; `POST /rotate`                          |

`user` is a user's id or email.
`POST /auth/admin/users` takes `{"email", "name", "active"}`, of which only the email is required, and `PATCH` takes
`{"active": false}` or `{"active": true}`.
`POST /auth/admin/tokens` takes `{"user", "send", "name", "page", "paths", "expires", "data"}`.
`send` is `"header"` for a token, which needs a `name`, or `"url"` for a link, which needs the `page` that it opens.
`paths` is a list, and `expires` a duration such as `"90d"`.
The `name` of a user or a token has at most 200 characters.
The answer has the `key`, the `token` as the list shows it, and for a link its `url`.

## Listings

`GET` on `users` and `tokens`, and on `sessions` without `user`, returns part of the listing:

```json
{"items": [], "page": 1, "pages": 7, "next": "<id>"}
```

- `limit` is how many records to return, and for `sessions` of how many users: 50 by default and at most 500.
- `page` is the page to return, from 1.
- `after` returns the records after the one with this id, instead of a page.
  Give it the `next` of the last answer to get every record once, although others are deleted meanwhile.
  The answer has no `next` when there are no more.
- `user` returns only that user's tokens.

`GET /auth/admin/sessions?user=` returns a list and not a page.

## Limits and the record of changes

`site.access` does not apply to the admin API, as to none of nauth's own paths.
Its requests count towards `limits.concurrency` as all others do.

nauth records each change that an admin makes as an event in its [traces](../usage/traces.md): the admin's id, what was
done, and the id of the user, token, session or signing key.
The event has no email address and no secret.
A change that failed because of the store has an event too, which says that it may be partly made.
Without a place to export traces to, there is no record of the changes.
