# Administration

An admin manages nauth over HTTP, with the `nauth` command line or with their own requests to the admin API.
An admin is a key, and not a user: nobody becomes one by signing in, and an admin's key does not open the application.
A user's session, token, link or OAuth access token does not work for the admin API.

Create the first admin where nauth's configuration, `NAUTH_SECRET` and store are:

```bash
nauth admins add Samuel             # writes .nauth_key.json
nauth admins add auditor --read-only --key-file auditor.json
nauth admins list
nauth admins remove Samuel
```

An admin is `read-write` and may do everything that the admin API does, or with `--read-only` may only read.
A read-only admin sees every user, token and session, but no secret.
`admins` and `reset-secret` use the store directly, so they also work while nauth is not running.
The [admin API](admin-api.md) has no endpoint for admins: creating one takes `NAUTH_SECRET` and write access to the
store, and an admin's key is not enough.

The other commands need only the key and a running nauth.
They read neither `nauth.toml` nor `NAUTH_SECRET`:

```bash
nauth users add|list|show|deactivate|activate|remove
nauth tokens create|list|revoke     # tokens and links
nauth sessions list|revoke          # sessions, and the grants of OAuth apps
nauth keys list|rotate
```

[Tokens and links](tokens-and-links.md) describes `nauth tokens create`.
Deactivating or deleting a user revokes everything they hold.
A user's email address cannot be changed: add a user with the new address, and remove the old one.
No endpoint or command accepts a secret chosen by the caller: nauth generates every secret and shows it once.

## Sessions

`nauth sessions list ada@example.com` lists a user's sessions and OAuth grants, and `nauth sessions list` those of
everyone.
An entry's `kind` is `session` or `grant`, and a grant stands for one app's access with all its tokens.
The browser and the app gave their own names, which nauth does not check.

`nauth sessions revoke ada@example.com` ends all of a user's sessions and grants, with every access token, refresh token
and code. Their tokens and links stay.
`nauth sessions revoke --id ID` ends one session or grant.

Sessions are in the users' records, so a page of everyone's is the sessions of 50 users.
Each page reads those users and their grants from the store, whose provider charges for each request: `--all` for 10,000
users costs at least 10,000 of them.

nauth keeps no history of ended sessions.
The span of each request has the user's id (`enduser.id`), and the id of the session or grant (`session.id`) or of the
token or link (`nauth.credential.id`), so [traces](traces.md) can list the requests of one session.

## The admin key

`nauth admins add` writes the key to `.nauth_key.json` in the working directory, or to the path in `--key-file`.
It never overwrites a file, and only the file's owner can read it.
The other commands read the path in `--key-file`, or else `.nauth_key.json` in the working directory.

The key is an RSA private key.
nauth stores only the public half, and the commands never send the private one.
They sign a JWT for each request, which names the URL in the file and expires after a minute.
So another server that a wrong URL leads to gets nothing it can use at the real site.

The key works until `nauth admins remove`, and the holder of a `read-write` one can delete every user, and act as any
of them with a token.
Keep it out of version control and container images: add `.nauth_key.json` to `.gitignore` and `.dockerignore`.
Keep it out of the directory that nauth runs in too: the application that `nauth serve` starts runs there as the same
user, so it can read the file.

The file has the site's URL and the path of the admin API.
After changing `site.url` or `paths.prefix`, edit the file or create a new admin.
The URL must be `https`, except on `localhost` and loopback addresses, because the signed requests
and the secrets of new tokens go over it.
It is always the site's own URL: nauth refuses a request for any other host, such as another name of the same server.

With `--key-file -` the key is printed and not written, which is how to get it out of a container:

```bash
(umask 077 && docker exec my-app nauth admins add Samuel --key-file - > .nauth_key.json)
```

If a key leaks, run `nauth admins remove`.
That does not revoke what was made with the key.
`nauth users list --json` and `nauth tokens list` show who created each user and token, in `created_by`.

## Listings

`users list` and `tokens list` print the first 50 records as a table.
`--page 2` prints the second 50, `--all` prints every record, and `--json` prints JSON:

```bash
nauth users list --all --json > users.json
```

`sessions list` without a user takes `--page` and `--all` too, and counts users.
If a request fails during `--all`, the command prints no records and exits 1.
Records are in the order of their ids.
For users that is the order in which they were added, and for tokens it has no meaning.
`sessions list USER`, `keys list` and `admins list` take `--json` too, and have no pages.
