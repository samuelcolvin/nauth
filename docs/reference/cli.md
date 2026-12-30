# Command line

`nauth --help` and `nauth <command> --help` describe every option.

| Command                                                                 | What it does                                                             | Needs                           |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------ | ------------------------------- |
| `nauth serve [-- UPSTREAM]`                                             | runs the proxy                                                           | the configuration               |
| `nauth check [-- UPSTREAM]`                                             | tests the configuration, store, sign-in credentials and upstream         | the configuration               |
| `nauth secret`                                                          | prints a new value for `NAUTH_SECRET`                                    | nothing                         |
| `nauth admins` `add`, `list`, `remove`                                  | manages admins, directly in the store                                    | the configuration               |
| `nauth reset-secret`                                                    | after losing `NAUTH_SECRET`, deletes what only the lost secret could use | the configuration               |
| `nauth users` `add`, `list`, `show`, `deactivate`, `activate`, `remove` | manages who may sign in                                                  | an admin key, and nauth running |
| `nauth tokens` `create`, `list`, `revoke`                               | manages tokens and links                                                 | an admin key, and nauth running |
| `nauth sessions` `list`, `revoke`                                       | shows and ends sessions and the grants of OAuth apps                     | an admin key, and nauth running |
| `nauth keys` `list`, `rotate`                                           | manages the keys that sign the JWT                                       | an admin key, and nauth running |

"The configuration" is `nauth.toml`, `NAUTH_SECRET` and the store's credentials.
These options say where it is, for every command that reads it:

| Option             | Meaning                                                                         |
| ------------------ | ------------------------------------------------------------------------------- |
| `--config`, `-c`   | the configuration file, `nauth.toml` in the working directory by default        |
| `--env-file`, `-e` | a file of `NAUTH_*` variables, `.env.nauth` beside the configuration by default |
| `--site-url`       | replaces `site.url`                                                             |
| `--store`          | replaces `store.url`                                                            |

The commands that need an admin key read it from `--key-file`, or else from `.nauth_key.json` in the working directory.

See also [Administration](../usage/administration.md) and
[Checking the configuration](../usage/configuration.md#checking-the-configuration).
