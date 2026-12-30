# Sign-in

nauth signs people in with Google, GitHub or both.
Set up a provider first, then choose who may sign in.

## Set up Google and GitHub

Each provider needs an OAuth client that you register in its web console.
Neither `gcloud` nor `gh` can create one: `gcloud iam oauth-clients` makes Workforce Identity Federation clients,
which cannot sign in a Google account.

For Google:

1. Open <https://console.cloud.google.com/auth/clients> in the project that will own the client, and configure the
   consent screen if the console asks.
   The "Internal" audience admits only accounts of your Workspace organization.
2. Create a client of type "Web application".
3. Add the authorized redirect URI `https://<site>/auth/login/google/callback`.
4. Copy the client ID and the client secret.

nauth requests the scopes `openid email profile`, which need no verification by Google.

For GitHub:

1. Open <https://github.com/settings/developers>, or "Developer settings" then "OAuth Apps" in an organization's
   settings, and choose "New OAuth App".
2. Set the homepage URL to the site and the authorization callback URL to
   `https://<site>/auth/login/github/callback`.
3. Register the app, then choose "Generate a new client secret". GitHub shows the secret once.

Create an OAuth App and not a GitHub App: nauth requests the scopes `read:user user:email`, and `read:org` with
`read_orgs = "all"`, and a GitHub App ignores scopes.

Both providers accept `http://localhost` in a redirect URI, for a site that runs on your own machine.
A GitHub OAuth App has one callback URL, so each site needs its own app; a Google client can list several
redirect URIs.

The client IDs go in `[login.google]` and `[login.github]` in `nauth.toml`, and the secrets in
`NAUTH_GOOGLE_CLIENT_SECRET` and `NAUTH_GITHUB_CLIENT_SECRET`: see [Configuration](configuration.md#secrets).

## Who may sign in

`[signup] mode` sets who may sign in:

- `invite`: only users that already exist (`nauth users add`).
- `organizations`: as `invite`, and a person from one of your organizations gets a user at their first sign-in.
  That is a Google sign-in whose Workspace domain (`hd`) is in `signup.domains`, or a GitHub sign-in by a member of
  an organization in `signup.github_orgs`.
  At least one of the two lists must be set.
- `open`: any verified email creates a user.

A user that a sign-in created must pass the rule again at every sign-in, with the `signup` settings then in force.
So a person who leaves the organization or the Workspace domain is refused the next time they sign in, as is every
such user once `mode` is `invite`.
A user added with `nauth users add` or the admin API is never asked.
Users made before nauth recorded how a user was created count as added by an admin.

## How a person is matched to a user

Both methods sign in the user with that email, and only verified emails count.
The user is matched by email alone, not by Google or GitHub account, so whoever controls a verified address at either
provider signs in as that user. With only one provider configured, only that provider's accounts count.
Every Google sign-in shows Google's account chooser, because nauth sends `prompt=select_account`.
With `select_account = false` in `[login.google]`, Google asks nothing of a person who has one Google account in
the browser and has signed in to the site before.
The chooser is how a person who was refused picks another account, and how sign-out on a shared computer stops the
next click from signing the same person in.

## GitHub organizations

`read_orgs` in `[login.github]` says which of the person's organizations nauth reads at every GitHub sign-in:

- `"off"`, the default: none.
- `"all"`: every organization the person is an active member of.
  nauth asks for the `read:org` scope, and GitHub's consent page then says the application can read organization and
  team membership and private project boards. GitHub has no narrower scope.
- `"public"`: only the organizations where the person has made their membership public.
  nauth asks for no further scope.
  A membership is private until the member changes it on the organization's People page, so each member has to do
  that before `signup.github_orgs` admits them.

nauth keeps the names in lower case on the user, and the identity JWT lists them as `github_orgs`.
`signup.github_orgs` needs `"all"` or `"public"`.
The list is as old as nauth's last answer from GitHub about the person, which is at most `lifetimes.recheck` while
they use the site (see [Asking the provider again](#asking-the-provider-again)).
A sign-in fails when GitHub does not return the organizations, or returns 1000 or more.
With `"all"`, GitHub lists an organization that restricts OAuth apps only once an owner has approved the app, so
its members are refused until then.

A person whom GitHub shows in none of `signup.github_orgs` gets a page that says so, with a link to change it.
With `"all"` the link opens the application's page in their GitHub settings, where they can click "Grant" next to the
organization: GitHub offers that during sign-in only until the person has authorized the application.
With `"public"` it opens the list of their organizations.
The page does not name the organizations that may sign in unless `show_organizations = true` in `[signup]`, which shows
them to anyone with a GitHub account.

## Sessions and signing out

Sessions last 30 days by default and end at `POST /auth/logout`, sent from one of the site's own pages.
nauth answers that request with a redirect to the sign-in page, which says that the person has signed out.

## Asking the provider again

A sign-in is not the only time nauth asks.
It keeps the provider's tokens from each sign-in, encrypted in the user's record: Google's refresh token, and GitHub's
access token with its refresh token when the GitHub app's tokens expire.
Once a person's last confirmation is older than `lifetimes.recheck` (5 minutes), the next request with any of their
keys makes nauth ask the provider again.
That covers the session cookie, tokens, OAuth access and refresh tokens, and links.

- Google: nauth uses the refresh token and reads the ID token that comes back.
- GitHub: nauth reads the account's primary email and organizations again, as at sign-in, and the identity JWT then
  lists the organizations it read.
  GitHub accepts a refresh token once, so an instance first marks the user's record with a conditional write, and
  the others leave the token alone for five minutes.

The answer must give the user's address as verified, and a user that a sign-in created must still pass `signup.mode`.
What happens next depends on the answer:

- The provider confirms the person: their keys work for another `lifetimes.recheck`.
- The provider refuses the token, as Google does for a disabled account and for one that has withdrawn nauth's
  access, or its answer no longer passes: nauth deletes every session, token, link and OAuth grant the person holds.
  A token made for them afterwards does not work until they sign in again.
- The provider gives no answer (it cannot be reached, answers 5xx or limits the rate): nothing changes while the last
  confirmation is younger than `lifetimes.recheck_limit` (2 hours).
  After that the person's keys are refused and kept, and they work again at the provider's next confirmation.
  The OAuth token endpoint then answers 503 `temporarily_unavailable` and leaves the client's code or refresh token
  unused, so the client can send it again.

An instance keeps confirmations in memory, and writes one to the user's record when the one there is older than half of
`lifetimes.recheck_limit`.
So each instance asks the provider for itself, and after a restart nauth can count up to that much of the limit as
already passed.

A person who has signed in with both Google and GitHub keeps their keys while either confirms them.
A user who has never signed in, such as one made with `nauth users add` for a token, has no provider to ask
and is not checked, and neither is a user whose last sign-in was with a version of nauth that kept no tokens.

Google gives a refresh token only the first time a person allows an application.
When a sign-in brings none and nauth holds none that works, nauth sends the person to Google once more with
`prompt=consent`, and Google asks them to allow nauth again.
If a sign-in method is removed from the configuration, the people who last signed in with it are refused after
`lifetimes.recheck_limit`, until they sign in with a method that is configured.
