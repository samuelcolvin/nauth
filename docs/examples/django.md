# Django

A middleware verifies nauth's JWT and sets `request.user`, so `login_required`, permissions and the Django admin work as
they do with Django's own sign-in.

```toml title="nauth.toml"
[site]
url = "https://app.example.com"
access = ["open:/static/*"]

[upstream]
command = ["sh", "-c", "exec gunicorn --bind 127.0.0.1:$PORT mysite.wsgi"]
```

The `sh -c` is there because nauth passes the port in `PORT`, and gunicorn would bind it on every address without
`--bind`.

## Read the user

Install `pyjwt[crypto]`, and add the middleware to an app of the project:

```python title="accounts/middleware.py"
import os

import jwt
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse


class NauthMiddleware:
    """Sets `request.user` from the JWT that nauth sends, and creates the Django user at their first request."""

    def __init__(self, get_response):
        self.get_response = get_response
        # read here, when the server starts, because `manage.py` commands run without nauth
        self.issuer = os.environ['NAUTH_ISSUER']
        self.jwks = jwt.PyJWKClient(os.environ['NAUTH_JWKS_URL'])

    def __call__(self, request):
        assertion = request.headers.get('Nauth-Jwt-Assertion')
        if assertion is None:
            # nauth sends no JWT only for a request with no credential, on an open path
            request.user = AnonymousUser()
            return self.get_response(request)
        try:
            key = self.jwks.get_signing_key_from_jwt(assertion)
            claims = jwt.decode(assertion, key, algorithms=['RS256'], issuer=self.issuer, audience=self.issuer)
        except jwt.PyJWTError:
            return HttpResponse('invalid identity', status=401)
        # the username is nauth's id for the person, which never changes
        user, _ = get_user_model().objects.get_or_create(
            username=claims['sub'],
            defaults={'email': claims.get('email', ''), 'first_name': claims.get('name', '')[:150]},
        )
        if not user.is_active:
            return HttpResponse('this account is disabled', status=403)
        request.user = user
        return self.get_response(request)
```

Put it directly after Django's `AuthenticationMiddleware`, whose `request.user` it replaces:

```python title="mysite/settings.py"
import os
from urllib.parse import urlsplit

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'accounts.middleware.NauthMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
]

# nauth sends the site's own host and scheme
ALLOWED_HOSTS = [urlsplit(os.environ.get('NAUTH_ISSUER', 'http://localhost')).hostname]
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
```

`SECURE_PROXY_SSL_HEADER` is safe here because nauth replaces `X-Forwarded-Proto` on every request.
Without it, Django's CSRF check refuses forms on an `https` site.

`ALLOWED_HOSTS` has a default so that commands such as `manage.py migrate` run without nauth.

## Use the Django admin

Django's permissions are Django's own.
Once a person has opened the site, give them access in `manage.py shell`:

```python
from django.contrib.auth import get_user_model

get_user_model().objects.filter(email='ada@example.com').update(is_staff=True, is_superuser=True)
```

"Log out" in the Django admin does not end nauth's session.
Send a `POST` to `/auth/logout` instead, as [Signing out](../usage/application.md#signing-out) shows.

## Manage nauth

This view creates a [link](../usage/tokens-and-links.md) to a report that works for a day without signing in.
It uses `nauth_admin.py` from [Admin API from code](../usage/admin-api.md#python):

```python title="reports/views.py"
from django.contrib.auth.decorators import permission_required
from django.http import JsonResponse
from django.views.decorators.http import require_POST


@require_POST
@permission_required('reports.share_report', raise_exception=True)
def share_report(request, report_id: int):
    # imported here because it reads ADMIN_KEY_FILE, which `manage.py` commands do not need
    from nauth_admin import nauth

    # the link acts as the user who creates it, and opens only this page
    body = {'user': request.user.username, 'send': 'url', 'page': f'/reports/{report_id}/', 'expires': '1d'}
    response = nauth.post('/tokens', json=body)
    response.raise_for_status()
    return JsonResponse({'url': response.json()['url']}, status=201)
```
