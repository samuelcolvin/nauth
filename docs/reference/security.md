# Security

nauth is the only check between the internet and an application that trusts the requests it receives.
Before deploying it, read:

- [Known security issues](https://github.com/samuelcolvin/nauth/blob/main/known-security-issues.md), which lists every
  weakness that nauth's authors know of and have not fully closed, each with its potential impact
- [Security policy](https://github.com/samuelcolvin/nauth/blob/main/SECURITY.md), which says what counts as a
  vulnerability and how to report one privately

## What your deployment has to do

- Let no request reach the application except through nauth: bind the application to loopback or a private network.
- [Verify the JWT](../usage/application.md#verify-the-jwt) in the application, and take who the person is from no other
  header.
- Serve the site over HTTPS, and put [rate limits](../usage/deployment.md#rate-limits) in front of nauth.
- Keep `NAUTH_SECRET` and [admin keys](../usage/administration.md#the-admin-key) out of version control and container
  images.
- Give write access to the store only to those you would let administer nauth, because
  [records are not signed](credentials.md).
