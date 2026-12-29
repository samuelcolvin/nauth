---
id: GHSA-w2mg-29g9-g8pq
project: Elysia
category: js-web
published: 2026-11-24
severity: low
cvss: unknown
affected: elysia <= 1.4.30
fixed: elysia 1.4.31
class: auth bypass
relevance: low
summary: "Schema default silently skipped for any property named after an Object.prototype member, flipping a falsy default to a truthy function"
---

# GHSA-w2mg-29g9-g8pq: Schema default silently skipped for any property named after an Object.prototype member, flipping a falsy default to a truthy function

## What happened
A declared schema default is silently not applied when the property is named after an Object.prototype member (valueOf, toString, hasOwnProperty, isPrototypeOf, propertyIsEnumerable, toLocaleString, defineGetter, lookupGetter, constructor). The field instead resolves to the inherited native function, so a declared falsy default (false, 0, '', null) reads back as a truthy function in the handler. An unauthenticated client triggers it by simply omitting the field. An application that writes if (body.someFlag) and relies on its schema default for the absent case takes the opposite branch.

## Relevance to nauth
nauth does not normalize case or Unicode, and forwards a `;` path parameter unchanged unless it follows a dot segment (src/path.rs), so this payload would pass through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-w2mg-29g9-g8pq
- https://github.com/advisories/GHSA-w2mg-29g9-g8pq
