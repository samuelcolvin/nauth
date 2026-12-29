---
id: CVE-2026-133772, CVE-2026-133763, CVE-2026-29514, CVE-2026-25526
project: "Template-engine sandbox escapes: Twig, Jinja2 SandboxedEnvironment in NetBox, JinJava"
category: cross-product
published: 2026-02-04
severity: critical
cvss: 9.8 (CVE-2026-25526); 8.8/8.7 (CVE-2026-29514); 5.3 (CVE-2026-133763); 2.3 (CVE-2026-133772)
affected: JinJava < 2.7.6 and < 2.8.3; NetBox 4.3.5-4.5.4; twig/twig 3.15.0 to < 3.31.0 and 3.21.0 to < 3.31.1
fixed: JinJava 2.7.6, 2.8.3; NetBox 4.6.1; Twig 3.31.0, 3.31.1
class: Server-side template injection / sandbox escape
relevance: low
summary: "Jinja-like sandboxes were escaped via a for-tag bypass (JinJava), an environment finalize callable (NetBox/Jinja2), and unchecked guard branches and test results (Twig)"
---

# Jinja-style template sandbox escapes in 2026

## What happened
JinJava, HubSpot's Jinja implementation for Java, allowed arbitrary Java class instantiation and file access through a ForTag bypass of its sandbox (CVE-2026-25526, 2026-02-04). NetBox let users with export/config-template permissions set Jinja2 environment parameters such as `finalize` to any importable callable, e.g. `subprocess.getoutput`, which runs on every rendered expression outside the sandbox's call interception (CVE-2026-29514). Twig's sandbox missed tags registered by the unselected branch of a `guard` tag (CVE-2026-133772) and did not check `__toString()` on the result of tests like `is true` (CVE-2026-133763). The GitHub advisory database shows no 2026 advisories for Jinja2 itself or for minijinja.

## Relevance to nauth
pages.rs renders minijinja templates with autoescaping for HTML, built-in templates or operator-supplied overrides from a directory, and passes only fixed contexts (e.g. `client_name`, `email`, `redirect_host`, sealed request). User-controlled strings such as a DCR `client_name` are values, never template source, so SSTI requires an attacker who can write the operator's template directory. Keep it so: never compile templates from request or store data, do not expose callables or objects with side effects in contexts, and test that a `client_name` like `{{ 7*7 }}` or containing HTML renders literally and escaped on consent.html.

## References
- https://github.com/HubSpot/jinjava/security/advisories/GHSA-gjx9-j8f8-7j74
- https://chocapikk.com/posts/2026/netbox-export-template-rce/
- https://github.com/netbox-community/netbox/releases/tag/v4.6.1
- https://github.com/twigphp/Twig/security/advisories/GHSA-qr49-4294-4gmw
- https://github.com/twigphp/Twig/security/advisories/GHSA-567w-cx2v-jc85
