# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.

## Tests and regression requirements

Every remediation must ship with a regression test that fails without the fix and passes with it.

- Put tests under `src/test/java` in the same package as the fixed class, in a class named `Remediation*Test` (JUnit 4, `spring-test` mocks). Add to an existing class when the fix belongs to the same area.
- Cover both directions: the malicious input is rejected, and the legitimate input still works.
- Keep tests self-contained (no network, no running server); use `MockHttpServletRequest`/`MockHttpServletResponse` and call controllers directly.
- Validate locally with `mvn -B verify` before pushing. Harness validation runs these pipelines in project `magman`:
  - `sectestappjv_remediation_tests` — full build and test suite; fails if no tests exist.
  - `sectestappjv_remediation_regression` — runs only `Remediation*Test` (`mvn -Dtest='Remediation*Test' test`); fails if none are found.
- Do not delete or weaken an existing test to make a fix pass; fix the code instead.

<!-- harness-remediation:sec-outbound-url -->
### sec-outbound-url — Validate user-supplied URLs before connecting

Route every user-supplied URL through HttpUtils.requireHttpUrl (http/https only, blocks file:/jar:) or HttpUtils.requirePublicHttpUrl (also rejects loopback, link-local and internal hosts via SSRFChecker.isInternalOrReservedHost) before opening a connection or reading it with ImageIO; fail closed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Strip CR/LF from request-derived header values

Pass any request-derived value written to a response header, cookie or redirect Location through WebUtils.sanitizeHeaderValue, which removes CR, LF and NUL.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-cors-allowlist -->
### sec-redirect-cors-allowlist — Gate redirects and CORS origins on SecurityUtil.checkURL

Call SecurityUtil.checkURL (strict URI parse plus the url_safe_domain.xml allow/block lists) before sendRedirect, Location or redirect: targets, and set Access-Control-Allow-Origin/Credentials only when it returns non-null; never echo the Origin header or '*' with credentials. Forward only to local absolute paths.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-jsonp-callback -->
### sec-jsonp-callback — Allowlist JSONP callbacks, keep request data out of scripts

HTML-escaping is not enough for a JSONP callback name: WebUtils.json2Jsonp accepts only dotted JavaScript identifiers and rejects others with a 400. Pass server values such as the context path to pages via a th:content meta tag, not th:inline JavaScript.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-object-authz -->
### sec-object-authz — Authorize access to per-user records

Endpoints that look up a user's data by a client-supplied username or id must call SQLI.requireOwnerOrAdmin or SQLI.requireAdmin, which compare request.getUserPrincipal() with the row owner and throw AccessDeniedException; parameterized queries alone do not provide authorization.
<!-- /harness-remediation -->
