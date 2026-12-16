# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-deser-allowlist -->
### sec-deser-allowlist — Allowlist deserialized types

Untrusted deserialization (ObjectInputStream, XStream, SnakeYAML) uses exact class allowlists: AntObjectInputStream.resolveClass, XStream NoTypePermission plus allowTypes, and SafeConstructor for YAML. Route new deserialization through these instead of denylists.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-env -->
### sec-secrets-env — Keep credentials out of properties files

application.properties reads the DB password and access keys from environment placeholders (for example ${DB_PASSWORD:}) with empty defaults. Inject real values from env or a secrets manager and rotate anything that was ever committed.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssti-fixed-template -->
### sec-ssti-fixed-template — Never evaluate request input as a template

Velocity.evaluate runs a constant template and the request value is bound as a context variable. Do not pass request strings to Velocity.evaluate or mergeTemplate.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-html-escape -->
### sec-html-escape — Escape reflected output

Controllers returning request-derived strings as HTML wrap them in HtmlUtils.htmlEscape, and JSONP callbacks are allowlisted to a JavaScript identifier pattern.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Strip CR/LF from header values

Pass any untrusted value placed in a response header through SecurityUtil.cleanCRLF, and keep the existing origin and URL allowlist checks.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Do not trust client IP headers

Use request.getRemoteAddr(); if a reverse proxy is needed, resolve forwarded headers at the container level with trusted proxies instead of reading X-Real-IP in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets

Redirect sinks call SecurityUtil.checkRedirectURL, which allows same-origin relative paths or absolute URLs accepted by the SecurityUtil.checkURL safe-domain list, and return 403 otherwise.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-allowlist -->
### sec-cors-allowlist — Allowlist CORS origins

Only emit Access-Control-Allow-Origin (and credentials) for origins accepted by SecurityUtil.checkURL, add Vary: Origin, and never rely on Spring's default wildcard with allowCredentials.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-checked-fetch -->
### sec-ssrf-checked-fetch — Fetch user URLs through the checked helper

Outbound fetches go through HttpUtils.assertSafeUrl and openCheckedStream, which require http(s), reject internal resolved IPs and re-validate every redirect hop.
<!-- /harness-remediation -->

## Tests and regression requirements

Every remediation must ship with a regression test that fails without the fix and passes with it.

- Put tests under `src/test/java` in the same package as the fixed class, in a class named `Remediation*Test` (JUnit 4, `spring-test` mocks). Add to an existing class when the fix belongs to the same area.
- Cover both directions: the malicious input is rejected, and the legitimate input still works.
- Keep tests self-contained (no network, no running server); use `MockHttpServletRequest`/`MockHttpServletResponse` and call controllers directly.
- Validate locally with `mvn -B verify` before pushing. Harness validation runs these pipelines in project `magman`:
  - `tm_security_demo_remediation_scan` — security scan of the branch.
  - `tm_security_demo_remediation_tests` — full build and test suite; fails if no tests exist.
  - `tm_security_demo_remediation_regression` — runs only `Remediation*Test` (`mvn -Dtest='Remediation*Test' test`); fails if none are found.
- Do not delete or weaken an existing test to make a fix pass; fix the code instead.
