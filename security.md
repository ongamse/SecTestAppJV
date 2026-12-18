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

<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters

Request values in SQLI controllers and MyBatis mappers go through `?` / `#{}` placeholders, never string concatenation or `${}`. Use `SecurityUtil.sqlFilter` only for identifiers such as the ORDER BY column that cannot be bound.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-untrusted-deserialization -->
### sec-untrusted-deserialization — Allowlist deserialized types

ObjectInputStream, XStream and SnakeYAML input must be restricted to an explicit allowlist (`AntObjectInputStream` exact classes, XStream `allowTypes`, `SafeConstructor`). Extend the allowlist for new payload types instead of adding denylist entries.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden XML parsers before parsing

Configure DOCTYPE and external-entity restrictions on every parser factory that reads request-derived XML, and use XppDriver for XStream. Reject OOXML parts containing DTD/ENTITY declarations where the library exposes no parser hardening.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-and-expression-exec -->
### sec-command-and-expression-exec — No user input in commands, templates or SpEL

Run commands through `SecurityUtil.safeCommandArgv` with `ProcessBuilder` and no shell. Evaluate Velocity with a constant template and bind user input as a context variable. Evaluate SpEL only in `SpEL.createRestrictedContext()`.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-escaping -->
### sec-output-escaping — Escape user data in HTML responses

Controllers that return request-derived values as text/html must wrap them with `HtmlUtils.htmlEscape` or use a non-HTML content type.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-and-redirect-urls -->
### sec-outbound-and-redirect-urls — Validate outbound and redirect URLs

Outbound fetches must pass `SecurityUtil.checkSSRF*` before connecting and must not follow redirects. Redirect targets and CORS origins must pass `SecurityUtil.checkURL` (allowlist in `url_safe_domain.xml`).
<!-- /harness-remediation -->

<!-- harness-remediation:sec-paths-and-headers -->
### sec-paths-and-headers — Constrain file paths and header values

Resolve upload and read paths with `FileUpload.resolveUploadPath` or a normalized `toRealPath` containment check. Pass every request-derived response header value through `SecurityUtil.headerValueFilter` to reject CR/LF.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-authz-and-client-identity -->
### sec-authz-and-client-identity — Authorize record access and trust proxies explicitly

Endpoints fetching user records by client-supplied keys must call `SecurityUtil.requireOwnerOrAdmin`. Derive client IP from `getRemoteAddr()` and honor X-Real-IP only from peers listed in `TRUSTED_PROXIES`.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-secrets-from-env -->
### sec-secrets-from-env — Keep secrets out of properties files

Database and cloud credentials load from environment variables (`DB_PASSWORD`, `JSC_ACCESS_KEY_ID`, `JSC_ACCESS_KEY_SECRET`) through `${VAR:}` placeholders with empty defaults. Never put a literal default in the placeholder, and rotate any value that was committed.
<!-- /harness-remediation -->
