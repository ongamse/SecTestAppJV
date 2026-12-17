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

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Sanitize values written to response headers

Request-derived values (Origin, Location, file names, query params) must pass through SecurityUtil.headerValue(), which strips CR/LF and control characters, before setHeader/addHeader.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-sql-bind -->
### sec-sql-bind — Bind SQL parameters and allowlist identifiers

Use PreparedStatement placeholders in JDBC and #{} in MyBatis mappers for values. Since #{} cannot bind identifiers, restrict ORDER BY columns to an allowlist.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-script-sandbox -->
### sec-script-sandbox — Never evaluate untrusted scripts unrestricted

The /groovy endpoint evaluates user input only through a SecureASTCustomizer that permits arithmetic expressions alone (no imports, closures or method calls). Keep new scripting endpoints behind a deny-by-default whitelist.
<!-- /harness-remediation -->
