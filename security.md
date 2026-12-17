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

<!-- harness-remediation:sec-html-encode-output -->
### sec-html-encode-output — Encode reflected output

Controller strings derived from requests, cookies, headers or process output are HTML-escaped (Spring HtmlUtils.htmlEscape) before being returned. JSONP callbacks are validated as dotted JS identifiers rather than escaped.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden XML parsers

Configure every XML parser factory with disallow-doctype-decl and external general/parameter entities off before parsing untrusted input, as the *Sec endpoints in XXE.java do.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-outbound-url-check -->
### sec-outbound-url-check — Check outbound URLs

Outbound requests go through HttpUtils, which calls SecurityUtil.isSafeOutboundUrl (http(s) only, all resolved addresses public) and disables redirects. JDBC URLs go through SecurityUtil.isSafeJdbcUrl.
<!-- /harness-remediation -->
