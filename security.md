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

<!-- harness-remediation:sec-xml-parser-hardening -->
### sec-xml-parser-hardening — Harden every XML parser

XML parsers here (SAX, DOM, JDOM, Digester, XStream drivers) must disable DOCTYPE declarations and external general/parameter entities before parsing request data. Apply the same feature set to any new parser factory.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-safe-fetch -->
### sec-ssrf-safe-fetch — Route outbound fetches through the SSRF helpers

User-supplied URLs must pass SSRFChecker.isSafeUrl (http/https only, every resolved IP public) and be fetched with HttpUtils.openSafeStream, which re-checks each redirect hop. Do not open URLs, JDBC strings or redirects from request input directly.
<!-- /harness-remediation -->
