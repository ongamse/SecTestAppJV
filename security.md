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

<!-- harness-remediation:xstream-allowlist -->
### xstream-allowlist — Allowlist XStream types and keep XStream current

Never deserialize untrusted XML with a default XStream. Run XmlUtils.parseSecure first and use a deny-by-default allowlist (NoTypePermission, NullPermission, PrimitiveTypePermission, then allowTypes for each expected type). Keep XStream current (1.4.20 or later) so it initialises on modern JDKs.
<!-- /harness-remediation -->

<!-- harness-remediation:html-escape-sinks -->
### html-escape-sinks — Escape request data at every HTML sink

Do not write request-derived data (headers, cookies, params, command output) into text/html responses. Use WebUtils.htmlEscape at each sink and WebUtils.isValidJsonpCallback to allowlist JSONP callbacks as JS identifiers. Only follow same-origin http(s) redirect URLs in client-side scripts.
<!-- /harness-remediation -->

<!-- harness-remediation:no-shell-command-exec -->
### no-shell-command-exec — No user input in commands, scripts or SpEL

Never pass user input to Runtime.exec, sh -c, Nashorn load(), SpEL getValue() or the RMI registry. Use SecurityUtil.parseAllowedCommand with argv-only ProcessBuilder, SecurityUtil.checkScriptURL, SecurityUtil.restrictedSpelContext and RMI serial filters, and extend the allowlist rather than concatenating input.
<!-- /harness-remediation -->
