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

Never build SQL with string concatenation or MyBatis ${}. Use PreparedStatement.setString or #{} (concat('%', #{_parameter}, '%') for LIKE) and allowlist identifiers such as ORDER BY columns through SQLI.orderByColumn.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-per-user-authz -->
### sec-per-user-authz — Authorize per-user lookups

Endpoints that return a user's record must derive the user from the authenticated principal via SQLI.authorizedUsername, never return the password column, and pass results through SQLI.redact.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xml-parsers -->
### sec-xml-parsers — Harden every XML parser

Parsers fed request data must set disallow-doctype-decl and disable external general/parameter entities and XInclude. XStream uses XStreamRce.secureDomDriver, and xlsx-streamer uploads are pre-scanned with xlsxStreamerXXE.rejectDoctype.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization -->
### sec-deserialization — Allowlist what you deserialize

Do not deserialize request data with plain ObjectInputStream, default XStream, or an unrestricted SnakeYAML Yaml. Use AntObjectInputStream (class allowlist), XStreamRce.secureXStream (NoTypePermission plus allowed types), and SafeConstructor, and keep XStream on a patched 1.4.x release.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-file-paths -->
### sec-file-paths — Confine file paths to a base directory

Never build file paths from client-supplied names. Resolve uploads with FileUpload.resolveUploadPath and reads with PathTraversal.resolveInsideBase, which normalize and enforce containment under the base directory.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-exec -->
### sec-command-exec — No shell or expression evaluation of request data

Run commands as argv-based ProcessBuilder through SecurityUtil.safeCommand (executable allowlist plus cmdFilter per argument), never sh -c or Runtime.exec with a string. Evaluate Groovy only through the SecureASTCustomizer sandbox and SpEL only through SpEL.restrictedContext.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-template-input -->
### sec-template-input — Keep user text out of template bodies

Never pass request data as the Velocity template argument. Evaluate a fixed template and bind the user text as a context variable.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-output-encoding -->
### sec-output-encoding — Encode echoed values

Controllers that return request-derived strings as text/html must wrap them in HtmlUtils.htmlEscape before writing the response.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-values -->
### sec-header-values — Sanitize values written to response headers

Pass request-derived values for Location, Access-Control-Allow-Origin and custom headers through SecurityUtil.sanitizeHeaderValue, and sanitize Content-Disposition file names with SSRF.sanitizeFileName.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Redirect only to allowlisted targets

All redirect sinks must call SecurityUtil.checkRedirectURL, which accepts an allowlisted host or a same-site single-slash path and fails closed. SecurityUtil.getStrictHost rejects backslash, userinfo and control-character tricks.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-origin -->
### sec-cors-origin — Validate CORS origins

Emit Access-Control-Allow-Origin and Allow-Credentials only when SecurityUtil.checkURL accepts the Origin. Never reflect an arbitrary origin or '*' with credentials, and set explicit allowedOrigins in CustomCorsConfig.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-outbound -->
### sec-ssrf-outbound — Validate every outbound hop

Fetch user-supplied URLs only through HttpUtils.openChecked, which validates each redirect hop with SecurityUtil.checkSSRFWithoutRedirect (SSRFChecker blocks loopback, link-local, private and IPv6 ranges across all resolved addresses). JDBC URLs go through Jdbc.validateJdbcUrl.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-client-ip -->
### sec-client-ip — Do not trust client IP headers

Identify the client with request.getRemoteAddr(). If a reverse proxy is added, configure server.forward-headers-strategy or RemoteIpValve with trusted proxies instead of reading X-Real-IP in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-committed-secrets -->
### sec-no-committed-secrets — Keep credentials out of the repo

Read DB and access-key credentials from environment placeholders (JSC_DB_PASSWORD, JSC_ACCESS_KEY_ID, JSC_ACCESS_KEY_SECRET). Values committed earlier remain in git history and must be rotated. Keep exploit payloads out of main sources.
<!-- /harness-remediation -->
