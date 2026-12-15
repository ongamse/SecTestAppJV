# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sast-9TuRXFz9V4SgNxcFfIDsLx -->
### sast-9TuRXFz9V4SgNxcFfIDsLx — Deserialize only allowlisted types

Unsafe deserializers (new Yaml(), plain ObjectInputStream, XStream without security, denylist-only AntObjectInputStream) were used on request data. Now Yaml uses SafeConstructor, AntObjectInputStream enforces an exact-class allowlist and is reused by /rememberMe/vuln, and XStream uses setupDefaultSecurity plus allowTypes(User). Add new deserializable types to the allowlists explicitly.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-D5EBmhI64agCI2tMQASpjL -->
### sast-D5EBmhI64agCI2tMQASpjL — Keep credentials out of source and rotate leaked ones

application.properties held a hardcoded DB password and a cloud access key id/secret. They are now Spring placeholders (${DB_PASSWORD}, ${JSC_ACCESS_KEY_ID}, ${JSC_ACCESS_KEY_SECRET}) with no defaults, so the DB password fails closed at startup; docker-compose passes them through from the host environment. Keep credentials in env/secrets manager and rotate the leaked ones.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-EPCyf0-N3RXtQRRrywK94P -->
### sast-EPCyf0-N3RXtQRRrywK94P — Never use request data as a Velocity template body

SSTI.velocity passed the request parameter straight to Velocity.evaluate as template source. It now evaluates a fixed server-side template constant and binds user input only as the context variable $input. Never pass request data as the template body to Velocity.evaluate.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-IasQwnrcUj554wZV8Fpzps -->
### sast-IasQwnrcUj554wZV8Fpzps — Escape or retype every reflected response

Controllers returned request/cookie/header/process/exception text as String bodies (text/html by default) unescaped. Fixed with Spring HtmlUtils.htmlEscape (already used in WebUtils) at each reflecting return; JSONP callbacks are now validated against a JS identifier allowlist via WebUtils.isValidJsonpCallback (used by json2Jsonp and Jsonp.getCsrfToken2) instead of HTML-escaping; login.html no longer inlines server values into a script block (ctx comes from a th:content meta tag). New reflecting endpoints should escape with HtmlUtils.htmlEscape or return a non-HTML content type.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-KIhmKilariFK8-L23jMC98 -->
### sast-KIhmKilariFK8-L23jMC98 — Authorize user lookups against the authenticated principal

SQLI controller handlers looked up arbitrary users (including password column) from a request-supplied username with no authorization (IDOR). Added SQLI.requireOwnUsername(Principal, username), which throws Spring Security AccessDeniedException (rendered 403 by the configured handler) unless the username equals the authenticated principal; apply this to any handler that fetches a user record by a caller-supplied reference.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-Okl8GtVopGlT2RgaaIAwyK -->
### sast-Okl8GtVopGlT2RgaaIAwyK — Sanitize request data written to response headers

Request-derived values (Origin, test1/test2, url, file name) were written straight into response headers. Added WebUtils.sanitizeHeaderValue (strips CR/LF/control chars) and applied it at every header sink; Cors.vuls1 now only echoes an origin that passes SecurityUtil.checkURL. Route any new response-header value derived from request data through WebUtils.sanitizeHeaderValue.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-PE6tioYvlHHDl3ttC3tICg -->
### sast-PE6tioYvlHHDl3ttC3tICg — Bind SQL values and allowlist identifiers

SQLI.java built SQL by concatenating the username (JDBC Statement/prepareStatement) and UserMapper used ${} in @Select and XML (vuln01/vuln02/vuln03). Switched to PreparedStatement with setString, MyBatis #{} (and concat('%', #{_parameter}, '%') for LIKE), and a column allowlist for ORDER BY; use bound parameters for values and allowlists for identifiers.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-PrigDTs0_ydWQbP0MVTLZF -->
### sast-PrigDTs0_ydWQbP0MVTLZF — Harden XML parsers against XXE and XInclude

XXE.java vuln endpoints built XML parsers with defaults; applied the same disallow-doctype-decl plus external-general/parameter-entities=false features already used in the matching /sec endpoints, and turned XInclude off on the xinclude endpoint (XInclude bypasses DOCTYPE blocking). XStreamRce already uses DomDriver which disallows DOCTYPE; its remaining risk is deserialization (needs an XStream allowlist). xlsxStreamerXXE needs xlsx-streamer >= 2.1.0 (dependency bump, conflicts with pinned poi 3.x in pom.xml).
<!-- /harness-remediation -->

<!-- harness-remediation:sast-Pume8qY5D8LUn5sm8O-Owx -->
### sast-Pume8qY5D8LUn5sm8O-Owx — Contain file paths to a base directory

FileUpload and PathTraversal built file paths from raw getOriginalFilename()/filepath request data. Added sanitizeFileName (basename only) and resolveInUploadFolder (normalize + startsWith base containment) in FileUpload, and a base-dir containment check with toRealPath in PathTraversal.getImgBase64; derive file paths from these helpers instead of concatenating request input.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-T5TMQknWC9sT2Xz6FHBjAc -->
### sast-T5TMQknWC9sT2Xz6FHBjAc — Do not trust client-supplied forwarding headers

IPForge.proxy trusted the client-controlled X-Real-IP header as the client IP; it now returns only request.getRemoteAddr(). If a reverse proxy is introduced, configure trusted-proxy handling (server.forward-headers-strategy / RemoteIpFilter with an internal proxy allowlist) instead of reading forwarding headers in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-TcfJA8hjzdWw92Gjc2WyL -->
### sast-TcfJA8hjzdWw92Gjc2WyL — Validate redirect targets with safeRedirectUrl

Redirect endpoints in URLRedirect/URLWhiteList passed user URLs straight to sendRedirect/Location/redirect:. Added SecurityUtil.safeRedirectUrl (rejects backslash/whitespace/control chars, '//' and userinfo, allows same-site '/path', otherwise requires parsed java.net.URI host to pass SecurityUtil.checkURL) and used it at every redirect sink; url_bypass now uses URI host with exact or dot-prefixed suffix match. Use safeRedirectUrl for any future redirect target.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-rsB-gCiajYBkdDyVJDU_fd -->
### sast-rsB-gCiajYBkdDyVJDU_fd — Only emit CORS headers for allowed origins

CORS handlers emitted Allow-Origin plus Allow-Credentials unconditionally (even with a null origin) and CustomCorsConfig registered a credentialed mapping with no allowedOrigins (Spring default is *). Now CORS headers are only set after SecurityUtil.checkURL (parsed host, exact or dot-suffix match) allows the Origin, and CustomCorsConfig sets an explicit allowedOrigins list that CustomCorsProcessor extends with checkURL; reuse SecurityUtil.checkURL for any new CORS endpoint.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-sF7MAcYEJzJfmWXho2GTa3 -->
### sast-sF7MAcYEJzJfmWXho2GTa3 — Never pass user data through a shell

Controllers ran user input through Runtime.exec or 'sh -c' string concatenation. Now they use SecurityUtil.safeCommandArgv (allowlisted executable plus SecurityUtil.cmdFilter-checked args) or fixed argv ('ls -la -- path', 'curl -- host') with ProcessBuilder and no shell; SpEL uses a StandardEvaluationContext with type/constructor/method/property resolvers removed because Spring 4.3 (Boot 1.5.1) has no SimpleEvaluationContext. Never pass user data through a shell; extend the allowlist in SecurityUtil instead.
<!-- /harness-remediation -->

<!-- harness-remediation:sast-tN6VEEO_NcqeTH-xWZ-76H -->
### sast-tN6VEEO_NcqeTH-xWZ-76H — Check outbound URLs before fetching

Outbound fetches in SSRF.openStream and HttpUtils (URLConnection, HttpURLConnection, HttpAsyncClients) took request URLs unchecked; they now call SecurityUtil.isHttp + SecurityUtil.checkSSRFWithoutRedirect (SSRFChecker.isInternalIpByUrl) and disable redirects (openStream uses the SocketHook instead). Jdbc.java now accepts only plain jdbc:postgresql/db2 URLs without properties and with a host in joychou.security.jdbc.allowed.hosts; reuse these helpers for any new URL-fetching code.
<!-- /harness-remediation -->
