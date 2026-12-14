# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:9TuRXFz9V4SgNxcFfIDsLx -->
### 9TuRXFz9V4SgNxcFfIDsLx — Deserialization: allowlist classes

Cookie/request-body data reached raw ObjectInputStream, a deny-list AntObjectInputStream and a default XStream. AntObjectInputStream.resolveClass now enforces an exact-name allowlist, /rememberMe/vuln uses it, and XStreamRce builds XStream with NoTypePermission plus an allowlist (User, String, Integer, primitives). Extend ALLOWED_CLASSES / allowTypes explicitly when a new payload type is needed; Rce.yarm already uses SafeConstructor.
<!-- /harness-remediation -->

<!-- harness-remediation:D5EBmhI64agCI2tMQASpjL -->
### D5EBmhI64agCI2tMQASpjL — Secrets: keep credentials out of properties files

application.properties hard-coded the MySQL root password and a cloud access key pair; replaced with Spring placeholders (JSC_DB_PASSWORD, JSC_ACCESS_KEY_ID, JSC_ACCESS_KEY_SECRET) passed through docker-compose environment. Never commit credentials in properties files; supply them via env and rotate the exposed ones since they remain in git history.
<!-- /harness-remediation -->

<!-- harness-remediation:EPCyf0-N3RXtQRRrywK94P -->
### EPCyf0-N3RXtQRRrywK94P — SSTI: never pass request input as a template

SSTI.velocity passed the request parameter as the template body to Velocity.evaluate (template injection to RCE). Now a constant template is evaluated and the user value is only put in the VelocityContext as data; never pass request input as the template argument.
<!-- /harness-remediation -->

<!-- harness-remediation:IasQwnrcUj554wZV8Fpzps -->
### IasQwnrcUj554wZV8Fpzps — XSS: escape request data echoed in responses

Controllers returned request-derived data (headers, cookies, JWT claims, command/XML/SpEL output, upload paths, websocket path) straight from @ResponseBody/@RestController methods, which renders as text/html. Wrap such values with Spring HtmlUtils.htmlEscape (XSS.encode for XSS.java), validate JSONP callbacks against a strict dotted-identifier regex via WebUtils.isSafeJsonpCallback, and only follow same-origin http(s) redirectUrl in login.html; do the same for any new endpoint that echoes user input.
<!-- /harness-remediation -->

<!-- harness-remediation:KIhmKilariFK8-L23jMC98 -->
### KIhmKilariFK8-L23jMC98 — IDOR: check record ownership

SQLI.java endpoints returned user rows (including password) for any caller-supplied username/id (IDOR). Added private canAccessUser/requireAccessToUser helpers using the existing Spring Security mechanism (request.getUserPrincipal()/isUserInRole("ADMIN")) so only the owner or an ADMIN can read a record; unauthorized access throws AccessDeniedException (403 via Spring Security). Do the same ownership check in any new controller that looks up users by a request parameter.
<!-- /harness-remediation -->

<!-- harness-remediation:Okl8GtVopGlT2RgaaIAwyK -->
### Okl8GtVopGlT2RgaaIAwyK — Header injection: sanitize header values

Request-derived values (Origin header, url/test params, derived download filename) were written straight into response headers. Added SecurityUtil.sanitizeHeaderValue (strips CR/LF and other control chars) and applied it at each setHeader/addHeader sink; use it for any new header built from request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PE6tioYvlHHDl3ttC3tICg -->
### PE6tioYvlHHDl3ttC3tICg — SQL injection: bind parameters

SQLI.java built SQL by concatenating request params (JDBC Statement, prepareStatement on a concatenated string) and UserMapper used MyBatis ${} substitution (annotation Vuln01, XML Vuln02 LIKE, Vuln03 ORDER BY). Replaced with bound parameters (JDBC '?' + setString, MyBatis #{}, concat('%', #{_parameter}, '%')) and a <choose> column allowlist for ORDER BY; never use ${} or concatenation with request data.
<!-- /harness-remediation -->

<!-- harness-remediation:PrigDTs0_ydWQbP0MVTLZF -->
### PrigDTs0_ydWQbP0MVTLZF — XXE: harden every XML parser

XXE controller endpoints parsed request XML with default-configured parsers; the sibling /sec endpoints already show the pattern, so vuln endpoints now set disallow-doctype-decl and disable external general/parameter entities (and XInclude for the DocumentBuilder xinclude case). XStreamRce pre-validates the body with a hardened DocumentBuilderFactory, and xlsxStreamerXXE scans each XML part of the uploaded xlsx zip with a DOCTYPE-rejecting SAXParser before xlsx-streamer opens it; prefer these feature flags on every new XML parser.
<!-- /harness-remediation -->

<!-- harness-remediation:Pume8qY5D8LUn5sm8O-Owx -->
### Pume8qY5D8LUn5sm8O-Owx — Path traversal: confine file paths

FileUpload and PathTraversal built file paths straight from client input (getOriginalFilename / filepath). Added FileUpload.resolveUploadPath (resolve + normalize + startsWith(base) check) and a matching containment check in deleteFile; PathTraversal.getImgBase64 now resolves against user.dir, uses toRealPath and requires startsWith(base). Use these confinement checks for any new file I/O on request data.
<!-- /harness-remediation -->

<!-- harness-remediation:T5TMQknWC9sT2Xz6FHBjAc -->
### T5TMQknWC9sT2Xz6FHBjAc — IP spoofing: trust forwarding headers only from proxies

IPForge.proxy trusted the client-supplied X-Real-IP header unconditionally; it now honours it only when the direct peer (getRemoteAddr) is a loopback reverse proxy (isTrustedProxy), else returns the socket address. Extend the trusted-proxy list rather than trusting forwarding headers from arbitrary clients.
<!-- /harness-remediation -->

<!-- harness-remediation:rsB-gCiajYBkdDyVJDU_fd -->
### rsB-gCiajYBkdDyVJDU_fd — CORS: allowlist origins

CORS endpoints reflected the request Origin (or used '*') with credentials, and CustomCorsConfig had no allowedOrigins (defaults to all). Added SecurityUtil.safeCorsOrigin (checkURL allowlist from url_safe_domain config + bare-origin check + header sanitization) and only emit Access-Control-Allow-* headers (with Vary: Origin) when it passes; set an explicit allowedOrigins in CustomCorsConfig. Reuse safeCorsOrigin for any new manual CORS header code.
<!-- /harness-remediation -->

<!-- harness-remediation:sF7MAcYEJzJfmWXho2GTa3 -->
### sF7MAcYEJzJfmWXho2GTa3 — RCE: no shell, eval or unsafe SpEL on request data

Controllers passed request data to Runtime.exec/sh -c, Nashorn load(), SpEL getValue(), snakeyaml, GroovyShell and a Tomcat memshell filter. Fixes: SecurityUtil.parseAllowedCommand (allowlisted executable plus sanitized argv, no shell), existing SecurityUtil.cmdFilter/checkURL, SafeConstructor, and an RMI registryFilter. The project pins Spring 4.3.6 (no SimpleEvaluationContext) and builds on a JDK without Nashorn, so SpEL.rce uses a StandardEvaluationContext with a denying TypeLocator and empty constructor/method/property resolvers, and Rce.jsEngine keeps the checkURL allowlist but no longer evaluates remote script (fail closed). Check pom.xml pins and the build JDK before choosing a library API.
<!-- /harness-remediation -->

<!-- harness-remediation:tN6VEEO_NcqeTH-xWZ-76H -->
### tN6VEEO_NcqeTH-xWZ-76H — SSRF: validate every resolved address

User-controlled URLs reached URL/HttpClient/JDBC/redirect sinks with only a single-IP, rebindable check (or none). Added SSRFChecker.requireSafeUrl/requireSafeHost (http/https only, checks every resolved A/AAAA address against the existing blocklist via isInternalIp, throws SSRFException) and call it right before each flagged sink, with redirects disabled and the socket hook on the DnsRebind endpoint; Jdbc URLs are restricted to a plain driver-prefixed host URL. Reuse these helpers for any new outbound fetch.
<!-- /harness-remediation -->
