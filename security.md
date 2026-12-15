# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-hardcoded-credentials -->
### sec-hardcoded-credentials — Keep credentials out of properties files

application.properties must not hold literal access keys or secrets; reference them as Spring placeholders (e.g. ${JSC_ACCESS_KEY_ID:}) supplied from the environment or a secrets manager. Any key that was committed must be rotated, since it stays in git history.
<!-- /harness-remediation -->
