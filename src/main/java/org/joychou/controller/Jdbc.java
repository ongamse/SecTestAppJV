package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * Validate a JDBC url before connecting: the sub-protocol must match, the url must carry a single
     * host that passes the project's url allowlist/blocklist, and no driver properties (query string or
     * ';' properties) are accepted, since they can load arbitrary classes or open arbitrary connections.
     *
     * @param jdbcUrl untrusted jdbc url
     * @param subProtocol expected jdbc sub-protocol, such as postgresql or db2
     * @return true if the jdbc url is allowed
     */
    public static boolean isAllowedJdbcUrl(String jdbcUrl, String subProtocol) {
        String prefix = "jdbc:" + subProtocol + "://";
        if (jdbcUrl == null || !jdbcUrl.regionMatches(true, 0, prefix, 0, prefix.length())) {
            return false;
        }
        if (jdbcUrl.indexOf('?') >= 0 || jdbcUrl.indexOf(';') >= 0 || jdbcUrl.indexOf('\\') >= 0) {
            return false;
        }
        try {
            URI uri = new URI("http://" + jdbcUrl.substring(prefix.length()));
            String host = uri.getHost();
            if (host == null || host.isEmpty() || uri.getUserInfo() != null) {
                return false;
            }
            return SecurityUtil.checkURL("http://" + host) != null;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        if (!isAllowedJdbcUrl(jdbcUrl, "postgresql")) {
            log.error("[-] SSRF check failed. Illegal jdbc url rejected.");
            return;
        }
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b, StandardCharsets.UTF_8);
        if (!isAllowedJdbcUrl(jdbcUrl, "db2")) {
            log.error("[-] SSRF check failed. Illegal jdbc url rejected.");
            return;
        }
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
