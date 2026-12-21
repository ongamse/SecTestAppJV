package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.security.ssrf.SSRFException;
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
     * Only plain jdbc:&lt;subprotocol&gt;://host[:port]/database urls to a public host are accepted. Driver
     * properties (query string, ';' or ':' suffixes) are rejected because they can load attacker chosen classes
     * or files, and the host must not resolve to an internal address.
     *
     * @param jdbcUrl untrusted jdbc url
     * @param subProtocol the only allowed jdbc sub protocol, e.g. postgresql
     * @return the validated jdbc url
     * @throws SSRFException if the url is not allowed
     */
    public static String checkJdbcUrl(String jdbcUrl, String subProtocol) {
        String prefix = "jdbc:" + subProtocol + "://";
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix)) {
            throw new SSRFException("[-] SSRF check failed. Only " + prefix + " urls are allowed");
        }
        URI uri;
        try {
            uri = new URI(subProtocol + "://" + jdbcUrl.substring(prefix.length()));
        } catch (Exception e) {
            throw new SSRFException("[-] SSRF check failed. Illegal jdbc url");
        }
        String path = uri.getRawPath();
        if (uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getRawUserInfo() != null
                || path == null || !path.matches("/[A-Za-z0-9_.-]+")) {
            throw new SSRFException("[-] SSRF check failed. Illegal jdbc url");
        }
        SSRFChecker.checkHost(uri.getHost());
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b, StandardCharsets.UTF_8), "postgresql");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b, StandardCharsets.UTF_8), "db2");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }
}
