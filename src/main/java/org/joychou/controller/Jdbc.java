package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.ssrf.SSRFChecker;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.sql.DriverManager;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = requireSafeJdbcUrl(new String(b), "jdbc:postgresql://");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = requireSafeJdbcUrl(new String(b), "jdbc:db2://");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Accept only a plain <code>jdbc:&lt;driver&gt;://host[:port]/database</code> URL for the expected driver:
     * no driver properties (<code>?</code>, <code>;</code>, <code>&amp;</code>, userinfo) that can load arbitrary
     * classes or files, and a host that does not resolve to an internal address.
     *
     * @throws IllegalArgumentException if the url is not acceptable
     */
    private static String requireSafeJdbcUrl(String jdbcUrl, String prefix) {
        if (jdbcUrl == null || !jdbcUrl.startsWith(prefix)
                || jdbcUrl.indexOf('?') >= 0 || jdbcUrl.indexOf(';') >= 0 || jdbcUrl.indexOf('&') >= 0) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        try {
            // "jdbc:" is stripped so that the remainder is a hierarchical URI.
            URI uri = new URI(jdbcUrl.substring("jdbc:".length()));
            if (uri.getUserInfo() != null || uri.getHost() == null) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
            SSRFChecker.requireSafeHost(uri.getHost());
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        return jdbcUrl;
    }
}
