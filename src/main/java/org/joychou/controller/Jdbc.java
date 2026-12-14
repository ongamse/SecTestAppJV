package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * Only a plain <code>jdbc:&lt;subprotocol&gt;://host[:port]/database</code> URL is accepted. User info,
     * query strings and driver properties (e.g. socketFactory, loggerFile) are rejected.
     */
    private static final Pattern JDBC_URL_PATTERN = Pattern.compile(
            "^jdbc:(postgresql|db2)://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?/[A-Za-z0-9_.-]{1,128}$");

    /**
     * Comma separated host allowlist. Empty (default) rejects every host.
     */
    @Value("${joychou.security.jdbc.allowed.hosts:}")
    private String allowedHostsConfig;

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b), "postgresql");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = checkJdbcUrl(new String(b), "db2");
        log.info(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Validate a request supplied JDBC URL: fixed subprotocol, no driver properties and the host
     * must be in the configured allowlist.
     *
     * @return the validated url
     * @throws IllegalArgumentException if the url is not permitted
     */
    private String checkJdbcUrl(String jdbcUrl, String subProtocol) {
        Matcher m = JDBC_URL_PATTERN.matcher(jdbcUrl);
        if (!m.matches() || !subProtocol.equals(m.group(1))) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        if (m.group(3) != null && Integer.parseInt(m.group(3)) > 65535) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        Set<String> allowedHosts = new HashSet<>();
        for (String h : Arrays.asList(allowedHostsConfig.split(","))) {
            if (!h.trim().isEmpty()) {
                allowedHosts.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }
        if (!allowedHosts.contains(m.group(2).toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Jdbc host is not allowed");
        }
        return jdbcUrl;
    }
}
