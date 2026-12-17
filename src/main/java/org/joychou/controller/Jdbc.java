package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /** The only connection properties a caller may set on a PostgreSQL url. */
    private static final Set<String> PG_ALLOWED_PARAMS = new HashSet<>(Arrays.asList(
            "user", "password", "ssl", "sslmode", "connecttimeout", "applicationname"));

    /**
     * Validate a caller supplied JDBC url before it is handed to {@link DriverManager}.
     * Only <code>jdbc:&lt;scheme&gt;://host[:port]/db</code> is accepted, the host must not resolve to an
     * internal / loopback / link-local address, and driver properties that load classes or open
     * additional connections (socketFactory, sslfactory, loggerFile, ...) are rejected.
     *
     * @param jdbcUrl the decoded url
     * @param scheme  expected sub protocol, e.g. postgresql or db2
     * @return the url when it is allowed, otherwise null
     */
    static String validateJdbcUrl(String jdbcUrl, String scheme) {
        if (jdbcUrl == null || scheme == null) {
            return null;
        }
        String prefix = "jdbc:" + scheme + "://";
        if (!jdbcUrl.toLowerCase(Locale.ROOT).startsWith(prefix)) {
            return null;
        }
        try {
            URI uri = new URI("http://" + jdbcUrl.substring(prefix.length()));
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                return null;  // also rejects multi-host urls
            }
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            if (path.indexOf(';') >= 0 || path.indexOf(':') >= 0 || path.indexOf('=') >= 0) {
                return null;  // db2 style ":property=value;" suffix
            }
            String query = uri.getRawQuery();
            if (query != null) {
                for (String pair : query.split("&")) {
                    String key = pair.split("=", 2)[0].toLowerCase(Locale.ROOT);
                    if (!PG_ALLOWED_PARAMS.contains(key)) {
                        return null;
                    }
                }
            }
            String target = "http://" + (host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host)
                    + (uri.getPort() > 0 ? ":" + uri.getPort() : "") + "/";
            if (!SecurityUtil.checkSSRFWithoutRedirect(target)) {
                return null;
            }
            return jdbcUrl;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = validateJdbcUrl(new String(b), "postgresql");
        if (jdbcUrl == null) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = validateJdbcUrl(new String(b), "db2");
        if (jdbcUrl == null) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        DriverManager.getConnection(jdbcUrl);
    }
}
