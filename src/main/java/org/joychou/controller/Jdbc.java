package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.joychou.security.ssrf.SSRFChecker;

import java.net.URI;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    private static final Set<String> PG_ALLOWED_PARAMS = new HashSet<>(Arrays.asList(
            "user", "password", "ssl", "sslmode", "connecttimeout", "logintimeout",
            "sockettimeout", "currentschema", "applicationname"));

    /**
     * Allow only jdbc:postgresql:// or jdbc:db2:// urls to a public host. Driver properties that
     * load classes or open files/sockets (socketFactory, sslfactory, loggerFile, ...) are rejected.
     */
    private static String checkJdbcUrl(String jdbcUrl, String driver) throws Exception {
        String prefix = "jdbc:" + driver + "://";
        if (jdbcUrl == null || !jdbcUrl.toLowerCase().startsWith(prefix)) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        URI uri = new URI(jdbcUrl.substring("jdbc:".length()));
        String host = uri.getHost();
        if (host == null || !SSRFChecker.isSafeHost(host)) {
            throw new IllegalArgumentException("Illegal jdbc host");
        }
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        if ("db2".equals(driver)) {
            // db2 properties follow the database name as ":key=value;"
            if (path.contains(":") || path.contains(";") || uri.getRawQuery() != null) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
            return jdbcUrl;
        }
        String query = uri.getRawQuery();
        if (query != null) {
            for (String kv : query.split("&")) {
                String key = kv.split("=", 2)[0].toLowerCase();
                if (!PG_ALLOWED_PARAMS.contains(key)) {
                    throw new IllegalArgumentException("Illegal jdbc parameter");
                }
            }
        }
        return jdbcUrl;
    }

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, "postgresql"));
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, "db2"));
    }
}
