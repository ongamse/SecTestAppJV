package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.joychou.security.ssrf.SSRFChecker;

import java.sql.DriverManager;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    // Only plain jdbc:<db>://host[:port]/database urls: no query string / ';' properties, which
    // can carry driver gadget parameters (socketFactory, loggerFile, ...).
    private static final Pattern POSTGRESQL_URL =
            Pattern.compile("^jdbc:postgresql://([A-Za-z0-9.-]+)(:[0-9]{1,5})?/[A-Za-z0-9_-]+$");
    private static final Pattern DB2_URL =
            Pattern.compile("^jdbc:db2://([A-Za-z0-9.-]+)(:[0-9]{1,5})?/[A-Za-z0-9_-]+$");

    /**
     * Allowlist the jdbc url format and make sure the target host is not an internal address.
     *
     * @return the validated url
     * @throws IllegalArgumentException if the url is not allowed
     */
    static String checkJdbcUrl(String jdbcUrl, Pattern allowed) {
        Matcher m = allowed.matcher(jdbcUrl);
        if (!m.matches() || !SSRFChecker.isSafeUrl("http://" + m.group(1) + (m.group(2) == null ? "" : m.group(2)))) {
            throw new IllegalArgumentException("Illegal jdbc url");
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
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, POSTGRESQL_URL));
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, DB2_URL);
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        DriverManager.getConnection(jdbcUrl);
    }
}
