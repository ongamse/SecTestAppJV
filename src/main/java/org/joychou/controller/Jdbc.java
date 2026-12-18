package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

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

    /**
     * Only plain jdbc:postgresql://host[:port]/db and jdbc:db2://host[:port]/db urls are accepted.
     * Connection properties (query string, ';' properties) are rejected, and the host must not
     * resolve to an internal, loopback or link-local address.
     */
    private static final Pattern POSTGRESQL_URL =
            Pattern.compile("^jdbc:postgresql://([A-Za-z0-9.-]{1,253})(?::[0-9]{1,5})?/[A-Za-z0-9_-]{1,63}$");
    private static final Pattern DB2_URL =
            Pattern.compile("^jdbc:db2://([A-Za-z0-9.-]{1,253})(?::[0-9]{1,5})?/[A-Za-z0-9_-]{1,63}$");

    private static String checkJdbcUrl(String jdbcUrl, Pattern allowed) {
        Matcher m = allowed.matcher(jdbcUrl);
        if (!m.matches()) {
            throw new IllegalArgumentException("[-] Illegal jdbc url");
        }
        if (!SecurityUtil.checkSSRFWithoutRedirect("http://" + m.group(1) + "/")) {
            throw new IllegalArgumentException("[-] SSRF check failed");
        }
        return jdbcUrl;
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        DriverManager.getConnection(checkJdbcUrl(jdbcUrl, DB2_URL));
    }
}
