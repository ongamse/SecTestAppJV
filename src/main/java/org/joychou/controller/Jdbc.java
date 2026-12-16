package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URISyntaxException;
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
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "postgresql");
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcUrl(jdbcUrl, "db2");
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Only allow a plain <code>jdbc:&lt;subprotocol&gt;://host[:port]/database</code> url to a non internal host.
     * Driver properties in the url (query string, <code>;</code> or <code>:key=value;</code> suffixes) are rejected,
     * since they can load attacker controlled classes or open attacker controlled connections.
     *
     * @param jdbcUrl     the decoded user supplied jdbc url
     * @param subProtocol the only allowed jdbc subprotocol
     * @throws IllegalArgumentException if the url is not allowed
     */
    private static void checkJdbcUrl(String jdbcUrl, String subProtocol) {
        String prefix = "jdbc:" + subProtocol + "://";
        if (!jdbcUrl.startsWith(prefix)) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
        try {
            URI uri = new URI(subProtocol + "://" + jdbcUrl.substring(prefix.length()));
            String host = uri.getHost();
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            if (host == null || uri.getRawQuery() != null || uri.getRawFragment() != null
                    || uri.getRawUserInfo() != null || !path.matches("^(/[A-Za-z0-9_.-]*)?$")) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
            if (!SecurityUtil.checkSSRFWithoutRedirect("http://" + host)) {
                throw new IllegalArgumentException("Illegal jdbc url");
            }
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Illegal jdbc url");
        }
    }
}
