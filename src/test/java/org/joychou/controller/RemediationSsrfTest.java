package org.joychou.controller;

import org.apache.commons.codec.binary.Base64;
import org.joychou.security.SecurityUtil;
import org.joychou.util.HttpUtils;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationSsrfTest {

    private static String b64(String s) {
        return new String(Base64.encodeBase64(s.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
    }

    // ---- SecurityUtil.isSafeOutboundUrl ----

    @Test
    public void outboundUrlRejectsInternalAndNonHttpTargets() {
        String[] bad = {
                null, "", "file:///etc/passwd", "ftp://example.com/", "jar:http://a/!/b", "netdoc:///etc/passwd",
                "http://127.0.0.1/", "http://localhost/", "http://[::1]/", "http://0.0.0.0/",
                "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://192.168.1.1/",
                "http://172.16.0.1/", "http://100.64.0.1/", "http://[fd00::1]/", "http://[fe80::1]/",
                "http://2130706433/", "http://017700000001/", "http://0x7f.1/", "http://127.1/",
                "http:///nohost", "http://"
        };
        for (String u : bad) {
            assertFalse("must be rejected: " + u, SecurityUtil.isSafeOutboundUrl(u));
        }
    }

    @Test
    public void outboundUrlAcceptsPublicLiteralAddress() {
        // literal IPs need no DNS, so this stays offline
        assertTrue(SecurityUtil.isSafeOutboundUrl("http://8.8.8.8/"));
        assertTrue(SecurityUtil.isSafeOutboundUrl("https://1.1.1.1:8443/path?q=1"));
    }

    // ---- HttpUtils (no request is sent for rejected urls) ----

    @Test
    public void openSafeConnectionRejectsMaliciousUrls() throws Exception {
        String[] bad = {"file:///etc/passwd", "http://127.0.0.1:1/", "http://169.254.169.254/", "http://localhost/"};
        for (String u : bad) {
            try {
                HttpUtils.openSafeConnection(u);
                fail("must be rejected: " + u);
            } catch (IOException expected) {
                assertTrue(expected.getMessage().contains("SSRF"));
            }
        }
    }

    @Test
    public void httpUtilsHelpersRejectInternalUrls() {
        assertTrue(HttpUtils.URLConnection("http://127.0.0.1:1/").contains("SSRF"));
        assertTrue(HttpUtils.HttpURLConnection("http://169.254.169.254/").contains("SSRF"));
        assertEquals("[-] SSRF check failed", HttpUtils.HttpAsyncClients("http://10.0.0.1/"));
        assertEquals("[-] SSRF check failed", HttpUtils.HttpAsyncClients("file:///etc/passwd"));
        // IOUtils returns void: it must not throw for rejected urls
        HttpUtils.IOUtils("http://127.0.0.1:1/");
    }

    // ---- SSRF controller ----

    @Test
    public void vulnerableEndpointsNoLongerReachInternalHosts() {
        SSRF c = new SSRF();
        assertTrue(c.httpURLConnectionVuln("http://127.0.0.1:1/").contains("SSRF"));
        assertTrue(c.URLConnectionVuln("file:///etc/passwd").contains("SSRF"));
        assertEquals("[-] SSRF check failed", c.HttpSyncClients("http://169.254.169.254/"));
    }

    @Test
    public void openStreamWritesNothingForInternalUrl() throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new SSRF().openStream("http://127.0.0.1:1/a.png", res);
        assertEquals(0, res.getContentAsByteArray().length);
        res = new MockHttpServletResponse();
        new SSRF().openStream("file:///etc/passwd", res);
        assertEquals(0, res.getContentAsByteArray().length);
    }

    // ---- Jdbc controller ----

    @Test
    public void jdbcRejectsInternalHostsAndDriverProperties() {
        String[] bad = {
                "jdbc:postgresql://127.0.0.1:5432/db",
                "jdbc:postgresql://169.254.169.254/db",
                "jdbc:postgresql://8.8.8.8/db?socketFactory=org.springframework.context.support.ClassPathXmlApplicationContext&socketFactoryArg=http://evil/x.xml",
                "jdbc:postgresql://8.8.8.8/db?loggerLevel=DEBUG&loggerFile=x",
                "jdbc:db2://10.0.0.1:50000/db",
                "jdbc:db2://8.8.8.8:50000/db:clientRerouteServerListJNDIName=ldap://evil/x;",
                "jdbc:mysql://8.8.8.8/db"
        };
        for (String u : bad) {
            String sub = u.startsWith("jdbc:db2") ? "db2" : "postgresql";
            assertNull("must be rejected: " + u, SecurityUtil.checkJdbcUrl(u, sub));
            try {
                Jdbc.decodeAndCheck(b64(u), sub);
                fail("must be rejected: " + u);
            } catch (IllegalArgumentException expected) {
                assertEquals("Illegal jdbc url", expected.getMessage());
            }
        }
    }

    @Test
    public void jdbcAcceptsPlainUrlToPublicHost() {
        assertEquals("jdbc:postgresql://8.8.8.8:5432/mydb",
                SecurityUtil.checkJdbcUrl("jdbc:postgresql://8.8.8.8:5432/mydb", "postgresql"));
        assertEquals("jdbc:db2://8.8.8.8:50000/mydb",
                Jdbc.decodeAndCheck(b64("jdbc:db2://8.8.8.8:50000/mydb"), "db2"));
    }

    // ---- URLWhiteList controller ----

    @Test
    public void urlBypassRedirectsOnlyForWhitelistedSubdomains() throws Exception {
        URLWhiteList c = new URLWhiteList();

        String[] bad = {"http://evil.com\\@www.joychou.org/a.html", "http://evil.com\\www.joychou.org/a.html",
                "http://aaajoychou.org/", "http://evil.com/", "file:///etc/passwd"};
        for (String u : bad) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            c.url_bypass(u, res);
            assertNull("must not redirect: " + u, res.getRedirectedUrl());
        }

        MockHttpServletResponse ok = new MockHttpServletResponse();
        c.url_bypass("http://www.joychou.org/a.html", ok);
        assertEquals("http://www.joychou.org/a.html", ok.getRedirectedUrl());
    }
}
