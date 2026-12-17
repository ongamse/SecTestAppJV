package org.joychou.security;

import org.joychou.controller.Jdbc;
import org.joychou.util.HttpUtils;
import org.junit.Test;

import java.util.Base64;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationSsrfTest {

    private static final String BLOCKED = "[-] SSRF check failed";

    @Test
    public void internalAndMetadataUrlsAreRejected() {
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://127.0.0.1/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://localhost:8080/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://169.254.169.254/latest/meta-data/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://10.1.2.3/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://192.168.0.1/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://172.16.0.1/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://[::1]/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://0.0.0.0/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://012.0.0.1/"));
    }

    @Test
    public void nonHttpSchemesAndMalformedUrlsAreRejected() {
        assertFalse(SecurityUtil.isSafeOutboundUrl("file:///etc/passwd"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("jar:http://8.8.8.8/a.jar!/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("ftp://8.8.8.8/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl("http://evil.com\\@8.8.8.8/"));
        assertFalse(SecurityUtil.isSafeOutboundUrl(null));
        assertFalse(SecurityUtil.isSafeOutboundUrl(""));
    }

    @Test
    public void publicIpLiteralIsAccepted() {
        assertTrue(SecurityUtil.isSafeOutboundUrl("http://8.8.8.8/"));
        assertTrue(SecurityUtil.isSafeOutboundUrl("https://1.1.1.1/path?q=1"));
    }

    @Test
    public void httpUtilsRefusesToRequestInternalTargets() throws Exception {
        assertEquals(BLOCKED, HttpUtils.URLConnection("http://127.0.0.1:1/"));
        assertEquals(BLOCKED, HttpUtils.HttpURLConnection("http://169.254.169.254/"));
        assertEquals("Error: " + BLOCKED, HttpUtils.commonHttpClient("http://127.0.0.1:1/"));
        assertEquals(BLOCKED, HttpUtils.request("file:///etc/passwd"));
        assertEquals(BLOCKED, HttpUtils.httpClient("http://10.0.0.1/"));
        assertEquals(BLOCKED, HttpUtils.Jsoup("http://192.168.0.1/"));
        assertEquals(BLOCKED, HttpUtils.HttpAsyncClients("http://127.0.0.1:1/"));
        try {
            HttpUtils.okhttp("http://127.0.0.1:1/");
            fail("expected okhttp to refuse internal url");
        } catch (java.io.IOException expected) {
            assertEquals(BLOCKED, expected.getMessage());
        }
    }

    @Test
    public void jdbcUrlMustBePublicPlainHostAndDatabase() {
        assertTrue(SecurityUtil.isSafeJdbcUrl("jdbc:postgresql://8.8.8.8:5432/mydb", "postgresql"));
        assertFalse(SecurityUtil.isSafeJdbcUrl("jdbc:postgresql://127.0.0.1:5432/mydb", "postgresql"));
        assertFalse(SecurityUtil.isSafeJdbcUrl("jdbc:postgresql://8.8.8.8/db?socketFactory=x&socketFactoryArg=y", "postgresql"));
        assertFalse(SecurityUtil.isSafeJdbcUrl("jdbc:db2://8.8.8.8:50000/db:clientRerouteServerListJNDIName=ldap://x;", "db2"));
        assertFalse(SecurityUtil.isSafeJdbcUrl("jdbc:mysql://8.8.8.8/db", "postgresql"));
        assertFalse(SecurityUtil.isSafeJdbcUrl(null, "postgresql"));
    }

    @Test
    public void jdbcControllerRejectsInternalHost() throws Exception {
        String b64 = Base64.getEncoder().encodeToString("jdbc:postgresql://127.0.0.1:5432/db".getBytes());
        try {
            new Jdbc().postgresql(b64);
            fail("expected internal jdbc url to be rejected");
        } catch (IllegalArgumentException expected) {
            assertEquals(BLOCKED, expected.getMessage());
        }
    }
}
