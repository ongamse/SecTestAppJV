package org.joychou.controller;

import org.joychou.security.SecurityUtil;
import org.joychou.security.ssrf.SSRFChecker;
import org.joychou.util.HttpUtils;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemediationSsrfTest {

    @Test
    public void checkerRejectsInternalAndMetadataAddresses() {
        assertTrue(SSRFChecker.isInternalIp("127.0.0.1"));
        assertTrue(SSRFChecker.isInternalIp("10.1.2.3"));
        assertTrue(SSRFChecker.isInternalIp("192.168.0.1"));
        assertTrue(SSRFChecker.isInternalIp("172.16.5.5"));
        assertTrue(SSRFChecker.isInternalIp("169.254.169.254"));
        assertTrue(SSRFChecker.isInternalIp("0.0.0.0"));
        assertTrue(SSRFChecker.isInternalIp("::1"));
        assertTrue(SSRFChecker.isInternalIp("fe80::1"));
        assertTrue(SSRFChecker.isInternalIp("fd00::1"));
        assertTrue(SSRFChecker.isInternalIp(""));
        assertTrue(SSRFChecker.isInternalIp("localhost"));
    }

    @Test
    public void checkerAllowsPublicAddress() {
        assertFalse(SSRFChecker.isInternalIp("8.8.8.8"));
        assertFalse(SSRFChecker.isInternalIpByUrl("http://8.8.8.8/"));
    }

    @Test
    public void checkerRejectsNonHttpAndMalformedUrls() {
        assertTrue(SSRFChecker.isInternalIpByUrl("file:///etc/passwd"));
        assertTrue(SSRFChecker.isInternalIpByUrl("ftp://8.8.8.8/"));
        assertTrue(SSRFChecker.isInternalIpByUrl("http://127.0.0.1/"));
        assertTrue(SSRFChecker.isInternalIpByUrl("http://169.254.169.254/latest/meta-data/"));
        assertTrue(SSRFChecker.isInternalIpByUrl("http://012.0.0.1/"));
        assertTrue(SSRFChecker.isInternalIpByUrl("http://[::1]/"));
        assertTrue(SSRFChecker.isInternalIpByUrl("not a url"));
    }

    @Test
    public void checkSsrfFailsClosedOnInternalUrl() {
        assertFalse(SSRFChecker.checkSSRF("http://127.0.0.1:1/", 10));
        assertFalse(SSRFChecker.checkSSRF("http://169.254.169.254/", 10));
    }

    @Test
    public void httpUtilsRefusesInternalDestinations() {
        String[] urls = {
                "http://127.0.0.1:1/",
                "http://169.254.169.254/latest/meta-data/",
                "file:///etc/passwd",
                "ftp://8.8.8.8/",
                null
        };
        for (String url : urls) {
            try {
                HttpUtils.openChecked(url);
                fail("expected rejection of " + url);
            } catch (IOException expected) {
                assertTrue(expected.getMessage().contains("SSRF"));
            }
        }
        assertTrue(HttpUtils.URLConnection("http://127.0.0.1:1/").contains("SSRF"));
        assertTrue(HttpUtils.HttpURLConnection("file:///etc/passwd").contains("SSRF"));
        assertTrue(HttpUtils.HttpAsyncClients("http://127.0.0.1:1/").contains("SSRF"));
    }

    @Test
    public void downloadFileNameCannotInjectHeaders() {
        assertEquals("a__b.png", SSRF.sanitizeFileName("a\r\nb.png"));
        assertEquals("photo.png", SSRF.sanitizeFileName("photo.png"));
    }

    @Test
    public void jdbcUrlMustBePublicAndWellFormed() {
        assertNull(Jdbc.validateJdbcUrl("jdbc:postgresql://127.0.0.1:5432/db", "postgresql"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:postgresql://169.254.169.254/db", "postgresql"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:postgresql://8.8.8.8/db?socketFactory=x.Y", "postgresql"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:postgresql://8.8.8.8/db?loggerFile=/tmp/x", "postgresql"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:mysql://8.8.8.8/db", "postgresql"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:db2://127.0.0.1:50000/db", "db2"));
        assertNull(Jdbc.validateJdbcUrl("jdbc:db2://8.8.8.8:50000/db:clientRerouteServerListJNDIName=x;", "db2"));
        assertNull(Jdbc.validateJdbcUrl(null, "db2"));
    }

    @Test
    public void jdbcUrlWithPublicHostStillWorks() {
        assertNotNull(Jdbc.validateJdbcUrl("jdbc:postgresql://8.8.8.8:5432/db?user=a&ssl=true", "postgresql"));
        assertNotNull(Jdbc.validateJdbcUrl("jdbc:db2://8.8.8.8:50000/db", "db2"));
    }

    @Test
    public void securityUtilStillRejectsInternalUrl() {
        assertFalse(SecurityUtil.checkSSRFWithoutRedirect("http://127.0.0.1/"));
        assertTrue(SecurityUtil.checkSSRFWithoutRedirect("http://8.8.8.8/"));
    }
}
