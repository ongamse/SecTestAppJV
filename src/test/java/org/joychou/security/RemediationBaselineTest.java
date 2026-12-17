package org.joychou.security;

import org.joychou.dao.User;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationBaselineTest {

    @Test
    public void cmdArgvAcceptsAllowlistedCommand() {
        assertArrayEquals(new String[]{"ls", "-la", "/tmp"}, SecurityUtil.cmdArgv("ls -la /tmp"));
    }

    @Test
    public void cmdArgvRejectsInjectionAndUnknownCommands() {
        assertNull(SecurityUtil.cmdArgv("whoami; cat /etc/passwd"));
        assertNull(SecurityUtil.cmdArgv("ls /tmp|id"));
        assertNull(SecurityUtil.cmdArgv("ls $(id)"));
        assertNull(SecurityUtil.cmdArgv("rm -rf /"));
        assertNull(SecurityUtil.cmdArgv("/bin/sh -c id"));
        assertNull(SecurityUtil.cmdArgv(null));
    }

    private static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(o);
        oos.close();
        return bos.toByteArray();
    }

    @Test
    public void allowlistedObjectInputStreamAcceptsAllowedTypes() throws Exception {
        User user = new User();
        user.setId(1);
        user.setUsername("admin");
        AntObjectInputStream in = new AntObjectInputStream(new ByteArrayInputStream(serialize(user)));
        User read = (User) in.readObject();
        in.close();
        assertEquals("admin", read.getUsername());
    }

    @Test(expected = InvalidClassException.class)
    public void allowlistedObjectInputStreamRejectsOtherTypes() throws Exception {
        AntObjectInputStream in = new AntObjectInputStream(
                new ByteArrayInputStream(serialize(new java.util.ArrayList<String>())));
        in.readObject();
    }

    @Test
    public void reflectedXssPayloadIsHtmlEncoded() {
        assertEquals("&lt;script&gt;alert(1)&lt;&#x2F;script&gt;",
                org.joychou.controller.XSS.reflect("<script>alert(1)</script>"));
    }

    @Test
    public void jsonpCallbackMustBeIdentifier() {
        assertEquals("cb.fn({})", org.joychou.util.WebUtils.json2Jsonp("cb.fn", "{}"));
        assertEquals("error", org.joychou.util.WebUtils.json2Jsonp("<script>alert(1)</script>", "{}"));
        assertEquals("error", org.joychou.util.WebUtils.json2Jsonp(null, "{}"));
    }

    @Test
    public void headerValueStripsCrlfAndControlChars() {
        assertEquals("http://a.example/xSet-Cookie: a=b",
                SecurityUtil.headerValue("http://a.example/x\r\nSet-Cookie: a=b"));
        assertEquals("ab", SecurityUtil.headerValue("a\u0000b\u007f"));
        assertEquals("a\tb", SecurityUtil.headerValue("a\tb"));
        assertNull(SecurityUtil.headerValue(null));
    }

    @Test
    public void untrustedUrlIsNotAccepted() {
        assertNull(SecurityUtil.checkURL("http://untrusted.example/path"));
    }

    @Test
    public void safeRedirectUrlAllowsOnlySameSitePaths() {
        assertEquals("/urlRedirect/test", SecurityUtil.safeRedirectUrl("/urlRedirect/test"));
        assertNull(SecurityUtil.safeRedirectUrl(null));
        assertNull(SecurityUtil.safeRedirectUrl(""));
        assertNull(SecurityUtil.safeRedirectUrl("http://untrusted.example/path"));
        assertNull(SecurityUtil.safeRedirectUrl("//untrusted.example/path"));
        assertNull(SecurityUtil.safeRedirectUrl("/\\untrusted.example"));
        assertNull(SecurityUtil.safeRedirectUrl("/a\r\nSet-Cookie: x=y"));
        assertNull(SecurityUtil.safeRedirectUrl("javascript:alert(1)"));
    }

    @Test
    public void httpUtilsRejectsUntrustedOutboundUrls() throws Exception {
        String rejected = "[-] SSRF check failed";
        assertEquals(rejected, org.joychou.util.HttpUtils.okhttp("http://169.254.169.254/latest/meta-data/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.URLConnection("file:///etc/passwd"));
        assertEquals(rejected, org.joychou.util.HttpUtils.HttpURLConnection("http://127.0.0.1:8080/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.httpClient("http://untrusted.example/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.commonHttpClient("http://untrusted.example/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.request("http://untrusted.example/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.Jsoup("http://untrusted.example/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.HttpAsyncClients("http://untrusted.example/"));
        assertEquals(rejected, org.joychou.util.HttpUtils.okhttp(null));
    }

    @Test
    public void userLookupRequiresOwnershipOrAdmin() {
        assertTrue(org.joychou.controller.SQLI.isAllowedToAccess("joychou", false, "joychou"));
        assertTrue(org.joychou.controller.SQLI.isAllowedToAccess("admin", true, "joychou"));
        assertFalse(org.joychou.controller.SQLI.isAllowedToAccess("joychou", false, "admin"));
        assertFalse(org.joychou.controller.SQLI.isAllowedToAccess("joychou", false, null));
        assertFalse(org.joychou.controller.SQLI.isAllowedToAccess(null, false, "joychou"));
        assertFalse(org.joychou.controller.SQLI.isAllowedToAccess(null, true, "joychou"));
    }

    @Test
    public void jdbcUrlMustPassHostAllowlist() {
        assertFalse(org.joychou.controller.Jdbc.isAllowedJdbcUrl("jdbc:postgresql://169.254.169.254:5432/db", "postgresql"));
        assertFalse(org.joychou.controller.Jdbc.isAllowedJdbcUrl("jdbc:postgresql://untrusted.example/db?socketFactory=x", "postgresql"));
        assertFalse(org.joychou.controller.Jdbc.isAllowedJdbcUrl("jdbc:db2://untrusted.example:50000/db", "db2"));
        assertFalse(org.joychou.controller.Jdbc.isAllowedJdbcUrl("jdbc:mysql://localhost/db", "postgresql"));
        assertFalse(org.joychou.controller.Jdbc.isAllowedJdbcUrl(null, "postgresql"));
    }
}
