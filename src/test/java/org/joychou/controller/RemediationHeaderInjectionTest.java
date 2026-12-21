package org.joychou.controller;

import org.joychou.config.WebConfig;
import org.joychou.security.SecurityUtil;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class RemediationHeaderInjectionTest {

    private static final String CRLF_PAYLOAD = "x\r\nSet-Cookie: pwn=1\r\n\r\n<script>alert(1)</script>";

    private static void assertNoControlChars(String value) {
        assertFalse(value, value.contains("\r"));
        assertFalse(value, value.contains("\n"));
    }

    // ---- SecurityUtil.cleanCRLF ----

    @Test
    public void cleanCrlfRemovesControlCharacters() {
        String out = SecurityUtil.cleanCRLF(CRLF_PAYLOAD);
        assertNoControlChars(out);
        assertEquals("xSet-Cookie: pwn=1<script>alert(1)</script>", out);
        assertEquals("ab", SecurityUtil.cleanCRLF("a\u2028b"));
        assertEquals("ab", SecurityUtil.cleanCRLF("a\u0000b"));
    }

    @Test
    public void cleanCrlfKeepsLegitimateValues() {
        assertEquals("http://test.joychou.org/a?b=c&d=e", SecurityUtil.cleanCRLF("http://test.joychou.org/a?b=c&d=e"));
        assertEquals("a bc", SecurityUtil.cleanCRLF("a b\tc"));
        assertNull(SecurityUtil.cleanCRLF(null));
    }

    // ---- Cors.vuls1 ----

    @Test
    public void corsOriginHeaderCannotCarryCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("Origin", "http://a.joychou.org\r\nSet-Cookie: pwn=1");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new Cors().vuls1(req, resp);
        // the origin is rejected (fail closed): no CORS header and no injected header
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
        assertNull(resp.getHeader("Set-Cookie"));
    }

    @Test
    public void corsOriginHeaderStillWorksForPlainOrigin() {
        Object oldSafe = ReflectionTestUtils.getField(WebConfig.class, "safeDomains");
        Object oldBlock = ReflectionTestUtils.getField(WebConfig.class, "blockDomains");
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", new ArrayList<>(Arrays.asList("joychou.org")));
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", new ArrayList<String>());
        try {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.addHeader("Origin", "http://a.joychou.org");
            MockHttpServletResponse resp = new MockHttpServletResponse();
            new Cors().vuls1(req, resp);
            assertEquals("http://a.joychou.org", resp.getHeader("Access-Control-Allow-Origin"));
            assertEquals("true", resp.getHeader("Access-Control-Allow-Credentials"));
        } finally {
            ReflectionTestUtils.setField(WebConfig.class, "safeDomains", oldSafe);
            ReflectionTestUtils.setField(WebConfig.class, "blockDomains", oldBlock);
        }
    }

    // ---- CRLFInjection ----

    @Test
    public void crlfControllerStripsCrlfFromHeaders() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("test1", CRLF_PAYLOAD);
        req.setParameter("test2", CRLF_PAYLOAD);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new CRLFInjection().crlf(req, resp);
        assertNoControlChars(resp.getHeader("test1"));
        assertNoControlChars(resp.getHeader("test2"));
        assertNull(resp.getHeader("Set-Cookie: pwn"));
    }

    @Test
    public void crlfControllerStillEchoesPlainValues() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("test1", "hello");
        req.setParameter("test2", "world");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new CRLFInjection().crlf(req, resp);
        assertEquals("hello", resp.getHeader("test1"));
        assertEquals("world", resp.getHeader("test2"));
    }

    // ---- URLRedirect.setHeader ----

    @Test
    public void redirectLocationHeaderCannotCarryCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", "http://a.joychou.org/\r\nSet-Cookie: pwn=1");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        URLRedirect.setHeader(req, resp);
        // the target is rejected (fail closed): no Location header and no injected header
        assertNull(resp.getHeader("Location"));
        assertNull(resp.getHeader("Set-Cookie"));
    }

    @Test
    public void redirectLocationHeaderStillRedirects() {
        Object oldSafe = ReflectionTestUtils.getField(WebConfig.class, "safeDomains");
        Object oldBlock = ReflectionTestUtils.getField(WebConfig.class, "blockDomains");
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", new ArrayList<>(Arrays.asList("joychou.org")));
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", new ArrayList<String>());
        try {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setParameter("url", "http://www.joychou.org/a?b=c");
            MockHttpServletResponse resp = new MockHttpServletResponse();
            URLRedirect.setHeader(req, resp);
            assertEquals(301, resp.getStatus());
            assertEquals("http://www.joychou.org/a?b=c", resp.getHeader("Location"));
        } finally {
            ReflectionTestUtils.setField(WebConfig.class, "safeDomains", oldSafe);
            ReflectionTestUtils.setField(WebConfig.class, "blockDomains", oldBlock);
        }
    }
}
