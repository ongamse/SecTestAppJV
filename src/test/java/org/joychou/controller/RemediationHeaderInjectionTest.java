package org.joychou.controller;

import org.joychou.security.SecurityUtil;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class RemediationHeaderInjectionTest {

    private static final String EVIL = "http://a.example/x\r\nSet-Cookie: pwn=1";

    private static void assertNoCrlf(String v) {
        assertFalse(v.contains("\r"));
        assertFalse(v.contains("\n"));
    }

    @Test
    public void cleanCrlfStripsLineBreaks() {
        assertNull(SecurityUtil.cleanCRLF(null));
        assertEquals("http://a.example/x", SecurityUtil.cleanCRLF("http://a.example/x"));
        assertEquals("ab", SecurityUtil.cleanCRLF("a\r\nb"));
    }

    @Test
    public void locationHeaderHasNoCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", EVIL);
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertNoCrlf(res.getHeader("Location"));
        assertEquals("http://a.example/xSet-Cookie: pwn=1", res.getHeader("Location"));

        req = new MockHttpServletRequest();
        req.setParameter("url", "http://www.baidu.com");
        res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertEquals("http://www.baidu.com", res.getHeader("Location"));
    }

    @Test
    public void crlfControllerHeadersHaveNoCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("test1", "a\r\nX: 1");
        req.setParameter("test2", "b\r\nY: 2");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new CRLFInjection().crlf(req, res);
        assertEquals("aX: 1", res.getHeader("test1"));
        assertEquals("bY: 2", res.getHeader("test2"));
    }

    @Test
    public void corsOriginHeaderHasNoCrlf() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("origin", "http://a.example\r\nX: 1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new Cors().vuls1(req, res);
        assertNoCrlf(res.getHeader("Access-Control-Allow-Origin"));
    }
}
