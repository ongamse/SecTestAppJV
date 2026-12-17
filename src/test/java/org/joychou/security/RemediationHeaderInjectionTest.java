package org.joychou.security;

import org.joychou.controller.CRLFInjection;
import org.joychou.controller.URLRedirect;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class RemediationHeaderInjectionTest {

    @Test
    public void sanitizeStripsCrLfNul() {
        assertEquals("abSet-Cookie: x=1", SecurityUtil.sanitizeHeaderValue("ab\r\nSet-Cookie: x=1"));
        assertEquals("ab", SecurityUtil.sanitizeHeaderValue("a\0b"));
        assertEquals("http://a.com", SecurityUtil.sanitizeHeaderValue("http://a.com"));
        assertNull(SecurityUtil.sanitizeHeaderValue(null));
    }

    @Test
    public void crlfControllerHeadersHaveNoLineBreaks() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("test1", "a\r\nX-Injected: 1");
        req.setParameter("test2", "b\nX-Injected: 2");
        MockHttpServletResponse res = new MockHttpServletResponse();
        new CRLFInjection().crlf(req, res);
        assertFalse(res.getHeader("test1").contains("\n"));
        assertFalse(res.getHeader("test1").contains("\r"));
        assertFalse(res.getHeader("test2").contains("\n"));
    }

    @Test
    public void locationHeaderHasNoLineBreaks() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", "/ok\r\nX-Injected: 1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        // CR/LF are stripped and the remaining value is whitespace-free-checked: rejected, never split.
        assertNull(res.getHeader("Location"));
        assertNull(res.getHeader("X-Injected"));
    }

    @Test
    public void setHeaderRedirectsOnlyToSafeTargets() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", "/urlRedirect/test");
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertEquals("/urlRedirect/test", res.getHeader("Location"));

        req = new MockHttpServletRequest();
        req.setParameter("url", "http://evil.example/");
        res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertNull(res.getHeader("Location"));
        assertEquals(403, res.getStatus());
    }

    @Test
    public void sendRedirectRejectsExternalTargets() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", "http://evil.example/");
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.sendRedirect(req, res);
        assertNull(res.getRedirectedUrl());
        assertEquals(403, res.getStatus());
    }

    @Test
    public void safeRedirectUrlRejectsBypasses() {
        assertEquals("/a/b", SecurityUtil.safeRedirectUrl("/a/b"));
        assertNull(SecurityUtil.safeRedirectUrl(null));
        assertNull(SecurityUtil.safeRedirectUrl("//evil.example"));
        assertNull(SecurityUtil.safeRedirectUrl("/\\evil.example"));
        assertNull(SecurityUtil.safeRedirectUrl("http://evil.example\\@www.joychou.org/"));
        assertNull(SecurityUtil.safeRedirectUrl("http://evil.example/"));
        assertNull(SecurityUtil.safeRedirectUrl("javascript:alert(1)"));
    }
}
