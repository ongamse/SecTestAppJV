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
        req.setParameter("url", "http://a.com\r\nX-Injected: 1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req, res);
        assertFalse(res.getHeader("Location").contains("\r"));
        assertFalse(res.getHeader("Location").contains("\n"));
    }
}
