package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.security.SecurityUtil;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import javax.servlet.http.HttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class RemediationHeaderInjectionTest {

    @Before
    public void loadAllowlist() {
        // Populates WebConfig safe/block domains from url/url_safe_domain.xml.
        new SafeDomainParser();
    }

    private static void assertNoControlChars(String value) {
        assertFalse(value, value.contains("\r"));
        assertFalse(value, value.contains("\n"));
    }

    @Test
    public void sanitizeHeaderValueStripsControlCharacters() {
        assertEquals("abSet-Cookie: x=1", SecurityUtil.sanitizeHeaderValue("ab\r\nSet-Cookie: x=1"));
        assertEquals("ab", SecurityUtil.sanitizeHeaderValue("a\u0000\u001fb\u007f\u2028\u0085"));
        assertNull(SecurityUtil.sanitizeHeaderValue(null));
    }

    @Test
    public void sanitizeHeaderValueKeepsLegitimateValues() {
        assertEquals("http://www.baidu.com/a?b=c&d=e%0d%0a",
                SecurityUtil.sanitizeHeaderValue("http://www.baidu.com/a?b=c&d=e%0d%0a"));
        assertEquals("a\tb", SecurityUtil.sanitizeHeaderValue("a\tb"));
    }

    @Test
    public void redirectLocationHeaderCannotBeSplit() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        request.setParameter("url", "http://www.baidu.com\r\nSet-Cookie: pwn=1");
        URLRedirect.setHeader(request, response);
        // The injected URL is rejected outright: 403, no Location, no injected header.
        assertEquals(HttpServletResponse.SC_FORBIDDEN, response.getStatus());
        assertNull(response.getHeader("Location"));
        assertNull(response.getHeader("Set-Cookie"));

        request.setParameter("url", "http://www.joychou.org/x");
        response = new MockHttpServletResponse();
        URLRedirect.setHeader(request, response);
        assertEquals("http://www.joychou.org/x", response.getHeader("Location"));
    }

    @Test
    public void corsOriginHeaderCannotBeSplit() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        request.addHeader("origin", "http://www.joychou.org\r\nX-Injected: 1");
        new Cors().vuls1(request, response);
        String reflected = response.getHeader("Access-Control-Allow-Origin");
        if (reflected != null) {
            assertNoControlChars(reflected);
        }
        assertNull(response.getHeader("X-Injected"));

        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
        request.addHeader("origin", "http://www.joychou.org");
        new Cors().vuls1(request, response);
        assertEquals("http://www.joychou.org", response.getHeader("Access-Control-Allow-Origin"));
    }

    @Test
    public void crlfEndpointHeadersCannotBeSplit() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        request.setParameter("test1", "a\r\nX-Injected: 1");
        request.setParameter("test2", "b\r\nX-Injected: 2");
        request.setParameter("test3", "c");
        new CRLFInjection().crlf(request, response);
        assertNoControlChars(response.getHeader("test1"));
        assertNoControlChars(response.getHeader("test2"));

        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
        request.setParameter("test1", "plain");
        request.setParameter("test2", "value");
        request.setParameter("test3", "c");
        new CRLFInjection().crlf(request, response);
        assertEquals("plain", response.getHeader("test1"));
        assertEquals("value", response.getHeader("test2"));
    }

    @Test
    public void downloadFileNameCannotInjectHeaders() {
        assertEquals("a__b.png", SSRF.sanitizeFileName("a\r\nb.png"));
    }
}
