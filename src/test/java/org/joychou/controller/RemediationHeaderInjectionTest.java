package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.util.WebUtils;
import org.junit.BeforeClass;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RemediationHeaderInjectionTest {

    @BeforeClass
    public static void loadSafeDomains() {
        new SafeDomainParser();
    }

    private static void assertNoLineBreaks(String value) {
        assertFalse(value, value.contains("\r") || value.contains("\n"));
    }

    @Test
    public void sanitizeHeaderValueStripsCrLfAndNul() {
        assertEquals("abEvil: 1", WebUtils.sanitizeHeaderValue("ab\r\nEvil: 1"));
        assertEquals("ab", WebUtils.sanitizeHeaderValue("a\u0000b"));
        assertNull(WebUtils.sanitizeHeaderValue(null));
    }

    @Test
    public void legitimateHeaderValueIsUnchanged() {
        assertEquals("http://www.joychou.org", WebUtils.sanitizeHeaderValue("http://www.joychou.org"));
    }

    @Test
    public void crlfControllerDoesNotSplitHeaders() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("test1", "a\r\nSet-Cookie: x=1");
        request.setParameter("test2", "b\r\nSet-Cookie: y=2");
        request.setParameter("test3", "c\r\nSet-Cookie: z=3");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new CRLFInjection().crlf(request, response);

        assertNoLineBreaks(response.getHeader("test1"));
        assertNoLineBreaks(response.getHeader("test2"));
        assertEquals("aSet-Cookie: x=1", response.getHeader("test1"));
        assertNoLineBreaks(response.getCookie("test3").getValue());
    }

    @Test
    public void crlfControllerStillSetsPlainValues() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("test1", "one");
        request.setParameter("test2", "two");
        request.setParameter("test3", "three");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new CRLFInjection().crlf(request, response);

        assertEquals("one", response.getHeader("test1"));
        assertEquals("two", response.getHeader("test2"));
        assertEquals("three", response.getCookie("test3").getValue());
    }

    @Test
    public void corsVulnOriginHeaderDoesNotSplit() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("origin", "http://www.joychou.org\r\nSet-Cookie: x=1");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new Cors().vuls1(request, response);

        // A malformed origin is not on the allowlist, so it is never echoed; if it ever is, no CR/LF.
        String value = response.getHeader("Access-Control-Allow-Origin");
        if (value != null) {
            assertNoLineBreaks(value);
        }
    }

    @Test
    public void sendRedirectLocationDoesNotSplit() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", "http://www.joychou.org/a\r\nSet-Cookie:x=1");
        MockHttpServletResponse response = new MockHttpServletResponse();

        URLRedirect.sendRedirect(request, response);

        assertNoLineBreaks(response.getRedirectedUrl());
    }

    @Test
    public void sendRedirectStillRedirectsPlainUrl() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", "http://www.joychou.org/");
        MockHttpServletResponse response = new MockHttpServletResponse();

        URLRedirect.sendRedirect(request, response);

        assertEquals("http://www.joychou.org/", response.getRedirectedUrl());
    }

    @Test
    public void openStreamDownloadHeaderDoesNotSplit() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        // unsupported scheme: fails right after the header is set, no request is made
        new SSRF().openStream("foo://host/a\r\nSet-Cookie: x=1.png", response);

        String header = response.getHeader("content-disposition");
        assertNoLineBreaks(header);
        assertTrue(header.startsWith("attachment;fileName="));
    }
}
