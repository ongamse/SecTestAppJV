package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.junit.BeforeClass;
import org.junit.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationOpenRedirectTest {

    private static final String EVIL = "http://evil.example/phish";
    private static final String GOOD = "http://www.joychou.org/a.html";

    @BeforeClass
    public static void loadSafeDomains() {
        new SafeDomainParser();
    }

    private static MockHttpServletRequest requestWithUrl(String url) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setParameter("url", url);
        return request;
    }

    @Test
    public void redirectRejectsUntrustedUrl() {
        ResponseEntity<String> r = new URLRedirect().redirect(EVIL);
        assertEquals(403, r.getStatusCodeValue());
        assertNull(r.getHeaders().getFirst("Location"));
    }

    @Test
    public void redirectStillRedirectsTrustedUrl() {
        ResponseEntity<String> r = new URLRedirect().redirect(GOOD);
        assertEquals(302, r.getStatusCodeValue());
        assertEquals(GOOD, r.getHeaders().getFirst("Location"));
    }

    @Test
    public void setHeaderRejectsUntrustedUrl() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.setHeader(requestWithUrl(EVIL), response);
        assertEquals(403, response.getStatus());
        assertNull(response.getHeader("Location"));
    }

    @Test
    public void setHeaderStillRedirectsTrustedUrl() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.setHeader(requestWithUrl(GOOD), response);
        assertEquals(301, response.getStatus());
        assertEquals(GOOD, response.getHeader("Location"));
    }

    @Test
    public void sendRedirectRejectsUntrustedUrl() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.sendRedirect(requestWithUrl(EVIL), response);
        assertEquals(403, response.getStatus());
        assertNull(response.getRedirectedUrl());
    }

    @Test
    public void forwardRejectsNonLocalPaths() {
        String[] bad = {"//evil.example/x", "http://evil.example/", "/WEB-INF/web.xml",
                "/a/../WEB-INF/web.xml", "/a\\b", "evil"};
        for (String url : bad) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            URLRedirect.forward(requestWithUrl(url), response);
            assertEquals(url, 403, response.getStatus());
            assertNull(url, response.getForwardedUrl());
        }
    }

    @Test
    public void forwardStillForwardsLocalPath() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        URLRedirect.forward(requestWithUrl("/urlRedirect/test"), response);
        assertEquals("/urlRedirect/test", response.getForwardedUrl());
    }

    @Test
    public void urlBypassRejectsBackslashHostConfusion() throws Exception {
        String[] bad = {EVIL, "http://evil.com\\@www.joychou.org/a.html",
                "http://evil.com\\www.joychou.org/a.html", "javascript:alert(1)", ""};
        for (String url : bad) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            new URLWhiteList().url_bypass(url, response);
            assertNull(url, response.getRedirectedUrl());
        }
    }

    @Test
    public void urlBypassStillRedirectsWhitelistedSubdomain() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new URLWhiteList().url_bypass(GOOD, response);
        assertEquals(GOOD, response.getRedirectedUrl());
    }
}
