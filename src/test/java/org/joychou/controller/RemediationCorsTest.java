package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.filter.OriginFilter;
import org.junit.BeforeClass;
import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationCorsTest {

    private static final String EVIL = "http://evil.example";
    private static final String SAFE = "http://www.joychou.org";

    @BeforeClass
    public static void loadSafeDomains() {
        new SafeDomainParser();
    }

    private static MockHttpServletRequest requestWithOrigin(String origin) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Origin", origin);
        return request;
    }

    @Test
    public void vulnOriginDoesNotEchoUntrustedOrigin() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new Cors().vuls1(requestWithOrigin(EVIL), response);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void vulnOriginStillEchoesTrustedOrigin() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new Cors().vuls1(requestWithOrigin(SAFE), response);
        assertEquals(SAFE, response.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void vulnSetHeaderNoLongerUsesWildcard() {
        MockHttpServletResponse untrusted = new MockHttpServletResponse();
        new Cors().vuls2(requestWithOrigin(EVIL), untrusted);
        assertNull(untrusted.getHeader("Access-Control-Allow-Origin"));

        MockHttpServletResponse trusted = new MockHttpServletResponse();
        new Cors().vuls2(requestWithOrigin(SAFE), trusted);
        assertEquals(SAFE, trusted.getHeader("Access-Control-Allow-Origin"));
    }

    @Test
    public void checkOriginRejectsUntrustedOriginWithoutCorsHeaders() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new Cors().seccode(requestWithOrigin(EVIL), response);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void checkOriginAllowsTrustedOrigin() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        // seccode reads the logged-in user via LoginUtils, so the request needs a principal.
        MockHttpServletRequest request = requestWithOrigin(SAFE);
        request.setUserPrincipal(() -> "testuser");
        new Cors().seccode(request, response);
        assertEquals(SAFE, response.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void originFilterRejectsUntrustedOrigin() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new OriginFilter().doFilter(requestWithOrigin(EVIL), response, chain);
        assertEquals(403, response.getStatus());
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void originFilterAllowsTrustedOrigin() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new OriginFilter().doFilter(requestWithOrigin(SAFE), response, chain);
        assertEquals(SAFE, response.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"));
    }
}
