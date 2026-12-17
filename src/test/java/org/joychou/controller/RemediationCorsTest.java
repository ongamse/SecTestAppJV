package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.joychou.filter.OriginFilter;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;

public class RemediationCorsTest {

    private static final String SAFE_ORIGIN = "http://www.joychou.org";
    private static final String EVIL_ORIGIN = "http://evil.example.com";

    @Before
    public void loadAllowlist() {
        // Populates WebConfig safe/block domains from url/url_safe_domain.xml.
        new SafeDomainParser();
    }

    private static MockHttpServletRequest requestWithOrigin(String origin) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (origin != null) {
            request.addHeader("Origin", origin);
        }
        return request;
    }

    @Test
    public void reflectedOriginOnlyForAllowlistedOrigins() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new Cors().vuls1(requestWithOrigin(EVIL_ORIGIN), response);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));

        response = new MockHttpServletResponse();
        new Cors().vuls1(requestWithOrigin(SAFE_ORIGIN), response);
        assertEquals(SAFE_ORIGIN, response.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void wildcardOriginIsNeverEmitted() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new Cors().vuls2(requestWithOrigin(EVIL_ORIGIN), response);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));

        response = new MockHttpServletResponse();
        new Cors().vuls2(requestWithOrigin(null), response);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));

        response = new MockHttpServletResponse();
        new Cors().vuls2(requestWithOrigin(SAFE_ORIGIN), response);
        assertEquals(SAFE_ORIGIN, response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void checkOriginEndpointRejectsUnsafeOriginWithoutCorsHeaders() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        String body = new Cors().seccode(requestWithOrigin(EVIL_ORIGIN), response);
        assertEquals("Origin is not safe.", body);
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void originFilterOnlyAllowsCredentialsForAllowlistedOrigins() throws Exception {
        OriginFilter filter = new OriginFilter();

        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(requestWithOrigin(EVIL_ORIGIN), response, new MockFilterChain());
        assertEquals(403, response.getStatus());
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNull(response.getHeader("Access-Control-Allow-Credentials"));

        response = new MockHttpServletResponse();
        filter.doFilter(requestWithOrigin(SAFE_ORIGIN), response, new MockFilterChain());
        assertEquals(SAFE_ORIGIN, response.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"));

        // Same-origin request: no Origin header, so no (null) CORS headers are emitted.
        response = new MockHttpServletResponse();
        filter.doFilter(requestWithOrigin(null), response, new MockFilterChain());
        assertNull(response.getHeader("Access-Control-Allow-Origin"));
        assertNotEquals(403, response.getStatus());
    }
}
