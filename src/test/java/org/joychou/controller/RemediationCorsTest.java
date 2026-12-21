package org.joychou.controller;

import org.joychou.config.SafeDomainParser;
import org.junit.BeforeClass;
import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.joychou.filter.OriginFilter;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationCorsTest {

    private static final String EVIL = "http://evil.example";
    private static final String GOOD = "http://www.joychou.org";

    @BeforeClass
    public static void loadSafeDomains() {
        new SafeDomainParser();
    }

    private static MockHttpServletRequest req(String origin) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        if (origin != null) {
            r.addHeader("Origin", origin);
        }
        return r;
    }

    @Test
    public void reflectedOriginRejectsUntrusted() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new Cors().vuls1(req(EVIL), res);
        assertNull(res.getHeader("Access-Control-Allow-Origin"));
        assertNull(res.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void reflectedOriginAllowsTrusted() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new Cors().vuls1(req(GOOD), res);
        assertEquals(GOOD, res.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", res.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void noWildcardOrigin() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new Cors().vuls2(req(EVIL), res);
        assertNull(res.getHeader("Access-Control-Allow-Origin"));

        res = new MockHttpServletResponse();
        new Cors().vuls2(req(GOOD), res);
        assertEquals(GOOD, res.getHeader("Access-Control-Allow-Origin"));
        assertNull(res.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void checkOriginNoHeadersWithoutOrigin() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockHttpServletRequest request = req(null);
        request.setUserPrincipal(() -> "joychou");  // seccode() reads the logged-in principal
        new Cors().seccode(request, res);
        assertNull(res.getHeader("Access-Control-Allow-Origin"));
        assertNull(res.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void originFilterRejectsUntrustedAndAllowsTrusted() throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new OriginFilter().doFilter(req(EVIL), res, new MockFilterChain());
        assertEquals(403, res.getStatus());
        assertNull(res.getHeader("Access-Control-Allow-Origin"));

        res = new MockHttpServletResponse();
        new OriginFilter().doFilter(req(GOOD), res, new MockFilterChain());
        assertEquals(GOOD, res.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", res.getHeader("Access-Control-Allow-Credentials"));

        res = new MockHttpServletResponse();
        new OriginFilter().doFilter(req(null), res, new MockFilterChain());
        assertNull(res.getHeader("Access-Control-Allow-Origin"));
    }
}
