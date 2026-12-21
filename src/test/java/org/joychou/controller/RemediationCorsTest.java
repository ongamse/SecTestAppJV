package org.joychou.controller;

import org.joychou.config.WebConfig;
import org.joychou.filter.OriginFilter;
import org.joychou.security.SecurityUtil;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

public class RemediationCorsTest {

    private Object oldSafe;
    private Object oldBlock;

    @Before
    public void setUpDomains() {
        oldSafe = ReflectionTestUtils.getField(WebConfig.class, "safeDomains");
        oldBlock = ReflectionTestUtils.getField(WebConfig.class, "blockDomains");
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", new ArrayList<>(Arrays.asList("joychou.org")));
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", new ArrayList<String>());
    }

    @After
    public void restoreDomains() {
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", oldSafe);
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", oldBlock);
    }

    private static MockHttpServletRequest req(String origin) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        // the real endpoint is behind Spring Security, so an authenticated principal is always present
        req.setUserPrincipal(() -> "tester");
        if (origin != null) {
            req.addHeader("Origin", origin);
        }
        return req;
    }

    // ---- SecurityUtil.checkCorsOrigin ----

    @Test
    public void checkCorsOriginRejectsUntrustedOrigins() {
        assertNull(SecurityUtil.checkCorsOrigin(null));
        assertNull(SecurityUtil.checkCorsOrigin(""));
        assertNull(SecurityUtil.checkCorsOrigin("null"));
        assertNull(SecurityUtil.checkCorsOrigin("http://evil.com"));
        assertNull(SecurityUtil.checkCorsOrigin("http://joychou.org.evil.com"));
        assertNull(SecurityUtil.checkCorsOrigin("http://evil.com/.joychou.org"));
        assertNull(SecurityUtil.checkCorsOrigin("http://joychou.org@evil.com"));
        assertNull(SecurityUtil.checkCorsOrigin("http://a.joychou.org/path"));
        assertNull(SecurityUtil.checkCorsOrigin("http://a.joychou.org\r\nSet-Cookie: x=1"));
        assertNull(SecurityUtil.checkCorsOrigin("ftp://a.joychou.org"));
    }

    @Test
    public void checkCorsOriginAcceptsSafeDomains() {
        assertEquals("http://a.joychou.org", SecurityUtil.checkCorsOrigin("http://a.joychou.org"));
        assertEquals("https://joychou.org:8443", SecurityUtil.checkCorsOrigin("https://joychou.org:8443"));
    }

    // ---- Cors.vuls1 / vuls2 ----

    @Test
    public void reflectiveEndpointDoesNotReflectUntrustedOrigin() {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new Cors().vuls1(req("http://evil.com"), resp);
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
        assertNull(resp.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void reflectiveEndpointStillWorksForSafeOrigin() {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new Cors().vuls1(req("http://a.joychou.org"), resp);
        assertEquals("http://a.joychou.org", resp.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", resp.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void setHeaderEndpointNeverUsesWildcard() {
        MockHttpServletResponse bad = new MockHttpServletResponse();
        new Cors().vuls2(req("http://evil.com"), bad);
        assertNull(bad.getHeader("Access-Control-Allow-Origin"));

        MockHttpServletResponse none = new MockHttpServletResponse();
        new Cors().vuls2(req(null), none);
        assertNull(none.getHeader("Access-Control-Allow-Origin"));

        MockHttpServletResponse good = new MockHttpServletResponse();
        new Cors().vuls2(req("http://a.joychou.org"), good);
        assertEquals("http://a.joychou.org", good.getHeader("Access-Control-Allow-Origin"));
    }

    // ---- Cors.seccode ----

    @Test
    public void seccodeRejectsUntrustedOriginWithoutCorsHeaders() {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        String body = new Cors().seccode(req("http://evil.com"), resp);
        assertEquals("Origin is not safe.", body);
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
        assertNull(resp.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void seccodeSafeOriginGetsCorsHeaders() {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        String body = new Cors().seccode(req("http://a.joychou.org"), resp);
        assertNotNull(body);
        assertEquals("http://a.joychou.org", resp.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", resp.getHeader("Access-Control-Allow-Credentials"));
    }

    @Test
    public void seccodeSameOriginRequestGetsNoCorsHeaders() {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        new Cors().seccode(req(null), resp);
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
    }

    // ---- OriginFilter ----

    @Test
    public void originFilterRejectsUntrustedOrigin() throws Exception {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new OriginFilter().doFilter(req("http://evil.com"), resp, chain);
        assertEquals(403, resp.getStatus());
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
        assertNull(chain.getRequest());
    }

    @Test
    public void originFilterAllowsSafeOrigin() throws Exception {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new OriginFilter().doFilter(req("http://a.joychou.org"), resp, chain);
        assertEquals("http://a.joychou.org", resp.getHeader("Access-Control-Allow-Origin"));
        assertEquals("true", resp.getHeader("Access-Control-Allow-Credentials"));
        assertNotNull(chain.getRequest());
    }

    @Test
    public void originFilterWithoutOriginSendsNoCorsHeaders() throws Exception {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new OriginFilter().doFilter(req(null), resp, chain);
        assertNull(resp.getHeader("Access-Control-Allow-Origin"));
        assertNotNull(chain.getRequest());
    }
}
