package org.joychou.controller;

import org.joychou.config.WebConfig;
import org.joychou.security.SecurityUtil;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class RemediationOpenRedirectTest {

    private static final String[] MALICIOUS = {
            "http://evil.com/",
            "https://evil.com/phish",
            "//evil.com",
            "//evil.com/a",
            "/\\evil.com",
            "http://evil.com\\@www.joychou.org/a.html",
            "http://evil.com\\www.joychou.org/a.html",
            "http://aaajoychou.org/",
            "http://www.joychou.org.evil.com/",
            "http://www.joychou.org@evil.com/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://www.joychou.org/\r\nSet-Cookie: pwn=1",
            "/a\r\nSet-Cookie: pwn=1",
            "",
    };

    private Object oldSafeDomains;
    private Object oldBlockDomains;

    @Before
    public void setDomains() {
        oldSafeDomains = ReflectionTestUtils.getField(WebConfig.class, "safeDomains");
        oldBlockDomains = ReflectionTestUtils.getField(WebConfig.class, "blockDomains");
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", new ArrayList<>(Arrays.asList("joychou.org")));
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", new ArrayList<String>());
    }

    @After
    public void restoreDomains() {
        ReflectionTestUtils.setField(WebConfig.class, "safeDomains", oldSafeDomains);
        ReflectionTestUtils.setField(WebConfig.class, "blockDomains", oldBlockDomains);
    }

    private static MockHttpServletRequest req(String url) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setParameter("url", url);
        return req;
    }

    // ---- SecurityUtil.checkRedirectURL ----

    @Test
    public void checkRedirectUrlRejectsMaliciousTargets() {
        for (String u : MALICIOUS) {
            assertNull("must reject: " + u, SecurityUtil.checkRedirectURL(u));
        }
        assertNull(SecurityUtil.checkRedirectURL(null));
    }

    @Test
    public void checkRedirectUrlAcceptsSameSitePathsAndSafeDomains() {
        assertEquals("/urlRedirect/test", SecurityUtil.checkRedirectURL("/urlRedirect/test"));
        assertEquals("/a?b=c&d=e", SecurityUtil.checkRedirectURL("/a?b=c&d=e"));
        assertEquals("http://www.joychou.org/a.html", SecurityUtil.checkRedirectURL("http://www.joychou.org/a.html"));
        assertEquals("https://joychou.org/", SecurityUtil.checkRedirectURL("https://joychou.org/"));
    }

    @Test
    public void checkRedirectUrlWithExplicitDomains() {
        String[] domains = {"joychou.org", "joychou.com"};
        assertEquals("http://a.joychou.com/x", SecurityUtil.checkRedirectURL("http://a.joychou.com/x", domains));
        assertNull(SecurityUtil.checkRedirectURL("http://aaajoychou.org/", domains));
        assertNull(SecurityUtil.checkRedirectURL("/local/path", domains));
        assertNull(SecurityUtil.checkRedirectURL("http://evil.com\\@www.joychou.org/", domains));
    }

    // ---- URLRedirect.redirect (redirect: view) ----

    @Test
    public void redirectViewRejectsMaliciousTargets() throws Exception {
        URLRedirect c = new URLRedirect();
        for (String u : MALICIOUS) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            String view = c.redirect(u, res);
            assertNull("must not return a redirect view: " + u, view);
            assertEquals(403, res.getStatus());
        }
    }

    @Test
    public void redirectViewStillRedirectsToSafeTargets() throws Exception {
        URLRedirect c = new URLRedirect();
        MockHttpServletResponse res = new MockHttpServletResponse();
        assertEquals("redirect:http://www.joychou.org/a", c.redirect("http://www.joychou.org/a", res));
        assertEquals("redirect:/urlRedirect/test", c.redirect("/urlRedirect/test", res));
        assertEquals(200, res.getStatus());
    }

    // ---- URLRedirect.setHeader ----

    @Test
    public void setHeaderRejectsMaliciousTargets() {
        for (String u : MALICIOUS) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            URLRedirect.setHeader(req(u), res);
            assertNull("must not set Location: " + u, res.getHeader("Location"));
            assertEquals(403, res.getStatus());
        }
    }

    @Test
    public void setHeaderStillRedirectsToSafeTargets() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.setHeader(req("http://www.joychou.org/a"), res);
        assertEquals(301, res.getStatus());
        assertEquals("http://www.joychou.org/a", res.getHeader("Location"));
    }

    // ---- URLRedirect.sendRedirect ----

    @Test
    public void sendRedirectRejectsMaliciousTargets() throws Exception {
        for (String u : MALICIOUS) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            URLRedirect.sendRedirect(req(u), res);
            assertNull("must not redirect: " + u, res.getRedirectedUrl());
            assertEquals(403, res.getStatus());
        }
    }

    @Test
    public void sendRedirectStillRedirectsToSafeTargets() throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        URLRedirect.sendRedirect(req("http://www.joychou.org/a"), res);
        assertEquals("http://www.joychou.org/a", res.getRedirectedUrl());
    }

    // ---- URLRedirect.sendRedirect_seccode ----

    @Test
    public void sendRedirectSecCodeRejectsMaliciousTargets() throws Exception {
        URLRedirect c = new URLRedirect();
        for (String u : MALICIOUS) {
            MockHttpServletResponse res = new MockHttpServletResponse();
            c.sendRedirect_seccode(req(u), res);
            assertNull("must not redirect: " + u, res.getRedirectedUrl());
            assertEquals(403, res.getStatus());
        }
    }

    @Test
    public void sendRedirectSecCodeStillRedirectsToSafeTargets() throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        new URLRedirect().sendRedirect_seccode(req("http://www.joychou.org/a"), res);
        assertEquals("http://www.joychou.org/a", res.getRedirectedUrl());
    }
}
